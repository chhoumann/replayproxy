use std::{
    error::Error as StdError,
    pin::Pin,
    sync::Arc,
    task::{Context, Poll},
    time::Instant,
};

use http_body_util::BodyExt as _;
use hyper::body::{Body, Bytes, Frame, Incoming};
use tokio_util::task::TaskTracker;

use super::{
    FinalRecording, ProxyBody, ProxyRoute, Recording, RedactConfig, ResponseChunk, RuntimeStatus,
    Storage, boxed_incoming, header_map_to_vec, redact_recording_body_json,
    redact_recording_headers, redact_recording_request_uri,
};

pub(super) struct RecordingDraft {
    pub recording: Recording,
    pub chunks: Vec<ResponseChunk>,
}

impl RecordingDraft {
    async fn finalize(self, route: &ProxyRoute) -> anyhow::Result<FinalRecording> {
        // The match key and query fingerprints must describe the same request,
        // even if on_record rewrites the URL.
        let mut finalized = FinalRecording::new(self.recording, self.chunks, None);
        finalized.recording.created_at_unix_ms = Recording::now_unix_ms()?;
        #[cfg(feature = "scripting")]
        if let Some(script) = route.transform.on_record.as_ref()
            && super::apply_on_record_script(&route.route_ref, script, &mut finalized.recording)
                .await?
        {
            finalized.chunks.clear();
        }
        let recording = &finalized.recording;
        if route
            .redact
            .as_ref()
            .is_some_and(|redact| !redact.body_json.is_empty())
            && (is_content_encoded(&recording.request_headers)
                || is_content_encoded(&recording.response_headers))
        {
            tracing::warn!(
                route = %route.route_ref,
                "not recording: body_json redaction cannot inspect a content-encoded body"
            );
            anyhow::bail!("content-encoded body with body_json redaction");
        }
        Ok(finalized.redact(route.redact.as_ref()))
    }
}

/// Redaction parses bodies as JSON, so it cannot see inside gzip, br, or any other coding.
fn is_content_encoded(headers: &[(String, Vec<u8>)]) -> bool {
    headers.iter().any(|(name, value)| {
        name.eq_ignore_ascii_case("content-encoding")
            && !value.trim_ascii().eq_ignore_ascii_case(b"identity")
    })
}

impl FinalRecording {
    pub(super) fn redact(mut self, redact: Option<&RedactConfig>) -> Self {
        let Some(config) = redact else { return self };
        let recording = &mut self.recording;
        recording.request_uri = redact_recording_request_uri(&recording.request_uri, redact);
        recording.request_headers =
            redact_recording_headers(std::mem::take(&mut recording.request_headers), redact);
        recording.response_headers =
            redact_recording_headers(std::mem::take(&mut recording.response_headers), redact);
        recording.response_trailers =
            redact_recording_headers(std::mem::take(&mut recording.response_trailers), redact);
        if !config.body_json.is_empty() {
            recording.request_body = redact_recording_body_json(&recording.request_body, redact);
            let body = redact_recording_body_json(&recording.response_body, redact);
            if recording.response_body != body {
                recording.response_body = body;
                self.chunks.clear();
            }
        }
        self
    }
}

pub(super) struct Capture {
    pub draft: RecordingDraft,
    pub route: Arc<ProxyRoute>,
    pub storage: Storage,
    pub status: Arc<RuntimeStatus>,
}

impl Capture {
    pub fn finish(self, tracker: &TaskTracker) {
        tracker.spawn(async move {
            if self.commit().await.is_err() {
                // Script failures may include unredacted input.
                tracing::warn!("failed to finalize or persist recording");
            }
        });
    }

    async fn commit(self) -> anyhow::Result<()> {
        let finalized = self.draft.finalize(&self.route).await?;
        self.storage.insert_final(finalized).await?;
        let session = self
            .status
            .session_runtime
            .read()
            .unwrap_or_else(|err| err.into_inner());
        if session
            .storage
            .as_ref()
            .is_some_and(|active| active.db_path() == self.storage.db_path())
        {
            self.status.increment_active_session_recordings_total();
        } else {
            self.status.invalidate_recordings_totals_cache();
        }
        Ok(())
    }
}

pub(super) struct RecordingTeeBody {
    body: Incoming,
    capture: Option<Capture>,
    started_at: Instant,
    limit: usize,
    tracker: TaskTracker,
}

impl RecordingTeeBody {
    pub fn wrap(
        body: Incoming,
        capture: Capture,
        limit: usize,
        tracker: &TaskTracker,
    ) -> ProxyBody {
        if body.is_end_stream() {
            capture.finish(tracker);
            return boxed_incoming(body);
        }
        Self {
            body,
            capture: Some(capture),
            started_at: Instant::now(),
            limit,
            tracker: tracker.clone(),
        }
        .map_err(|err| Box::new(err) as Box<dyn StdError + Send + Sync>)
        .boxed()
    }

    fn observe(&mut self, frame: &Frame<Bytes>) {
        let Some(capture) = self.capture.as_mut() else {
            return;
        };
        let RecordingDraft { recording, chunks } = &mut capture.draft;
        if let Some(data) = frame.data_ref().filter(|data| !data.is_empty()) {
            if data.len() > self.limit - recording.response_body.len() {
                tracing::warn!(
                    limit_bytes = self.limit,
                    "response exceeds capture limit, continuing without recording"
                );
                self.capture = None;
                return;
            }
            recording.response_body.extend_from_slice(data);
            chunks.push(ResponseChunk {
                chunk_index: chunks.len() as u32,
                offset_ms: self.started_at.elapsed().as_millis() as u64,
                end: recording.response_body.len(),
            });
        }
        if let Some(trailers) = frame.trailers_ref() {
            recording.response_trailers = header_map_to_vec(trailers);
        }
    }
}

impl Body for RecordingTeeBody {
    type Data = Bytes;
    type Error = hyper::Error;

    fn poll_frame(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
    ) -> Poll<Option<Result<Frame<Bytes>, hyper::Error>>> {
        let frame = std::task::ready!(Pin::new(&mut self.body).poll_frame(cx));
        let done = match &frame {
            Some(Ok(frame)) => {
                self.observe(frame);
                // Hyper may stop polling after the last fixed-length frame or trailers.
                frame.is_trailers() || self.body.is_end_stream()
            }
            Some(Err(_)) => {
                self.capture = None;
                false
            }
            None => true,
        };
        if done && let Some(capture) = self.capture.take() {
            capture.finish(&self.tracker);
        }
        Poll::Ready(frame)
    }

    fn is_end_stream(&self) -> bool {
        self.body.is_end_stream()
    }

    fn size_hint(&self) -> hyper::body::SizeHint {
        self.body.size_hint()
    }
}
