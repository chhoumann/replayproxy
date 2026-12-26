use std::{
    collections::VecDeque,
    error::Error as StdError,
    future::{Future as _, poll_fn},
    pin::Pin,
    sync::{Arc, Mutex, PoisonError},
    task::{Context, Poll},
    time::Instant,
};

use http_body_util::BodyExt as _;
use hyper::body::{Body, Bytes, Frame, Incoming, SizeHint};
use tokio::task::{AbortHandle, JoinHandle};
use tokio_util::task::TaskTracker;

use super::{
    FinalRecording, ProxyBody, ProxyRoute, Recording, RedactConfig, ResponseChunk, Storage,
    header_map_to_vec, is_bodiless, redact_recording_body_json, redact_recording_headers,
    redact_recording_request_uri,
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
}

impl Capture {
    /// Saves on a separate task, so a client that disconnects cannot cancel it. Await the handle
    /// before letting the client see the end of the response.
    pub fn finish(self, tasks: &RecordingTasks) -> JoinHandle<()> {
        tasks.saves.spawn(async move {
            if self.commit().await.is_err() {
                // Script failures may include unredacted input.
                tracing::warn!("failed to finalize or persist recording");
            }
        })
    }

    async fn commit(self) -> anyhow::Result<()> {
        let finalized = self.draft.finalize(&self.route).await?;
        self.storage.insert_final(finalized).await?;
        Ok(())
    }
}

/// Each abandoned response holds an upstream socket. macOS lets a process open 256 files by
/// default, so using at most a quarter of them leaves room for live connections.
const MAX_ABANDONED_RESPONSES: usize = 64;

/// Recording work that outlives the client connection it came from.
#[derive(Debug, Default)]
pub(super) struct RecordingTasks {
    saves: TaskTracker,
    /// Responses whose client left before the upstream ended them, oldest first.
    abandoned: Mutex<VecDeque<AbortHandle>>,
}

impl RecordingTasks {
    /// Waits for started saves. Abandoned responses have no known end, so they are dropped.
    pub async fn shutdown(&self) {
        for response in self.lock_abandoned().drain(..) {
            response.abort();
        }
        self.saves.close();
        self.saves.wait().await;
    }

    fn lock_abandoned(&self) -> std::sync::MutexGuard<'_, VecDeque<AbortHandle>> {
        self.abandoned
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
    }

    fn track_abandoned(&self, response: AbortHandle) {
        let mut abandoned = self.lock_abandoned();
        abandoned.retain(|response| !response.is_finished());
        if abandoned.len() == MAX_ABANDONED_RESPONSES
            && let Some(oldest) = abandoned.pop_front()
        {
            // The oldest is the least likely to be about to end.
            tracing::warn!("not recording: too many responses were left unfinished by clients");
            oldest.abort();
        }
        abandoned.push_back(response);
    }
}

/// Clients may close the connection at the last event, before the upstream ends the stream. If the
/// end comes next, the client was sent the whole response and it is recorded. If more data comes,
/// the client left midway: dropping `body` cancels the upstream request and nothing is recorded.
async fn finish_abandoned(mut body: Incoming, mut capture: Capture, tasks: Arc<RecordingTasks>) {
    while let Some(frame) = body.frame().await {
        match frame.map(Frame::into_trailers) {
            Ok(Ok(trailers)) => {
                capture.draft.recording.response_trailers = header_map_to_vec(&trailers);
            }
            Ok(Err(frame)) if frame.data_ref().is_some_and(Bytes::is_empty) => {}
            _ => {
                tracing::warn!("not recording: the client left before the end of the response");
                return;
            }
        }
    }
    capture.finish(&tasks);
}

type FrameResult = Result<Frame<Bytes>, hyper::Error>;

/// Forwards frames as they arrive, but holds back whatever tells the client that the response is
/// complete until the recording is saved. A client can then replay a response it has received.
pub(super) struct RecordingTeeBody {
    /// Taken only on drop, when an abandoned response outlives the client.
    body: Option<Incoming>,
    capture: Option<Capture>,
    saving: Option<JoinHandle<()>>,
    /// Results already read from `body`, including the final `None`.
    held: VecDeque<Option<FrameResult>>,
    started_at: Instant,
    limit: usize,
    tasks: Arc<RecordingTasks>,
}

impl RecordingTeeBody {
    pub async fn wrap(
        body: Incoming,
        capture: Capture,
        limit: usize,
        tasks: &Arc<RecordingTasks>,
    ) -> ProxyBody {
        let recording = &capture.draft.recording;
        let complete_after_headers =
            is_bodiless(&recording.request_method, recording.response_status)
                || body.size_hint().exact() == Some(0);
        let mut tee = Self {
            body: Some(body),
            capture: Some(capture),
            saving: None,
            held: VecDeque::new(),
            started_at: Instant::now(),
            limit,
            tasks: Arc::clone(tasks),
        };
        if complete_after_headers
            && let Some(frame) = poll_fn(|cx| Pin::new(&mut tee).poll_frame(cx)).await
        {
            tee.held.push_front(Some(frame));
        }
        tee.map_err(|err| Box::new(err) as Box<dyn StdError + Send + Sync>)
            .boxed()
    }

    fn poll_upstream(&mut self, cx: &mut Context<'_>) -> Poll<Option<FrameResult>> {
        match &mut self.body {
            Some(body) => Pin::new(body).poll_frame(cx),
            None => Poll::Ready(None),
        }
    }

    /// Known only if the upstream sent Content-Length.
    fn upstream_bytes_left(&self) -> Option<u64> {
        self.body.as_ref().and_then(|body| body.size_hint().exact())
    }

    fn upstream_ended(&self) -> bool {
        self.body.as_ref().is_none_or(Body::is_end_stream)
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

    fn poll_frame(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<Option<FrameResult>> {
        loop {
            if let Some(saving) = self.saving.as_mut() {
                // Delivery does not depend on the outcome. The task logs its own failures.
                let _ = std::task::ready!(Pin::new(saving).poll(cx));
                self.saving = None;
            }
            if self.capture.is_none() {
                return match self.held.pop_front() {
                    Some(frame) => Poll::Ready(frame),
                    None => self.poll_upstream(cx),
                };
            }

            let frame = std::task::ready!(self.poll_upstream(cx));
            let ended = match &frame {
                Some(Ok(frame)) => {
                    self.observe(frame);
                    // Hyper may stop polling after the last fixed-length frame or trailers.
                    frame.is_trailers() || self.upstream_ended()
                }
                Some(Err(_)) => {
                    self.capture = None;
                    false
                }
                None => true,
            };
            self.held.push_back(frame);
            if ended {
                self.saving = self
                    .capture
                    .take()
                    .map(|capture| capture.finish(&self.tasks));
            } else if self.capture.is_some() && self.upstream_bytes_left() != Some(0) {
                return Poll::Ready(self.held.pop_front().flatten());
            }
            // Otherwise either nothing is left to save, or every Content-Length byte has arrived
            // but the upstream has not ended the stream. The client may already count these bytes
            // as the full response, so keep them until the end is known.
        }
    }

    fn is_end_stream(&self) -> bool {
        self.saving.is_none() && self.held.is_empty() && self.upstream_ended()
    }

    fn size_hint(&self) -> SizeHint {
        match &self.body {
            Some(body) if self.held.is_empty() => body.size_hint(),
            _ => SizeHint::default(),
        }
    }
}

impl Drop for RecordingTeeBody {
    fn drop(&mut self) {
        let (Some(body), Some(capture)) = (self.body.take(), self.capture.take()) else {
            return;
        };
        // A client that was sent no data cannot have seen the last event.
        if capture.draft.recording.response_body.is_empty() {
            return;
        }
        if let Ok(runtime) = tokio::runtime::Handle::try_current() {
            let response = runtime.spawn(finish_abandoned(body, capture, Arc::clone(&self.tasks)));
            self.tasks.track_abandoned(response.abort_handle());
        }
    }
}

#[cfg(test)]
mod tests {
    use hyper::{Request, Response, header, service::service_fn};
    use hyper_util::rt::{TokioExecutor, TokioIo};
    use tokio::sync::mpsc;

    use super::*;
    use crate::config::RouteMode;

    struct ChannelBody(mpsc::Receiver<&'static str>);

    impl Body for ChannelBody {
        type Data = Bytes;
        type Error = std::convert::Infallible;

        fn poll_frame(
            mut self: Pin<&mut Self>,
            cx: &mut Context<'_>,
        ) -> Poll<Option<Result<Frame<Bytes>, Self::Error>>> {
            self.0
                .poll_recv(cx)
                .map(|data| data.map(|data| Ok(Frame::data(Bytes::from_static(data.as_bytes())))))
        }
    }

    /// An HTTP/2 upstream can deliver every Content-Length byte and end the stream later. An
    /// HTTP/1.1 client stops reading at the last byte, so that byte must wait for the save.
    #[tokio::test]
    async fn final_content_length_bytes_wait_for_the_http2_stream_end() {
        let (upstream, chunks) = mpsc::channel(2);
        let chunks = std::sync::Mutex::new(Some(chunks));
        let (client_io, server_io) = tokio::io::duplex(1024);
        tokio::spawn(
            hyper::server::conn::http2::Builder::new(TokioExecutor::new()).serve_connection(
                TokioIo::new(server_io),
                service_fn(move |_: Request<Incoming>| {
                    let body = ChannelBody(chunks.lock().unwrap().take().unwrap());
                    async {
                        Response::builder()
                            .header(header::CONTENT_LENGTH, 10)
                            .body(body)
                    }
                }),
            ),
        );
        let (mut sender, connection) =
            hyper::client::conn::http2::handshake(TokioExecutor::new(), TokioIo::new(client_io))
                .await
                .unwrap();
        tokio::spawn(connection);
        let request = Request::new(http_body_util::Empty::<Bytes>::new());
        let response = sender.send_request(request).await.unwrap();

        let dir = tempfile::tempdir().unwrap();
        let storage = Storage::open(dir.path().join("recordings.db")).unwrap();
        let capture = Capture {
            storage: storage.clone(),
            route: Arc::new(super::super::unmatched_fallback_route(RouteMode::Record)),
            draft: RecordingDraft {
                recording: Recording {
                    match_key: "key".to_owned(),
                    request_method: "GET".to_owned(),
                    request_uri: "/".to_owned(),
                    request_headers: Vec::new(),
                    request_body: Vec::new(),
                    response_status: 200,
                    response_headers: Vec::new(),
                    response_trailers: Vec::new(),
                    response_body: Vec::new(),
                    created_at_unix_ms: 0,
                },
                chunks: Vec::new(),
            },
        };
        let body = response.into_body();
        let mut tee = RecordingTeeBody::wrap(body, capture, usize::MAX, &Arc::default()).await;

        upstream.send("first").await.unwrap();
        let frame = tee.frame().await.unwrap().unwrap();
        assert_eq!(frame.into_data().unwrap(), "first");

        upstream.send("final").await.unwrap();
        let wait = std::time::Duration::from_millis(200);
        assert!(
            tokio::time::timeout(wait, tee.frame()).await.is_err(),
            "the last Content-Length bytes were delivered before the recording was saved"
        );
        drop(upstream);
        let frame = tee.frame().await.unwrap().unwrap();
        assert_eq!(frame.into_data().unwrap(), "final");
        let saved = storage.list_recordings(0, None).await.unwrap();
        assert_eq!(saved.len(), 1, "the response completed but was not saved");
        assert!(tee.collect().await.unwrap().to_bytes().is_empty());
    }

    #[tokio::test]
    async fn abandoned_responses_are_bounded_and_the_oldest_goes_first() {
        let tasks = RecordingTasks::default();
        let finished = tokio::spawn(async {});
        tasks.track_abandoned(finished.abort_handle());
        finished.await.unwrap();

        let mut waiting: Vec<_> = (0..=MAX_ABANDONED_RESPONSES)
            .map(|_| {
                let response = tokio::spawn(std::future::pending::<()>());
                tasks.track_abandoned(response.abort_handle());
                response
            })
            .collect();
        assert_eq!(tasks.lock_abandoned().len(), MAX_ABANDONED_RESPONSES);
        assert!(waiting.remove(0).await.unwrap_err().is_cancelled());
        assert!(waiting.iter().all(|response| !response.is_finished()));

        tasks.shutdown().await;
        for response in waiting {
            assert!(response.await.unwrap_err().is_cancelled());
        }
    }
}
