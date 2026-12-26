use std::{
    collections::VecDeque,
    error::Error as StdError,
    future::{Future, poll_fn},
    pin::Pin,
    sync::{Arc, OnceLock},
    task::{Context, Poll},
    time::{Duration, Instant},
};

use http_body_util::BodyExt as _;
use hyper::{
    HeaderMap, Version,
    body::{Body, Bytes, Frame, Incoming, SizeHint},
    header,
};
use tokio::task::JoinHandle;
use tokio_util::task::{TaskTracker, task_tracker::TaskTrackerToken};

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
        finalized
            .redact(route.redact.as_ref())
            .inspect_err(|err| tracing::warn!(route = %route.route_ref, "not recording: {err}"))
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
    pub(super) fn redact(mut self, redact: Option<&RedactConfig>) -> anyhow::Result<Self> {
        let Some(config) = redact else {
            return Ok(self);
        };
        let recording = &mut self.recording;
        // The headers say whether a body is JSON, so redact them last.
        if !config.body_json.is_empty() {
            recording.request_body = redact_recording_body_json(
                &recording.request_headers,
                &recording.request_body,
                redact,
            )?;
            let body = redact_recording_body_json(
                &recording.response_headers,
                &recording.response_body,
                redact,
            )?;
            if recording.response_body != body {
                recording.response_body = body;
                self.chunks.clear();
            }
        }
        recording.request_uri = redact_recording_request_uri(&recording.request_uri, redact);
        recording.request_headers =
            redact_recording_headers(std::mem::take(&mut recording.request_headers), redact);
        recording.response_headers =
            redact_recording_headers(std::mem::take(&mut recording.response_headers), redact);
        recording.response_trailers =
            redact_recording_headers(std::mem::take(&mut recording.response_trailers), redact);
        Ok(self)
    }
}

/// The recording work that shutdown waits for.
#[derive(Debug, Clone, Default)]
pub(super) struct RecordingTasks {
    responses: TaskTracker,
    saves: TaskTracker,
    /// Set by the stop signal.
    stop_at: Arc<OnceLock<Instant>>,
}

impl RecordingTasks {
    /// Shutdown waits a limited time for the token to be dropped.
    pub fn start_response(&self) -> TaskTrackerToken {
        self.responses.token()
    }

    /// A client may already have the last event of a response that the upstream is about to end, so
    /// responses get the same time for that as when a client leaves. After it, their saves no longer
    /// wait for locks of other processes. Saves that started before the stop signal always finish.
    /// `connections` ends once clients have their responses.
    pub async fn shutdown(&self, connections: impl Future<Output = ()>) {
        let _ = self.stop_at.set(Instant::now() + END_OF_STREAM_WAIT);
        self.responses.close();
        let responses = async { tokio::join!(connections, self.responses.wait()) };
        let _ = tokio::time::timeout(END_OF_STREAM_WAIT, responses).await;
        self.saves.close();
        self.saves.wait().await;
    }
}

pub(super) struct Capture {
    pub draft: RecordingDraft,
    pub route: Arc<ProxyRoute>,
    pub storage: Storage,
    pub has_end_marker: bool,
    /// Held until the recording is saved or dropped.
    pub _in_progress: TaskTrackerToken,
}

impl Capture {
    /// Saves on a separate task, so a client that disconnects cannot cancel it. Await the handle
    /// before letting the client see the end of the response.
    pub fn finish(self, tasks: &RecordingTasks) -> JoinHandle<()> {
        let stop_at = tasks.stop_at.get().copied();
        tasks.saves.spawn(async move {
            // The upstream may be stopping together with the proxy.
            if stop_at.is_some() && !self.has_end_marker {
                tracing::warn!("{PROXY_STOPPED}");
            } else if self.commit(stop_at).await.is_err() {
                // Script failures may include unredacted input.
                tracing::warn!("failed to finalize or persist recording");
            }
        })
    }

    async fn commit(self, stop_at: Option<Instant>) -> anyhow::Result<()> {
        let finalized = self.draft.finalize(&self.route).await?;
        self.storage.insert_final(finalized, stop_at).await?;
        Ok(())
    }
}

/// How long to wait for the end of a response after its client has left. This covers only the end
/// marker that follows the last event, not new content, which a paid API could charge for. OpenAI's
/// Python client allows 100 ms for the same marker. The rest leaves time to resend one lost packet,
/// which takes Linux at least 200 ms plus a round trip.
const END_OF_STREAM_WAIT: Duration = Duration::from_millis(500);

const CLIENT_LEFT: &str = "not recording: the client left before the end of the response";
const PROXY_STOPPED: &str = "not recording: the proxy stopped before the end of the response";

/// Whether the upstream marks the end of the body. Otherwise the body ends when the connection
/// closes, which looks the same when the upstream crashes. Check before removing hop-by-hop headers.
pub(super) fn has_end_marker(version: Version, headers: &HeaderMap) -> bool {
    if version >= Version::HTTP_2 {
        return true;
    }
    match headers
        .get_all(header::TRANSFER_ENCODING)
        .iter()
        .next_back()
    {
        Some(coding) => {
            let last = coding.as_bytes().rsplit(|byte| *byte == b',').next();
            version == Version::HTTP_11
                && last.is_some_and(|last| last.trim_ascii().eq_ignore_ascii_case(b"chunked"))
        }
        None => headers.contains_key(header::CONTENT_LENGTH),
    }
}

type FrameResult = Result<Frame<Bytes>, hyper::Error>;

/// Forwards frames as they arrive, but holds back whatever tells the client that the response is
/// complete until the recording is saved. A client can then replay a response it has received.
pub(super) struct RecordingTeeBody {
    /// Always present, except while dropping a body that outlives its client.
    body: Option<Incoming>,
    capture: Option<Capture>,
    saving: Option<JoinHandle<()>>,
    /// Results already read from `body`, including the final `None`.
    held: VecDeque<Option<FrameResult>>,
    started_at: Instant,
    limit: usize,
    tasks: RecordingTasks,
    /// Whether to wait for the end of the response if the client leaves first.
    may_outlive_client: bool,
}

impl RecordingTeeBody {
    pub async fn wrap(
        body: Incoming,
        capture: Capture,
        limit: usize,
        tasks: &RecordingTasks,
    ) -> ProxyBody {
        let recording = &capture.draft.recording;
        let complete_after_headers =
            is_bodiless(&recording.request_method, recording.response_status)
                || body.size_hint().exact() == Some(0);
        let may_outlive_client = capture.has_end_marker;
        let mut tee = Self {
            body: Some(body),
            capture: Some(capture),
            saving: None,
            held: VecDeque::new(),
            started_at: Instant::now(),
            limit,
            tasks: tasks.clone(),
            may_outlive_client,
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

    /// Some clients close the connection at the last event, before the upstream ends the stream. If
    /// the end comes next, the response is complete and `poll_frame` saves it. If more data comes,
    /// the client left midway, and dropping `self` cancels the upstream request. In a compressed
    /// body that data can be the encoder's last bytes, so there only the time limit applies.
    async fn finish_without_client(mut self) {
        let compressed = self
            .capture
            .as_ref()
            .is_some_and(|capture| is_content_encoded(&capture.draft.recording.response_headers));
        let end = async {
            while let Some(Ok(frame)) = self.frame().await {
                if !compressed && frame.data_ref().is_some_and(|data| !data.is_empty()) {
                    break;
                }
            }
        };
        let _ = tokio::time::timeout(END_OF_STREAM_WAIT, end).await;
        if self.capture.take().is_some() {
            tracing::warn!("{CLIENT_LEFT}");
        }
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
        let Some(capture) = self.capture.take() else {
            return;
        };
        // A client that was sent no data cannot have seen the last event.
        if self.may_outlive_client
            && !capture.draft.recording.response_body.is_empty()
            && let Ok(runtime) = tokio::runtime::Handle::try_current()
        {
            let rest = Self {
                body: self.body.take(),
                capture: Some(capture),
                saving: None,
                held: VecDeque::new(),
                started_at: self.started_at,
                limit: self.limit,
                tasks: self.tasks.clone(),
                may_outlive_client: false,
            };
            runtime.spawn(rest.finish_without_client());
        } else if self.tasks.stop_at.get().is_some() {
            tracing::warn!("{PROXY_STOPPED}");
        } else {
            tracing::warn!("{CLIENT_LEFT}");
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
            has_end_marker: true,
            _in_progress: RecordingTasks::default().start_response(),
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
        let mut tee =
            RecordingTeeBody::wrap(body, capture, usize::MAX, &RecordingTasks::default()).await;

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
}
