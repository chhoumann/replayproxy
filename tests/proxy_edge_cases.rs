//! End-to-end edge cases against a real in-process proxy and localhost upstreams.

use std::{
    net::SocketAddr,
    path::Path,
    sync::{Arc, Mutex},
    time::Duration,
};

use http_body_util::{BodyExt as _, Full};
use hyper::{
    Method, Request, Response, StatusCode, Uri,
    body::{Bytes, Incoming},
    header::{self, HeaderValue},
    service::service_fn,
};
use hyper_util::{
    client::legacy::{Client, connect::HttpConnector},
    rt::{TokioExecutor, TokioIo},
    server::conn::auto::Builder as ConnectionBuilder,
};
use replayproxy::storage::{Recording, Storage};
use rusqlite::Connection;
use tokio::{
    io::{AsyncReadExt as _, AsyncWriteExt as _},
    net::{TcpListener, TcpStream},
    time::timeout,
};

const SECRET: &str = "sk-live-0123456789";

#[derive(Debug, Clone)]
struct Seen {
    method: Method,
    headers: hyper::HeaderMap,
    body: Bytes,
}

type Handler = Arc<dyn Fn(&Seen) -> Response<Full<Bytes>> + Send + Sync>;

/// Serves every connection with `handler` and records each request it receives.
async fn spawn_upstream(handler: Handler) -> (SocketAddr, Arc<Mutex<Vec<Seen>>>) {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let seen = Arc::new(Mutex::new(Vec::new()));
    let seen_by_server = Arc::clone(&seen);
    tokio::spawn(async move {
        loop {
            let Ok((stream, _)) = listener.accept().await else {
                return;
            };
            let handler = Arc::clone(&handler);
            let seen = Arc::clone(&seen_by_server);
            tokio::spawn(async move {
                let service = service_fn(move |req: Request<Incoming>| {
                    let handler = Arc::clone(&handler);
                    let seen = Arc::clone(&seen);
                    async move {
                        let (parts, body) = req.into_parts();
                        let request = Seen {
                            method: parts.method,
                            headers: parts.headers,
                            body: body.collect().await?.to_bytes(),
                        };
                        let response = handler(&request);
                        seen.lock().unwrap().push(request);
                        Ok::<_, hyper::Error>(response)
                    }
                });
                let _ = ConnectionBuilder::new(TokioExecutor::new())
                    .serve_connection(TokioIo::new(stream), service)
                    .await;
            });
        }
    });
    (addr, seen)
}

fn client() -> Client<HttpConnector, Full<Bytes>> {
    Client::builder(TokioExecutor::new()).build(HttpConnector::new())
}

async fn serve(config_toml: &str) -> replayproxy::proxy::ProxyHandle {
    let config = replayproxy::config::Config::from_toml_str(config_toml).unwrap();
    replayproxy::proxy::serve(&config).await.unwrap()
}

fn proxy_config(storage: &Path, mode: &str, route: &str) -> String {
    format!(
        r#"
[proxy]
listen = "127.0.0.1:0"
mode = "{mode}"

[storage]
path = "{}"
active_session = "default"

{route}
"#,
        storage.display()
    )
}

fn stored_response_bodies(storage: &Path) -> Vec<Vec<u8>> {
    let conn = Connection::open(storage.join("default").join("recordings.db")).unwrap();
    let mut statement = conn
        .prepare("SELECT response_body FROM recordings ORDER BY id")
        .unwrap();
    statement
        .query_map([], |row| row.get(0))
        .unwrap()
        .map(Result::unwrap)
        .collect()
}

fn contains(haystack: &[u8], needle: &[u8]) -> bool {
    haystack
        .windows(needle.len())
        .any(|window| window == needle)
}

/// A real gzip member that uses one stored (uncompressed) deflate block, so the plaintext stays
/// visible in the encoded bytes and no compression dependency is needed.
fn gzip_stored(data: &[u8]) -> Vec<u8> {
    let mut crc = 0xffff_ffffu32;
    for byte in data {
        crc ^= u32::from(*byte);
        for _ in 0..8 {
            crc = (crc >> 1) ^ (0xedb8_8320 & (crc & 1).wrapping_neg());
        }
    }
    let len = u16::try_from(data.len()).unwrap();
    let mut out = vec![0x1f, 0x8b, 8, 0, 0, 0, 0, 0, 0, 0xff, 1];
    out.extend_from_slice(&len.to_le_bytes());
    out.extend_from_slice(&(!len).to_le_bytes());
    out.extend_from_slice(data);
    out.extend_from_slice(&(!crc).to_le_bytes());
    out.extend_from_slice(&u32::try_from(data.len()).unwrap().to_le_bytes());
    out
}

fn secret_json() -> Vec<u8> {
    format!(r#"{{"api_key":"{SECRET}","ok":true}}"#).into_bytes()
}

fn json_response(gzip: bool) -> Response<Full<Bytes>> {
    let json = secret_json();
    let builder = Response::builder().header(header::CONTENT_TYPE, "application/json");
    if gzip {
        builder
            .header(header::CONTENT_ENCODING, "gzip")
            .body(Full::new(Bytes::from(gzip_stored(&json))))
            .unwrap()
    } else {
        builder.body(Full::new(Bytes::from(json))).unwrap()
    }
}

const REDACTED_ROUTE: &str = r#"
[[routes]]
path_prefix = "/"
upstream = "http://UPSTREAM"

[routes.redact]
body_json = ["$.api_key"]
"#;

async fn record_gzip_request(storage: &Path, upstream: SocketAddr) -> (StatusCode, Bytes) {
    let route = REDACTED_ROUTE.replace("UPSTREAM", &upstream.to_string());
    let proxy = serve(&proxy_config(storage, "record", &route)).await;
    let request = Request::get(format!("http://{}/v1/keys", proxy.listen_addr))
        .header(header::ACCEPT_ENCODING, "gzip, deflate, br")
        .body(Full::new(Bytes::new()))
        .unwrap();
    let response = client().request(request).await.unwrap();
    let status = response.status();
    let body = response.into_body().collect().await.unwrap().to_bytes();
    proxy.shutdown().await;
    (status, body)
}

#[tokio::test]
async fn body_json_redaction_applies_when_client_accepts_gzip() {
    // Like most real APIs, this upstream compresses only when the client asks for it.
    let (upstream, seen) = spawn_upstream(Arc::new(|request: &Seen| {
        let accepts_gzip = request
            .headers
            .get(header::ACCEPT_ENCODING)
            .and_then(|value| value.to_str().ok())
            .is_some_and(|value| value.contains("gzip"));
        json_response(accepts_gzip)
    }))
    .await;
    let storage = tempfile::tempdir().unwrap();

    let (status, body) = record_gzip_request(storage.path(), upstream).await;

    assert_eq!(status, StatusCode::OK);
    let stored = stored_response_bodies(storage.path());
    assert_eq!(stored.len(), 1, "the redacted response should be recorded");
    assert!(
        !contains(&stored[0], SECRET.as_bytes()),
        "body_json redaction was bypassed by a gzip response: {:?}",
        String::from_utf8_lossy(&stored[0])
    );
    assert_eq!(body.as_ref(), secret_json().as_slice());
    assert_eq!(
        seen.lock().unwrap()[0].headers.get(header::ACCEPT_ENCODING),
        Some(&HeaderValue::from_static("identity"))
    );
    let stored: serde_json::Value = serde_json::from_slice(&stored[0]).unwrap();
    assert_eq!(stored["api_key"], "[REDACTED]");
}

#[tokio::test]
async fn body_json_redaction_refuses_to_store_bodies_it_cannot_decode() {
    // This upstream ignores Accept-Encoding and always compresses.
    let (upstream, _seen) = spawn_upstream(Arc::new(|_: &Seen| json_response(true))).await;
    let storage = tempfile::tempdir().unwrap();

    let (status, body) = record_gzip_request(storage.path(), upstream).await;

    assert_eq!(status, StatusCode::OK);
    assert_eq!(body.as_ref(), gzip_stored(&secret_json()).as_slice());
    let stored = stored_response_bodies(storage.path());
    assert!(
        stored.iter().all(|body| !contains(body, SECRET.as_bytes())),
        "body_json redaction was bypassed by a content-encoded response: {} recording(s) hold the secret",
        stored.len()
    );
}

#[tokio::test]
async fn head_replay_keeps_recorded_content_length() {
    let (upstream, _seen) = spawn_upstream(Arc::new(|request: &Seen| {
        assert_eq!(request.method, Method::HEAD);
        let mut response = Response::new(Full::new(Bytes::new()));
        response
            .headers_mut()
            .insert(header::CONTENT_LENGTH, HeaderValue::from_static("4096"));
        response
    }))
    .await;
    let storage = tempfile::tempdir().unwrap();
    let route = format!("[[routes]]\npath_prefix = \"/\"\nupstream = \"http://{upstream}\"\n");

    let mut content_lengths = Vec::new();
    for mode in ["record", "replay"] {
        let proxy = serve(&proxy_config(storage.path(), mode, &route)).await;
        let request = Request::head(format!("http://{}/file.bin", proxy.listen_addr))
            .body(Full::new(Bytes::new()))
            .unwrap();
        let response = client().request(request).await.unwrap();
        assert_eq!(response.status(), StatusCode::OK, "{mode}");
        content_lengths.push(response.headers().get(header::CONTENT_LENGTH).cloned());
        proxy.shutdown().await;
    }

    assert_eq!(
        content_lengths,
        vec![Some(HeaderValue::from_static("4096")); 2],
        "replayed HEAD response must keep the recorded Content-Length, not the empty body length"
    );
}

#[tokio::test]
async fn forward_proxy_replay_does_not_serve_one_hosts_recording_for_another() {
    let host_response = |name: &'static str| -> Handler {
        Arc::new(move |_: &Seen| Response::new(Full::new(Bytes::from(name))))
    };
    let (host_a, _) = spawn_upstream(host_response("from-a")).await;
    let (host_b, _) = spawn_upstream(host_response("from-b")).await;
    let storage = tempfile::tempdir().unwrap();
    let route = "[[routes]]\npath_prefix = \"/\"\n";

    let mut replayed = Vec::new();
    for mode in ["record", "replay"] {
        let proxy = serve(&proxy_config(storage.path(), mode, route)).await;
        let proxied = reqwest::Client::builder()
            .proxy(reqwest::Proxy::http(format!("http://{}", proxy.listen_addr)).unwrap())
            .build()
            .unwrap();
        for host in [host_a, host_b] {
            let response = proxied
                .get(format!("http://{host}/same/path"))
                .send()
                .await
                .unwrap();
            assert_eq!(response.status().as_u16(), 200, "{mode} {host}");
            let body = response.text().await.unwrap();
            if mode == "replay" {
                replayed.push(body);
            }
        }
        proxy.shutdown().await;
    }

    assert_eq!(
        replayed,
        ["from-a", "from-b"],
        "replay served another host's recording for the same path"
    );
}

/// Writes raw bytes to the proxy and returns everything it sends back before closing.
async fn raw_exchange(addr: SocketAddr, request: &[u8]) -> String {
    let mut stream = TcpStream::connect(addr).await.unwrap();
    stream.write_all(request).await.unwrap();
    let mut response = Vec::new();
    timeout(Duration::from_secs(10), stream.read_to_end(&mut response))
        .await
        .expect("proxy should close the connection")
        .unwrap();
    String::from_utf8_lossy(&response).into_owned()
}

#[tokio::test]
async fn conflicting_request_framing_cannot_smuggle_a_second_upstream_request() {
    let (upstream, seen) =
        spawn_upstream(Arc::new(|_: &Seen| Response::new(Full::new(Bytes::new())))).await;
    let storage = tempfile::tempdir().unwrap();
    let route = format!("[[routes]]\npath_prefix = \"/\"\nupstream = \"http://{upstream}\"\n");
    let proxy = serve(&proxy_config(storage.path(), "record", &route)).await;
    // The chunked body carries what an upstream trusting Content-Length would parse as a
    // second request.
    let hidden = "GET /admin HTTP/1.1\r\nHost: localhost\r\n\r\n";
    let request = format!(
        "POST /upload HTTP/1.1\r\nHost: localhost\r\nContent-Length: 4\r\nTransfer-Encoding: chunked\r\nConnection: close\r\n\r\n{:x}\r\nbody{hidden}\r\n0\r\n\r\n",
        4 + hidden.len()
    );

    let response = raw_exchange(proxy.listen_addr, request.as_bytes()).await;
    proxy.shutdown().await;

    let seen = seen.lock().unwrap();
    assert_eq!(
        seen.len(),
        1,
        "upstream parsed a smuggled request; proxy answered {response:?}"
    );
    assert_eq!(seen[0].body, format!("body{hidden}").as_bytes());
    assert!(response.starts_with("HTTP/1.1 200"), "{response:?}");
}

#[tokio::test]
async fn concurrent_records_and_replays_never_cross_responses() {
    const REQUESTS: usize = 32;
    let (upstream, _seen) = spawn_upstream(Arc::new(|request: &Seen| {
        let mut body = b"echo:".to_vec();
        body.extend_from_slice(&request.body);
        Response::new(Full::new(Bytes::from(body)))
    }))
    .await;
    let storage = tempfile::tempdir().unwrap();
    let route = format!("[[routes]]\npath_prefix = \"/\"\nupstream = \"http://{upstream}\"\n");

    for mode in ["record", "replay"] {
        let proxy = serve(&proxy_config(storage.path(), mode, &route)).await;
        let tasks: Vec<_> = (0..REQUESTS)
            .map(|index| {
                let url = format!("http://{}/work", proxy.listen_addr);
                tokio::spawn(async move {
                    let request = Request::post(url)
                        .body(Full::new(Bytes::from(format!("job-{index}"))))
                        .unwrap();
                    let response = client().request(request).await.unwrap();
                    let status = response.status();
                    let body = response.into_body().collect().await.unwrap().to_bytes();
                    (index, status, body)
                })
            })
            .collect();
        for task in tasks {
            let (index, status, body) = task.await.unwrap();
            assert_eq!(status, StatusCode::OK, "{mode} job-{index}: {body:?}");
            assert_eq!(body, format!("echo:job-{index}").as_bytes(), "{mode}");
        }
        proxy.shutdown().await;
        assert_eq!(
            stored_response_bodies(storage.path()).len(),
            REQUESTS,
            "{mode}: every concurrent request should be recorded exactly once"
        );
    }
}

#[tokio::test]
async fn corrupt_recordings_cannot_inject_headers_or_crash_replay() {
    let storage = tempfile::tempdir().unwrap();
    let config = proxy_config(
        storage.path(),
        "replay",
        "[[routes]]\npath_prefix = \"/\"\nupstream = \"http://127.0.0.1:9\"\n",
    );
    let match_key_for = |path: &str| {
        replayproxy::matching::compute_match_key(
            None,
            false,
            &Method::GET,
            &path.parse::<Uri>().unwrap(),
            &hyper::HeaderMap::new(),
            b"",
        )
        .unwrap()
    };
    let recording = |path: &str, status: u16, headers: Vec<(&str, &[u8])>| Recording {
        match_key: match_key_for(path),
        request_method: "GET".to_owned(),
        request_uri: path.to_owned(),
        request_headers: Vec::new(),
        request_body: Vec::new(),
        response_status: status,
        response_headers: headers
            .into_iter()
            .map(|(name, value)| (name.to_owned(), value.to_vec()))
            .collect(),
        response_trailers: Vec::new(),
        response_body: b"replayed".to_vec(),
        created_at_unix_ms: 0,
    };
    // Recordings can arrive from imported session files, so treat them as untrusted.
    let store = Storage::open(storage.path().join("default").join("recordings.db")).unwrap();
    store
        .insert_recording(recording(
            "/inject",
            200,
            vec![
                ("x-note", b"ok\r\nset-cookie: session=attacker".as_slice()),
                ("bad header", b"value".as_slice()),
                ("x-kept", b"yes".as_slice()),
                ("content-length", b"999".as_slice()),
            ],
        ))
        .await
        .unwrap();
    store
        .insert_recording(recording("/bad-status", 42, Vec::new()))
        .await
        .unwrap();
    drop(store);
    let proxy = serve(&config).await;

    let injected = raw_exchange(
        proxy.listen_addr,
        b"GET /inject HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n\r\n",
    )
    .await;
    let bad_status = raw_exchange(
        proxy.listen_addr,
        b"GET /bad-status HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n\r\n",
    )
    .await;
    proxy.shutdown().await;

    let injected_lower = injected.to_ascii_lowercase();
    assert!(injected.starts_with("HTTP/1.1 200"), "{injected:?}");
    assert!(
        !injected_lower.contains("set-cookie"),
        "recorded header value injected a header: {injected:?}"
    );
    assert!(injected_lower.contains("x-kept: yes"), "{injected:?}");
    assert!(
        injected_lower.contains("content-length: 8\r\n") && injected.ends_with("\r\n\r\nreplayed"),
        "replay must frame the body it sends, not the recorded length: {injected:?}"
    );
    assert!(bad_status.starts_with("HTTP/1.1 500"), "{bad_status:?}");
}

#[tokio::test]
async fn encoded_responses_replay_byte_for_byte_without_redaction() {
    let encoded = gzip_stored(b"compressed payload");
    let upstream_body = encoded.clone();
    let (upstream, _seen) = spawn_upstream(Arc::new(move |_: &Seen| {
        Response::builder()
            .header(header::CONTENT_ENCODING, "gzip")
            .body(Full::new(Bytes::from(upstream_body.clone())))
            .unwrap()
    }))
    .await;
    let storage = tempfile::tempdir().unwrap();
    let route = format!("[[routes]]\npath_prefix = \"/\"\nupstream = \"http://{upstream}\"\n");

    for mode in ["record", "replay"] {
        let proxy = serve(&proxy_config(storage.path(), mode, &route)).await;
        let request = Request::get(format!("http://{}/asset", proxy.listen_addr))
            .header(header::ACCEPT_ENCODING, "gzip")
            .body(Full::new(Bytes::new()))
            .unwrap();
        let response = client().request(request).await.unwrap();
        assert_eq!(response.status(), StatusCode::OK, "{mode}");
        assert_eq!(
            response.headers().get(header::CONTENT_ENCODING),
            Some(&HeaderValue::from_static("gzip")),
            "{mode}"
        );
        let body = response.into_body().collect().await.unwrap().to_bytes();
        assert_eq!(body.as_ref(), encoded.as_slice(), "{mode}");
        proxy.shutdown().await;
    }
}

/// Serves one connection: reads the request, then writes `parts`, waiting for `gate` before every
/// part except the first. Dropping the gate's sender skips the remaining parts.
async fn spawn_raw_upstream(
    parts: Vec<&'static str>,
    mut gate: tokio::sync::mpsc::Receiver<()>,
) -> (SocketAddr, tokio::task::JoinHandle<()>) {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let server = tokio::spawn(async move {
        let (mut socket, _) = listener.accept().await.unwrap();
        let mut request = Vec::new();
        while !contains(&request, b"\r\n\r\n") {
            assert_ne!(socket.read_buf(&mut request).await.unwrap(), 0);
        }
        for (index, part) in parts.into_iter().enumerate() {
            if index > 0 && gate.recv().await.is_none() {
                break;
            }
            socket.write_all(part.as_bytes()).await.unwrap();
        }
        // Resolves once the proxy drops the connection.
        let _ = socket.read_to_end(&mut Vec::new()).await;
    });
    (addr, server)
}

/// The next request can only miss the recording if the client saw the whole response first. Hold
/// the SQLite writer lock, so the recording cannot be saved, and check that the client does not
/// have the whole response either.
async fn assert_response_completes_only_after_save(
    method: Method,
    upstream_response: &'static str,
    route_options: &str,
) {
    let storage = tempfile::tempdir().unwrap();
    let (_gate, gate) = tokio::sync::mpsc::channel(1);
    let (upstream, server) = spawn_raw_upstream(vec![upstream_response], gate).await;
    let route = format!(
        "[[routes]]\npath_prefix = \"/\"\nupstream = \"http://{upstream}\"\n{route_options}"
    );
    let proxy = serve(&proxy_config(storage.path(), "passthrough-cache", &route)).await;
    let writer = Connection::open(storage.path().join("default/recordings.db")).unwrap();
    writer.execute_batch("BEGIN IMMEDIATE").unwrap();

    let client = client();
    let fetch = || async {
        let request = Request::builder()
            .method(method.clone())
            .uri(format!("http://{}/once", proxy.listen_addr))
            .body(Full::default())
            .unwrap();
        let response = client.request(request).await.unwrap();
        let status = response.status();
        (
            status,
            response.into_body().collect().await.unwrap().to_bytes(),
        )
    };
    {
        let mut first = std::pin::pin!(fetch());
        assert!(
            timeout(Duration::from_millis(300), &mut first)
                .await
                .is_err(),
            "client had the complete response before the recording was saved: {upstream_response:?}"
        );
        writer.execute_batch("COMMIT").unwrap();
        let first = first.await;

        // The upstream serves one connection only, so this has to come from the recording.
        server.abort();
        assert_eq!(fetch().await, first, "{upstream_response:?}");
    }
    proxy.shutdown().await;
}

#[tokio::test]
async fn fixed_length_response_completes_only_after_save() {
    let response = "HTTP/1.1 200 OK\r\nContent-Length: 5\r\n\r\nhello";
    assert_response_completes_only_after_save(Method::GET, response, "").await;
}

#[tokio::test]
async fn chunked_response_completes_only_after_save() {
    let response = "HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n5\r\nhello\r\n0\r\n\r\n";
    assert_response_completes_only_after_save(Method::GET, response, "").await;
}

#[tokio::test]
async fn bodiless_responses_complete_only_after_save() {
    let no_content = "HTTP/1.1 204 No Content\r\n\r\n";
    let head = "HTTP/1.1 200 OK\r\nContent-Length: 4096\r\n\r\n";
    tokio::join!(
        assert_response_completes_only_after_save(Method::GET, no_content, ""),
        assert_response_completes_only_after_save(Method::HEAD, head, ""),
    );
}

#[cfg(feature = "scripting")]
#[tokio::test]
async fn scripted_response_completes_only_after_save() {
    let dir = tempfile::tempdir().unwrap();
    let script = dir.path().join("on_response.lua");
    std::fs::write(&script, "function transform(response) end").unwrap();
    let transform = format!(
        "[routes.transform]\non_response = \"{}\"\n",
        script.display()
    );
    let response = "HTTP/1.1 200 OK\r\nContent-Length: 5\r\n\r\nhello";
    assert_response_completes_only_after_save(Method::GET, response, &transform).await;
}

#[tokio::test]
async fn failed_save_still_delivers_the_complete_response() {
    let storage = tempfile::tempdir().unwrap();
    let (upstream, _) = spawn_upstream(Arc::new(|_| Response::new("hello".into()))).await;
    let route = format!("[[routes]]\npath_prefix = \"/\"\nupstream = \"http://{upstream}\"\n");
    let proxy = serve(&proxy_config(storage.path(), "record", &route)).await;
    Connection::open(storage.path().join("default/recordings.db"))
        .unwrap()
        .execute_batch("DROP TABLE recordings")
        .unwrap();

    let uri = format!("http://{}/", proxy.listen_addr).parse().unwrap();
    let response = client().get(uri).await.unwrap();
    assert_eq!(response.status(), StatusCode::OK);
    assert_eq!(
        response.into_body().collect().await.unwrap().to_bytes(),
        "hello"
    );
    proxy.shutdown().await;
}

/// Reads up to the first chunk, `hello`, on a raw connection to the proxy.
async fn read_first_chunk(proxy: SocketAddr) -> TcpStream {
    let mut socket = TcpStream::connect(proxy).await.unwrap();
    socket
        .write_all(b"GET / HTTP/1.1\r\nHost: localhost\r\n\r\n")
        .await
        .unwrap();
    let mut received = Vec::new();
    while !contains(&received, b"hello") {
        assert_ne!(socket.read_buf(&mut received).await.unwrap(), 0);
    }
    socket
}

const FIRST_CHUNK: &str = "HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n5\r\nhello\r\n";

#[tokio::test]
async fn client_disconnect_during_a_save_keeps_the_recording() {
    let storage = tempfile::tempdir().unwrap();
    let (gate, gate_rx) = tokio::sync::mpsc::channel(1);
    let (upstream, _server) = spawn_raw_upstream(vec![FIRST_CHUNK, "0\r\n\r\n"], gate_rx).await;
    let route = format!("[[routes]]\npath_prefix = \"/\"\nupstream = \"http://{upstream}\"\n");
    let proxy = serve(&proxy_config(storage.path(), "record", &route)).await;
    let writer = Connection::open(storage.path().join("default/recordings.db")).unwrap();
    writer.execute_batch("BEGIN IMMEDIATE").unwrap();

    let mut socket = read_first_chunk(proxy.listen_addr).await;
    gate.send(()).await.unwrap();
    let end = timeout(Duration::from_millis(300), socket.read_u8()).await;
    assert!(end.is_err(), "the response ended before the save");
    drop(socket);
    writer.execute_batch("COMMIT").unwrap();
    proxy.shutdown().await;
    assert_eq!(stored_response_bodies(storage.path()), [b"hello"]);
}

/// A response whose client left after the first chunk. The proxy has dropped the connection.
struct Abandoned {
    storage: tempfile::TempDir,
    proxy: replayproxy::proxy::ProxyHandle,
    /// Each message sends the next part of the response.
    gate: tokio::sync::mpsc::Sender<()>,
    /// Finishes once the proxy closes the upstream connection.
    upstream: tokio::task::JoinHandle<()>,
}

async fn abandon_response(first: &'static str, rest: &[&'static str]) -> Abandoned {
    let storage = tempfile::tempdir().unwrap();
    let (gate, gate_rx) = tokio::sync::mpsc::channel(1);
    let parts = [&[first], rest].concat();
    let (addr, upstream) = spawn_raw_upstream(parts, gate_rx).await;
    let route = format!("[[routes]]\npath_prefix = \"/\"\nupstream = \"http://{addr}\"\n");
    let config = proxy_config(storage.path(), "record", &route)
        .replace("[proxy]\n", "[proxy]\nadmin_port = 0\n");
    let proxy = serve(&config).await;
    drop(read_first_chunk(proxy.listen_addr).await);

    let status: Uri = format!("http://{}/_admin/status", proxy.admin_listen_addr.unwrap())
        .parse()
        .unwrap();
    let client = client();
    timeout(Duration::from_secs(5), async {
        loop {
            let response = client.get(status.clone()).await.unwrap();
            let body = response.into_body().collect().await.unwrap().to_bytes();
            let status: serde_json::Value = serde_json::from_slice(&body).unwrap();
            if status["stats"]["active_connections"] == 0 {
                break;
            }
            tokio::task::yield_now().await;
        }
    })
    .await
    .expect("the proxy did not notice that the client left");
    Abandoned {
        storage,
        proxy,
        gate,
        upstream,
    }
}

async fn recorded_within(response: &Abandoned, limit: Duration) -> bool {
    timeout(limit, async {
        while stored_response_bodies(response.storage.path()).is_empty() {
            tokio::time::sleep(Duration::from_millis(5)).await;
        }
    })
    .await
    .is_ok()
}

/// Without Content-Length or chunks, a body ends when the connection closes. A crash looks the same.
#[tokio::test]
async fn closed_connection_after_the_client_left_is_not_a_complete_response() {
    for header in ["Connection: close", "Transfer-Encoding: notchunked"] {
        let first = format!("HTTP/1.1 200 OK\r\n{header}\r\n\r\nhello");
        let response = abandon_response(first.leak(), &[]).await;
        response.upstream.abort();
        assert!(
            !recorded_within(&response, Duration::from_millis(500)).await,
            "a response cut off by a closed connection was recorded as complete: {header}"
        );
        response.proxy.shutdown().await;
    }
}

#[tokio::test]
async fn silent_upstream_is_cancelled_after_the_client_left() {
    let response = abandon_response(FIRST_CHUNK, &[]).await;
    timeout(Duration::from_secs(5), response.upstream)
        .await
        .expect("a silent upstream was left running after its client had cancelled")
        .unwrap();
    response.proxy.shutdown().await;
    let stored = stored_response_bodies(response.storage.path());
    assert!(stored.is_empty(), "an unfinished response was recorded");
}

/// The encoder's last bytes follow the last event, so they do not mean that the client left midway.
#[tokio::test]
async fn compressed_response_keeps_the_bytes_after_the_last_event() {
    let first = "HTTP/1.1 200 OK\r\nContent-Encoding: gzip\r\nTransfer-Encoding: chunked\r\n\r\n5\r\nhello\r\n";
    let response = abandon_response(first, &["6\r\nfooter\r\n", "0\r\n\r\n"]).await;
    response.gate.send(()).await.unwrap();
    response.gate.send(()).await.unwrap();
    assert!(
        recorded_within(&response, Duration::from_secs(5)).await,
        "a compressed response was not recorded because the client left at its last event"
    );
    let stored = stored_response_bodies(response.storage.path());
    assert_eq!(stored, [b"hellofooter"]);
    response.proxy.shutdown().await;
}

/// Some SDKs close the connection at the last event, before the upstream ends the stream.
#[tokio::test]
async fn client_leaving_at_the_last_event_keeps_the_recording() {
    let response = abandon_response(FIRST_CHUNK, &["0\r\n\r\n"]).await;
    response.gate.send(()).await.unwrap();
    assert!(
        recorded_within(&response, Duration::from_secs(5)).await,
        "a complete response was not recorded because the client left at its last event"
    );
    assert_eq!(stored_response_bodies(response.storage.path()), [b"hello"]);
    response.proxy.shutdown().await;
}

#[tokio::test]
async fn client_leaving_midway_cancels_the_upstream_and_records_nothing() {
    let response = abandon_response(FIRST_CHUNK, &["5\r\nworld\r\n", "0\r\n\r\n"]).await;
    response.gate.send(()).await.unwrap();
    drop(response.gate);
    timeout(Duration::from_secs(5), response.upstream)
        .await
        .expect("the proxy kept reading a response its client had cancelled")
        .unwrap();
    response.proxy.shutdown().await;
    let stored = stored_response_bodies(response.storage.path());
    assert!(stored.is_empty(), "a partial response was recorded");
}

/// Holds back the end of the response until shutdown has started.
async fn shutdown_during_the_last_event(client_left: bool) {
    let storage = tempfile::tempdir().unwrap();
    let (gate, gate_rx) = tokio::sync::mpsc::channel(1);
    let (upstream, _server) = spawn_raw_upstream(vec![FIRST_CHUNK, "0\r\n\r\n"], gate_rx).await;
    let route = format!("[[routes]]\npath_prefix = \"/\"\nupstream = \"http://{upstream}\"\n");
    let proxy = serve(&proxy_config(storage.path(), "record", &route)).await;
    let client = read_first_chunk(proxy.listen_addr).await;
    let _client = (!client_left).then_some(client);

    let mut shutdown = std::pin::pin!(proxy.shutdown());
    assert!(
        timeout(Duration::from_millis(50), &mut shutdown)
            .await
            .is_err(),
        "shutdown dropped a response that was about to end, client_left: {client_left}"
    );
    gate.send(()).await.unwrap();
    shutdown.await;
    assert_eq!(stored_response_bodies(storage.path()), [b"hello"]);
}

#[tokio::test]
async fn shutdown_keeps_a_response_whose_client_left_at_the_last_event() {
    shutdown_during_the_last_event(true).await;
}

#[tokio::test]
async fn shutdown_keeps_a_response_whose_client_waits_after_the_last_event() {
    shutdown_during_the_last_event(false).await;
}

enum OpenConnection {
    Http1(TcpStream),
    Http2(hyper::client::conn::http2::SendRequest<Full<Bytes>>),
}

impl OpenConnection {
    /// Whether the proxy answers another request on this connection.
    async fn is_answered(&mut self) -> bool {
        match self {
            Self::Http1(socket) => {
                let request = b"GET /next HTTP/1.1\r\nHost: localhost\r\n\r\n";
                let _ = socket.write_all(request).await;
                let mut received = Vec::new();
                // A closed connection reads as end of file or a reset.
                while socket
                    .read_buf(&mut received)
                    .await
                    .is_ok_and(|len| len > 0)
                {
                    if received.ends_with(b"ok") {
                        return true;
                    }
                }
                false
            }
            Self::Http2(client) => {
                let request = Request::get("http://localhost/next").body(Full::default());
                match client.send_request(request.unwrap()).await {
                    Ok(response) => response.into_body().collect().await.is_ok(),
                    Err(_) => false,
                }
            }
        }
    }
}

async fn assert_shutdown_refuses_requests_on_an_open_connection(http2: bool) {
    let storage = tempfile::tempdir().unwrap();
    let (gate, gate_rx) = tokio::sync::mpsc::channel(1);
    let (held, _server) = spawn_raw_upstream(vec![FIRST_CHUNK, "0\r\n\r\n"], gate_rx).await;
    let (upstream, seen) = spawn_upstream(Arc::new(|_| Response::new("ok".into()))).await;
    let route = format!(
        "[[routes]]\npath_exact = \"/\"\nupstream = \"http://{held}\"\n\
         [[routes]]\npath_prefix = \"/next\"\nupstream = \"http://{upstream}\"\n"
    );
    let proxy = serve(&proxy_config(storage.path(), "record", &route)).await;
    let mut running = read_first_chunk(proxy.listen_addr).await;
    let socket = TcpStream::connect(proxy.listen_addr).await.unwrap();
    let mut open = if http2 {
        let (client, connection) =
            hyper::client::conn::http2::handshake(TokioExecutor::new(), TokioIo::new(socket))
                .await
                .unwrap();
        tokio::spawn(connection);
        OpenConnection::Http2(client)
    } else {
        OpenConnection::Http1(socket)
    };
    assert!(open.is_answered().await);

    let shutdown = tokio::spawn(proxy.shutdown());
    tokio::time::sleep(Duration::from_millis(50)).await;
    assert!(
        !open.is_answered().await,
        "answered a new request after the stop signal"
    );
    assert_eq!(seen.lock().unwrap().len(), 1);

    gate.send(()).await.unwrap();
    let mut rest = Vec::new();
    running.read_to_end(&mut rest).await.unwrap();
    assert!(contains(&rest, b"0\r\n\r\n"), "cut off a running response");
    shutdown.await.unwrap();
    assert_eq!(stored_response_bodies(storage.path()).len(), 2);
}

#[tokio::test]
async fn shutdown_refuses_requests_on_an_open_http1_connection() {
    assert_shutdown_refuses_requests_on_an_open_connection(false).await;
}

#[tokio::test]
async fn shutdown_refuses_requests_on_an_open_http2_connection() {
    assert_shutdown_refuses_requests_on_an_open_connection(true).await;
}

/// One Ctrl-C often stops the upstream too. Its closed connection must not look like the end.
async fn assert_shutdown_drops_a_response_cut_off_by_the_upstream(route_options: &str) {
    let storage = tempfile::tempdir().unwrap();
    let (gate, gate_rx) = tokio::sync::mpsc::channel(1);
    let first = "HTTP/1.1 200 OK\r\nConnection: close\r\n\r\nhello";
    let (upstream, server) = spawn_raw_upstream(vec!["", first, ""], gate_rx).await;
    let route = format!(
        "[[routes]]\npath_prefix = \"/\"\nupstream = \"http://{upstream}\"\n{route_options}"
    );
    let proxy = serve(&proxy_config(storage.path(), "record", &route)).await;
    let mut client = TcpStream::connect(proxy.listen_addr).await.unwrap();
    client
        .write_all(b"GET / HTTP/1.1\r\nHost: localhost\r\n\r\n")
        .await
        .unwrap();
    // The second message fits only once the upstream has the request.
    gate.send(()).await.unwrap();
    gate.send(()).await.unwrap();

    let mut shutdown = std::pin::pin!(proxy.shutdown());
    let early = timeout(Duration::from_millis(50), &mut shutdown).await;
    assert!(early.is_err(), "shutdown did not wait for the response");
    server.abort();
    shutdown.await;
    let stored = stored_response_bodies(storage.path());
    assert!(
        stored.is_empty(),
        "a response cut off during shutdown was recorded as complete"
    );
}

#[tokio::test]
async fn shutdown_drops_a_response_cut_off_by_the_upstream() {
    assert_shutdown_drops_a_response_cut_off_by_the_upstream("").await;
}

#[cfg(feature = "scripting")]
#[tokio::test]
async fn shutdown_drops_a_scripted_response_cut_off_by_the_upstream() {
    let dir = tempfile::tempdir().unwrap();
    let script = dir.path().join("on_response.lua");
    std::fs::write(&script, "function transform(response) end").unwrap();
    let transform = format!(
        "[routes.transform]\non_response = \"{}\"\n",
        script.display()
    );
    assert_shutdown_drops_a_response_cut_off_by_the_upstream(&transform).await;
}

#[tokio::test]
async fn shutdown_does_not_wait_for_a_lock_to_save_a_response_that_ended_after_it() {
    let storage = tempfile::tempdir().unwrap();
    let (gate, gate_rx) = tokio::sync::mpsc::channel(1);
    let (upstream, _server) = spawn_raw_upstream(vec![FIRST_CHUNK, "0\r\n\r\n"], gate_rx).await;
    let route = format!("[[routes]]\npath_prefix = \"/\"\nupstream = \"http://{upstream}\"\n");
    let proxy = serve(&proxy_config(storage.path(), "record", &route)).await;
    let _client = read_first_chunk(proxy.listen_addr).await;
    let writer = Connection::open(storage.path().join("default/recordings.db")).unwrap();
    writer.execute_batch("BEGIN IMMEDIATE").unwrap();

    let mut shutdown = std::pin::pin!(proxy.shutdown());
    let early = timeout(Duration::from_millis(50), &mut shutdown).await;
    assert!(early.is_err(), "shutdown did not wait for the response");
    gate.send(()).await.unwrap();
    timeout(Duration::from_secs(5), &mut shutdown)
        .await
        .expect("shutdown waited for a lock that may never clear");
}

#[tokio::test]
async fn shutdown_does_not_wait_for_a_silent_upstream_after_the_client_left() {
    let response = abandon_response(FIRST_CHUNK, &["0\r\n\r\n"]).await;
    timeout(Duration::from_secs(5), response.proxy.shutdown())
        .await
        .expect("shutdown waited for an upstream that may never end");
    let stored = stored_response_bodies(response.storage.path());
    assert!(stored.is_empty(), "an unfinished response was recorded");
}

/// Sends a request with `request_body`, gets `response_body` back, and returns the stored bodies.
async fn record_with_body_json_rule(
    request_body: &'static str,
    response_type: Option<&'static str>,
    response_body: &'static str,
) -> Option<(Vec<u8>, Vec<u8>)> {
    record_with_redact_rules("", request_body, response_type, response_body).await
}

async fn record_with_redact_rules(
    extra_rules: &str,
    request_body: &'static str,
    response_type: Option<&'static str>,
    response_body: &'static str,
) -> Option<(Vec<u8>, Vec<u8>)> {
    let storage = tempfile::tempdir().unwrap();
    let (upstream, _) = spawn_upstream(Arc::new(move |_| {
        let mut response = Response::new(response_body.into());
        if let Some(response_type) = response_type {
            response.headers_mut().insert(
                header::CONTENT_TYPE,
                HeaderValue::from_static(response_type),
            );
        }
        response
    }))
    .await;
    let route = format!(
        "[[routes]]\npath_prefix = \"/\"\nupstream = \"http://{upstream}\"\n\
         [routes.redact]\nbody_json = [\"$.api_key\", \"$.user.api_key\"]\n{extra_rules}\n"
    );
    let proxy = serve(&proxy_config(storage.path(), "record", &route)).await;
    let request = Request::post(format!("http://{}/", proxy.listen_addr))
        .body(request_body.into())
        .unwrap();
    let response = client().request(request).await.unwrap();
    let body = response.into_body().collect().await.unwrap().to_bytes();
    assert_eq!(body, response_body, "the client must get the original body");
    proxy.shutdown().await;
    Connection::open(storage.path().join("default/recordings.db"))
        .unwrap()
        .query_row(
            "SELECT request_body, response_body FROM recordings",
            [],
            |row| Ok((row.get(0)?, row.get(1)?)),
        )
        .ok()
}

const CUT_OFF_JSON: &str = r#"{"api_key":"sk-live-0123456789","ok"#;

#[tokio::test]
async fn json_that_redaction_cannot_parse_is_not_recorded() {
    let json = Some("application/json; charset=utf-8");
    let problem = Some("application/problem+json");
    let mut stored_cases = Vec::new();
    for (request, response_type, response) in [
        ("{}", json, CUT_OFF_JSON),
        ("{}", None, CUT_OFF_JSON),
        (
            "{}",
            Some("text/plain"),
            "\u{feff}\n [\"sk-live-0123456789\"",
        ),
        ("{}", problem, "\"sk-live-0123456789"),
        (
            "{}",
            Some("application/x-ndjson"),
            "{\"api_key\":\"a\"}\n{\"api_key\":\"b\"}\n",
        ),
        (CUT_OFF_JSON, json, "{}"),
        (
            "{}",
            Some("application/json, text/plain"),
            ")]}'\n{\"api_key\":\"sk-live-0123456789\"}",
        ),
        (
            "{}",
            Some("application/json-seq"),
            "\u{1e}{\"api_key\":\"sk-live-0123456789\"}\n",
        ),
    ] {
        let stored = record_with_body_json_rule(request, response_type, response).await;
        if stored.is_some() {
            stored_cases.push((request, response_type, response));
        }
    }
    assert!(
        stored_cases.is_empty(),
        "stored a JSON body that redaction could not read: {stored_cases:#?}"
    );
}

#[tokio::test]
async fn redacting_the_content_type_does_not_hide_a_json_body() {
    let stored = record_with_redact_rules(
        "headers = [\"content-type\"]",
        "{}",
        Some("application/json"),
        ")]}'\n{\"api_key\":\"sk-live-0123456789\"}",
    )
    .await;
    assert!(
        stored.is_none(),
        "stored a JSON body that redaction could not read, because its type was redacted first"
    );
}

/// JSON parsers keep the last duplicate, so a rule never sees the others.
#[tokio::test]
async fn duplicate_json_keys_do_not_hide_values_from_redaction() {
    let duplicate = r#"{"user":{"api_key":"sk-live-0123456789"},"user":{"id":1}}"#;
    let stored = record_with_body_json_rule(duplicate, None, duplicate).await;
    let parsed = br#"{"user":{"id":1}}"#.to_vec();
    assert_eq!(
        stored,
        Some((parsed.clone(), parsed)),
        "stored a value that a duplicate key had hidden from redaction"
    );

    let unique = r#"{ "b": ["x:\"y\\", {"c:": 1.50}],  "a": {"b": ":"} }"#;
    let stored = record_with_body_json_rule(unique, None, unique).await;
    assert_eq!(stored, Some((unique.into(), unique.into())));
}

#[tokio::test]
async fn bodies_that_are_not_json_are_still_recorded_with_body_json_rules() {
    for (request, response_type, response) in [
        ("", Some("text/html"), "<h1>Bad Gateway</h1>"),
        (
            "name=value",
            Some("text/event-stream"),
            "data: {\"token\":1}\n\n",
        ),
        ("", Some("application/json"), ""),
        ("plain", None, "plain"),
    ] {
        let stored = record_with_body_json_rule(request, response_type, response).await;
        assert_eq!(stored, Some((request.into(), response.into())));
    }
}
