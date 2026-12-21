//! Tests that run the real `replayproxy serve` binary as a separate process.
#![cfg(unix)]

use std::{
    ffi::OsStr,
    fs,
    io::{BufRead as _, BufReader},
    net::SocketAddr,
    process::{Child, Command, ExitStatus, Stdio},
    sync::{Arc, mpsc as std_mpsc},
    time::{Duration, Instant},
};

use futures_util::{SinkExt as _, StreamExt as _};
use http_body_util::{BodyExt as _, Full};
use hyper::{
    Request, Response, StatusCode,
    body::{Bytes, Incoming},
    client::conn::http2,
    server::conn::http1,
    service::service_fn,
};
use hyper_util::rt::{TokioExecutor, TokioIo};
use replayproxy::{ca, storage::Storage};
use rustls::{
    ClientConfig, RootCertStore, ServerConfig,
    pki_types::{CertificateDer, PrivateKeyDer, PrivatePkcs8KeyDer, ServerName},
};
use tokio::{
    io::{AsyncReadExt as _, AsyncWriteExt as _},
    net::{TcpListener, TcpStream},
};
use tokio_rustls::{TlsAcceptor, TlsConnector};
use tokio_tungstenite::{connect_async, tungstenite::Message};

async fn spawn_websocket_upstream() -> (SocketAddr, tokio::task::JoinHandle<()>) {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let join = tokio::spawn(async move {
        let (stream, _peer) = listener.accept().await.unwrap();
        let mut websocket = tokio_tungstenite::accept_async(stream).await.unwrap();
        websocket
            .send(Message::Text("upstream-ready".into()))
            .await
            .unwrap();
        let Some(Ok(Message::Text(text))) = websocket.next().await else {
            panic!("expected one client text frame");
        };
        websocket
            .send(Message::Text(format!("ack:{text}").into()))
            .await
            .unwrap();
        let _ = websocket.next().await;
    });
    (addr, join)
}

/// Starts `replayproxy serve` and returns the child plus the proxy address it reports.
fn spawn_serve(config_path: &std::path::Path, envs: &[(&str, &OsStr)]) -> (Child, SocketAddr) {
    let mut command = Command::new(env!("CARGO_BIN_EXE_replayproxy"));
    command
        .args(["serve", "--config"])
        .arg(config_path)
        .envs(envs.iter().copied());
    start_serve(command)
}

fn start_serve(mut command: Command) -> (Child, SocketAddr) {
    let mut child = command
        .stdout(Stdio::null())
        .stderr(Stdio::piped())
        .spawn()
        .expect("replayproxy serve should start");
    let stderr = child.stderr.take().expect("stderr should be piped");
    let (addr_tx, addr_rx) = std_mpsc::channel();
    std::thread::spawn(move || {
        for line in BufReader::new(stderr).lines() {
            let Ok(line) = line else { return };
            if let Some(rest) = line.strip_prefix("startup config: proxy_listen=") {
                let addr = rest.split(',').next().unwrap_or_default().to_owned();
                let _ = addr_tx.send(addr);
            }
        }
    });
    let addr = addr_rx
        .recv_timeout(Duration::from_secs(30))
        .expect("serve should print its listen address")
        .parse()
        .expect("listen address should parse");
    (child, addr)
}

fn wait_for_exit(child: &mut Child, timeout: Duration) -> ExitStatus {
    let deadline = Instant::now() + timeout;
    loop {
        if let Some(status) = child.try_wait().expect("child status should be readable") {
            return status;
        }
        if Instant::now() >= deadline {
            let _ = child.kill();
            panic!("replayproxy serve did not exit within {timeout:?}");
        }
        std::thread::sleep(Duration::from_millis(20));
    }
}

#[tokio::test]
async fn sigterm_drains_websocket_recording_and_exits_cleanly() {
    let (upstream_addr, upstream_join) = spawn_websocket_upstream().await;
    let temp_dir = tempfile::tempdir().unwrap();
    let storage_dir = temp_dir.path().join("storage");
    let config_path = temp_dir.path().join("replayproxy.toml");
    fs::write(
        &config_path,
        format!(
            r#"
[proxy]
listen = "127.0.0.1:0"

[storage]
path = "{}"
active_session = "default"

[[routes]]
path_prefix = "/ws"
upstream = "http://{upstream_addr}"
mode = "record"

[routes.websocket]
recording_mode = "bidirectional"
"#,
            storage_dir.display()
        ),
    )
    .unwrap();

    let (mut child, proxy_addr) = spawn_serve(&config_path, &[]);

    let (mut ws_stream, _response) = connect_async(format!("ws://{proxy_addr}/ws/echo"))
        .await
        .unwrap();
    let Some(Ok(Message::Text(greeting))) = ws_stream.next().await else {
        panic!("expected upstream greeting frame");
    };
    assert_eq!(greeting.to_string(), "upstream-ready");
    ws_stream.send(Message::Text("hello".into())).await.unwrap();
    let Some(Ok(Message::Text(ack))) = ws_stream.next().await else {
        panic!("expected upstream ack frame");
    };
    assert_eq!(ack.to_string(), "ack:hello");

    let kill = Command::new("kill")
        .args(["-TERM", &child.id().to_string()])
        .status()
        .expect("kill should run");
    assert!(kill.success(), "kill -TERM should succeed");
    let status = tokio::task::spawn_blocking(move || {
        let status = wait_for_exit(&mut child, Duration::from_secs(30));
        drop(child);
        status
    })
    .await
    .unwrap();
    assert!(
        status.success(),
        "serve must shut down gracefully on SIGTERM, got {status}"
    );
    drop(ws_stream);
    let _ = upstream_join.await;

    let storage = Storage::open(storage_dir.join("default").join("recordings.db")).unwrap();
    let recordings = storage.list_recordings(0, 10).await.unwrap();
    assert_eq!(recordings.len(), 1);
    let frames = storage
        .get_websocket_frames(recordings[0].id)
        .await
        .unwrap();
    assert_eq!(
        frames.len(),
        3,
        "SIGTERM must persist the in-flight WebSocket frames"
    );
}

fn rustls_provider() -> Arc<rustls::crypto::CryptoProvider> {
    rustls::crypto::aws_lc_rs::default_provider().into()
}

/// HTTPS upstream that only speaks HTTP/1.1, like many internal services and dev servers.
async fn spawn_http1_only_tls_upstream(leaf: &ca::LeafCertMaterial) -> SocketAddr {
    let mut server_config = ServerConfig::builder_with_provider(rustls_provider())
        .with_safe_default_protocol_versions()
        .unwrap()
        .with_no_client_auth()
        .with_single_cert(
            vec![CertificateDer::from(leaf.cert_der.clone())],
            PrivateKeyDer::Pkcs8(PrivatePkcs8KeyDer::from(leaf.key_der.clone())),
        )
        .unwrap();
    server_config.alpn_protocols = vec![b"http/1.1".to_vec()];
    let acceptor = TlsAcceptor::from(Arc::new(server_config));
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    tokio::spawn(async move {
        loop {
            let Ok((stream, _peer)) = listener.accept().await else {
                return;
            };
            let acceptor = acceptor.clone();
            tokio::spawn(async move {
                let Ok(tls) = acceptor.accept(stream).await else {
                    return;
                };
                let service = service_fn(|_req: Request<Incoming>| async {
                    Ok::<_, std::convert::Infallible>(Response::new(Full::new(Bytes::from_static(
                        b"http1-upstream",
                    ))))
                });
                let _ = http1::Builder::new()
                    .serve_connection(TokioIo::new(tls), service)
                    .await;
            });
        }
    });
    addr
}

#[tokio::test]
async fn mitm_http2_client_reaches_http1_only_https_upstream() {
    let temp_dir = tempfile::tempdir().unwrap();
    let upstream_ca = ca::generate_ca(&temp_dir.path().join("upstream-ca"), false).unwrap();
    let upstream_leaf =
        ca::LeafCertGenerator::from_ca_files(&upstream_ca.cert_path, &upstream_ca.key_path)
            .unwrap()
            .issue_for_host("localhost")
            .unwrap();
    let upstream_addr = spawn_http1_only_tls_upstream(&upstream_leaf).await;

    let proxy_ca = ca::generate_ca(&temp_dir.path().join("proxy-ca"), false).unwrap();
    let config_path = temp_dir.path().join("replayproxy.toml");
    fs::write(
        &config_path,
        format!(
            r#"
[proxy]
listen = "127.0.0.1:0"

[proxy.tls]
enabled = true
ca_cert = "{}"
ca_key = "{}"

[[routes]]
path_prefix = "/"
"#,
            proxy_ca.cert_path.display(),
            proxy_ca.key_path.display(),
        ),
    )
    .unwrap();
    let (mut child, proxy_addr) = spawn_serve(
        &config_path,
        &[("SSL_CERT_FILE", upstream_ca.cert_path.as_os_str())],
    );

    let authority = format!("localhost:{}", upstream_addr.port());
    let mut stream = TcpStream::connect(proxy_addr).await.unwrap();
    stream
        .write_all(format!("CONNECT {authority} HTTP/1.1\r\nHost: {authority}\r\n\r\n").as_bytes())
        .await
        .unwrap();
    let mut head = Vec::new();
    while !head.ends_with(b"\r\n\r\n") {
        let mut byte = [0_u8; 1];
        stream.read_exact(&mut byte).await.unwrap();
        head.push(byte[0]);
    }
    assert!(head.starts_with(b"HTTP/1.1 200"), "CONNECT failed");

    let mut roots = RootCertStore::empty();
    let proxy_ca_pem = fs::read(&proxy_ca.cert_path).unwrap();
    let (_, pem) = x509_parser::pem::parse_x509_pem(&proxy_ca_pem).unwrap();
    roots.add(CertificateDer::from(pem.contents)).unwrap();
    let mut client_config = ClientConfig::builder_with_provider(rustls_provider())
        .with_safe_default_protocol_versions()
        .unwrap()
        .with_root_certificates(roots)
        .with_no_client_auth();
    client_config.alpn_protocols = vec![b"h2".to_vec()];
    let tls = TlsConnector::from(Arc::new(client_config))
        .connect(ServerName::try_from("localhost").unwrap(), stream)
        .await
        .unwrap();
    let (mut sender, connection) = http2::handshake(TokioExecutor::new(), TokioIo::new(tls))
        .await
        .unwrap();
    tokio::spawn(connection);

    let res = sender
        .send_request(
            Request::get(format!("https://{authority}/hello"))
                .body(Full::new(Bytes::new()))
                .unwrap(),
        )
        .await
        .unwrap();
    let status = res.status();
    let body = res.into_body().collect().await.unwrap().to_bytes();
    let _ = child.kill();
    let _ = child.wait();
    assert_eq!(
        status,
        StatusCode::OK,
        "HTTP/2 client via MITM must reach an HTTP/1.1-only upstream: {body:?}"
    );
    assert_eq!(body.as_ref(), b"http1-upstream");
}

/// CPU time (user + system) the process has used, in clock ticks.
#[cfg(target_os = "linux")]
fn cpu_ticks(pid: u32) -> u64 {
    let stat = fs::read_to_string(format!("/proc/{pid}/stat")).unwrap();
    // utime and stime are fields 14 and 15; fields after the `(comm)` one start at field 3.
    let fields: Vec<&str> = stat
        .rsplit_once(')')
        .unwrap()
        .1
        .split_whitespace()
        .collect();
    fields[11].parse::<u64>().unwrap() + fields[12].parse::<u64>().unwrap()
}

#[cfg(target_os = "linux")]
#[test]
fn file_descriptor_exhaustion_does_not_spin_the_accept_loop() {
    use std::io::{Read as _, Write as _};

    let temp_dir = tempfile::tempdir().unwrap();
    let config_path = temp_dir.path().join("replayproxy.toml");
    fs::write(&config_path, "[proxy]\nlisten = \"127.0.0.1:0\"\n").unwrap();
    // The proxy needs a few dozen descriptors at startup, so a limit of 64 is reached by the
    // first connections below.
    let mut command = Command::new("sh");
    command
        .args(["-c", r#"ulimit -n 64 && exec "$0" "$@""#])
        .arg(env!("CARGO_BIN_EXE_replayproxy"))
        .args(["serve", "--config"])
        .arg(&config_path);
    let (mut child, addr) = start_serve(command);

    let held: Vec<std::net::TcpStream> = (0..128)
        .map(|_| std::net::TcpStream::connect(addr).unwrap())
        .collect();
    std::thread::sleep(Duration::from_millis(500));
    let before = cpu_ticks(child.id());
    std::thread::sleep(Duration::from_secs(1));
    let spent = cpu_ticks(child.id()) - before;

    drop(held);
    let mut stream = std::net::TcpStream::connect(addr).unwrap();
    stream
        .set_read_timeout(Some(Duration::from_secs(10)))
        .unwrap();
    stream
        .write_all(b"GET /after HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n\r\n")
        .unwrap();
    let mut response = String::new();
    let read = stream.read_to_string(&mut response);
    let _ = child.kill();
    let _ = child.wait();

    // Clock ticks are 1/100 s on Linux, so 20 ticks is a fifth of one core over the window.
    assert!(
        spent < 20,
        "accept loop spun on EMFILE: {spent} CPU ticks in 1s with idle connections"
    );
    read.unwrap();
    assert!(
        response.starts_with("HTTP/1.1 404"),
        "proxy should serve again once descriptors free up: {response:?}"
    );
}
