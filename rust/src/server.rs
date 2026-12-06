//! Listeners: HTTPS (gallery + API) and the plain-HTTP redirect.
//!
//! Hardening matches the Python server: a cap on concurrent connections, TLS
//! handshakes on the connection's own task with a timeout, keep-alive with an
//! idle timeout, and Host/Origin/size checks before a body is read.

use crate::api::{self, App, Request, Response};
use crate::tls::ConnectionInfo;
use bytes::Bytes;
use http_body_util::{BodyExt, Full};
use hyper::body::Incoming;
use hyper::server::conn::http1;
use hyper::service::service_fn;
use hyper_util::rt::{TokioIo, TokioTimer};
use rustls::server::Acceptor;
use std::collections::HashMap;
use std::convert::Infallible;
use std::net::{IpAddr, SocketAddr};
use std::sync::Arc;
use std::time::Duration;
use tokio::net::TcpListener;
use tokio::sync::Semaphore;
use tokio_rustls::LazyConfigAcceptor;

pub const MAX_CONCURRENT_CONNECTIONS: usize = 128;
const TLS_HANDSHAKE_TIMEOUT: Duration = Duration::from_secs(10);
const REQUEST_IDLE_TIMEOUT: Duration = Duration::from_secs(30);

/// Bind a listener. On Windows, SO_EXCLUSIVEADDRUSE stops another process from
/// binding the same port on top of ours.
pub fn bind(addr: SocketAddr) -> std::io::Result<TcpListener> {
    use socket2::{Domain, Socket, Type};
    let socket = Socket::new(Domain::for_address(addr), Type::STREAM, None)?;
    #[cfg(windows)]
    {
        use std::os::windows::io::AsRawSocket;
        use windows_sys::Win32::Networking::WinSock::{SO_EXCLUSIVEADDRUSE, SOL_SOCKET, setsockopt};
        let one: i32 = 1;
        let rc = unsafe {
            setsockopt(socket.as_raw_socket() as _, SOL_SOCKET, SO_EXCLUSIVEADDRUSE,
                       (&one as *const i32).cast(), std::mem::size_of::<i32>() as i32)
        };
        if rc != 0 {
            return Err(std::io::Error::last_os_error());
        }
    }
    #[cfg(unix)]
    socket.set_reuse_address(true)?;
    socket.set_nonblocking(true)?;
    socket.bind(&addr.into())?;
    socket.listen(128)?;
    TcpListener::from_std(socket.into())
}

fn full(status: u16, headers: Vec<(&'static str, String)>, body: Vec<u8>, close: bool) -> hyper::Response<Full<Bytes>> {
    let mut builder = hyper::Response::builder().status(status).header("Server", "CryptHaven");
    for (name, value) in headers {
        builder = builder.header(name, value);
    }
    if close {
        builder = builder.header("Connection", "close");
    }
    builder.body(Full::new(Bytes::from(body))).expect("valid response")
}

fn to_hyper(r: Response, close: bool) -> hyper::Response<Full<Bytes>> {
    full(r.status, r.headers, r.body, close || r.close)
}

fn header_map(req: &hyper::Request<Incoming>) -> HashMap<String, String> {
    let mut map: HashMap<String, String> = HashMap::new();
    for (name, value) in req.headers() {
        let value = String::from_utf8_lossy(value.as_bytes()).into_owned();
        let key = name.as_str().to_ascii_lowercase();
        let sep = if key == "cookie" { "; " } else { ", " };
        map.entry(key).and_modify(|v| { v.push_str(sep); v.push_str(&value) }).or_insert(value);
    }
    map
}

/// Read exactly `length` body bytes, closing on a stall (30 s without data).
async fn read_body(body: Incoming, length: usize) -> Option<Vec<u8>> {
    let mut body = body;
    let mut out = Vec::with_capacity(length.min(64 * 1024 * 1024));
    while out.len() < length {
        let frame = tokio::time::timeout(REQUEST_IDLE_TIMEOUT, body.frame()).await.ok()?;
        let Some(Ok(frame)) = frame else { break };
        if let Ok(data) = frame.into_data() {
            if out.len() + data.len() > length {
                return None;
            }
            out.extend_from_slice(&data);
        }
    }
    (out.len() == length).then_some(out)
}

async fn handle(app: Arc<App>, req: hyper::Request<Incoming>, ip: IpAddr, tls: ConnectionInfo) -> hyper::Response<Full<Bytes>> {
    let method = req.method().as_str().to_string();
    let path = req.uri().path().to_string();
    let headers = header_map(&req);
    if !matches!(method.as_str(), "GET" | "POST" | "PUT") {
        return full(501, vec![("Content-Type", "text/plain".into())], b"Unsupported method".to_vec(), true);
    }
    if !api::host_allowed(&app.settings, &headers) {
        return to_hyper(api::reject_host(), true);
    }
    let mut close = false;
    let body = if method == "GET" {
        // A GET must not carry a body; don't keep a connection that sent one.
        close = headers.contains_key("content-length") || headers.contains_key("transfer-encoding");
        Vec::new()
    } else {
        if !api::same_origin(&headers) {
            return to_hyper(api::reject_cross_site(), true);
        }
        if headers.contains_key("transfer-encoding") {
            return to_hyper(api::reject_size(400, "Transfer-Encoding is not supported"), true);
        }
        let length = match headers.get("content-length").map(|v| v.trim().parse::<usize>()) {
            None => 0,
            Some(Ok(n)) => n,
            Some(Err(_)) => return to_hyper(api::reject_size(400, "Invalid Content-Length"), true),
        };
        if length > api::body_limit(&app.settings, &path) {
            return to_hyper(api::reject_size(413, "Request body too large"), true);
        }
        match read_body(req.into_body(), length).await {
            Some(body) => body,
            None => return to_hyper(api::reject_size(400, "Incomplete request body"), true),
        }
    };
    let request = Request { method, path, headers, body, client_ip: ip, tls };
    let worker = app.clone();
    let response = tokio::task::spawn_blocking(move || worker.handle(request)).await.unwrap_or_else(|e| {
        eprintln!("Request error: {e}");
        api::reject_size(500, "Internal server error")
    });
    to_hyper(response, close)
}

async fn serve_tls(app: Arc<App>, stream: tokio::net::TcpStream, ip: IpAddr) {
    let _ = stream.set_nodelay(true);
    let policy_app = app.clone();
    let handshake = async move {
        let start = LazyConfigAcceptor::new(Acceptor::default(), stream).await.ok()?;
        let offered = start.client_hello().signature_schemes().contains(&rustls::SignatureScheme::ML_DSA_65);
        let tls = start.into_stream(policy_app.policy.config()).await.ok()?;
        Some((tls, offered))
    };
    let Ok(Some((tls, offered))) = tokio::time::timeout(TLS_HANDSHAKE_TIMEOUT, handshake).await else { return };
    let pq = app.policy.used_pq(offered, tls.get_ref().1);
    let info = ConnectionInfo::from_server(tls.get_ref().1, pq, app.policy.classical_signature);
    let service = service_fn(move |req| {
        let (app, info) = (app.clone(), info.clone());
        async move { Ok::<_, Infallible>(handle(app, req, ip, info).await) }
    });
    let _ = http1::Builder::new()
        .timer(TokioTimer::new())
        .header_read_timeout(REQUEST_IDLE_TIMEOUT)
        .keep_alive(true)
        .serve_connection(TokioIo::new(tls), service)
        .await;
}

pub async fn https_loop(app: Arc<App>, listener: TcpListener, slots: Arc<Semaphore>) {
    loop {
        let Ok((stream, peer)) = listener.accept().await else {
            tokio::time::sleep(Duration::from_millis(50)).await;
            continue;
        };
        // Over the cap: shed the connection instead of queueing it.
        let Ok(permit) = slots.clone().try_acquire_owned() else { continue };
        let app = app.clone();
        tokio::spawn(async move {
            let _permit = permit;
            serve_tls(app, stream, peer.ip()).await;
        });
    }
}

/// Port-80-style listener that only redirects to HTTPS and serves no vault data.
pub async fn redirect_loop(listener: TcpListener, https_port: u16, allowed: Arc<Vec<String>>, fallback_host: String, slots: Arc<Semaphore>) {
    loop {
        let Ok((stream, _)) = listener.accept().await else { continue };
        let Ok(permit) = slots.clone().try_acquire_owned() else { continue };
        let (allowed, fallback) = (allowed.clone(), fallback_host.clone());
        tokio::spawn(async move {
            let _permit = permit;
            let service = service_fn(move |req: hyper::Request<Incoming>| {
                let requested = req.headers().get("host").and_then(|h| h.to_str().ok()).unwrap_or("")
                    .split(':').next().unwrap_or("").trim().to_ascii_lowercase();
                let host = if allowed.contains(&requested) { requested } else { fallback.clone() };
                let raw = req.uri().path_and_query().map(|p| p.as_str()).unwrap_or("/");
                let path = if raw.starts_with('/') && !raw.starts_with("//") { raw } else { "/" };
                let location = format!("https://{host}:{https_port}{path}");
                async move { Ok::<_, Infallible>(full(307, vec![("Location", location)], Vec::new(), false)) }
            });
            let _ = http1::Builder::new()
                .timer(TokioTimer::new())
                .header_read_timeout(REQUEST_IDLE_TIMEOUT)
                .serve_connection(TokioIo::new(stream), service)
                .await;
        });
    }
}
