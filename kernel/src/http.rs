//! The request path shared by HTTP/1.1 and HTTP/2: checks that apply to every
//! request, then the route's service. The order is the one of the C server's
//! `http1_run`: HTTPS redirect, rate limit, service.

use std::convert::Infallible;
use std::io;
use std::net::IpAddr;
use std::pin::Pin;
use std::sync::Arc;
use std::sync::Mutex;
use std::sync::atomic::{AtomicBool, AtomicU32, AtomicU64, Ordering};
use std::task::{Context, Poll};
use std::time::{Duration, Instant};

use bytes::Bytes;
use http::header::{self, HeaderMap, HeaderName, HeaderValue};
use http::{Method, Request, Response, StatusCode, Uri, Version};
use http_body::{Body as HttpBody, Frame, SizeHint};
use http_body_util::combinators::UnsyncBoxBody;
use http_body_util::{BodyExt, Empty, Full};
use hyper::body::Incoming;
use tokio::sync::{OwnedSemaphorePermit, watch};

use crate::config::Config;
use crate::logging::Category;
use crate::mods::host::ModHost;
use crate::rate_limit::{RateLimiter, Verdict, WINDOW};
use crate::route::{RouteTable, Target};
use crate::services::proxy::Proxy;
use crate::services::static_files::{StaticFiles, sanitize_url};
use crate::services::websocket;
use crate::{log_info, log_warn};

/// Requests served on one HTTP/1.x connection before it is closed.
pub const MAX_KEEP_ALIVE_REQUESTS: u32 = 100;

pub type Body = UnsyncBoxBody<Bytes, io::Error>;

pub fn full(data: impl Into<Bytes>) -> Body {
    Full::new(data.into())
        .map_err(|never| match never {})
        .boxed_unsync()
}

pub fn empty() -> Body {
    Empty::new().map_err(|never| match never {}).boxed_unsync()
}

/// Everything the kernel shares between connections.
pub struct Kernel {
    pub config: Config,
    pub routes: RouteTable,
    pub static_files: StaticFiles,
    pub rate_limiter: RateLimiter,
    pub proxy: Proxy,
    pub mods: ModHost,
    /// Becomes true when the server is shutting down.
    pub stopping: watch::Receiver<bool>,
}

/// State of one client connection, shared by its requests and its I/O.
pub struct Conn {
    pub ip: IpAddr,
    pub tls: bool,
    /// Requests started on this connection.
    pub requests: AtomicU32,
    /// Requests whose response is not fully sent yet.
    pub active: AtomicU32,
    /// Last time bytes moved or a request finished, in ms since `epoch`.
    last_activity: AtomicU64,
    /// When the last request in flight finished (or the connection was
    /// ready for its first one), in ms since `epoch`.
    quiet_since: AtomicU64,
    epoch: Instant,
    /// The connection's share of `max_connections`, held while anything uses it.
    _permit: OwnedSemaphorePermit,
}

impl Conn {
    pub fn new(ip: IpAddr, tls: bool, permit: OwnedSemaphorePermit) -> Self {
        Conn {
            ip,
            tls,
            requests: AtomicU32::new(0),
            active: AtomicU32::new(0),
            last_activity: AtomicU64::new(0),
            quiet_since: AtomicU64::new(0),
            epoch: Instant::now(),
            _permit: permit,
        }
    }

    pub fn touch(&self) {
        let now = self.epoch.elapsed().as_millis() as u64;
        self.last_activity.store(now, Ordering::Relaxed);
    }

    /// Milliseconds since anything last happened on the connection.
    pub fn idle_ms(&self) -> u64 {
        let now = self.epoch.elapsed().as_millis() as u64;
        now.saturating_sub(self.last_activity.load(Ordering::Relaxed))
    }

    /// Starts the time `quiet_for` counts: the connection is ready for requests.
    pub fn mark_quiet(&self) {
        let now = self.epoch.elapsed().as_millis() as u64;
        self.quiet_since.store(now, Ordering::Relaxed);
    }

    /// How long no request has been in flight, or `None` while one is.
    /// Unlike `idle_ms` this does not look at bytes: frames that belong to no
    /// request (HTTP/2 PING, SETTINGS, WINDOW_UPDATE) do not shorten it.
    pub fn quiet_for(&self) -> Option<Duration> {
        if self.active.load(Ordering::Relaxed) != 0 {
            return None;
        }
        let now = self.epoch.elapsed().as_millis() as u64;
        let since = self.quiet_since.load(Ordering::Relaxed);
        Some(Duration::from_millis(now.saturating_sub(since)))
    }
}

/// Marks a request as in flight until its response body has been sent (or
/// dropped), so the idle timeout never fires in the middle of a response.
struct ActiveGuard(Arc<Conn>);

impl ActiveGuard {
    fn new(conn: Arc<Conn>) -> Self {
        conn.active.fetch_add(1, Ordering::Relaxed);
        ActiveGuard(conn)
    }
}

impl Drop for ActiveGuard {
    fn drop(&mut self) {
        self.0.touch();
        self.0.mark_quiet();
        self.0.active.fetch_sub(1, Ordering::Relaxed);
    }
}

/// Largest piece of a response body handed to an HTTP/2 stream at once.
/// hyper passes a whole frame on as soon as the stream may send one byte, so
/// a large frame would sit in the stream's buffer, out of sight of every
/// limit, while the body counts as sent.
pub const STREAM_PIECE: usize = 16 * 1024;

tokio::task_local! {
    /// The clock of the HTTP/2 stream the current task serves. Not set on
    /// HTTP/1.x connections, where the connection's own send timeout applies.
    pub static STREAM: Arc<StreamClock>;
}

/// Tells the task of an HTTP/2 stream (`net::Watched`) since when the
/// response body has been waiting for the client to take more. A client that
/// never opens the stream's window would otherwise hold the body, and what
/// it pins (a backend connection, a mod's buffers, a file), for ever: hyper
/// does not poll the body while it waits, so the body cannot time out itself.
#[derive(Default)]
pub struct StreamClock {
    waiting: Mutex<Option<tokio::time::Instant>>,
}

impl StreamClock {
    /// Since when a piece of the body has been waiting to be taken.
    pub fn waiting_since(&self) -> Option<tokio::time::Instant> {
        self.waiting.lock().map_or(None, |waiting| *waiting)
    }

    fn set(&self, waiting: bool) {
        if let Ok(mut since) = self.waiting.lock() {
            *since = waiting.then(tokio::time::Instant::now);
        }
    }
}

struct TrackedBody {
    inner: Body,
    /// What is left of a frame that was larger than `STREAM_PIECE`.
    rest: Bytes,
    /// Set on an HTTP/2 stream.
    clock: Option<Arc<StreamClock>>,
    _guard: ActiveGuard,
}

impl TrackedBody {
    fn new(inner: Body, guard: ActiveGuard) -> Self {
        let clock = STREAM.try_with(Arc::clone).ok();
        if let Some(clock) = &clock {
            // The response waits to be taken from now on
            clock.set(!inner.is_end_stream());
        }
        TrackedBody {
            inner,
            rest: Bytes::new(),
            clock,
            _guard: guard,
        }
    }

    /// Cuts the next piece off a frame of data on an HTTP/2 stream.
    fn piece(&mut self, mut data: Bytes) -> Frame<Bytes> {
        if data.len() > STREAM_PIECE {
            self.rest = data.split_off(STREAM_PIECE);
        }
        Frame::data(data)
    }
}

impl HttpBody for TrackedBody {
    type Data = Bytes;
    type Error = io::Error;

    fn poll_frame(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
    ) -> Poll<Option<Result<Frame<Bytes>, io::Error>>> {
        let this = &mut *self;
        let Some(clock) = this.clock.clone() else {
            return Pin::new(&mut this.inner).poll_frame(cx);
        };
        // The client took what it was given. While the body itself waits (for
        // a backend, for a file) its own timeouts apply, not the stream's.
        clock.set(false);
        let frame = if this.rest.is_empty() {
            match Pin::new(&mut this.inner).poll_frame(cx) {
                Poll::Ready(Some(Ok(frame))) => match frame.into_data() {
                    Ok(data) => this.piece(data),
                    Err(other) => other,
                },
                other => return other,
            }
        } else {
            let rest = std::mem::take(&mut this.rest);
            this.piece(rest)
        };
        clock.set(!this.is_end_stream());
        Poll::Ready(Some(Ok(frame)))
    }

    fn is_end_stream(&self) -> bool {
        self.rest.is_empty() && self.inner.is_end_stream()
    }

    fn size_hint(&self) -> SizeHint {
        let rest = self.rest.len() as u64;
        let inner = self.inner.size_hint();
        let lower = inner.lower().saturating_add(rest);
        let mut hint = SizeHint::new();
        hint.set_lower(lower);
        // `set_upper` panics on a value below the lower bound
        if let Some(upper) = inner.upper().map(|upper| upper.saturating_add(rest))
            && upper >= lower
        {
            hint.set_upper(upper);
        }
        hint
    }
}

impl Drop for TrackedBody {
    fn drop(&mut self) {
        if let Some(clock) = &self.clock {
            clock.set(false);
        }
    }
}

/// What a service needs to know about a request.
pub struct RequestInfo<'a> {
    pub method: &'a Method,
    pub uri: &'a Uri,
    pub version: Version,
    pub headers: &'a HeaderMap,
    pub head_only: bool,
    /// Whether the connection may stay open after the response.
    pub keep_alive: bool,
}

impl<'a> RequestInfo<'a> {
    pub fn of<B>(request: &'a Request<B>, keep_alive: bool) -> Self {
        RequestInfo {
            method: request.method(),
            uri: request.uri(),
            version: request.version(),
            headers: request.headers(),
            head_only: request.method() == Method::HEAD,
            keep_alive,
        }
    }
}

const SECURITY_HEADERS: [(&str, &str); 6] = [
    ("x-content-type-options", "nosniff"),
    ("x-frame-options", "DENY"),
    ("referrer-policy", "strict-origin-when-cross-origin"),
    (
        "permissions-policy",
        "geolocation=(), microphone=(), camera=()",
    ),
    (
        "content-security-policy",
        "default-src 'self'; style-src 'self' 'unsafe-inline' https://fonts.googleapis.com; \
         font-src 'self' https://fonts.gstatic.com; script-src 'self'; img-src 'self' data:; \
         frame-ancestors 'none'; base-uri 'self'; form-action 'self';",
    ),
    (
        "strict-transport-security",
        "max-age=31536000; includeSubDomains",
    ),
];

pub fn add_security_headers(headers: &mut HeaderMap) {
    for (name, value) in SECURITY_HEADERS {
        headers.insert(
            HeaderName::from_static(name),
            HeaderValue::from_static(value),
        );
    }
}

/// Says whether the connection stays open. HTTP/2 has no such headers.
pub fn add_connection_headers(headers: &mut HeaderMap, version: Version, keep_alive: bool) {
    if version >= Version::HTTP_2 {
        return;
    }
    if keep_alive {
        headers.insert(header::CONNECTION, HeaderValue::from_static("keep-alive"));
        headers.insert(
            HeaderName::from_static("keep-alive"),
            HeaderValue::from_static("timeout=5, max=100"),
        );
    } else {
        headers.insert(header::CONNECTION, HeaderValue::from_static("close"));
    }
}

/// A response that is only a status: "404 Not Found\n" as plain text.
pub fn status_response(
    status: StatusCode,
    req: &RequestInfo<'_>,
    keep_alive: bool,
    extra: Option<(HeaderName, HeaderValue)>,
) -> Response<Body> {
    let text = format!(
        "{} {}\n",
        status.as_u16(),
        status.canonical_reason().unwrap_or("Unknown")
    );
    let mut response = Response::new(if req.head_only {
        empty()
    } else {
        full(text.clone())
    });
    *response.status_mut() = status;
    let headers = response.headers_mut();
    headers.insert(
        header::CONTENT_TYPE,
        HeaderValue::from_static("text/plain; charset=utf-8"),
    );
    headers.insert(header::CONTENT_LENGTH, HeaderValue::from(text.len()));
    if let Some((name, value)) = extra {
        headers.insert(name, value);
    }
    add_connection_headers(headers, req.version, keep_alive);
    add_security_headers(headers);
    response
}

/// Whether the client wants the connection kept open (HTTP/1.x rules).
fn wants_keep_alive(version: Version, headers: &HeaderMap) -> bool {
    let mut keep_alive = version >= Version::HTTP_11;
    for value in headers.get_all(header::CONNECTION) {
        let Ok(value) = value.to_str() else { continue };
        let value = value.to_ascii_lowercase();
        if value.contains("close") {
            keep_alive = false;
        } else if value.contains("keep-alive") {
            keep_alive = true;
        }
    }
    keep_alive
}

/// A request that announces a body. Static files never take one.
pub fn has_body(headers: &HeaderMap) -> bool {
    if headers.contains_key(header::TRANSFER_ENCODING) {
        return true;
    }
    headers
        .get(header::CONTENT_LENGTH)
        .and_then(|v| v.to_str().ok())
        .and_then(|v| v.trim().parse::<u64>().ok())
        .is_some_and(|n| n > 0)
}

/// The host name of a Host header without its port, if it is a plain DNS
/// name or IP literal.
fn host_without_port(host: &str) -> Option<&str> {
    let name = if host.starts_with('[') {
        &host[..=host.find(']')?]
    } else {
        host.split(':').next().unwrap_or("")
    };
    let plain = |c: char| c.is_ascii_alphanumeric() || matches!(c, '.' | '-' | '[' | ']' | ':');
    (!name.is_empty() && name.len() < 256 && name.chars().all(plain)).then_some(name)
}

/// Redirects to the same host, path and query string over HTTPS.
fn https_redirect(config: &Config, req: &RequestInfo<'_>, keep_alive: bool) -> Response<Body> {
    // The target is echoed back, so it must pass the same checks as a file path
    if sanitize_url(req.uri.path()).is_none() {
        return status_response(StatusCode::FORBIDDEN, req, keep_alive, None);
    }
    let target = req.uri.path_and_query().map_or("/", |pq| pq.as_str());
    if target.bytes().any(|b| b <= 0x20 || b > 0x7E) {
        return status_response(StatusCode::BAD_REQUEST, req, keep_alive, None);
    }

    let host = req
        .headers
        .get(header::HOST)
        .and_then(|v| v.to_str().ok())
        .or_else(|| req.uri.authority().map(|a| a.as_str()))
        .and_then(host_without_port)
        .unwrap_or(&config.server_name);
    let port = if config.https_port == 443 {
        String::new()
    } else {
        format!(":{}", config.https_port)
    };
    let slash = if target.starts_with('/') { "" } else { "/" };
    match HeaderValue::from_str(&format!("https://{host}{port}{slash}{target}")) {
        Ok(location) => status_response(
            StatusCode::MOVED_PERMANENTLY,
            req,
            keep_alive,
            Some((header::LOCATION, location)),
        ),
        Err(_) => status_response(StatusCode::BAD_REQUEST, req, keep_alive, None),
    }
}

/// The address a request counts for. It is the peer of the connection,
/// unless the peer is a proxy the configuration trusts (`trusted_proxy`):
/// then it is the last address in `X-Forwarded-For` that is not such a proxy
/// itself. That entry was written by a trusted proxy; what stands before it
/// may come from the client and is not read. Without a readable entry the
/// request counts for the proxy.
pub fn client_address(peer: IpAddr, headers: &HeaderMap, trusted: &[IpAddr]) -> IpAddr {
    if !trusted.contains(&peer.to_canonical()) {
        return peer;
    }
    let mut client = peer.to_canonical();
    let entries = headers
        .get_all("x-forwarded-for")
        .iter()
        .rev()
        .flat_map(|value| value.as_bytes().rsplit(|&byte| byte == b','));
    // A chain cannot be longer than the proxies there are
    for entry in entries.take(trusted.len() + 1) {
        let address = std::str::from_utf8(entry)
            .ok()
            .and_then(|text| text.trim().parse::<IpAddr>().ok());
        let Some(address) = address else { break };
        client = address.to_canonical();
        if !trusted.contains(&client) {
            break;
        }
    }
    client
}

fn too_many_requests(req: &RequestInfo<'_>) -> Response<Body> {
    status_response(
        StatusCode::TOO_MANY_REQUESTS,
        req,
        false,
        Some((header::RETRY_AFTER, HeaderValue::from_static("60"))),
    )
}

/// Serves one request. Never fails: every problem becomes a response.
pub async fn handle(
    kernel: Arc<Kernel>,
    conn: Arc<Conn>,
    request: Request<Incoming>,
) -> Result<Response<impl HttpBody<Data = Bytes, Error = io::Error>>, Infallible> {
    let guard = ActiveGuard::new(Arc::clone(&conn));
    conn.touch();
    let client = client_address(conn.ip, request.headers(), &kernel.config.trusted_proxies);
    let served = conn.requests.fetch_add(1, Ordering::Relaxed) + 1;

    let keep_alive = request.version() >= Version::HTTP_2
        || (wants_keep_alive(request.version(), request.headers())
            && served < MAX_KEEP_ALIVE_REQUESTS);
    let needs_tls = kernel.config.use_https && !conn.tls;
    let method = request.method().clone();
    let uri = request.uri().clone();
    let version = request.version();
    let target = kernel.routes.resolve(uri.path());
    // A WebSocket connection goes to the mod on its ws_route. An upgrade
    // request no ws_route covers is an ordinary request.
    let ws_target = if kernel.config.enable_websocket && websocket::is_upgrade(request.headers()) {
        kernel.routes.resolve_ws(uri.path())
    } else {
        None
    };
    let upgrade = ws_target.is_some();

    // A client over its limit gets one line in the log for its window, not
    // one for every request it goes on to send
    let unlogged = AtomicBool::new(false);
    let over_limit = || match kernel.rate_limiter.admit(client) {
        Verdict::Allowed => false,
        Verdict::Refused { first } => {
            if first {
                log_warn!(
                    Category::Security,
                    "{} is over the rate limit of {} requests in {} s: refused until its window \
                     ends, without further lines here",
                    client,
                    kernel.rate_limiter.limit(),
                    WINDOW.as_secs()
                );
            }
            unlogged.store(!first, Ordering::Relaxed);
            true
        }
    };

    // Checks every kind of request has to pass. A refused request may carry a
    // body nobody reads, so those answers close the connection.
    let refused = {
        let req = RequestInfo::of(&request, keep_alive);
        if target == Target::Static && !upgrade {
            None
        } else if needs_tls {
            Some(https_redirect(&kernel.config, &req, false))
        } else if over_limit() {
            Some(too_many_requests(&req))
        } else if upgrade && !websocket::origin_allowed(request.headers(), conn.tls) {
            log_warn!(
                Category::Security,
                "{} WebSocket upgrade from foreign origin refused",
                client
            );
            Some(status_response(StatusCode::FORBIDDEN, &req, false, None))
        } else {
            None
        }
    };

    let mut response = match (refused, target) {
        (Some(response), _) => response,
        (None, _) if let Some(module) = ws_target => {
            websocket::upgrade(&kernel, &conn, client, request, module).await
        }
        (None, Target::Proxy(route)) => {
            kernel
                .proxy
                .forward(route, request, client, conn.tls, keep_alive)
                .await
        }
        (None, Target::Mod(index)) => {
            kernel
                .mods
                .handle(index, request, &kernel, client, keep_alive)
                .await
        }
        (None, Target::Static) => {
            let req = RequestInfo::of(&request, keep_alive);
            if req.method != Method::GET && req.method != Method::HEAD {
                // A request body may follow that is not read, so close
                status_response(
                    StatusCode::METHOD_NOT_ALLOWED,
                    &req,
                    false,
                    Some((header::ALLOW, HeaderValue::from_static("GET, HEAD"))),
                )
            } else if has_body(req.headers) {
                status_response(StatusCode::BAD_REQUEST, &req, false, None)
            } else if needs_tls {
                https_redirect(&kernel.config, &req, keep_alive)
            } else if over_limit() {
                too_many_requests(&req)
            } else {
                let response = kernel.static_files.serve(&req).await;
                if response.status() == StatusCode::FORBIDDEN {
                    log_warn!(
                        Category::Security,
                        "Blocked request for {} from {}",
                        uri.path(),
                        client
                    );
                }
                response
            }
        }
    };

    if !unlogged.load(Ordering::Relaxed) {
        log_info!(
            Category::Http,
            "{} \"{} {}\" {}",
            client,
            method,
            uri,
            response.status().as_u16()
        );
    }

    // hyper answers in the response's version. Left at 1.1 for an HTTP/1.0
    // client that asked for keep-alive, it adds "keep-alive" to our
    // "Connection: close", and the client reuses a connection we are closing.
    if version == Version::HTTP_10 {
        *response.version_mut() = Version::HTTP_10;
    }
    Ok(response.map(|inner| TrackedBody::new(inner, guard)))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn client(peer: &str, forwarded: &[&str], trusted: &[&str]) -> String {
        let mut headers = HeaderMap::new();
        for value in forwarded {
            headers.append("x-forwarded-for", HeaderValue::from_str(value).unwrap());
        }
        let trusted: Vec<IpAddr> = trusted.iter().map(|a| a.parse().unwrap()).collect();
        client_address(peer.parse().unwrap(), &headers, &trusted).to_string()
    }

    #[test]
    fn nobody_is_believed_unless_configured() {
        assert_eq!(client("203.0.113.9", &["6.6.6.6"], &[]), "203.0.113.9");
        assert_eq!(
            client("203.0.113.9", &["6.6.6.6"], &["10.0.0.1"]),
            "203.0.113.9"
        );
        // The address is the same without a trusted proxy, in whatever form it came
        assert_eq!(client("::ffff:203.0.113.9", &[], &[]), "::ffff:203.0.113.9");
    }

    #[test]
    fn a_trusted_proxy_names_the_client() {
        let proxy = ["10.0.0.1"];
        assert_eq!(client("10.0.0.1", &["203.0.113.9"], &proxy), "203.0.113.9");
        assert_eq!(
            client("::ffff:10.0.0.1", &["203.0.113.9"], &proxy),
            "203.0.113.9"
        );
        assert_eq!(
            client("10.0.0.1", &[" 2001:db8::7 "], &proxy),
            "2001:db8::7"
        );
        assert_eq!(
            client("10.0.0.1", &["::ffff:203.0.113.9"], &proxy),
            "203.0.113.9"
        );
    }

    #[test]
    fn only_what_a_trusted_proxy_wrote_is_read() {
        let proxy = ["10.0.0.1"];
        // A proxy that appends: the client's own entries stand before the true one
        assert_eq!(
            client("10.0.0.1", &["6.6.6.6, 203.0.113.9"], &proxy),
            "203.0.113.9"
        );
        assert_eq!(
            client("10.0.0.1", &["6.6.6.6", "7.7.7.7,203.0.113.9"], &proxy),
            "203.0.113.9"
        );
        // The client claims to be the proxy
        assert_eq!(
            client("10.0.0.1", &["10.0.0.1, 203.0.113.9"], &proxy),
            "203.0.113.9"
        );
    }

    #[test]
    fn a_chain_of_trusted_proxies_is_followed() {
        let proxies = ["10.0.0.1", "10.0.0.2"];
        assert_eq!(
            client("10.0.0.2", &["6.6.6.6, 203.0.113.9, 10.0.0.1"], &proxies),
            "203.0.113.9"
        );
        // Not past an address that is not trusted
        assert_eq!(
            client("10.0.0.2", &["203.0.113.9, 10.0.0.9"], &proxies),
            "10.0.0.9"
        );
        // A request of a proxy's own counts for that proxy
        assert_eq!(client("10.0.0.2", &["10.0.0.1"], &proxies), "10.0.0.1");
        // A header of nothing but proxies ends after as many entries as there are proxies
        let endless = ["10.0.0.1,"; 500].concat() + "10.0.0.1";
        assert_eq!(client("10.0.0.2", &[&endless], &proxies), "10.0.0.1");
    }

    #[test]
    fn a_header_that_cannot_be_read_leaves_the_proxy() {
        let proxy = ["10.0.0.1"];
        for forwarded in [
            &[][..],
            &[""],
            &["unknown"],
            &["203.0.113.9:4711"],
            &["[2001:db8::7]"],
            &["203.0.113.9,"],
            &["203.0.113.9, garbage"],
            &["203.0.113.9 203.0.113.10"],
            &["203.0.113.9\t;"],
        ] {
            assert_eq!(
                client("10.0.0.1", forwarded, &proxy),
                "10.0.0.1",
                "{forwarded:?}"
            );
        }
    }
}
