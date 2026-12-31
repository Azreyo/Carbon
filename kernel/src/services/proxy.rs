//! Reverse proxy service (port of src/proxy.c): forwards a request to the
//! plain-HTTP backend of a `proxy_pass` route and relays the response.
//!
//! hyper parses the client's request and frames the response to it. The
//! backend is reached over a second HTTP/1.x connection that serves this one
//! exchange. No body is buffered as a whole: the request body is pumped by a
//! task of its own, the response body is pulled by the client connection.

use std::fmt;
use std::io;
use std::net::{IpAddr, SocketAddr, ToSocketAddrs};
use std::pin::Pin;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, Mutex, MutexGuard, PoisonError};
use std::task::{Context, Poll, ready};
use std::time::Duration;

use bytes::Bytes;
use futures_util::future::join_all;
use http::header::{self, HeaderMap, HeaderName, HeaderValue};
use http::{Method, Request, Response, StatusCode, Uri, Version, request};
use http_body::{Body as HttpBody, Frame};
use http_body_util::BodyExt;
use hyper::body::Incoming;
use hyper::client::conn::http1;
use hyper::ext::ReasonPhrase;
use hyper_util::rt::TokioIo;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpStream;
use tokio::sync::{mpsc, oneshot};
use tokio::task::JoinHandle;
use tokio::time::{Instant, MissedTickBehavior, Sleep, timeout};

use crate::config::{Balance, Config, ProxyRoute};
use crate::http::{Body, RequestInfo, add_connection_headers, empty, status_response};
use crate::logging::Category;
use crate::{log_info, log_warn};

/// A connection attempt has this long when the group has another backend to
/// turn to; a backend alone has `proxy_timeout`.
const CONNECT_TRY: Duration = Duration::from_secs(2);
/// A backend that did not connect gets no requests for this long.
const DOWN_TIME: Duration = Duration::from_secs(10);
/// How often a group with `upstream_check` asks its backends, and how long
/// an answer may take.
const CHECK_INTERVAL: Duration = Duration::from_secs(5);
const CHECK_TIMEOUT: Duration = Duration::from_secs(2);

/// Time a client may take to send more of its request body.
const CLIENT_TIMEOUT: Duration = Duration::from_secs(30);
/// Largest response head accepted from a backend.
const HEAD_MAX: usize = 16384;
/// Unread request body discarded after an error response.
const DRAIN_MAX: usize = 1024 * 1024;
/// Longest request target that is forwarded.
const TARGET_MAX: usize = 2048;
/// Longest method that is forwarded.
const METHOD_MAX: usize = 7;
/// Room for the joined Connection values of a request.
const CONNECTION_MAX: usize = 256;

/// Headers that describe one connection and must not travel further.
const HOP_BY_HOP: [&str; 8] = [
    "connection",
    "keep-alive",
    "proxy-connection",
    "te",
    "trailer",
    "upgrade",
    "proxy-authorization",
    "proxy-authenticate",
];

/// Request headers the proxy writes itself: the framing, in one unambiguous
/// form.
const REPLACED: [&str; 3] = ["content-length", "transfer-encoding", "expect"];

/// Request headers that tell a backend who the client is, how it connected
/// or which URL it asked for. They are a proxy's to write: a backend that
/// believes its proxy would believe a client that sent one. Every name that
/// starts with `FORWARDED_PREFIX` is one of them as well.
const CLIENT_CLAIMS: [&str; 13] = [
    "forwarded",
    "forwarded-for",
    "x-forwarded",
    "x-real-ip",
    "x-client-ip",
    "x-cluster-client-ip",
    "true-client-ip",
    "x-original-url",
    "x-original-uri",
    "x-rewrite-url",
    "x-original-host",
    "x-host",
    "x-http-host-override",
];
const FORWARDED_PREFIX: &str = "x-forwarded-";

/// Index of the route with the longest prefix matching a request path.
/// "/api" covers "/api" and "/api/x", but not "/apiary".
pub fn match_route(routes: &[ProxyRoute], path: &str) -> Option<usize> {
    let mut best: Option<usize> = None;
    for (i, route) in routes.iter().enumerate() {
        let prefix = route.prefix.as_str();
        let Some(rest) = path.strip_prefix(prefix) else {
            continue;
        };
        if !prefix.ends_with('/') && !rest.is_empty() && !rest.starts_with('/') {
            continue;
        }
        if best.is_none_or(|b| prefix.len() > routes[b].prefix.len()) {
            best = Some(i);
        }
    }
    best
}

/// How a message body ends.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Framing {
    None,
    Length(u64),
    Chunked,
    /// Ends when the sender closes (responses only).
    Close,
}

/// A proxied target must be an absolute path without control characters and
/// without "." or ".." segments, so that the prefix that selected the route
/// is the prefix the backend sees. The path is judged the way the most
/// lenient backend would read it: "%2e" is a dot, "%2f" and "%5c" are
/// separators, and a segment ends at its ";" (the path parameters Tomcat
/// and Jetty remove before they resolve "..").
fn target_is_safe(target: &str) -> bool {
    if !target.starts_with('/') {
        return false;
    }
    if target
        .bytes()
        .any(|b| b <= 0x20 || b == 0x7f || b == b'#' || b == b'\\')
    {
        return false;
    }
    let path = &target[..target.find('?').unwrap_or(target.len())];
    let encoded_separator = path.as_bytes().windows(3).any(|escape| {
        matches!(
            escape,
            [b'%', b'2', b'f' | b'F'] | [b'%', b'5', b'c' | b'C']
        )
    });
    if encoded_separator {
        return false;
    }
    path.split('/').skip(1).all(|segment| {
        let name = &segment[..segment.find(';').unwrap_or(segment.len())];
        let mut rest = name.as_bytes();
        let mut dots = 0;
        loop {
            rest = match rest {
                [] => return dots != 1 && dots != 2,
                [b'.', tail @ ..] | [b'%', b'2', b'e' | b'E', tail @ ..] => tail,
                _ => return true,
            };
            dots += 1;
        }
    })
}

/// The target the backend sees: the matched prefix replaced by the path of
/// the route's URL, or the client's target when that URL has no path.
///
/// One slash joins the path and what followed the prefix. A prefix that ends
/// in a slash took that slash from the target, so its path counts as ending
/// in one too: "/api/" to "/v1" sends "/api/users" to "/v1/users".
fn rewrite_target(route: &ProxyRoute, target: &str) -> Option<String> {
    if route.path.is_empty() {
        return Some(target.to_owned());
    }
    let rest = target.strip_prefix(route.prefix.as_str())?;
    let (base, slash) = match route.path.strip_suffix('/') {
        Some(base) => (base, true),
        None => (route.path.as_str(), route.prefix.ends_with('/')),
    };
    if slash {
        let rest = rest.strip_prefix('/').unwrap_or(rest);
        Some(format!("{base}/{rest}"))
    } else {
        // The prefix ended at a segment: `rest` is empty, or starts with the
        // slash or the "?" that followed it
        Some(format!("{base}{rest}"))
    }
}

/// A Content-Length value: digits only.
fn parse_length(value: &HeaderValue) -> Option<u64> {
    let digits = value.as_bytes();
    if digits.is_empty() || digits.len() > 18 || !digits.iter().all(u8::is_ascii_digit) {
        return None;
    }
    std::str::from_utf8(digits).ok()?.parse().ok()
}

/// The length all Content-Length headers agree on. `Err` if one of them is
/// not a length or two differ.
fn content_length(headers: &HeaderMap) -> Result<Option<u64>, ()> {
    let mut length = None;
    for value in headers.get_all(header::CONTENT_LENGTH) {
        let n = parse_length(value).ok_or(())?;
        if length.is_some_and(|seen| seen != n) {
            return Err(());
        }
        length = Some(n);
    }
    Ok(length)
}

/// The tokens of all Connection headers: names of more headers that belong
/// to this connection only.
fn connection_tokens(headers: &HeaderMap) -> Vec<&[u8]> {
    headers
        .get_all(header::CONNECTION)
        .iter()
        .flat_map(|value| value.as_bytes().split(|&b| b == b','))
        .map(<[u8]>::trim_ascii)
        .filter(|token| !token.is_empty())
        .collect()
}

/// Whether a request header is one of `CLIENT_CLAIMS`. Header names are in
/// lower case.
fn is_client_claim(name: &HeaderName) -> bool {
    let name = name.as_str();
    name.starts_with(FORWARDED_PREFIX) || CLIENT_CLAIMS.contains(&name)
}

fn is_hop_by_hop(name: &HeaderName, tokens: &[&[u8]]) -> bool {
    HOP_BY_HOP.contains(&name.as_str())
        || tokens
            .iter()
            .any(|token| token.eq_ignore_ascii_case(name.as_str().as_bytes()))
}

/// Validates a request and writes the one for the backend, without its body.
/// `Err` is the status to answer with instead.
fn upstream_request(
    route: &ProxyRoute,
    parts: &request::Parts,
    body_ended: bool,
    peer: IpAddr,
    tls: bool,
    max_body: u64,
) -> Result<(Request<()>, Framing), StatusCode> {
    const BAD: StatusCode = StatusCode::BAD_REQUEST;

    let method = parts.method.as_str();
    if method.len() > METHOD_MAX || !method.bytes().all(|b| b.is_ascii_uppercase()) {
        return Err(BAD);
    }
    if parts.method == Method::CONNECT || parts.method == Method::TRACE {
        return Err(StatusCode::METHOD_NOT_ALLOWED);
    }
    // HTTP/1.x: only "GET /path", not "GET http://host/path"
    if parts.version < Version::HTTP_2 && parts.uri.authority().is_some() {
        return Err(BAD);
    }
    let target = parts.uri.path_and_query().map_or("", |pq| pq.as_str());
    if target.len() > TARGET_MAX {
        return Err(StatusCode::URI_TOO_LONG);
    }
    if !target_is_safe(target) {
        return Err(BAD);
    }

    let headers = &parts.headers;
    let length = content_length(headers).map_err(|()| BAD)?;
    // Only the plain "chunked" is passed on: any other coding could be read
    // differently by the backend, which is what request smuggling lives on.
    let mut codings = headers.get_all(header::TRANSFER_ENCODING).iter();
    let chunked = match (codings.next(), codings.next()) {
        (None, _) => false,
        (Some(coding), None) if coding.as_bytes().eq_ignore_ascii_case(b"chunked") => true,
        _ => return Err(BAD),
    };
    let mut joined = 0;
    for value in headers.get_all(header::CONNECTION) {
        if joined + value.len() + 2 > CONNECTION_MAX {
            return Err(BAD);
        }
        joined += value.len() + usize::from(joined > 0);
    }
    let mut hosts = headers.get_all(header::HOST).iter();
    let (host, add_host) = match (hosts.next(), hosts.next()) {
        (Some(host), None) if !host.is_empty() && host.len() < 256 => (Some(host.clone()), false),
        (Some(_), _) => return Err(BAD),
        // HTTP/2 carries the host in :authority
        (None, _) if parts.version >= Version::HTTP_2 => {
            let authority = parts.uri.authority().ok_or(BAD)?;
            let host = HeaderValue::from_str(authority.as_str()).map_err(|_| BAD)?;
            (Some(host), true)
        }
        (None, _) if parts.version == Version::HTTP_10 => (None, false),
        (None, _) => return Err(BAD),
    };
    for value in headers.get_all(header::EXPECT) {
        if !value.as_bytes().eq_ignore_ascii_case(b"100-continue") {
            return Err(StatusCode::EXPECTATION_FAILED);
        }
    }
    if chunked && length.is_some() {
        return Err(BAD);
    }
    if length.is_some_and(|n| n > max_body) {
        return Err(StatusCode::PAYLOAD_TOO_LARGE);
    }
    let framing = match length {
        _ if chunked => Framing::Chunked,
        Some(n) => Framing::Length(n),
        // HTTP/2 needs no length to send a body
        None if !body_ended => Framing::Chunked,
        None => Framing::None,
    };

    let tokens = connection_tokens(headers);
    let mut out = HeaderMap::with_capacity(headers.len() + 6);
    for (name, value) in headers {
        let dropped = REPLACED.contains(&name.as_str())
            || is_client_claim(name)
            || (name != header::HOST && is_hop_by_hop(name, &tokens));
        if !dropped {
            out.append(name.clone(), value.clone());
        }
    }
    if let Some(host) = &host
        && add_host
    {
        out.insert(header::HOST, host.clone());
    }
    out.insert(
        HeaderName::from_static("x-forwarded-for"),
        HeaderValue::from_str(&peer.to_string()).map_err(|_| BAD)?,
    );
    out.insert(
        HeaderName::from_static("x-forwarded-proto"),
        HeaderValue::from_static(if tls { "https" } else { "http" }),
    );
    if let Some(host) = host {
        out.insert(HeaderName::from_static("x-forwarded-host"), host);
    }
    match framing {
        Framing::Chunked => {
            out.insert(
                header::TRANSFER_ENCODING,
                HeaderValue::from_static("chunked"),
            );
        }
        Framing::Length(n) => {
            out.insert(header::CONTENT_LENGTH, HeaderValue::from(n));
        }
        Framing::None | Framing::Close => {}
    }
    out.insert(header::CONNECTION, HeaderValue::from_static("close"));

    let mut upstream = Request::new(());
    *upstream.method_mut() = parts.method.clone();
    *upstream.uri_mut() = rewrite_target(route, target)
        .and_then(|target| target.parse::<Uri>().ok())
        .ok_or(BAD)?;
    // The backend is asked in the client's version of HTTP/1
    *upstream.version_mut() = if parts.version == Version::HTTP_10 {
        Version::HTTP_10
    } else {
        Version::HTTP_11
    };
    *upstream.headers_mut() = out;
    Ok((upstream, framing))
}

/// How the body of a backend response ends, as hyper's client reads it
/// (RFC 9112 section 6.3).
fn response_framing(
    head_only: bool,
    status: StatusCode,
    headers: &HeaderMap,
    length: Option<u64>,
) -> Framing {
    if head_only || status == StatusCode::NO_CONTENT || status == StatusCode::NOT_MODIFIED {
        return Framing::None;
    }
    if let Some(codings) = headers
        .get_all(header::TRANSFER_ENCODING)
        .iter()
        .next_back()
    {
        // Chunked has to be the last coding applied
        let last = codings.as_bytes().rsplit(|&b| b == b',').next();
        let chunked = last.is_some_and(|c| c.trim_ascii().eq_ignore_ascii_case(b"chunked"));
        return if chunked {
            Framing::Chunked
        } else {
            Framing::Close
        };
    }
    length.map_or(Framing::Close, Framing::Length)
}

/// The backend's headers for the client: without the ones that describe the
/// backend connection and without the framing, which hyper writes for the
/// client connection. A Content-Length is kept, as one header.
fn response_headers(upstream: &HeaderMap, length: Option<u64>) -> HeaderMap {
    let tokens = connection_tokens(upstream);
    let mut out = HeaderMap::with_capacity(upstream.len() + 3);
    for (name, value) in upstream {
        let dropped = name == header::TRANSFER_ENCODING
            || name == header::CONTENT_LENGTH
            || is_hop_by_hop(name, &tokens);
        if !dropped {
            out.append(name.clone(), value.clone());
        }
    }
    if let Some(length) = length {
        out.insert(header::CONTENT_LENGTH, HeaderValue::from(length));
    }
    out
}

/// A piece of the request body on its way to the backend.
enum Piece {
    Data(Bytes),
    End,
}

/// The request body as the backend connection sees it. A sender that goes
/// away before `Piece::End` aborts the request instead of ending the body.
struct PumpedBody {
    pieces: mpsc::Receiver<Piece>,
    ended: bool,
}

impl HttpBody for PumpedBody {
    type Data = Bytes;
    type Error = io::Error;

    fn poll_frame(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
    ) -> Poll<Option<Result<Frame<Bytes>, io::Error>>> {
        if self.ended {
            return Poll::Ready(None);
        }
        Poll::Ready(match ready!(self.pieces.poll_recv(cx)) {
            Some(Piece::Data(data)) => Some(Ok(Frame::data(data))),
            Some(Piece::End) => {
                self.ended = true;
                None
            }
            None => Some(Err(io::ErrorKind::ConnectionAborted.into())),
        })
    }
}

/// How the transfer of a request body ended.
enum Upload {
    /// The backend has all of it.
    Sent,
    /// The backend connection ended first. It may have answered already
    /// (a 401 or 413 sent without reading the body).
    Gone,
    /// The exchange is over; the client gets this status.
    Refused(StatusCode),
}

/// Reads and discards what is left of a request body, within limits. Closing
/// while the client is still sending would reset the connection and could
/// destroy the response before it is read.
async fn drain(mut body: Incoming) {
    let discard = async {
        let mut drained = 0;
        while drained <= DRAIN_MAX {
            match body.frame().await {
                Some(Ok(frame)) => drained += frame.data_ref().map_or(0, Bytes::len),
                _ => break,
            }
        }
    };
    let _ = timeout(CLIENT_TIMEOUT, discard).await;
}

/// Moves the request body to the backend connection, piece by piece.
async fn upload(
    mut body: Incoming,
    pieces: mpsc::Sender<Piece>,
    outcome: oneshot::Sender<Upload>,
    max_body: u64,
    backend_timeout: Duration,
    drain_rest: bool,
) {
    let mut total: u64 = 0;
    let result = loop {
        let piece = match timeout(CLIENT_TIMEOUT, body.frame()).await {
            Err(_) => break Upload::Refused(StatusCode::REQUEST_TIMEOUT),
            Ok(Some(Err(_))) => break Upload::Refused(StatusCode::BAD_REQUEST),
            Ok(None) => Piece::End,
            Ok(Some(Ok(frame))) => match frame.into_data() {
                Ok(data) => {
                    total = total.saturating_add(data.len() as u64);
                    if total > max_body {
                        break Upload::Refused(StatusCode::PAYLOAD_TOO_LARGE);
                    }
                    Piece::Data(data)
                }
                // Trailers are not forwarded, as in C
                Err(_) => break Upload::Refused(StatusCode::BAD_REQUEST),
            },
        };
        let last = matches!(piece, Piece::End);
        match timeout(backend_timeout, pieces.send(piece)).await {
            Err(_) => break Upload::Refused(StatusCode::GATEWAY_TIMEOUT),
            Ok(Err(_)) => break Upload::Gone,
            Ok(Ok(())) if last => break Upload::Sent,
            Ok(Ok(())) => {}
        }
    };
    let complete = matches!(result, Upload::Sent);
    // Report first: closing the channel fails the request, and forward() must
    // find the reason when it does
    let _ = outcome.send(result);
    drop(pieces);
    if !complete && drain_rest {
        drain(body).await;
    }
}

/// The backend connection of one exchange, closed when the exchange ends.
struct Upstream(JoinHandle<()>);

impl Drop for Upstream {
    fn drop(&mut self) {
        self.0.abort();
    }
}

/// The response body on its way from the backend to the client. A backend
/// that sends nothing for `limit` fails it, which closes the client
/// connection.
struct Relay {
    body: Incoming,
    /// What was asked for, for the log.
    uri: Uri,
    limit: Duration,
    stalled: Pin<Box<Sleep>>,
    waiting: bool,
    _upstream: Upstream,
    _flight: InFlight,
}

impl HttpBody for Relay {
    type Data = Bytes;
    type Error = io::Error;

    fn poll_frame(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
    ) -> Poll<Option<Result<Frame<Bytes>, io::Error>>> {
        let this = &mut *self;
        loop {
            match Pin::new(&mut this.body).poll_frame(cx) {
                Poll::Ready(Some(Ok(frame))) => {
                    this.waiting = false;
                    // Trailers are dropped: their Trailer header is hop-by-hop
                    if let Ok(data) = frame.into_data() {
                        return Poll::Ready(Some(Ok(Frame::data(data))));
                    }
                }
                Poll::Ready(Some(Err(err))) => {
                    return Poll::Ready(Some(Err(io::Error::other(err))));
                }
                Poll::Ready(None) => return Poll::Ready(None),
                Poll::Pending => {
                    // The time the client took to read does not count
                    if !this.waiting {
                        this.waiting = true;
                        this.stalled.as_mut().reset(Instant::now() + this.limit);
                    }
                    ready!(this.stalled.as_mut().poll(cx));
                    log_warn!(
                        Category::Http,
                        "Proxy: backend timed out in its response body for {}",
                        this.uri
                    );
                    return Poll::Ready(Some(Err(io::ErrorKind::TimedOut.into())));
                }
            }
        }
    }
}

/// One backend of a group.
struct Server {
    /// `host:port` as configured, for the log and the `Host` of a check.
    name: String,
    addr: SocketAddr,
    /// Requests it is serving or about to serve.
    active: AtomicUsize,
    health: Mutex<Health>,
}

#[derive(Default)]
struct Health {
    /// Refused a connection: no requests until then, and then one to try it.
    down_until: Option<Instant>,
    /// Its last health check failed.
    failing: bool,
}

/// The backends a route spreads its requests over. A route to one backend is
/// a group of one.
struct Group {
    name: String,
    servers: Vec<Server>,
    balance: Balance,
    /// Path of the health check, if the group has one.
    check: Option<String>,
    /// Whose turn it is.
    turn: AtomicUsize,
}

/// Counts a request against its backend for as long as it lives.
struct InFlight {
    group: Arc<Group>,
    index: usize,
}

impl Drop for InFlight {
    fn drop(&mut self) {
        self.group.servers[self.index]
            .active
            .fetch_sub(1, Ordering::Relaxed);
    }
}

impl Group {
    fn new(
        name: String,
        servers: &[(String, u16)],
        balance: Balance,
        check: Option<String>,
    ) -> Result<Self, String> {
        let servers = servers
            .iter()
            .map(|(host, port)| {
                let addr = (host.as_str(), *port)
                    .to_socket_addrs()
                    .map_err(|err| err.to_string())
                    .and_then(|mut addrs| {
                        addrs
                            .find(SocketAddr::is_ipv4)
                            .ok_or_else(|| "no IPv4 address".to_owned())
                    })
                    .map_err(|err| format!("cannot resolve {host}: {err}"))?;
                Ok(Server {
                    name: format!("{host}:{port}"),
                    addr,
                    active: AtomicUsize::new(0),
                    health: Mutex::default(),
                })
            })
            .collect::<Result<Vec<_>, String>>()?;
        Ok(Group {
            name,
            servers,
            balance,
            check,
            turn: AtomicUsize::new(0),
        })
    }

    fn health(&self, index: usize) -> MutexGuard<'_, Health> {
        self.servers[index]
            .health
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
    }

    /// Chooses the backend for a request, among those not in `tried`, and
    /// counts the request against it.
    fn pick(self: &Arc<Self>, tried: &[usize]) -> Option<InFlight> {
        let count = self.servers.len();
        let start = self.turn.fetch_add(1, Ordering::Relaxed) % count;
        let now = Instant::now();
        let untried = || {
            (0..count)
                .map(move |step| (start + step) % count)
                .filter(|index| !tried.contains(index))
        };
        let mut usable = untried().filter(|&index| {
            let health = self.health(index);
            !health.failing && health.down_until.is_none_or(|until| now >= until)
        });
        let index = match self.balance {
            Balance::RoundRobin => usable.next(),
            // Of equals the first, which is the one whose turn it is
            Balance::LeastConnections => {
                usable.min_by_key(|&index| self.servers[index].active.load(Ordering::Relaxed))
            }
        }
        // With every backend down, trying one is better than giving up
        .or_else(|| untried().next())?;

        // A backend that was down is tried by one request, not by all at once
        if let Some(until) = &mut self.health(index).down_until {
            *until = now + DOWN_TIME;
        }
        self.servers[index].active.fetch_add(1, Ordering::Relaxed);
        Some(InFlight {
            group: Arc::clone(self),
            index,
        })
    }

    /// The backend took a connection.
    fn connected(&self, index: usize) {
        let mut health = self.health(index);
        if health.down_until.take().is_some() && !health.failing {
            log_info!(
                Category::Http,
                "Proxy: backend {} of {} is back",
                self.servers[index].name,
                self.name
            );
        }
    }

    /// The backend did not take a connection.
    fn refused(&self, index: usize, reason: &dyn fmt::Display) {
        self.health(index).down_until = Some(Instant::now() + DOWN_TIME);
        log_warn!(
            Category::Http,
            "Proxy: backend {} of {} does not connect: {reason}",
            self.servers[index].name,
            self.name
        );
    }

    /// The result of a health check.
    fn checked(&self, index: usize, healthy: bool) {
        let mut health = self.health(index);
        if health.failing == healthy {
            let state = if healthy { "passes" } else { "fails" };
            log_warn!(
                Category::Http,
                "Proxy: backend {} of {} {state} its health check",
                self.servers[index].name,
                self.name
            );
        }
        health.failing = !healthy;
        if healthy {
            health.down_until = None;
        }
    }

    /// Asks every backend for the check path, again and again.
    async fn watch(self: Arc<Self>, path: String) {
        let mut tick = tokio::time::interval(CHECK_INTERVAL);
        tick.set_missed_tick_behavior(MissedTickBehavior::Delay);
        loop {
            tick.tick().await;
            let checks = self.servers.iter().map(|server| async {
                timeout(CHECK_TIMEOUT, probe(server, &path))
                    .await
                    .unwrap_or(false)
            });
            for (index, healthy) in join_all(checks).await.into_iter().enumerate() {
                self.checked(index, healthy);
            }
        }
    }
}

/// One health check: whether the backend answers the path with 2xx or 3xx.
async fn probe(server: &Server, path: &str) -> bool {
    let Ok(mut stream) = TcpStream::connect(server.addr).await else {
        return false;
    };
    let request = format!(
        "GET {path} HTTP/1.1\r\nHost: {}\r\nUser-Agent: carbon-health-check\r\n\
         Connection: close\r\n\r\n",
        server.name
    );
    // "HTTP/1.1 200" is all that is read
    let mut head = [0u8; 12];
    if stream.write_all(request.as_bytes()).await.is_err()
        || stream.read_exact(&mut head).await.is_err()
    {
        return false;
    }
    head.starts_with(b"HTTP/1.")
        && head[8] == b' '
        && matches!(head[9], b'2' | b'3')
        && head[10].is_ascii_digit()
        && head[11].is_ascii_digit()
}

struct Backend {
    route: ProxyRoute,
    group: Arc<Group>,
}

pub struct Proxy {
    backends: Vec<Backend>,
    /// Every group once, for the health checks.
    groups: Vec<Arc<Group>>,
    /// Longest wait for a backend: to connect, to take data, to send data.
    timeout: Duration,
    max_body: u64,
}

impl Proxy {
    /// Resolves the backends of all routes. An error refuses the start.
    pub fn new(config: &Config) -> Result<Self, String> {
        let mut upstreams: Vec<Option<Arc<Group>>> = vec![None; config.upstreams.len()];
        let mut groups = Vec::new();
        let mut backends = Vec::with_capacity(config.proxy_routes.len());
        for route in &config.proxy_routes {
            let failed = |err: String| format!("proxy_pass {}: {err}", route.prefix);
            let group = match route
                .upstream
                .and_then(|index| Some((index, config.upstreams.get(index)?)))
            {
                Some((index, upstream)) => {
                    if upstreams[index].is_none() {
                        let group = Group::new(
                            format!("upstream '{}'", upstream.name),
                            &upstream.servers,
                            upstream.balance,
                            upstream.check.clone(),
                        )
                        .map_err(failed)?;
                        groups.push(Arc::new(group));
                        upstreams[index] = groups.last().cloned();
                    }
                    let Some(group) = &upstreams[index] else {
                        continue;
                    };
                    log_info!(
                        Category::General,
                        "Proxying {} to {} ({} backends, {}){}",
                        route.prefix,
                        group.name,
                        group.servers.len(),
                        match group.balance {
                            Balance::RoundRobin => "round robin",
                            Balance::LeastConnections => "least connections",
                        },
                        route.path
                    );
                    Arc::clone(group)
                }
                None => {
                    let server = [(route.host.clone(), route.port)];
                    let name = format!("{}:{}", route.host, route.port);
                    let group =
                        Group::new(name, &server, Balance::RoundRobin, None).map_err(failed)?;
                    log_info!(
                        Category::General,
                        "Proxying {} to http://{}:{}{}",
                        route.prefix,
                        route.host,
                        route.port,
                        route.path
                    );
                    Arc::new(group)
                }
            };
            backends.push(Backend {
                route: route.clone(),
                group,
            });
        }
        Ok(Proxy {
            backends,
            groups,
            timeout: Duration::from_secs(config.proxy_timeout),
            max_body: config.proxy_max_body,
        })
    }

    /// Starts the health checks of the groups that have one. Needs the runtime.
    pub fn start(&self) {
        for group in &self.groups {
            if let Some(path) = &group.check {
                tokio::spawn(Arc::clone(group).watch(path.clone()));
            }
        }
    }

    /// Forwards one request to the backend of `route` and returns its
    /// response. `keep_alive` says whether the client connection may stay
    /// open afterwards.
    pub async fn forward(
        &self,
        route: usize,
        request: Request<Incoming>,
        client: IpAddr,
        tls: bool,
        keep_alive: bool,
    ) -> Response<Body> {
        let (parts, body) = request.into_parts();
        let req = RequestInfo {
            method: &parts.method,
            uri: &parts.uri,
            version: parts.version,
            headers: &parts.headers,
            head_only: parts.method == Method::HEAD,
            keep_alive,
        };
        // An answer of our own always closes the connection
        let refuse = |status| status_response(status, &req, false, None);
        // HTTP/2 ends a stream without this; a client still waiting for
        // "100 Continue" has sent nothing that could be in the way
        let drain_rest =
            parts.version < Version::HTTP_2 && !parts.headers.contains_key(header::EXPECT);
        let refuse_unread = |status, body: Incoming| {
            if drain_rest && !body.is_end_stream() {
                tokio::spawn(drain(body));
            }
            refuse(status)
        };

        let Some(backend) = self.backends.get(route) else {
            return refuse_unread(StatusCode::BAD_GATEWAY, body);
        };
        let (head, framing) = match upstream_request(
            &backend.route,
            &parts,
            body.is_end_stream(),
            client,
            tls,
            self.max_body,
        ) {
            Ok(request) => request,
            Err(status) => return refuse_unread(status, body),
        };

        // Nothing of the request has been sent yet, so a backend that does
        // not connect costs nothing: the next one of the group is tried
        let group = &backend.group;
        let deadline = Instant::now() + self.timeout;
        let mut tried = Vec::new();
        let mut failure = StatusCode::BAD_GATEWAY;
        let (stream, flight) = loop {
            let left = deadline.saturating_duration_since(Instant::now());
            let Some(flight) = group.pick(&tried).filter(|_| !left.is_zero()) else {
                return refuse_unread(failure, body);
            };
            tried.push(flight.index);
            let patience = if group.servers.len() > 1 {
                left.min(CONNECT_TRY)
            } else {
                left
            };
            let server = &group.servers[flight.index];
            match timeout(patience, TcpStream::connect(server.addr)).await {
                Ok(Ok(stream)) => {
                    group.connected(flight.index);
                    break (stream, flight);
                }
                Ok(Err(err)) => {
                    group.refused(flight.index, &err);
                    failure = StatusCode::BAD_GATEWAY;
                }
                Err(_) => {
                    group.refused(flight.index, &"timed out");
                    failure = StatusCode::GATEWAY_TIMEOUT;
                }
            }
        };
        let _ = stream.set_nodelay(true);
        let handshake = http1::Builder::new()
            .title_case_headers(true)
            .max_header_size(HEAD_MAX)
            .handshake::<_, Body>(TokioIo::new(stream))
            .await;
        let (mut sender, connection) = match handshake {
            Ok(handshake) => handshake,
            Err(err) => {
                log_warn!(Category::Http, "Proxy: backend connection failed: {err}");
                return refuse_unread(StatusCode::BAD_GATEWAY, body);
            }
        };
        let upstream = Upstream(tokio::spawn(async move {
            // What goes wrong here reaches the exchange through its response
            let _ = connection.await;
        }));

        let (outcome_tx, mut outcome) = oneshot::channel();
        let has_body = match framing {
            Framing::Chunked => true,
            Framing::Length(n) => n > 0,
            Framing::None | Framing::Close => false,
        };
        let upstream_body = if has_body {
            let (pieces_tx, pieces) = mpsc::channel(1);
            tokio::spawn(upload(
                body,
                pieces_tx,
                outcome_tx,
                self.max_body,
                self.timeout,
                drain_rest,
            ));
            PumpedBody {
                pieces,
                ended: false,
            }
            .boxed_unsync()
        } else {
            let _ = outcome_tx.send(Upload::Sent);
            empty()
        };

        let mut response = std::pin::pin!(sender.send_request(head.map(|()| upstream_body)));
        let mut silence = std::pin::pin!(tokio::time::sleep(self.timeout));
        let mut uploading = true;
        let result = loop {
            tokio::select! {
                biased;
                outcome = &mut outcome, if uploading => match outcome {
                    Ok(Upload::Refused(status)) => {
                        if status == StatusCode::GATEWAY_TIMEOUT {
                            log_warn!(
                                Category::Http,
                                "Proxy: backend timed out for {}",
                                parts.uri
                            );
                        }
                        return refuse(status);
                    }
                    // The request is out, or the backend stopped taking it:
                    // either way its response is what comes next
                    Ok(Upload::Sent | Upload::Gone) | Err(_) => {
                        uploading = false;
                        silence.as_mut().reset(Instant::now() + self.timeout);
                    }
                },
                result = &mut response => break result,
                () = &mut silence, if !uploading => {
                    log_warn!(
                        Category::Http,
                        "Proxy: backend timed out for {}",
                        parts.uri
                    );
                    return refuse(StatusCode::GATEWAY_TIMEOUT);
                }
            }
        };

        let unusable = |reason: &dyn std::fmt::Display| {
            log_warn!(
                Category::Http,
                "Proxy: unusable response from backend for {}: {reason}",
                parts.uri
            );
            refuse(StatusCode::BAD_GATEWAY)
        };
        let (up, up_body) = match result {
            Ok(response) => response.into_parts(),
            Err(err) => return unusable(&err),
        };
        // Upgrades are not forwarded, so nothing may switch protocols
        if up.status.is_informational() {
            return unusable(&up.status);
        }
        let Ok(length) = content_length(&up.headers) else {
            return unusable(&"invalid Content-Length");
        };
        let framing = response_framing(req.head_only, up.status, &up.headers, length);
        if framing == Framing::Chunked && parts.version == Version::HTTP_10 {
            // The request went out as HTTP/1.0, the backend may not chunk
            return unusable(&"chunked response to HTTP/1.0");
        }

        let mut response = Response::new(
            Relay {
                body: up_body,
                uri: parts.uri.clone(),
                limit: self.timeout,
                stalled: Box::pin(tokio::time::sleep(self.timeout)),
                waiting: false,
                _upstream: upstream,
                _flight: flight,
            }
            .boxed_unsync(),
        );
        *response.status_mut() = up.status;
        *response.headers_mut() = response_headers(&up.headers, length);
        if let Some(reason) = up.extensions.get::<ReasonPhrase>() {
            response.extensions_mut().insert(reason.clone());
        }
        // The end of a close-delimited body is the end of the connection.
        // hyper frames a body of unknown length that way in an HTTP/1.0
        // response only.
        let to_close = framing == Framing::Close && parts.version < Version::HTTP_2;
        if to_close {
            *response.version_mut() = Version::HTTP_10;
        }
        add_connection_headers(
            response.headers_mut(),
            parts.version,
            keep_alive && !to_close,
        );
        response
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn route(prefix: &str, path: &str) -> ProxyRoute {
        ProxyRoute {
            prefix: prefix.into(),
            host: "backend".into(),
            port: 3000,
            path: path.into(),
            upstream: None,
        }
    }

    const PEER: IpAddr = IpAddr::V4(std::net::Ipv4Addr::new(10, 1, 2, 3));

    fn parts(method: &str, target: &str, headers: &[(&str, &str)]) -> request::Parts {
        let mut builder = Request::builder().method(method).uri(target);
        for (name, value) in headers {
            builder = builder.header(*name, *value);
        }
        builder.body(()).unwrap().into_parts().0
    }

    fn plan(
        method: &str,
        target: &str,
        headers: &[(&str, &str)],
    ) -> Result<(Request<()>, Framing), StatusCode> {
        let parts = parts(method, target, headers);
        let ended = !parts.headers.contains_key(header::TRANSFER_ENCODING)
            && content_length(&parts.headers) != Ok(Some(5));
        upstream_request(&route("/api/", "/"), &parts, ended, PEER, false, 100)
    }

    fn refused(method: &str, target: &str, headers: &[(&str, &str)]) -> StatusCode {
        plan(method, target, headers).unwrap_err()
    }

    fn value<'a>(headers: &'a HeaderMap, name: &str) -> Option<&'a str> {
        let mut values = headers.get_all(name).iter();
        let first = values.next()?.to_str().unwrap();
        assert!(values.next().is_none(), "{name} sent twice");
        Some(first)
    }

    const HOST: (&str, &str) = ("host", "example.test");

    #[test]
    fn routes_match_by_longest_prefix() {
        let routes = [route("/api", ""), route("/api/v2/", ""), route("/x/", "")];
        assert_eq!(match_route(&routes, "/api"), Some(0));
        assert_eq!(match_route(&routes, "/api/users"), Some(0));
        assert_eq!(match_route(&routes, "/api/v2/users"), Some(1));
        assert_eq!(match_route(&routes, "/api/v2"), Some(0));
        assert_eq!(match_route(&routes, "/apiary"), None);
        assert_eq!(match_route(&routes, "/x"), None);
        assert_eq!(match_route(&routes, "/x/"), Some(2));
        assert_eq!(match_route(&routes, "/"), None);
        assert_eq!(match_route(&[], "/api"), None);
    }

    #[test]
    fn safe_targets() {
        for target in [
            "/",
            "/a/b",
            "/a//b",
            "/a/...",
            "/a/.b",
            "/a/b.",
            "/a/%2e%2e%2e",
            "/a/.%2ex",
            "/a?../..",
            "/a?x=%2e%2e",
            "/caf\u{e9}",
        ] {
            assert!(target_is_safe(target), "{target}");
        }
    }

    #[test]
    fn unsafe_targets() {
        for target in [
            "",
            "a",
            "*",
            "http://h/a",
            "/a b",
            "/a\tb",
            "/a\x7f",
            "/a#b",
            "/a\\b",
            "/.",
            "/..",
            "/a/./b",
            "/a/../b",
            "/a/..",
            "/a/..?x",
            "/a/%2e/b",
            "/a/%2E%2e/b",
            "/a/.%2E",
            "/a/%2e.",
            "//..",
        ] {
            assert!(!target_is_safe(target), "{target:?}");
        }
    }

    #[test]
    fn prefix_is_replaced() {
        let rewrite = |prefix, path, target| rewrite_target(&route(prefix, path), target);
        assert_eq!(
            rewrite("/api/", "/", "/api/users?id=1").unwrap(),
            "/users?id=1"
        );
        assert_eq!(rewrite("/api/", "/v1/", "/api/users").unwrap(), "/v1/users");
        assert_eq!(rewrite("/api/", "/v1", "/api/users").unwrap(), "/v1/users");
        assert_eq!(rewrite("/api", "/v1", "/api/users").unwrap(), "/v1/users");
        assert_eq!(rewrite("/api", "/v1/", "/api/users").unwrap(), "/v1/users");
        assert_eq!(
            rewrite("/api", "/v1/", "/api//users").unwrap(),
            "/v1//users"
        );
        assert_eq!(rewrite("/api", "/v1", "/api?x=1").unwrap(), "/v1?x=1");
        assert_eq!(rewrite("/api", "/", "/api").unwrap(), "/");
        // No path in the URL: the target is forwarded as it is
        assert_eq!(
            rewrite("/api/", "", "/api/users?id=1").unwrap(),
            "/api/users?id=1"
        );
        assert_eq!(rewrite("/api/", "/", "/other"), None);
    }

    #[test]
    fn encoded_separators_and_path_parameters_are_unsafe() {
        for target in [
            // A backend that decodes these sees another path than the route did
            "/a%2fb",
            "/a/%2F../b",
            "/a/..%2f..%2fb",
            "/a/%5c",
            "/a/..%5C..%5Cb",
            // Tomcat and Jetty drop ";..." from a segment before they resolve it
            "/..;",
            "/a/..;/b",
            "/a/..;x=1/b",
            "/a/.;/b",
            "/a/.;x",
            "/a/..;?x",
            "/a/%2e%2e;x/b",
            "/a/%2E;",
            "/a/.%2e;a;b/c",
        ] {
            assert!(!target_is_safe(target), "{target:?}");
        }
        for target in [
            "/a;x=1/b",
            "/a/b;..",
            "/a/b;x/..c",
            "/a/;x/b",
            "/a/...;x",
            "/a/..b;x",
            "/a/%2",
            "/a/%2g%5",
            "/a?x=%2f..%2f&y=%5c",
            "/a?..;/..",
        ] {
            assert!(target_is_safe(target), "{target:?}");
        }
    }

    #[test]
    fn prefix_and_path_join_with_one_slash() {
        // (prefix, path of the route's URL, target of the client, target for the backend)
        let table = [
            // No path: forwarded as it is
            ("/api/", "", "/api/users?id=1", "/api/users?id=1"),
            ("/api", "", "/api", "/api"),
            ("/", "", "/users", "/users"),
            // "/"
            ("/api/", "/", "/api/", "/"),
            ("/api/", "/", "/api/?id=1", "/?id=1"),
            ("/api/", "/", "/api/users?id=1", "/users?id=1"),
            ("/api", "/", "/api", "/"),
            ("/api", "/", "/api?id=1", "/?id=1"),
            ("/api", "/", "/api/", "/"),
            ("/api", "/", "/api/users?id=1", "/users?id=1"),
            ("/", "/", "/users", "/users"),
            // "/v1": a prefix with a slash makes it "/v1/"
            ("/api/", "/v1", "/api/", "/v1/"),
            ("/api/", "/v1", "/api/?id=1", "/v1/?id=1"),
            ("/api/", "/v1", "/api/users", "/v1/users"),
            ("/api/", "/v1", "/api/users?id=1", "/v1/users?id=1"),
            (
                "/api/",
                "/v1",
                "/api/a/b/?next=/api/c",
                "/v1/a/b/?next=/api/c",
            ),
            ("/api", "/v1", "/api", "/v1"),
            ("/api", "/v1", "/api?id=1", "/v1?id=1"),
            ("/api", "/v1", "/api/", "/v1/"),
            ("/api", "/v1", "/api/users?id=1", "/v1/users?id=1"),
            ("/", "/v1", "/", "/v1/"),
            ("/", "/v1", "/users?id=1", "/v1/users?id=1"),
            // "/v1/"
            ("/api/", "/v1/", "/api/", "/v1/"),
            ("/api/", "/v1/", "/api/?id=1", "/v1/?id=1"),
            ("/api/", "/v1/", "/api/users?id=1", "/v1/users?id=1"),
            ("/api", "/v1/", "/api", "/v1/"),
            ("/api", "/v1/", "/api?id=1", "/v1/?id=1"),
            ("/api", "/v1/", "/api/", "/v1/"),
            ("/api", "/v1/", "/api/users?id=1", "/v1/users?id=1"),
            ("/", "/v1/", "/users?id=1", "/v1/users?id=1"),
            // A slash the client doubled is not what joins the two
            ("/api", "/v1", "/api//users", "/v1//users"),
            ("/api", "/v1/", "/api//users", "/v1//users"),
            ("/api/", "/v1", "/api//users", "/v1/users"),
            ("/api/", "/v1/", "/api//users", "/v1/users"),
        ];
        for (prefix, path, target, expected) in table {
            assert_eq!(
                rewrite_target(&route(prefix, path), target).as_deref(),
                Some(expected),
                "proxy_pass = {prefix} http://backend{path}, request {target}"
            );
        }
        assert_eq!(rewrite_target(&route("/api/", "/v1"), "/other"), None);
    }

    #[test]
    fn client_claims_are_removed() {
        let claims = [
            ("x-forwarded-for", "6.6.6.6"),
            ("x-forwarded-proto", "https"),
            ("x-forwarded-host", "evil.test"),
            ("x-forwarded-port", "443"),
            ("x-forwarded-prefix", "/admin"),
            ("x-forwarded-server", "evil.test"),
            ("x-forwarded-ssl", "on"),
            ("x-forwarded-scheme", "https"),
            ("x-forwarded-uri", "/admin"),
            ("x-forwarded-not-invented-yet", "1"),
            ("x-forwarded", "for=6.6.6.6"),
            ("forwarded", "for=6.6.6.6;proto=https"),
            ("forwarded-for", "6.6.6.6"),
            ("x-real-ip", "6.6.6.6"),
            ("x-client-ip", "6.6.6.6"),
            ("x-cluster-client-ip", "6.6.6.6"),
            ("true-client-ip", "6.6.6.6"),
            ("x-original-url", "/admin"),
            ("x-original-uri", "/admin"),
            ("x-rewrite-url", "/admin"),
            ("x-original-host", "evil.test"),
            ("x-host", "evil.test"),
            ("x-http-host-override", "evil.test"),
        ];
        let kept = [
            HOST,
            ("x-forward", "kept"),
            ("x-real-ip-of-my-cat", "kept"),
            ("x-custom", "kept"),
        ];
        let mut sent = kept.to_vec();
        sent.extend(claims);
        // Naming them in Connection does not take the proxy's own away
        sent.push(("connection", "X-Forwarded-For, x-forwarded-proto"));
        sent.push(("connection", "X-Forwarded-Host"));
        let (request, _) = plan("GET", "/api/x", &sent).unwrap();

        let headers = request.headers();
        let mut names: Vec<&str> = headers.keys().map(HeaderName::as_str).collect();
        names.sort_unstable();
        assert_eq!(
            names,
            [
                "connection",
                "host",
                "x-custom",
                "x-forward",
                "x-forwarded-for",
                "x-forwarded-host",
                "x-forwarded-proto",
                "x-real-ip-of-my-cat",
            ]
        );
        assert_eq!(value(headers, "x-forwarded-for"), Some("10.1.2.3"));
        assert_eq!(value(headers, "x-forwarded-proto"), Some("http"));
        assert_eq!(value(headers, "x-forwarded-host"), Some("example.test"));
    }

    #[test]
    fn lengths() {
        let length = |text: &'static str| parse_length(&HeaderValue::from_static(text));
        assert_eq!(length("0"), Some(0));
        assert_eq!(length("0042"), Some(42));
        assert_eq!(length("999999999999999999"), Some(999_999_999_999_999_999));
        for bad in [
            "",
            "+1",
            "-1",
            "1 ",
            "0x10",
            "1,1",
            "1.0",
            "1000000000000000000",
        ] {
            assert_eq!(length(bad), None, "{bad:?}");
        }

        let mut headers = HeaderMap::new();
        assert_eq!(content_length(&headers), Ok(None));
        headers.append(header::CONTENT_LENGTH, HeaderValue::from_static("7"));
        headers.append(header::CONTENT_LENGTH, HeaderValue::from_static("7"));
        assert_eq!(content_length(&headers), Ok(Some(7)));
        headers.append(header::CONTENT_LENGTH, HeaderValue::from_static("8"));
        assert_eq!(content_length(&headers), Err(()));
    }

    #[test]
    fn request_is_rewritten() {
        let (request, framing) = plan(
            "GET",
            "/api/echo?x=1&y=a%20b",
            &[
                HOST,
                ("x-forwarded-for", "6.6.6.6"),
                ("x-forwarded-proto", "spoofed"),
                ("x-forwarded-host", "evil.test"),
                ("forwarded", "for=6.6.6.6"),
                ("x-real-ip", "6.6.6.6"),
                ("connection", "X-Foo, keep-alive"),
                ("connection", "x-bar ,Host"),
                ("x-foo", "1"),
                ("x-bar", "2"),
                ("x-custom", "keepme"),
                ("accept", "a"),
                ("accept", "b"),
                ("keep-alive", "timeout=5"),
                ("proxy-connection", "keep-alive"),
                ("te", "trailers"),
                ("trailer", "X-Sum"),
                ("upgrade", "websocket"),
                ("proxy-authorization", "Basic eDp5"),
                ("proxy-authenticate", "Basic"),
                ("authorization", "Bearer t"),
            ],
        )
        .unwrap();
        assert_eq!(framing, Framing::None);
        assert_eq!(request.method(), Method::GET);
        assert_eq!(request.uri(), "/echo?x=1&y=a%20b");
        assert_eq!(request.version(), Version::HTTP_11);

        let headers = request.headers();
        let mut names: Vec<&str> = headers.keys().map(HeaderName::as_str).collect();
        names.sort_unstable();
        assert_eq!(
            names,
            [
                "accept",
                "authorization",
                "connection",
                "host",
                "x-custom",
                "x-forwarded-for",
                "x-forwarded-host",
                "x-forwarded-proto",
            ]
        );
        assert_eq!(value(headers, "host"), Some("example.test"));
        assert_eq!(value(headers, "connection"), Some("close"));
        assert_eq!(value(headers, "x-forwarded-for"), Some("10.1.2.3"));
        assert_eq!(value(headers, "x-forwarded-proto"), Some("http"));
        assert_eq!(value(headers, "x-forwarded-host"), Some("example.test"));
        assert_eq!(value(headers, "x-custom"), Some("keepme"));
        assert_eq!(headers.get_all("accept").iter().count(), 2);
    }

    #[test]
    fn request_framing_is_rewritten() {
        let (request, framing) =
            plan("POST", "/api/x", &[HOST, ("content-length", "005")]).unwrap();
        assert_eq!(framing, Framing::Length(5));
        assert_eq!(value(request.headers(), "content-length"), Some("5"));
        assert!(!request.headers().contains_key("transfer-encoding"));

        let (request, framing) = plan(
            "POST",
            "/api/x",
            &[
                HOST,
                ("transfer-encoding", "Chunked"),
                ("expect", "100-Continue"),
            ],
        )
        .unwrap();
        assert_eq!(framing, Framing::Chunked);
        assert_eq!(
            value(request.headers(), "transfer-encoding"),
            Some("chunked")
        );
        assert!(!request.headers().contains_key("content-length"));
        assert!(!request.headers().contains_key("expect"));

        let (request, framing) = plan("POST", "/api/x", &[HOST, ("content-length", "0")]).unwrap();
        assert_eq!(framing, Framing::Length(0));
        assert_eq!(value(request.headers(), "content-length"), Some("0"));

        let (request, framing) = plan("DELETE", "/api/x", &[HOST]).unwrap();
        assert_eq!(framing, Framing::None);
        assert!(!request.headers().contains_key("content-length"));
    }

    #[test]
    fn forwarded_proto_and_version_follow_the_client() {
        let mut parts = parts("GET", "/api/x", &[]);
        parts.version = Version::HTTP_10;
        let (request, _) =
            upstream_request(&route("/api/", "/"), &parts, true, PEER, true, 100).unwrap();
        assert_eq!(request.version(), Version::HTTP_10);
        assert_eq!(value(request.headers(), "x-forwarded-proto"), Some("https"));
        // HTTP/1.0 needs no Host, and then there is none to forward
        assert!(!request.headers().contains_key("host"));
        assert!(!request.headers().contains_key("x-forwarded-host"));
    }

    #[test]
    fn http2_request_becomes_http1() {
        let mut parts = parts(
            "POST",
            "https://example.test/api/x?y",
            &[("te", "trailers")],
        );
        parts.version = Version::HTTP_2;
        let (request, framing) =
            upstream_request(&route("/api/", "/"), &parts, false, PEER, true, 100).unwrap();
        assert_eq!(framing, Framing::Chunked);
        assert_eq!(request.version(), Version::HTTP_11);
        assert_eq!(request.uri(), "/x?y");
        let headers = request.headers();
        assert_eq!(value(headers, "host"), Some("example.test"));
        assert_eq!(value(headers, "x-forwarded-host"), Some("example.test"));
        assert_eq!(value(headers, "transfer-encoding"), Some("chunked"));
        assert_eq!(value(headers, "connection"), Some("close"));
        assert!(!headers.contains_key("te"));
    }

    #[test]
    fn refused_requests() {
        const BAD: StatusCode = StatusCode::BAD_REQUEST;
        assert_eq!(refused("GET", "/api/../x", &[HOST]), BAD);
        assert_eq!(refused("GET", "/api/%2e%2e/x", &[HOST]), BAD);
        assert_eq!(refused("GET", "http://example.test/api/x", &[HOST]), BAD);
        assert_eq!(refused("get", "/api/x", &[HOST]), BAD);
        assert_eq!(refused("PROPFIND", "/api/x", &[HOST]), BAD);
        assert_eq!(
            refused("TRACE", "/api/x", &[HOST]),
            StatusCode::METHOD_NOT_ALLOWED
        );
        assert_eq!(
            refused("GET", &format!("/api/{}", "a".repeat(TARGET_MAX)), &[HOST]),
            StatusCode::URI_TOO_LONG
        );

        assert_eq!(refused("GET", "/api/x", &[]), BAD);
        assert_eq!(
            refused("GET", "/api/x", &[HOST, ("host", "other.test")]),
            BAD
        );
        assert_eq!(refused("GET", "/api/x", &[("host", "")]), BAD);
        assert_eq!(refused("GET", "/api/x", &[("host", &"h".repeat(256))]), BAD);

        let post = |headers: &[(&str, &str)]| refused("POST", "/api/x", headers);
        assert_eq!(
            post(&[HOST, ("content-length", "5"), ("content-length", "4")]),
            BAD
        );
        assert_eq!(post(&[HOST, ("content-length", "5, 5")]), BAD);
        assert_eq!(post(&[HOST, ("content-length", "+5")]), BAD);
        assert_eq!(
            post(&[
                HOST,
                ("content-length", "5"),
                ("transfer-encoding", "chunked")
            ]),
            BAD
        );
        assert_eq!(post(&[HOST, ("transfer-encoding", "gzip, chunked")]), BAD);
        assert_eq!(post(&[HOST, ("transfer-encoding", "gzip")]), BAD);
        assert_eq!(
            post(&[
                HOST,
                ("transfer-encoding", "chunked"),
                ("transfer-encoding", "chunked")
            ]),
            BAD
        );
        assert_eq!(post(&[HOST, ("connection", &"x".repeat(255))]), BAD);
        assert!(plan("GET", "/api/x", &[HOST, ("connection", &"x".repeat(254))]).is_ok());
        assert_eq!(
            post(&[HOST, ("expect", "102-processing")]),
            StatusCode::EXPECTATION_FAILED
        );
        assert_eq!(
            post(&[HOST, ("content-length", "101")]),
            StatusCode::PAYLOAD_TOO_LARGE
        );
        assert!(plan("POST", "/api/x", &[HOST, ("content-length", "100")]).is_ok());
    }

    #[test]
    fn response_framing_follows_the_headers() {
        let framing = |head_only, status: u16, headers: &[(&'static str, &'static str)]| {
            let mut map = HeaderMap::new();
            for (name, value) in headers {
                map.append(*name, HeaderValue::from_static(value));
            }
            let length = content_length(&map).unwrap();
            let status = StatusCode::from_u16(status).unwrap();
            response_framing(head_only, status, &map, length)
        };
        assert_eq!(
            framing(false, 200, &[("content-length", "12")]),
            Framing::Length(12)
        );
        assert_eq!(
            framing(false, 200, &[("content-length", "0")]),
            Framing::Length(0)
        );
        assert_eq!(
            framing(false, 200, &[("transfer-encoding", "chunked")]),
            Framing::Chunked
        );
        assert_eq!(
            framing(false, 200, &[("transfer-encoding", "gzip, Chunked ")]),
            Framing::Chunked
        );
        assert_eq!(
            framing(false, 200, &[("transfer-encoding", "gzip")]),
            Framing::Close
        );
        assert_eq!(
            framing(
                false,
                200,
                &[
                    ("transfer-encoding", "chunked"),
                    ("transfer-encoding", "gzip")
                ]
            ),
            Framing::Close
        );
        assert_eq!(
            framing(false, 200, &[("transfer-encoding", "xchunked")]),
            Framing::Close
        );
        assert_eq!(framing(false, 200, &[]), Framing::Close);
        assert_eq!(framing(false, 500, &[]), Framing::Close);
        assert_eq!(
            framing(true, 200, &[("content-length", "12")]),
            Framing::None
        );
        assert_eq!(
            framing(true, 200, &[("transfer-encoding", "chunked")]),
            Framing::None
        );
        assert_eq!(framing(false, 204, &[]), Framing::None);
        assert_eq!(
            framing(false, 304, &[("content-length", "12")]),
            Framing::None
        );
    }

    #[test]
    fn response_headers_are_rewritten() {
        let mut upstream = HeaderMap::new();
        for (name, value) in [
            ("content-type", "text/plain"),
            ("content-length", "12"),
            ("content-length", "12"),
            ("transfer-encoding", "chunked"),
            ("connection", "close, X-Internal"),
            ("x-internal", "1"),
            ("keep-alive", "timeout=1"),
            ("proxy-authenticate", "Basic"),
            ("trailer", "X-Sum"),
            ("upgrade", "h2c"),
            ("set-cookie", "a=1"),
            ("set-cookie", "b=2"),
            ("location", "/proxy/ping"),
            ("x-test-backend", "1"),
        ] {
            upstream.append(name, HeaderValue::from_static(value));
        }

        let headers = response_headers(&upstream, Some(12));
        let mut names: Vec<&str> = headers.keys().map(HeaderName::as_str).collect();
        names.sort_unstable();
        assert_eq!(
            names,
            [
                "content-length",
                "content-type",
                "location",
                "set-cookie",
                "x-test-backend"
            ]
        );
        assert_eq!(value(&headers, "content-length"), Some("12"));
        assert_eq!(value(&headers, "location"), Some("/proxy/ping"));
        assert_eq!(headers.get_all("set-cookie").iter().count(), 2);

        assert!(!response_headers(&upstream, None).contains_key("content-length"));
    }

    #[test]
    fn unresolvable_backend_refuses_the_start() {
        let mut config = Config {
            proxy_routes: vec![route("/api/", "/")],
            ..Config::default()
        };
        config.proxy_routes[0].host = "no-such-host.invalid".into();
        let error = Proxy::new(&config).err().unwrap();
        assert!(
            error.starts_with("proxy_pass /api/: cannot resolve no-such-host.invalid: "),
            "{error}"
        );

        config.proxy_routes[0].host = "127.0.0.1".into();
        let proxy = Proxy::new(&config).unwrap();
        let group = &proxy.backends[0].group;
        assert_eq!(group.servers.len(), 1);
        assert_eq!(group.servers[0].addr, "127.0.0.1:3000".parse().unwrap());
    }

    fn group(servers: usize, balance: Balance) -> Arc<Group> {
        let servers: Vec<_> = (0..servers)
            .map(|index| ("127.0.0.1".to_owned(), 3000 + index as u16))
            .collect();
        Arc::new(Group::new("upstream 'test'".into(), &servers, balance, None).unwrap())
    }

    /// The backends of the next requests, each finished before the next.
    fn picks(group: &Arc<Group>, count: usize) -> Vec<usize> {
        (0..count).map(|_| group.pick(&[]).unwrap().index).collect()
    }

    #[tokio::test(start_paused = true)]
    async fn requests_go_round_the_group() {
        let group = group(3, Balance::RoundRobin);
        assert_eq!(picks(&group, 7), [0, 1, 2, 0, 1, 2, 0]);
        // A request that failed on one backend goes to another
        let first = group.pick(&[]).unwrap();
        let second = group.pick(&[first.index]).unwrap();
        assert_ne!(first.index, second.index);
        let third = group.pick(&[first.index, second.index]).unwrap();
        assert!(
            group
                .pick(&[first.index, second.index, third.index])
                .is_none()
        );
        // Each counts for its backend until it ends
        let active = |index: usize| group.servers[index].active.load(Ordering::Relaxed);
        assert_eq!((active(0), active(1), active(2)), (1, 1, 1));
        drop((first, second, third));
        assert_eq!((active(0), active(1), active(2)), (0, 0, 0));
    }

    #[tokio::test(start_paused = true)]
    async fn a_backend_that_does_not_connect_is_left_out_for_a_while() {
        let group = group(3, Balance::RoundRobin);
        group.refused(1, &"refused");
        assert!(!picks(&group, 9).contains(&1));

        // Then one request tries it; the others keep away until it answers
        tokio::time::sleep(DOWN_TIME).await;
        let after = picks(&group, 9);
        assert_eq!(after.iter().filter(|&&index| index == 1).count(), 1);
        group.connected(1);
        assert_eq!(picks(&group, 9).iter().filter(|&&i| i == 1).count(), 3);

        // With every backend down a request still goes somewhere
        for index in 0..3 {
            group.refused(index, &"refused");
        }
        assert_eq!(picks(&group, 3).len(), 3);
    }

    #[tokio::test(start_paused = true)]
    async fn a_failed_health_check_takes_a_backend_out_until_it_passes() {
        let group = group(2, Balance::RoundRobin);
        group.checked(0, false);
        tokio::time::sleep(DOWN_TIME * 3).await;
        assert_eq!(picks(&group, 4), [1, 1, 1, 1]);
        // Taking a connection is not passing the check
        group.connected(0);
        assert_eq!(picks(&group, 4), [1, 1, 1, 1]);
        group.checked(0, true);
        assert_eq!(picks(&group, 4).iter().filter(|&&i| i == 0).count(), 2);
    }

    #[tokio::test(start_paused = true)]
    async fn least_connections_prefers_the_idle_backend() {
        let group = group(3, Balance::LeastConnections);
        // Three long requests, one on each backend
        let held: Vec<_> = (0..3).map(|_| group.pick(&[]).unwrap()).collect();
        let mut indexes: Vec<_> = held.iter().map(|flight| flight.index).collect();
        indexes.sort_unstable();
        assert_eq!(indexes, [0, 1, 2]);
        // The one that ends first gets the next requests
        let free = held[1].index;
        let mut held = held;
        drop(held.remove(1));
        assert_eq!(picks(&group, 4), [free; 4]);
        // Equally busy backends take turns
        drop(held);
        let mut seen = picks(&group, 6);
        seen.sort_unstable();
        assert_eq!(seen, [0, 0, 1, 1, 2, 2]);
    }

    #[tokio::test]
    async fn health_check_reads_the_status() {
        async fn answers(status_line: &'static str) -> bool {
            let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
            let port = listener.local_addr().unwrap().port();
            let served = tokio::spawn(async move {
                let (mut stream, _) = listener.accept().await.unwrap();
                let mut request = [0u8; 256];
                let read = stream.read(&mut request).await.unwrap();
                stream.write_all(status_line.as_bytes()).await.unwrap();
                String::from_utf8_lossy(&request[..read]).into_owned()
            });
            let servers = [("127.0.0.1".to_owned(), port)];
            let group = Group::new("g".into(), &servers, Balance::RoundRobin, None).unwrap();
            let healthy = probe(&group.servers[0], "/health?x=1").await;
            let request = served.await.unwrap();
            assert!(
                request.starts_with(&format!(
                    "GET /health?x=1 HTTP/1.1\r\nHost: 127.0.0.1:{port}\r\n"
                )),
                "{request}"
            );
            healthy
        }
        assert!(answers("HTTP/1.1 200 OK\r\nContent-Length: 0\r\n\r\n").await);
        assert!(answers("HTTP/1.0 302 Found\r\n\r\n").await);
        assert!(!answers("HTTP/1.1 500 Internal Server Error\r\n\r\n").await);
        assert!(!answers("HTTP/1.1 404 Not Found\r\n\r\n").await);
        assert!(!answers("garbage\r\n").await);
    }

    // --- one exchange against a backend that misbehaves, over real sockets ---

    /// The `proxy_timeout` of these tests.
    const LIMIT: Duration = Duration::from_millis(400);
    /// What a timeout may be late by on a busy machine.
    const LATE: Duration = Duration::from_secs(3);

    /// A proxy with one route, to `backend`, behind an HTTP/1 listener the
    /// way `net.rs` serves one. Returns the listener's address.
    async fn front(backend: SocketAddr) -> (SocketAddr, Arc<Proxy>) {
        let mut config = Config {
            proxy_routes: vec![route("/", "")],
            proxy_max_body: 256 * 1024 * 1024,
            ..Config::default()
        };
        config.proxy_routes[0].host = backend.ip().to_string();
        config.proxy_routes[0].port = backend.port();
        let mut proxy = Proxy::new(&config).unwrap();
        proxy.timeout = LIMIT;
        let proxy = Arc::new(proxy);

        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let shared = Arc::clone(&proxy);
        tokio::spawn(async move {
            while let Ok((stream, peer)) = listener.accept().await {
                let proxy = Arc::clone(&shared);
                let service = hyper::service::service_fn(move |request| {
                    let proxy = Arc::clone(&proxy);
                    async move {
                        let response = proxy.forward(0, request, peer.ip(), false, true).await;
                        Ok::<_, std::convert::Infallible>(response)
                    }
                });
                tokio::spawn(
                    hyper::server::conn::http1::Builder::new()
                        .serve_connection(TokioIo::new(stream), service),
                );
            }
        });
        (addr, proxy)
    }

    /// Requests the backend of `proxy` is counted for.
    fn in_flight(proxy: &Proxy) -> usize {
        proxy.backends[0].group.servers[0]
            .active
            .load(Ordering::Relaxed)
    }

    /// Sends `request` and reads until the proxy closes the connection.
    /// Returns what came and how long it took.
    async fn exchange(front: SocketAddr, request: &[u8]) -> (String, Duration) {
        let began = Instant::now();
        let mut stream = TcpStream::connect(front).await.unwrap();
        stream.write_all(request).await.unwrap();
        let mut answer = Vec::new();
        // A connection that is cut may end in a reset: what came still counts
        let read = timeout(LIMIT * 4 + LATE, stream.read_to_end(&mut answer)).await;
        assert!(read.is_ok(), "the proxy held the connection: {answer:?}");
        (
            String::from_utf8_lossy(&answer).into_owned(),
            began.elapsed(),
        )
    }

    /// Reads a request head from a backend connection.
    async fn read_head(stream: &mut TcpStream) {
        let mut head = Vec::new();
        let mut byte = [0u8; 1];
        while !head.ends_with(b"\r\n\r\n") {
            if stream.read(&mut byte).await.unwrap_or(0) == 0 {
                return;
            }
            head.push(byte[0]);
        }
    }

    const GET: &[u8] = b"GET /x HTTP/1.1\r\nHost: example.test\r\nConnection: close\r\n\r\n";

    #[tokio::test]
    async fn a_backend_that_takes_no_connection_gets_proxy_timeout() {
        // A full accept queue: the next connection attempt gets no answer
        let socket = tokio::net::TcpSocket::new_v4().unwrap();
        socket.bind("127.0.0.1:0".parse().unwrap()).unwrap();
        let listener = socket.listen(1).unwrap();
        let backend = listener.local_addr().unwrap();
        let mut queued = Vec::new();
        let mut full = false;
        for _ in 0..16 {
            match timeout(Duration::from_millis(300), TcpStream::connect(backend)).await {
                Ok(Ok(stream)) => queued.push(stream),
                _ => {
                    full = true;
                    break;
                }
            }
        }
        if !full {
            eprintln!("skipped: this kernel never fills the accept queue");
            return;
        }

        let (front, proxy) = front(backend).await;
        let (answer, took) = exchange(front, GET).await;
        assert!(answer.starts_with("HTTP/1.1 504 "), "{answer}");
        assert!(took >= LIMIT && took < LIMIT + LATE, "{took:?}");
        assert_eq!(in_flight(&proxy), 0);
        drop((listener, queued));
    }

    #[tokio::test]
    async fn a_backend_that_never_answers_gets_proxy_timeout() {
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let backend = listener.local_addr().unwrap();
        tokio::spawn(async move {
            let (mut stream, _) = listener.accept().await.unwrap();
            read_head(&mut stream).await;
            tokio::time::sleep(Duration::from_secs(60)).await;
        });

        let (front, proxy) = front(backend).await;
        let (answer, took) = exchange(front, GET).await;
        assert!(answer.starts_with("HTTP/1.1 504 "), "{answer}");
        assert!(took >= LIMIT && took < LIMIT + LATE, "{took:?}");
        assert_eq!(in_flight(&proxy), 0);
    }

    #[tokio::test]
    async fn a_backend_that_takes_no_request_body_gets_proxy_timeout() {
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let backend = listener.local_addr().unwrap();
        tokio::spawn(async move {
            // Accepts and reads nothing
            let (_stream, _) = listener.accept().await.unwrap();
            tokio::time::sleep(Duration::from_secs(60)).await;
        });

        let (front, proxy) = front(backend).await;
        let began = Instant::now();
        let stream = TcpStream::connect(front).await.unwrap();
        let (mut reader, mut writer) = stream.into_split();
        // More than the socket buffers between here and the backend hold
        const BODY: usize = 128 * 1024 * 1024;
        let sending = tokio::spawn(async move {
            let head =
                format!("POST /x HTTP/1.1\r\nHost: example.test\r\nContent-Length: {BODY}\r\n\r\n");
            let block = vec![b'x'; 64 * 1024];
            let mut sent = 0;
            if writer.write_all(head.as_bytes()).await.is_err() {
                return sent;
            }
            while sent < BODY && writer.write_all(&block).await.is_ok() {
                sent += block.len();
            }
            sent
        });
        let mut answer = Vec::new();
        let read = timeout(LIMIT * 4 + LATE, reader.read_to_end(&mut answer)).await;
        let took = began.elapsed();
        assert!(read.is_ok(), "the proxy held the connection");
        let answer = String::from_utf8_lossy(&answer);
        assert!(answer.starts_with("HTTP/1.1 504 "), "{answer}");
        assert!(took >= LIMIT && took < LIMIT * 2 + LATE, "{took:?}");
        sending.abort();
        // The body was not taken in to be held: the backend stopped the client
        let sent = sending.await.unwrap_or(0);
        assert!(sent < BODY, "all {sent} bytes were taken");
        assert_eq!(in_flight(&proxy), 0);
    }

    #[tokio::test]
    async fn a_backend_that_stalls_in_its_body_is_cut_off() {
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let backend = listener.local_addr().unwrap();
        tokio::spawn(async move {
            let (mut stream, _) = listener.accept().await.unwrap();
            read_head(&mut stream).await;
            let head = b"HTTP/1.1 200 OK\r\nContent-Length: 100\r\n\r\nfirst-";
            stream.write_all(head).await.unwrap();
            tokio::time::sleep(Duration::from_secs(60)).await;
        });

        let (front, proxy) = front(backend).await;
        let (answer, took) = exchange(front, GET).await;
        assert!(answer.starts_with("HTTP/1.1 200 "), "{answer}");
        assert!(answer.ends_with("\r\n\r\nfirst-"), "{answer}");
        assert!(took >= LIMIT && took < LIMIT + LATE, "{took:?}");
        // The backend's slot is free again, for least connections
        tokio::time::sleep(Duration::from_millis(50)).await;
        assert_eq!(in_flight(&proxy), 0);
    }

    #[tokio::test]
    async fn a_backend_that_stalls_between_chunks_is_cut_off() {
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let backend = listener.local_addr().unwrap();
        tokio::spawn(async move {
            let (mut stream, _) = listener.accept().await.unwrap();
            read_head(&mut stream).await;
            let head = b"HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n";
            stream.write_all(head).await.unwrap();
            // Slow, but never silent for as long as the limit: not cut
            for _ in 0..6 {
                tokio::time::sleep(LIMIT / 2).await;
                stream.write_all(b"5\r\nslow-\r\n").await.unwrap();
            }
            tokio::time::sleep(Duration::from_secs(60)).await;
        });

        let (front, proxy) = front(backend).await;
        let (answer, took) = exchange(front, GET).await;
        assert!(answer.starts_with("HTTP/1.1 200 "), "{answer}");
        assert_eq!(answer.matches("slow-").count(), 6, "{answer}");
        // No final chunk: the client can tell the response is not whole
        assert!(!answer.ends_with("0\r\n\r\n"), "{answer}");
        assert!(took >= LIMIT * 4 && took < LIMIT * 4 + LATE, "{took:?}");
        tokio::time::sleep(Duration::from_millis(50)).await;
        assert_eq!(in_flight(&proxy), 0);
    }
}
