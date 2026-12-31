//! WebSocket transport (port of src/websocket.c): the upgrade handshake and
//! the session that follows it.
//!
//! The transport (handshake, framing, limits, ping, close, shutdown) does not
//! know what the messages mean. Every complete message goes to an [`App`],
//! which is the mod on the connection's `ws_route`; it answers with the
//! messages to send.

use std::fmt;
use std::io;
use std::net::IpAddr;
use std::pin::Pin;
use std::sync::Arc;
use std::task::{Context, Poll};
use std::time::Duration;

use bytes::Bytes;
use futures_util::{SinkExt, StreamExt};
use http::header::{self, HeaderMap, HeaderValue};
use http::{Method, Request, Response, StatusCode, Version};
use hyper::body::Incoming;
use hyper_util::rt::TokioIo;
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt, ReadBuf};
use tokio::sync::watch;
use tokio::time::{Instant, Sleep, timeout};
use tokio_tungstenite::WebSocketStream;
use tokio_tungstenite::tungstenite::error::{Error as WsError, ProtocolError};
use tokio_tungstenite::tungstenite::handshake::derive_accept_key;
use tokio_tungstenite::tungstenite::protocol::{CloseFrame, Role, WebSocketConfig};
use tokio_tungstenite::tungstenite::{self, Utf8Bytes};

use crate::http::{Body, Conn, Kernel, RequestInfo, empty, has_body, status_response};
use crate::logging::Category;
use crate::mods::buffers::{Buffers, Held, NoRoom};
use crate::mods::host::{WsOpen, WsSession};
use crate::{log_debug, log_info, log_warn};

/// Largest frame payload accepted from a client.
const MAX_FRAME_PAYLOAD: usize = 1024 * 1024;
/// Largest message, in one frame or many. Messages are handed over whole, so
/// this bounds what one connection can make the server hold.
const MAX_MESSAGE_SIZE: usize = MAX_FRAME_PAYLOAD;
/// Longest Sec-WebSocket-Key the handshake accepts.
const MAX_KEY_LENGTH: usize = 128;
/// A session that received nothing for this long is pinged.
const PING_INTERVAL: Duration = Duration::from_secs(30);
/// Ping intervals in a row that may pass in silence before the session ends.
const MAX_MISSED_PINGS: u32 = 2;
/// Time allowed for the peer to take data that is waiting to be sent, and for
/// the 101 response to go out.
const SEND_TIMEOUT: Duration = Duration::from_secs(30);
/// Time allowed for the end of a session: our close frame out, the peer's end
/// of stream in. Short, because server shutdown waits for it.
const CLOSE_TIMEOUT: Duration = Duration::from_secs(1);
/// tungstenite allocates this for every session up front.
const READ_BUFFER_SIZE: usize = 16 * 1024;
/// Room in the write buffer beyond the largest reply: what tungstenite keeps
/// before it writes (128 KiB) and the frames the transport adds by itself.
const WRITE_BUFFER_SPARE: usize = 256 * 1024;

const CLOSE_GOING_AWAY: u16 = 1001;
const CLOSE_PROTOCOL_ERROR: u16 = 1002;
const CLOSE_NO_STATUS: u16 = 1005;
const CLOSE_INVALID_DATA: u16 = 1007;
const CLOSE_POLICY: u16 = 1008;
const CLOSE_TOO_BIG: u16 = 1009;
const CLOSE_TRY_LATER: u16 = 1013;

/// A message has this long from its first byte to its last.
const MESSAGE_TIMEOUT: Duration = Duration::from_secs(30);
/// This much of an unfinished message is free; more is paid from the mod's
/// buffer budget, in steps.
const UNFINISHED_FREE: usize = READ_BUFFER_SIZE;
const UNFINISHED_STEP: usize = 64 * 1024;
/// A ping or pong from a client: two bytes of header and the mask.
const CONTROL_FRAME_HEAD: usize = 6;

/// Whether the request asks for a WebSocket upgrade.
pub fn is_upgrade(headers: &HeaderMap) -> bool {
    // Both headers are lists: "Connection: keep-alive, Upgrade"
    let has = |name, token: &str| {
        headers.get_all(name).iter().any(|value| {
            value.to_str().is_ok_and(|value| {
                value
                    .split(',')
                    .any(|item| item.trim().eq_ignore_ascii_case(token))
            })
        })
    };
    has(header::CONNECTION, "upgrade") && has(header::UPGRADE, "websocket")
}

/// A browser sends Origin with a WebSocket upgrade. Only pages served from
/// this host may connect; clients that send no Origin (scripts, command line
/// tools) are not browsers and are let through.
///
/// On a TLS connection the page must have come over HTTPS too: a page an
/// attacker on the network served as `http://this-host` is not this site. On
/// a plain connection both schemes pass, because a proxy in front may be the
/// one that speaks TLS.
pub fn origin_allowed(headers: &HeaderMap, tls: bool) -> bool {
    let mut origins = headers.get_all(header::ORIGIN).iter();
    let Some(origin) = origins.next() else {
        return true;
    };
    // An Origin that cannot be read, or two of them, is not a reason to trust
    if origins.next().is_some() {
        return false;
    }
    let Ok(origin) = origin.to_str() else {
        return false;
    };
    // "null" and other opaque origins have no host
    let Some((scheme, origin_host)) = origin.split_once("://") else {
        return false;
    };
    let https = scheme.eq_ignore_ascii_case("https");
    if !(https || !tls && scheme.eq_ignore_ascii_case("http")) {
        return false;
    }
    headers
        .get(header::HOST)
        .and_then(|host| host.to_str().ok())
        .is_some_and(|host| !host.is_empty() && host.eq_ignore_ascii_case(origin_host))
}

/// Checks an upgrade request and returns the value of Sec-WebSocket-Accept,
/// or `None` when the request has to be refused.
fn handshake(method: &Method, version: Version, headers: &HeaderMap) -> Option<HeaderValue> {
    // hyper hands over the connection only for HTTP/1.1
    if method != Method::GET || version != Version::HTTP_11 {
        return None;
    }
    let key = headers.get(header::SEC_WEBSOCKET_KEY)?.as_bytes();
    if key.is_empty() || key.len() > MAX_KEY_LENGTH {
        return None;
    }
    if headers.get(header::SEC_WEBSOCKET_VERSION)?.as_bytes() != b"13" {
        return None;
    }
    HeaderValue::from_str(&derive_accept_key(key)).ok()
}

/// Answers an upgrade request on the `ws_route` of the mod with this index:
/// 101 and a running session, or an error.
pub async fn upgrade(
    kernel: &Arc<Kernel>,
    conn: &Arc<Conn>,
    client: IpAddr,
    request: Request<Incoming>,
    module: usize,
) -> Response<Body> {
    // An upgrade request has no body: what followed the headers would be
    // read as frames
    let accept = handshake(request.method(), request.version(), request.headers())
        .filter(|_| !has_body(request.headers()));
    let Some(accept) = accept else {
        let req = RequestInfo::of(&request, false);
        return status_response(StatusCode::BAD_REQUEST, &req, false, None);
    };
    let (session, extra_headers, greeting) =
        match kernel.mods.ws_open(module, &request, client).await {
            WsOpen::Accepted(session, headers, greeting) => (session, headers, greeting),
            WsOpen::Refused(response) => return response,
        };
    log_info!(
        Category::WebSocket,
        "{} WebSocket upgrade {}",
        client,
        request.uri()
    );

    let upgraded = hyper::upgrade::on(request);
    // The session keeps the connection's permit until it ends
    let conn = Arc::clone(conn);
    let stopping = kernel.stopping.clone();
    let kernel = Arc::clone(kernel);
    tokio::spawn(async move {
        let _permit = conn;
        // Resolves once the 101 response has been written
        let io = match timeout(SEND_TIMEOUT, upgraded).await {
            Ok(Ok(io)) => TokioIo::new(io),
            failed => {
                if let Ok(Err(err)) = failed {
                    log_debug!(
                        Category::WebSocket,
                        "WebSocket upgrade of {} failed: {err}",
                        client
                    );
                }
                // The mod accepted a connection that never came to be
                session.closed().await;
                return;
            }
        };
        let app = App::Mod { session, kernel };
        let end = self::session(io, app, greeting, stopping).await;
        log_debug!(
            Category::WebSocket,
            "WebSocket connection from {} {end}",
            client
        );
    });

    let mut response = Response::new(empty());
    *response.status_mut() = StatusCode::SWITCHING_PROTOCOLS;
    let headers = response.headers_mut();
    headers.insert(header::UPGRADE, HeaderValue::from_static("websocket"));
    headers.insert(header::CONNECTION, HeaderValue::from_static("Upgrade"));
    headers.insert(header::SEC_WEBSOCKET_ACCEPT, accept);
    for (name, value) in extra_headers {
        headers.append(name, value);
    }
    response
}

/// A complete message, from the client or for it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Message {
    Text(Utf8Bytes),
    Binary(Bytes),
}

/// What an application wants done after an event.
#[derive(Default)]
pub struct Reply {
    pub messages: Vec<Message>,
    /// Close the connection after the messages, with this code and reason.
    pub close: Option<(u16, String)>,
    /// The messages' share of the mod's buffer budget, until they are sent.
    pub held: Option<Held>,
}

/// What is behind a session: it gets every complete message and answers with
/// the messages to send.
pub enum App {
    /// A mod; the kernel has no WebSocket application of its own.
    Mod {
        session: WsSession,
        kernel: Arc<Kernel>,
    },
    /// Sends every message back, to test the transport without a mod.
    #[cfg(test)]
    Echo,
}

impl App {
    /// `Err` is the code to close the connection with.
    async fn on_message(&mut self, message: Message) -> Result<Reply, u16> {
        match self {
            App::Mod { session, kernel } => {
                // A message costs the mod what a request costs it, so it
                // counts as one for the client's rate limit
                if !kernel.rate_limiter.check(session.client()) {
                    log_warn!(
                        Category::Security,
                        "{} WebSocket messages over the rate limit, connection closed",
                        session.client()
                    );
                    return Err(CLOSE_POLICY);
                }
                session.message(message).await
            }
            #[cfg(test)]
            App::Echo => Ok(Reply {
                messages: vec![message],
                ..Reply::default()
            }),
        }
    }

    /// The largest message the application takes, at most `MAX_MESSAGE_SIZE`.
    fn max_message(&self) -> usize {
        match self {
            App::Mod { session, .. } => session.max_message().min(MAX_MESSAGE_SIZE),
            #[cfg(test)]
            App::Echo => MAX_MESSAGE_SIZE,
        }
    }

    /// The most the application answers one event with.
    fn max_reply(&self) -> usize {
        match self {
            App::Mod { session, .. } => session.max_reply(),
            #[cfg(test)]
            App::Echo => MAX_MESSAGE_SIZE,
        }
    }

    /// A ping or pong arrived. It costs little, but a client can send them
    /// without end, so each counts for the client's rate limit like a
    /// message. `Err` is the code to close the connection with.
    fn on_control(&self) -> Result<(), u16> {
        match self {
            App::Mod { session, kernel } => {
                if kernel.rate_limiter.check(session.client()) {
                    return Ok(());
                }
                log_warn!(
                    Category::Security,
                    "{} WebSocket pings over the rate limit, connection closed",
                    session.client()
                );
                Err(CLOSE_POLICY)
            }
            #[cfg(test)]
            App::Echo => Ok(()),
        }
    }

    /// Whose buffer budget pays for a message while it arrives.
    fn budget(&self) -> Option<(Arc<Buffers>, IpAddr)> {
        match self {
            App::Mod { session, .. } => Some((session.buffers(), session.client())),
            #[cfg(test)]
            App::Echo => None,
        }
    }

    async fn on_close(&mut self) {
        match self {
            App::Mod { session, .. } => session.closed().await,
            #[cfg(test)]
            App::Echo => {}
        }
    }
}

/// How a session ended.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum End {
    /// The connection is lost or the peer takes no data: nothing can be sent.
    Gone,
    /// We close it, with this code.
    Close(u16),
    /// The peer closed it, with this code.
    PeerClosed(u16),
}

impl fmt::Display for End {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            End::Gone => f.write_str("lost"),
            End::Close(code) => write!(f, "closed ({code})"),
            End::PeerClosed(code) => write!(f, "closed by the client ({code})"),
        }
    }
}

/// The close code that answers an error of the frame parser, or `None` when
/// the connection is lost and nothing can be answered.
fn close_code(error: &WsError) -> Option<u16> {
    match error {
        WsError::Protocol(ProtocolError::ResetWithoutClosingHandshake) => None,
        WsError::Protocol(_) => Some(CLOSE_PROTOCOL_ERROR),
        WsError::Utf8(_) => Some(CLOSE_INVALID_DATA),
        WsError::Capacity(_) => Some(CLOSE_TOO_BIG),
        _ => None,
    }
}

/// Runs one session on an upgraded connection until it ends.
async fn session<S>(
    io: S,
    mut app: App,
    greeting: Reply,
    mut stopping: watch::Receiver<bool>,
) -> End
where
    S: AsyncRead + AsyncWrite + Unpin,
{
    let config = WebSocketConfig::default()
        .read_buffer_size(READ_BUFFER_SIZE)
        // A message the application would refuse is not collected either
        .max_frame_size(Some(app.max_message().min(MAX_FRAME_PAYLOAD)))
        .max_message_size(Some(app.max_message()))
        // Without a limit, what the peer does not take piles up here
        .max_write_buffer_size(app.max_reply().saturating_add(WRITE_BUFFER_SPARE));
    let mut ws = WebSocketStream::from_raw_socket(
        SessionIo::new(io, app.budget()),
        Role::Server,
        Some(config),
    )
    .await;

    let (end, reason) = tokio::select! {
        biased;
        () = stopped(&mut stopping) => (End::Close(CLOSE_GOING_AWAY), String::new()),
        ended = serve(&mut ws, &mut app, greeting) => ended,
    };
    finish(&mut ws, end, reason).await;
    // A server that is stopping has no time for goodbyes
    if !*stopping.borrow() {
        app.on_close().await;
    }
    end
}

/// Sends what the application answered. Returns the close it asked for, or
/// `Err` when the peer is gone.
async fn deliver<S>(
    ws: &mut WebSocketStream<SessionIo<S>>,
    reply: Reply,
) -> Result<Option<(u16, String)>, ()>
where
    S: AsyncRead + AsyncWrite + Unpin,
{
    if reply.messages.is_empty() {
        return Ok(reply.close);
    }
    for message in reply.messages {
        let message = match message {
            Message::Text(text) => tungstenite::Message::Text(text),
            Message::Binary(data) => tungstenite::Message::Binary(data),
        };
        ws.feed(message).await.map_err(|_| ())?;
    }
    ws.flush().await.map_err(|_| ())?;
    Ok(reply.close)
}

/// Resolves when the server is stopping.
async fn stopped(stopping: &mut watch::Receiver<bool>) {
    // An error means the sender is gone, and that only happens when the server ends
    let _ = stopping.wait_for(|&stopping| stopping).await;
}

/// Passes messages to the application and its answers back, and pings a peer
/// that is silent. Returns how the session ends and the reason to give.
async fn serve<S>(
    ws: &mut WebSocketStream<SessionIo<S>>,
    app: &mut App,
    greeting: Reply,
) -> (End, String)
where
    S: AsyncRead + AsyncWrite + Unpin,
{
    let plain = |end: End| (end, String::new());
    match deliver(ws, greeting).await {
        Ok(None) => {}
        Ok(Some((code, reason))) => return (End::Close(code), reason),
        Err(()) => return plain(End::Gone),
    }
    let mut missed_pings = 0;
    let mut seen = ws.get_ref().received;
    loop {
        // A message has to be complete in time, however many pings the peer
        // sends in between
        let patience = ws.get_ref().unfinished.patience();
        if patience == Some(Duration::ZERO) {
            return (
                End::Close(CLOSE_POLICY),
                "message not finished in time".into(),
            );
        }
        let wait = patience.map_or(PING_INTERVAL, |left| left.min(PING_INTERVAL));
        let next = timeout(wait, ws.next()).await;
        let received = ws.get_ref().received;
        let silent = received == seen;
        seen = received;

        let frame = match next {
            Ok(Some(Ok(frame))) => frame,
            // The mod's buffer budget has no room for more of this message
            Ok(Some(Err(_))) if ws.get_ref().unfinished.refused => {
                return plain(End::Close(CLOSE_TRY_LATER));
            }
            Ok(Some(Err(error))) => {
                return plain(close_code(&error).map_or(End::Gone, End::Close));
            }
            Ok(None) => return plain(End::Gone),
            Err(_) if patience.is_some() => continue,
            // No message, but a part of one: the peer is alive
            Err(_) if !silent => {
                missed_pings = 0;
                continue;
            }
            Err(_) => {
                missed_pings += 1;
                if missed_pings > MAX_MISSED_PINGS {
                    return plain(End::Close(CLOSE_GOING_AWAY));
                }
                if ws
                    .send(tungstenite::Message::Ping(Bytes::new()))
                    .await
                    .is_err()
                {
                    return plain(End::Gone);
                }
                continue;
            }
        };
        missed_pings = 0;

        let message = match frame {
            tungstenite::Message::Text(text) => Message::Text(text),
            tungstenite::Message::Binary(data) => Message::Binary(data),
            tungstenite::Message::Close(frame) => {
                let code = frame.map_or(CLOSE_NO_STATUS, |frame| frame.code.into());
                return plain(End::PeerClosed(code));
            }
            // A control frame may come in the middle of a message, which
            // stays unfinished.
            tungstenite::Message::Ping(payload) | tungstenite::Message::Pong(payload) => {
                let frame = CONTROL_FRAME_HEAD + payload.len();
                ws.get_mut().unfinished.took(frame);
                if let Err(code) = app.on_control() {
                    return plain(End::Close(code));
                }
                // tungstenite has the pong ready and sends it when it reads
                // on, if the peer takes it; if not, it keeps the pong and
                // reads on all the same. The pong goes out first: a peer
                // that sends pings and takes no pongs is not read from.
                if ws.flush().await.is_err() {
                    return plain(End::Gone);
                }
                continue;
            }
            tungstenite::Message::Frame(_) => continue,
        };
        ws.get_mut().unfinished.done();
        let reply = match app.on_message(message).await {
            Ok(reply) => reply,
            Err(code) => return plain(End::Close(code)),
        };
        match deliver(ws, reply).await {
            Ok(None) => {}
            Ok(Some((code, reason))) => return (End::Close(code), reason),
            Err(()) => return plain(End::Gone),
        }
    }
}

/// Ends the session: sends the close frame, then closes our side and reads
/// until the peer has closed its own. A connection closed with unread input
/// is reset, and a reset can reach the peer before the close frame does.
async fn finish<S>(ws: &mut WebSocketStream<SessionIo<S>>, end: End, reason: String)
where
    S: AsyncRead + AsyncWrite + Unpin,
{
    let close = match end {
        End::Gone => return,
        End::Close(code) => Some(CloseFrame {
            code: code.into(),
            reason: reason.into(),
        }),
        // tungstenite has the answer to the peer's close frame ready
        End::PeerClosed(_) => None,
    };
    let _ = timeout(CLOSE_TIMEOUT, async {
        match close {
            Some(frame) => ws.close(Some(frame)).await?,
            None => ws.flush().await?,
        }
        let io = ws.get_mut();
        io.shutdown().await?;
        let mut rest = [0u8; 2048];
        while io.read(&mut rest).await? > 0 {}
        Ok::<(), WsError>(())
    })
    .await;
}

/// The stream of a session. It counts what arrives, which tells a silent
/// peer from one in the middle of a large frame, and fails a write the peer
/// does not take within `SEND_TIMEOUT`.
struct SessionIo<S> {
    inner: S,
    received: u64,
    unfinished: Unfinished,
    stalled: Option<Pin<Box<Sleep>>>,
}

/// What has arrived of a message that is not complete yet. It sits in the
/// transport's buffers, where no limit of the mod sees it: a thousand
/// connections that each send most of a large message and then stop would
/// otherwise hold a thousand large buffers. So it is paid from the mod's
/// buffer budget, like a request body, and has to be complete in time.
struct Unfinished {
    budget: Option<(Arc<Buffers>, IpAddr)>,
    bytes: usize,
    since: Option<Instant>,
    held: Option<Held>,
    /// How much of the budget `held` is.
    paid: usize,
    /// The budget had no room: the read failed for this reason.
    refused: bool,
}

impl Unfinished {
    fn new(budget: Option<(Arc<Buffers>, IpAddr)>) -> Self {
        Unfinished {
            budget,
            bytes: 0,
            since: None,
            held: None,
            paid: 0,
            refused: false,
        }
    }

    /// Counts bytes that arrived. `Err`: the budget has no room for them.
    fn arrived(&mut self, bytes: usize) -> Result<(), NoRoom> {
        if bytes == 0 {
            return Ok(());
        }
        self.bytes += bytes;
        self.since.get_or_insert_with(Instant::now);
        let Some((buffers, client)) = &self.budget else {
            return Ok(());
        };
        // A small message, like most, is gone again before it costs anything
        let owed = self.bytes.saturating_sub(UNFINISHED_FREE);
        if owed <= self.paid {
            return Ok(());
        }
        let more = (owed - self.paid).next_multiple_of(UNFINISHED_STEP);
        let taken = match &mut self.held {
            Some(held) => held.grow(more),
            None => buffers.hold(*client, more).map(|held| self.held = held),
        };
        if taken.is_err() {
            self.refused = true;
            return Err(NoRoom);
        }
        self.paid += more;
        Ok(())
    }

    /// A control frame of this size was among what arrived.
    fn took(&mut self, bytes: usize) {
        self.bytes = self.bytes.saturating_sub(bytes);
        if self.bytes == 0 {
            self.done();
        }
    }

    /// The message is complete and handed over.
    fn done(&mut self) {
        self.bytes = 0;
        self.since = None;
        self.held = None;
        self.paid = 0;
    }

    /// How long the message may still take, if one is arriving.
    fn patience(&self) -> Option<Duration> {
        let since = self.since?;
        Some(MESSAGE_TIMEOUT.saturating_sub(since.elapsed()))
    }
}

impl<S> SessionIo<S> {
    fn new(inner: S, budget: Option<(Arc<Buffers>, IpAddr)>) -> Self {
        SessionIo {
            inner,
            received: 0,
            unfinished: Unfinished::new(budget),
            stalled: None,
        }
    }

    fn written<T>(
        &mut self,
        cx: &mut Context<'_>,
        result: Poll<io::Result<T>>,
    ) -> Poll<io::Result<T>> {
        if result.is_ready() {
            self.stalled = None;
            return result;
        }
        let stalled = self
            .stalled
            .get_or_insert_with(|| Box::pin(tokio::time::sleep(SEND_TIMEOUT)));
        match stalled.as_mut().poll(cx) {
            Poll::Ready(()) => {
                self.stalled = None;
                Poll::Ready(Err(io::ErrorKind::TimedOut.into()))
            }
            Poll::Pending => Poll::Pending,
        }
    }
}

impl<S: AsyncRead + Unpin> AsyncRead for SessionIo<S> {
    fn poll_read(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        let before = buf.filled().len();
        let result = Pin::new(&mut self.inner).poll_read(cx, buf);
        let arrived = buf.filled().len().saturating_sub(before);
        self.received += arrived as u64;
        if self.unfinished.arrived(arrived).is_err() {
            return Poll::Ready(Err(io::Error::other("mod_buffer_limit reached")));
        }
        result
    }
}

impl<S: AsyncWrite + Unpin> AsyncWrite for SessionIo<S> {
    fn poll_write(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        data: &[u8],
    ) -> Poll<io::Result<usize>> {
        let result = Pin::new(&mut self.inner).poll_write(cx, data);
        self.written(cx, result)
    }

    fn poll_flush(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        let result = Pin::new(&mut self.inner).poll_flush(cx);
        self.written(cx, result)
    }

    fn poll_shutdown(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.inner).poll_shutdown(cx)
    }
}

#[cfg(test)]
mod tests {
    use tokio::io::DuplexStream;
    use tokio::task::JoinHandle;
    use tokio::time::Instant;

    use super::*;

    fn request_headers(pairs: &[(&'static str, &str)]) -> HeaderMap {
        let mut headers = HeaderMap::new();
        for (name, value) in pairs {
            headers.append(*name, HeaderValue::from_str(value).unwrap());
        }
        headers
    }

    const KEY: &str = "dGhlIHNhbXBsZSBub25jZQ==";

    #[test]
    fn accept_key_of_the_rfc_example() {
        let headers =
            request_headers(&[("sec-websocket-key", KEY), ("sec-websocket-version", "13")]);
        let accept = handshake(&Method::GET, Version::HTTP_11, &headers).unwrap();
        assert_eq!(accept, "s3pPLMBiTxaQ9kYGzzhZRbK+xOo=");
    }

    #[test]
    fn handshake_refuses_what_c_refuses() {
        let ok = [("sec-websocket-key", KEY), ("sec-websocket-version", "13")];
        let check = |method: Method, version, pairs: &[(&'static str, &str)]| {
            handshake(&method, version, &request_headers(pairs)).is_some()
        };
        assert!(check(Method::GET, Version::HTTP_11, &ok));
        assert!(!check(Method::POST, Version::HTTP_11, &ok));
        assert!(!check(Method::HEAD, Version::HTTP_11, &ok));
        assert!(!check(
            Method::GET,
            Version::HTTP_11,
            &[("sec-websocket-version", "13")]
        ));
        assert!(!check(
            Method::GET,
            Version::HTTP_11,
            &[("sec-websocket-key", KEY)]
        ));
        for version in ["8", "12", "13, 8", "130", ""] {
            let pairs = [
                ("sec-websocket-key", KEY),
                ("sec-websocket-version", version),
            ];
            assert!(!check(Method::GET, Version::HTTP_11, &pairs), "{version}");
        }
        for (key, accepted) in [
            ("", false),
            ("x", true),
            (&"k".repeat(128), true),
            (&"k".repeat(129), false),
        ] {
            let pairs = [("sec-websocket-key", key), ("sec-websocket-version", "13")];
            assert_eq!(check(Method::GET, Version::HTTP_11, &pairs), accepted);
        }
    }

    #[test]
    fn handshake_needs_http_1_1() {
        let headers =
            request_headers(&[("sec-websocket-key", KEY), ("sec-websocket-version", "13")]);
        assert!(handshake(&Method::GET, Version::HTTP_10, &headers).is_none());
        assert!(handshake(&Method::GET, Version::HTTP_2, &headers).is_none());
    }

    #[test]
    fn upgrade_request_is_recognised() {
        let headers = request_headers(&[
            ("connection", "keep-alive, Upgrade"),
            ("upgrade", "WebSocket"),
        ]);
        assert!(is_upgrade(&headers));
        assert!(!is_upgrade(&request_headers(&[("upgrade", "websocket")])));
        assert!(!is_upgrade(&request_headers(&[
            ("connection", "notupgradeable"),
            ("upgrade", "websocket")
        ])));
        assert!(is_upgrade(&request_headers(&[
            ("connection", "keep-alive, Upgrade"),
            ("upgrade", "WebSocket")
        ])));
        assert!(!is_upgrade(&request_headers(&[
            ("connection", "upgrade"),
            ("upgrade", "h2c")
        ])));
    }

    #[test]
    fn origin_has_to_be_this_host() {
        let allowed =
            |pairs: &[(&'static str, &str)]| origin_allowed(&request_headers(pairs), false);
        assert!(allowed(&[("host", "example.org")]));
        assert!(allowed(&[
            ("host", "Example.org:8080"),
            ("origin", "http://example.org:8080")
        ]));
        assert!(!allowed(&[
            ("host", "example.org"),
            ("origin", "http://evil.example")
        ]));
        assert!(!allowed(&[("host", "example.org"), ("origin", "null")]));
        assert!(!allowed(&[("origin", "http://example.org")]));
        // Behind a proxy that speaks TLS the page came over HTTPS
        assert!(allowed(&[
            ("host", "example.org"),
            ("origin", "HTTPS://example.org")
        ]));
        // Present but unusable is not the same as absent
        assert!(!allowed(&[("host", "example.org"), ("origin", "")]));
        assert!(!allowed(&[
            ("host", "example.org"),
            ("origin", "evil://example.org")
        ]));
        assert!(!allowed(&[
            ("host", "example.org"),
            ("origin", "http://example.org"),
            ("origin", "http://evil.example")
        ]));
    }

    #[test]
    fn a_page_from_plain_http_does_not_open_a_tls_connection() {
        let allowed =
            |pairs: &[(&'static str, &str)]| origin_allowed(&request_headers(pairs), true);
        assert!(allowed(&[("host", "example.org")]));
        assert!(allowed(&[
            ("host", "example.org"),
            ("origin", "https://example.org")
        ]));
        assert!(!allowed(&[
            ("host", "example.org"),
            ("origin", "http://example.org")
        ]));
    }

    #[test]
    fn an_unfinished_message_is_paid_from_the_budget_and_timed() {
        let client = IpAddr::from([127, 0, 0, 1]);
        // 256 KiB, of which one client may hold 128 KiB
        let buffers = Buffers::new(256 * 1024, 128 * 1024);
        let mut first = Unfinished::new(Some((Arc::clone(&buffers), client)));
        assert!(first.patience().is_none());
        // What fits in the read buffer is free
        assert!(first.arrived(UNFINISHED_FREE).is_ok());
        assert!(first.held.is_none() && first.patience().is_some());
        assert!(first.arrived(1).is_ok());
        assert_eq!(first.paid, UNFINISHED_STEP);
        assert!(first.arrived(UNFINISHED_STEP).is_ok());
        assert_eq!(first.paid, 2 * UNFINISHED_STEP);
        // The client's share is used up, for this connection and its others
        assert!(first.arrived(UNFINISHED_STEP).is_err() && first.refused);
        let mut second = Unfinished::new(Some((Arc::clone(&buffers), client)));
        assert!(second.arrived(UNFINISHED_FREE + 1).is_err());
        // A ping in between changes nothing, the end of the message frees it
        first.took(CONTROL_FRAME_HEAD);
        assert!(first.held.is_some());
        first.done();
        assert!(first.held.is_none() && first.patience().is_none());
        let mut third = Unfinished::new(Some((buffers, client)));
        assert!(third.arrived(UNFINISHED_FREE + 1).is_ok());
        // Pings alone never start the clock for good
        let mut idle = Unfinished::new(None);
        assert!(idle.arrived(CONTROL_FRAME_HEAD).is_ok());
        idle.took(CONTROL_FRAME_HEAD);
        assert!(idle.patience().is_none());
    }

    #[test]
    fn the_test_application_answers_with_the_message() {
        let answer = |message: Message| {
            let mut app = App::Echo;
            let reply = futures_util::FutureExt::now_or_never(app.on_message(message));
            reply.unwrap().ok().unwrap().messages
        };
        let text = Message::Text("hello".into());
        assert_eq!(answer(text.clone()), [text]);
        let binary = Message::Binary(Bytes::from_static(&[0, 0xFF, 0x80]));
        assert_eq!(answer(binary.clone()), [binary]);
    }

    #[test]
    fn parser_errors_map_to_close_codes() {
        use tokio_tungstenite::tungstenite::error::CapacityError;

        let protocol = WsError::Protocol(ProtocolError::UnmaskedFrameFromClient);
        assert_eq!(close_code(&protocol), Some(1002));
        let reserved = WsError::Protocol(ProtocolError::NonZeroReservedBits);
        assert_eq!(close_code(&reserved), Some(1002));
        assert_eq!(close_code(&WsError::Utf8(String::new())), Some(1007));
        let too_long = WsError::Capacity(CapacityError::MessageTooLong {
            size: 2,
            max_size: 1,
        });
        assert_eq!(close_code(&too_long), Some(1009));
        let reset = WsError::Protocol(ProtocolError::ResetWithoutClosingHandshake);
        assert_eq!(close_code(&reset), None);
        let io = WsError::Io(io::ErrorKind::BrokenPipe.into());
        assert_eq!(close_code(&io), None);
        assert_eq!(close_code(&WsError::ConnectionClosed), None);
    }

    // --- sessions over an in-memory stream -----------------------------------

    const TEXT: u8 = 0x81;
    const BINARY: u8 = 0x82;
    const CLOSE: u8 = 0x88;
    const PING: u8 = 0x89;
    const PONG: u8 = 0x8A;

    struct Client {
        io: DuplexStream,
        stop: watch::Sender<bool>,
        session: JoinHandle<End>,
    }

    fn connect(buffer: usize) -> Client {
        let (io, server) = tokio::io::duplex(buffer);
        let (stop, stopping) = watch::channel(false);
        let session = tokio::spawn(session(server, App::Echo, Reply::default(), stopping));
        Client { io, stop, session }
    }

    /// A client frame: masked, as the protocol demands.
    fn masked(first: u8, payload: &[u8]) -> Vec<u8> {
        const MASK: [u8; 4] = [0x11, 0x22, 0x33, 0x44];
        let mut frame = vec![first];
        match payload.len() {
            n if n < 126 => frame.push(0x80 | n as u8),
            n if n < 65536 => {
                frame.push(0x80 | 126);
                frame.extend((n as u16).to_be_bytes());
            }
            n => {
                frame.push(0x80 | 127);
                frame.extend((n as u64).to_be_bytes());
            }
        }
        frame.extend(MASK);
        frame.extend(payload.iter().enumerate().map(|(i, b)| b ^ MASK[i % 4]));
        frame
    }

    impl Client {
        async fn send(&mut self, bytes: &[u8]) {
            self.io.write_all(bytes).await.unwrap();
        }

        /// The next frame of the server: its first byte and its payload.
        async fn frame(&mut self) -> (u8, Vec<u8>) {
            let mut head = [0u8; 2];
            self.io.read_exact(&mut head).await.unwrap();
            let length = match head[1] {
                126 => self.io.read_u16().await.unwrap() as usize,
                127 => self.io.read_u64().await.unwrap() as usize,
                short => short as usize,
            };
            let mut payload = vec![0; length];
            self.io.read_exact(&mut payload).await.unwrap();
            (head[0], payload)
        }

        /// Expects a close frame with `code`, then the end of the stream.
        async fn closed_with(mut self, code: u16) -> End {
            assert_eq!(self.frame().await, (CLOSE, code.to_be_bytes().to_vec()));
            assert_eq!(self.io.read(&mut [0u8; 16]).await.unwrap(), 0);
            drop(self.io);
            self.session.await.unwrap()
        }
    }

    #[tokio::test]
    async fn session_echoes_text_and_binary() {
        let mut client = connect(1 << 16);
        client.send(&masked(TEXT, b"hello carbon")).await;
        assert_eq!(client.frame().await, (TEXT, b"hello carbon".to_vec()));
        client.send(&masked(BINARY, &[])).await;
        assert_eq!(client.frame().await, (BINARY, Vec::new()));
        let large = vec![0xA5; 60000];
        client.send(&masked(BINARY, &large)).await;
        assert_eq!(client.frame().await, (BINARY, large));
        drop(client.io);
        assert_eq!(client.session.await.unwrap(), End::Gone);
    }

    #[tokio::test]
    async fn fragments_are_echoed_as_one_message() {
        let mut client = connect(1 << 16);
        client.send(&masked(0x01, "h\u{e9}".as_bytes())).await;
        // A control frame may come between the fragments
        client.send(&masked(PING, b"mid")).await;
        client.send(&masked(0x00, b"ll")).await;
        client.send(&masked(0x80, b"o")).await;
        assert_eq!(client.frame().await, (PONG, b"mid".to_vec()));
        assert_eq!(
            client.frame().await,
            (TEXT, "h\u{e9}llo".as_bytes().to_vec())
        );
    }

    #[tokio::test]
    async fn ping_is_answered_with_its_payload() {
        let mut client = connect(1 << 16);
        client.send(&masked(PING, b"are you there")).await;
        assert_eq!(client.frame().await, (PONG, b"are you there".to_vec()));
        // A pong nobody asked for is ignored
        client.send(&masked(PONG, b"x")).await;
        client.send(&masked(TEXT, b"still here")).await;
        assert_eq!(client.frame().await, (TEXT, b"still here".to_vec()));
    }

    #[tokio::test]
    async fn unmasked_frame_closes_with_1002() {
        let mut client = connect(1 << 16);
        client.send(&[TEXT, 3, b'a', b'b', b'c']).await;
        assert_eq!(client.closed_with(1002).await, End::Close(1002));
    }

    #[tokio::test]
    async fn protocol_violations_close_with_1002() {
        let violations: [Vec<u8>; 6] = [
            masked(0xC1, b"rsv1"),
            masked(0x83, b"unknown data opcode"),
            masked(0x8B, b"unknown control opcode"),
            masked(0x09, b"fragmented ping"),
            masked(PING, &[0; 126]),
            masked(0x80, b"continuation of nothing"),
        ];
        for violation in violations {
            let mut client = connect(1 << 16);
            client.send(&violation).await;
            assert_eq!(client.closed_with(1002).await, End::Close(1002));
        }
    }

    #[tokio::test]
    async fn invalid_utf8_text_closes_with_1007() {
        let mut client = connect(1 << 16);
        client.send(&masked(TEXT, &[b'a', 0xC3, 0x28])).await;
        assert_eq!(client.closed_with(1007).await, End::Close(1007));

        // Also when the text comes in fragments
        let mut client = connect(1 << 16);
        client.send(&masked(0x01, b"ok")).await;
        client.send(&masked(0x80, &[0xFF])).await;
        assert_eq!(client.closed_with(1007).await, End::Close(1007));
    }

    #[tokio::test]
    async fn oversized_frame_closes_with_1009() {
        let mut client = connect(1 << 16);
        // The header alone is enough: the payload is never read
        let mut header = vec![BINARY, 0x80 | 127];
        header.extend((MAX_FRAME_PAYLOAD as u64 + 1).to_be_bytes());
        header.extend([1, 2, 3, 4]);
        client.send(&header).await;
        assert_eq!(client.closed_with(1009).await, End::Close(1009));
    }

    #[tokio::test]
    async fn largest_frame_is_echoed() {
        let client = connect(1 << 16);
        let frame = masked(BINARY, &vec![7; MAX_FRAME_PAYLOAD]);
        let (mut reader, mut writer) = tokio::io::split(client.io);
        let sent = tokio::spawn(async move {
            writer.write_all(&frame).await.unwrap();
            writer
        });
        let mut head = [0u8; 10];
        reader.read_exact(&mut head).await.unwrap();
        assert_eq!(head[..2], [BINARY, 127]);
        assert_eq!(head[2..], (MAX_FRAME_PAYLOAD as u64).to_be_bytes());
        let mut payload = vec![0; MAX_FRAME_PAYLOAD];
        reader.read_exact(&mut payload).await.unwrap();
        assert!(payload.iter().all(|&b| b == 7));
        drop((reader, sent.await.unwrap()));
        assert_eq!(client.session.await.unwrap(), End::Gone);
    }

    #[tokio::test]
    async fn oversized_message_closes_with_1009() {
        let mut client = connect(1 << 16);
        let half = vec![0; MAX_MESSAGE_SIZE / 2 + 1];
        client.send(&masked(0x02, &half)).await;
        client.send(&masked(0x80, &half)).await;
        assert_eq!(client.closed_with(1009).await, End::Close(1009));
    }

    #[tokio::test]
    async fn close_is_answered_with_the_peers_code() {
        let mut client = connect(1 << 16);
        client.send(&masked(CLOSE, &4000u16.to_be_bytes())).await;
        assert_eq!(client.closed_with(4000).await, End::PeerClosed(4000));

        // A code that may not be sent is a protocol error
        let mut client = connect(1 << 16);
        client.send(&masked(CLOSE, &1005u16.to_be_bytes())).await;
        let (first, payload) = client.frame().await;
        assert_eq!((first, &payload[..2]), (CLOSE, &1002u16.to_be_bytes()[..]));

        // A close frame without a code gets one without a code
        let mut client = connect(1 << 16);
        client.send(&masked(CLOSE, &[])).await;
        assert_eq!(client.frame().await, (CLOSE, Vec::new()));
        drop(client.io);
        assert_eq!(client.session.await.unwrap(), End::PeerClosed(1005));
    }

    #[tokio::test(start_paused = true)]
    async fn close_does_not_wait_long_for_the_peer() {
        let mut client = connect(1 << 16);
        client.send(&[TEXT, 0]).await;
        assert_eq!(
            client.frame().await,
            (CLOSE, 1002u16.to_be_bytes().to_vec())
        );
        // The peer keeps its side open
        let started = Instant::now();
        assert_eq!(client.session.await.unwrap(), End::Close(1002));
        assert_eq!(started.elapsed(), CLOSE_TIMEOUT);
    }

    #[tokio::test]
    async fn server_shutdown_closes_with_1001() {
        let mut client = connect(1 << 16);
        client.send(&masked(TEXT, b"before")).await;
        assert_eq!(client.frame().await, (TEXT, b"before".to_vec()));
        client.stop.send(true).unwrap();
        assert_eq!(client.closed_with(1001).await, End::Close(1001));
    }

    #[tokio::test]
    async fn session_started_during_shutdown_closes_at_once() {
        let (io, server) = tokio::io::duplex(1 << 16);
        let (stop, stopping) = watch::channel(true);
        let session = tokio::spawn(session(server, App::Echo, Reply::default(), stopping));
        let client = Client { io, stop, session };
        assert_eq!(client.closed_with(1001).await, End::Close(1001));
    }

    #[tokio::test(start_paused = true)]
    async fn silent_peer_is_pinged_then_closed() {
        let mut client = connect(1 << 16);
        let started = Instant::now();
        assert_eq!(client.frame().await, (PING, Vec::new()));
        assert_eq!(started.elapsed(), PING_INTERVAL);
        assert_eq!(client.frame().await, (PING, Vec::new()));
        assert_eq!(started.elapsed(), PING_INTERVAL * 2);
        assert_eq!(
            client.frame().await,
            (CLOSE, 1001u16.to_be_bytes().to_vec())
        );
        assert_eq!(started.elapsed(), PING_INTERVAL * 3);
        drop(client.io);
        assert_eq!(client.session.await.unwrap(), End::Close(1001));
    }

    #[tokio::test(start_paused = true)]
    async fn peer_that_answers_pings_stays() {
        let mut client = connect(1 << 16);
        for _ in 0..5 {
            assert_eq!(client.frame().await, (PING, Vec::new()));
            client.send(&masked(PONG, &[])).await;
        }
        client.send(&masked(TEXT, b"alive")).await;
        assert_eq!(client.frame().await, (TEXT, b"alive".to_vec()));
    }

    #[tokio::test(start_paused = true)]
    async fn slow_frame_counts_as_a_sign_of_life() {
        let mut client = connect(1 << 16);
        let frame = masked(TEXT, b"slowly");
        // One byte every 2 s: slow, but within the time a message has
        for byte in &frame {
            client.send(&[*byte]).await;
            tokio::time::sleep(Duration::from_secs(2)).await;
        }
        assert_eq!(client.frame().await, (TEXT, b"slowly".to_vec()));
    }

    #[tokio::test(start_paused = true)]
    async fn message_that_is_not_finished_in_time_closes_the_connection() {
        let mut client = connect(1 << 16);
        // The first fragment of a message whose end never comes
        client.send(&masked(TEXT & 0x7F, b"slowly")).await;
        let started = Instant::now();
        // Pings in between do not buy time
        tokio::time::sleep(Duration::from_secs(10)).await;
        client.send(&masked(PING, b"")).await;
        assert_eq!(client.frame().await, (PONG, Vec::new()));
        let (opcode, payload) = client.frame().await;
        assert_eq!((opcode, &payload[..2]), (CLOSE, &1008u16.to_be_bytes()[..]));
        assert_eq!(started.elapsed(), MESSAGE_TIMEOUT);
    }

    #[tokio::test(start_paused = true)]
    async fn pings_alone_never_count_as_an_unfinished_message() {
        let mut client = connect(1 << 16);
        for _ in 0..5 {
            client.send(&masked(PING, b"still here")).await;
            assert_eq!(client.frame().await, (PONG, b"still here".to_vec()));
            tokio::time::sleep(Duration::from_secs(20)).await;
        }
        client.send(&masked(TEXT, b"hello")).await;
        assert_eq!(client.frame().await, (TEXT, b"hello".to_vec()));
    }

    /// Every ping is answered, and the answers of a peer that reads nothing
    /// pile up. The server must not read pings faster than pongs go out.
    #[tokio::test(start_paused = true)]
    async fn pings_are_not_read_while_pongs_wait() {
        const FLOOD: usize = 100_000;
        let Client {
            mut io,
            stop,
            mut session,
        } = connect(1024);
        let ping = masked(PING, &[7; 100]);
        let started = Instant::now();
        let mut sent = 0;
        let end = {
            let flood = async {
                while sent < FLOOD && io.write_all(&ping).await.is_ok() {
                    sent += 1;
                }
                std::future::pending::<()>().await
            };
            tokio::select! {
                end = &mut session => end.unwrap(),
                () = flood => unreachable!(),
            }
        };
        drop(stop);
        // What fits the stream's buffers and one read, not the whole flood
        assert!(sent < 1000, "{sent} pings were read");
        assert_eq!(end, End::Gone);
        assert_eq!(started.elapsed(), SEND_TIMEOUT);
    }

    #[tokio::test(start_paused = true)]
    async fn peer_that_stops_reading_is_dropped() {
        let mut client = connect(1024);
        // The echo does not fit the stream's buffer and nobody reads it
        client.send(&masked(BINARY, &[0; 8192])).await;
        let started = Instant::now();
        assert_eq!((&mut client.session).await.unwrap(), End::Gone);
        assert_eq!(started.elapsed(), SEND_TIMEOUT);
    }

    #[tokio::test(start_paused = true)]
    async fn shutdown_does_not_wait_for_a_peer_that_stops_reading() {
        let mut client = connect(1024);
        client.send(&masked(BINARY, &[0; 8192])).await;
        tokio::time::sleep(Duration::from_secs(1)).await;
        let started = Instant::now();
        client.stop.send(true).unwrap();
        assert_eq!((&mut client.session).await.unwrap(), End::Close(1001));
        assert_eq!(started.elapsed(), CLOSE_TIMEOUT);
    }
}
