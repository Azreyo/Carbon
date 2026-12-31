//! Listeners and connections: accept, TLS handshake, protocol selection, the
//! timeouts every connection lives under, and shutdown.

use std::future::Future;
use std::io;
use std::net::{IpAddr, Ipv4Addr, SocketAddr};
use std::pin::{Pin, pin};
use std::sync::Arc;
use std::sync::atomic::Ordering;
use std::task::{Context, Poll};
use std::time::Duration;

use hyper::server::conn::{http1, http2};
use hyper::service::service_fn;
use hyper_util::rt::{TokioIo, TokioTimer};
use rustls::ServerConfig;
use rustls::pki_types::pem::PemObject;
use rustls::pki_types::{CertificateDer, PrivateKeyDer};
use socket2::{Domain, Protocol, Socket, Type};
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt, ReadBuf};
use tokio::net::{TcpListener, TcpStream};
use tokio::signal::unix::{SignalKind, signal};
use tokio::sync::{OwnedSemaphorePermit, Semaphore, watch};
use tokio::time::{Instant, Sleep};
use tokio_rustls::TlsAcceptor;

use crate::config::Config;
use crate::http::{self, Conn, Kernel, STREAM, StreamClock};
use crate::logging::Category;
use crate::{log_debug, log_info, log_warn};

/// Idle time allowed between two requests on an HTTP/1.x connection.
const KEEP_ALIVE_TIMEOUT: Duration = Duration::from_secs(5);
/// Time allowed to deliver a full header block.
const REQUEST_HEADER_TIMEOUT: Duration = Duration::from_secs(10);
/// Time allowed for the peer to take data that is waiting to be sent.
const SEND_TIMEOUT: Duration = Duration::from_secs(30);
/// What the peer has to take in every `SEND_TIMEOUT` while data is waiting.
/// A peer that reads a few bytes now and then is as stuck as one that reads
/// nothing, and holds the response just as long.
const MIN_SEND_BYTES: usize = 16 * 1024;
/// A pause this long between two writes means the server had nothing to
/// send in between: the peer was not what held the data up.
const SEND_PAUSE: Duration = Duration::from_secs(1);
const TLS_HANDSHAKE_TIMEOUT: Duration = Duration::from_secs(10);
/// An HTTP/2 connection with no stream open for this long gets GOAWAY.
const HTTP2_IDLE_TIMEOUT: Duration = Duration::from_secs(30);
/// Time an HTTP/2 client has to take the next piece (`http::STREAM_PIECE`)
/// of a response on one stream. Longer than `SEND_TIMEOUT`, because the
/// streams of a connection share its bandwidth.
const HTTP2_STREAM_TIMEOUT: Duration = Duration::from_secs(60);
/// Response data HTTP/2 keeps ready per stream beyond what the client's
/// window allows to send.
const HTTP2_SEND_BUFFER: usize = 64 * 1024;
/// A connection that was told to close and has no request in flight is
/// dropped after this long, whether the peer agreed or not.
const CLOSE_TIMEOUT: Duration = Duration::from_secs(10);
/// How long shutdown waits for responses in flight.
const SHUTDOWN_GRACE: Duration = Duration::from_secs(5);

const LISTEN_BACKLOG: i32 = 1024;
const HTTP2_MAX_STREAMS: u32 = 100;
const MAX_HEADER_BYTES: usize = 16384;

/// Loads the certificate chain and key and builds the TLS acceptor.
pub fn tls_acceptor(config: &Config) -> Result<TlsAcceptor, String> {
    let certs = CertificateDer::pem_file_iter(&config.ssl_cert_path)
        .and_then(Iterator::collect::<Result<Vec<_>, _>>)
        .map_err(|e| format!("Cannot load certificate {}: {e}", config.ssl_cert_path))?;
    if certs.is_empty() {
        return Err(format!("No certificate found in {}", config.ssl_cert_path));
    }
    let key = PrivateKeyDer::from_pem_file(&config.ssl_key_path)
        .map_err(|e| format!("Cannot load private key {}: {e}", config.ssl_key_path))?;

    let provider = Arc::new(rustls::crypto::aws_lc_rs::default_provider());
    let mut tls = ServerConfig::builder_with_provider(provider)
        .with_safe_default_protocol_versions()
        .map_err(|e| format!("TLS setup failed: {e}"))?
        .with_no_client_auth()
        .with_single_cert(certs, key)
        .map_err(|e| format!("Certificate and key cannot be used: {e}"))?;
    if config.enable_http2 {
        tls.alpn_protocols.push(b"h2".to_vec());
    }
    tls.alpn_protocols.push(b"http/1.1".to_vec());
    Ok(TlsAcceptor::from(Arc::new(tls)))
}

fn bind(port: u16) -> io::Result<TcpListener> {
    let socket = Socket::new(Domain::IPV4, Type::STREAM, Some(Protocol::TCP))?;
    socket.set_reuse_address(true)?;
    socket.set_nonblocking(true)?;
    socket.bind(&SocketAddr::from((Ipv4Addr::UNSPECIFIED, port)).into())?;
    socket.listen(LISTEN_BACKLOG)?;
    TcpListener::from_std(socket.into())
}

/// Binds the listeners and serves until SIGINT or SIGTERM.
pub async fn run(
    kernel: Arc<Kernel>,
    tls: Option<TlsAcceptor>,
    stop: watch::Sender<bool>,
) -> io::Result<()> {
    let config = &kernel.config;
    // Bind everything first so a port clash fails fast
    let http = bind(config.port).map_err(|e| {
        io::Error::new(
            e.kind(),
            format!("Cannot listen on port {}: {e}", config.port),
        )
    })?;
    let https = match &tls {
        Some(_) => Some(bind(config.https_port).map_err(|e| {
            io::Error::new(
                e.kind(),
                format!("Cannot listen on port {}: {e}", config.https_port),
            )
        })?),
        None => None,
    };
    let mut interrupt = signal(SignalKind::interrupt())?;
    let mut terminate = signal(SignalKind::terminate())?;

    let permits = Arc::new(Semaphore::new(config.max_connections.max(1)));
    let stopped = stop.subscribe();

    tokio::spawn(accept_loop(
        Arc::clone(&kernel),
        http,
        None,
        Arc::clone(&permits),
        stopped.clone(),
    ));
    if let (Some(listener), Some(acceptor)) = (https, tls) {
        tokio::spawn(accept_loop(
            Arc::clone(&kernel),
            listener,
            Some(acceptor),
            Arc::clone(&permits),
            stopped.clone(),
        ));
    }
    drop(stopped);
    log_info!(
        Category::General,
        "Carbon listening on port {}{}",
        config.port,
        if config.use_https {
            " (HTTPS enabled)"
        } else {
            ""
        }
    );

    tokio::select! {
        _ = interrupt.recv() => {}
        _ = terminate.recv() => {}
    }
    log_info!(Category::General, "Shutting down");
    let _ = stop.send(true);

    // Every connection holds a permit; all of them back means all are closed
    let all = config.max_connections.max(1) as u32;
    if tokio::time::timeout(SHUTDOWN_GRACE, permits.acquire_many(all))
        .await
        .is_err()
    {
        log_warn!(
            Category::Network,
            "Closing connections that did not finish in time"
        );
    }
    Ok(())
}

async fn accept_loop(
    kernel: Arc<Kernel>,
    listener: TcpListener,
    tls: Option<TlsAcceptor>,
    permits: Arc<Semaphore>,
    mut stopped: watch::Receiver<bool>,
) {
    loop {
        let accepted = tokio::select! {
            _ = stopped.changed() => return,
            accepted = listener.accept() => accepted,
        };
        let (stream, peer) = match accepted {
            Ok(accepted) => accepted,
            Err(err) => {
                log_warn!(Category::Network, "accept failed: {err}");
                // Out of descriptors: give connections time to close
                tokio::time::sleep(Duration::from_millis(100)).await;
                continue;
            }
        };
        let Ok(permit) = Arc::clone(&permits).try_acquire_owned() else {
            log_warn!(
                Category::Network,
                "Connection limit reached, refusing {}",
                peer.ip()
            );
            if tls.is_none() {
                let _ = stream.try_write(
                    b"HTTP/1.1 503 Service Unavailable\r\nContent-Length: 0\r\nConnection: close\r\n\r\n",
                );
            }
            continue;
        };
        let _ = stream.set_nodelay(true);
        tokio::spawn(connection(
            Arc::clone(&kernel),
            stream,
            peer.ip(),
            tls.clone(),
            stopped.clone(),
            permit,
        ));
    }
}

async fn connection(
    kernel: Arc<Kernel>,
    stream: TcpStream,
    ip: IpAddr,
    tls: Option<TlsAcceptor>,
    stopped: watch::Receiver<bool>,
    permit: OwnedSemaphorePermit,
) {
    let conn = Arc::new(Conn::new(ip, tls.is_some(), permit));
    let Some(acceptor) = tls else {
        return serve_http1(kernel, conn, stream, stopped).await;
    };

    let stream = match tokio::time::timeout(TLS_HANDSHAKE_TIMEOUT, acceptor.accept(stream)).await {
        Ok(Ok(stream)) => stream,
        Ok(Err(err)) => {
            log_debug!(Category::Ssl, "TLS handshake with {ip} failed: {err}");
            return;
        }
        Err(_) => {
            log_debug!(Category::Ssl, "TLS handshake with {ip} timed out");
            return;
        }
    };
    if stream.get_ref().1.alpn_protocol() == Some(b"h2") {
        serve_http2(kernel, conn, stream, stopped).await;
    } else {
        serve_http1(kernel, conn, stream, stopped).await;
    }
}

/// Longest request line looked at before hyper takes over.
const MAX_FIRST_LINE: usize = 8192;

/// Checks the first request line the way the C server does, for the two
/// cases hyper answers differently: an empty line (hyper skips it and waits)
/// and an HTTP version other than 1.x (hyper says 400). Returns the status to
/// refuse the connection with, if any.
fn first_line_status(line: &[u8]) -> Option<(u16, &'static str)> {
    let line = line.strip_suffix(b"\n")?;
    let line = line.strip_suffix(b"\r").unwrap_or(line);
    if line.is_empty() {
        return Some((400, "Bad Request"));
    }
    let mut parts = line.splitn(3, |&b| b == b' ');
    let (_method, _target, version) = (parts.next()?, parts.next()?, parts.next()?);
    let supported =
        version.len() == 8 && version.starts_with(b"HTTP/1.") && version[7].is_ascii_digit();
    (!supported).then_some((505, "HTTP Version Not Supported"))
}

async fn serve_http1<S>(
    kernel: Arc<Kernel>,
    conn: Arc<Conn>,
    mut stream: S,
    stopped: watch::Receiver<bool>,
) where
    S: AsyncRead + AsyncWrite + Unpin + Send + 'static,
{
    // Read the first request line, check it, then hand it to hyper with the rest
    let mut first = Vec::with_capacity(256);
    let read_line = async {
        let mut chunk = [0u8; 1024];
        while !first.contains(&b'\n') && first.len() < MAX_FIRST_LINE {
            match stream.read(&mut chunk).await {
                Ok(0) | Err(_) => return false,
                Ok(n) => first.extend_from_slice(&chunk[..n]),
            }
        }
        true
    };
    if !matches!(
        tokio::time::timeout(REQUEST_HEADER_TIMEOUT, read_line).await,
        Ok(true)
    ) {
        return;
    }
    let line_end = first
        .iter()
        .position(|&b| b == b'\n')
        .map_or(first.len(), |i| i + 1);
    if let Some((status, reason)) = first_line_status(&first[..line_end]) {
        log_info!(Category::Http, "{} malformed request -> {status}", conn.ip);
        let body = format!("{status} {reason}\n");
        let response = format!(
            "HTTP/1.1 {status} {reason}\r\nContent-Type: text/plain; charset=utf-8\r\n\
             Content-Length: {}\r\nConnection: close\r\n\r\n{body}",
            body.len()
        );
        let _ = tokio::time::timeout(SEND_TIMEOUT, async {
            stream.write_all(response.as_bytes()).await?;
            stream.shutdown().await
        })
        .await;
        return;
    }

    let io = TokioIo::new(TimedIo::with_prefix(stream, Arc::clone(&conn), first));
    let service = service_fn({
        let conn = Arc::clone(&conn);
        move |request| http::handle(Arc::clone(&kernel), Arc::clone(&conn), request)
    });
    let mut builder = http1::Builder::new();
    builder
        .timer(TokioTimer::new())
        .header_read_timeout(REQUEST_HEADER_TIMEOUT)
        .title_case_headers(true)
        .max_buf_size(MAX_HEADER_BYTES);
    let connection = builder.serve_connection(io, service).with_upgrades();
    // Before the first request only the header timeout applies
    let idle = Idle {
        first: None,
        limit: KEEP_ALIVE_TIMEOUT,
        bytes_count: true,
    };
    drive(connection, |c| c.graceful_shutdown(), &conn, stopped, idle).await;
}

async fn serve_http2<S>(
    kernel: Arc<Kernel>,
    conn: Arc<Conn>,
    stream: S,
    stopped: watch::Receiver<bool>,
) where
    S: AsyncRead + AsyncWrite + Unpin + Send + 'static,
{
    let io = TokioIo::new(TimedIo::new(stream, Arc::clone(&conn)));
    let service = service_fn({
        let conn = Arc::clone(&conn);
        move |request| http::handle(Arc::clone(&kernel), Arc::clone(&conn), request)
    });
    let mut builder = http2::Builder::new(StreamExecutor);
    builder
        .timer(TokioTimer::new())
        .max_concurrent_streams(HTTP2_MAX_STREAMS)
        .max_header_list_size(MAX_HEADER_BYTES as u32)
        .max_send_buf_size(HTTP2_SEND_BUFFER);
    let connection = builder.serve_connection(io, service);
    // The TLS handshake is done: the time for the first request starts now.
    // PING and other frames that belong to no request do not count as use.
    conn.mark_quiet();
    let idle = Idle {
        first: Some(REQUEST_HEADER_TIMEOUT),
        limit: HTTP2_IDLE_TIMEOUT,
        bytes_count: false,
    };
    drive(connection, |c| c.graceful_shutdown(), &conn, stopped, idle).await;
}

/// Runs the task of every HTTP/2 stream under a watch on its response body.
#[derive(Clone)]
struct StreamExecutor;

impl<F> hyper::rt::Executor<F> for StreamExecutor
where
    F: Future + Send + 'static,
{
    fn execute(&self, future: F) {
        tokio::spawn(Watched {
            future: Some(Box::pin(future)),
            clock: Arc::new(StreamClock::default()),
            timer: None,
        });
    }
}

/// The task of one HTTP/2 stream: the request's service, then the transfer
/// of the response body. It ends the stream when the client has not taken a
/// piece of the body within `HTTP2_STREAM_TIMEOUT`. Dropping the task resets
/// the stream and frees what the response holds.
struct Watched<F> {
    future: Option<Pin<Box<F>>>,
    clock: Arc<StreamClock>,
    timer: Option<Pin<Box<Sleep>>>,
}

impl<F: Future> Future for Watched<F> {
    type Output = ();

    fn poll(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<()> {
        let this = &mut *self;
        let Some(future) = this.future.as_mut() else {
            return Poll::Ready(());
        };
        let polled = STREAM.sync_scope(Arc::clone(&this.clock), || future.as_mut().poll(cx));
        if polled.is_ready() {
            this.future = None;
            return Poll::Ready(());
        }
        let Some(since) = this.clock.waiting_since() else {
            this.timer = None;
            return Poll::Pending;
        };
        let deadline = since + HTTP2_STREAM_TIMEOUT;
        let timer = match &mut this.timer {
            Some(timer) => {
                if timer.deadline() != deadline {
                    timer.as_mut().reset(deadline);
                }
                timer
            }
            none => none.insert(Box::pin(tokio::time::sleep_until(deadline))),
        };
        if timer.as_mut().poll(cx).is_pending() {
            return Poll::Pending;
        }
        log_debug!(
            Category::Network,
            "HTTP/2 stream reset: the client did not take the response"
        );
        this.future = None;
        this.timer = None;
        Poll::Ready(())
    }
}

/// When a connection counts as unused.
struct Idle {
    /// Time allowed for the first request. `None`: something else limits it.
    first: Option<Duration>,
    /// Time allowed between requests.
    limit: Duration,
    /// Whether bytes moving on the connection count as use. Not on HTTP/2,
    /// where a client can send frames for ever without asking for anything.
    bytes_count: bool,
}

/// Runs a connection to its end. When it has been idle or the server is
/// stopping, it is told to finish what is in flight and close. From then on
/// it has `CLOSE_TIMEOUT` without a request in flight to do so: a peer that
/// does not answer (HTTP/2 waits for the answer to a PING before it closes)
/// does not keep its place among `max_connections`.
async fn drive<C>(
    connection: C,
    finish: fn(Pin<&mut C>),
    conn: &Conn,
    mut stopped: watch::Receiver<bool>,
    idle: Idle,
) where
    C: Future<Output = hyper::Result<()>>,
{
    let mut connection = pin!(connection);
    let ended = |result: hyper::Result<()>| {
        if let Err(err) = result {
            log_debug!(
                Category::Network,
                "connection from {} ended: {err}",
                conn.ip
            );
        }
    };
    tokio::select! {
        result = connection.as_mut() => return ended(result),
        _ = idle_for(conn, &idle) => {}
        _ = stopped.changed() => {}
    }
    finish(connection.as_mut());
    tokio::select! {
        result = connection.as_mut() => ended(result),
        _ = quiet_for(conn, CLOSE_TIMEOUT) => {
            log_debug!(Category::Network, "connection from {} did not close in time", conn.ip);
        }
    }
}

/// Resolves once the connection has been unused for as long as `idle` allows.
async fn idle_for(conn: &Conn, idle: &Idle) {
    loop {
        let first = conn.requests.load(Ordering::Relaxed) == 0;
        let limit = if first { idle.first } else { Some(idle.limit) };
        let unused = match conn.quiet_for() {
            Some(_) if idle.bytes_count => Some(Duration::from_millis(conn.idle_ms())),
            quiet => quiet,
        };
        // A connection in use is looked at again soon, so the limit is not overshot by much
        let wait = match (limit, unused) {
            (Some(limit), Some(unused)) if unused >= limit => return,
            (Some(limit), Some(unused)) => limit - unused,
            _ => idle.limit.min(Duration::from_secs(1)),
        };
        tokio::time::sleep(wait.max(Duration::from_millis(20))).await;
    }
}

/// Resolves once no request has been in flight for `limit`, counted from now.
async fn quiet_for(conn: &Conn, limit: Duration) {
    let began = Instant::now();
    loop {
        let wait = match conn.quiet_for() {
            Some(quiet) => {
                let quiet = quiet.min(began.elapsed());
                if quiet >= limit {
                    return;
                }
                limit - quiet
            }
            None => limit.min(Duration::from_secs(1)),
        };
        tokio::time::sleep(wait.max(Duration::from_millis(20))).await;
    }
}

/// A stream that records activity for the idle timeout and fails a write
/// the peer does not take fast enough: at least `MIN_SEND_BYTES` in every
/// `SEND_TIMEOUT` while data is waiting for it.
struct TimedIo<S> {
    inner: S,
    conn: Arc<Conn>,
    /// Set while the peer holds data up.
    slow: Option<Slow>,
    /// Bytes already taken from the stream, handed out before reading on.
    prefix: Vec<u8>,
    prefix_pos: usize,
}

/// A period in which the peer did not take everything it was offered.
struct Slow {
    /// When the period is judged.
    timer: Pin<Box<Sleep>>,
    /// What the peer took in it.
    bytes: usize,
    /// When the peer last took all it was offered. If the next write follows
    /// at once, the data was waiting for the peer all along.
    caught_up: Option<Instant>,
}

impl<S> TimedIo<S> {
    fn new(inner: S, conn: Arc<Conn>) -> Self {
        Self::with_prefix(inner, conn, Vec::new())
    }

    fn with_prefix(inner: S, conn: Arc<Conn>, prefix: Vec<u8>) -> Self {
        TimedIo {
            inner,
            conn,
            slow: None,
            prefix,
            prefix_pos: 0,
        }
    }

    /// Called before every write: ends the slow period if the server paused
    /// by itself since the peer caught up.
    fn before_write(&mut self) {
        if let Some(slow) = &mut self.slow {
            match slow.caught_up.take() {
                Some(at) if at.elapsed() >= SEND_PAUSE => self.slow = None,
                _ => {}
            }
        }
    }

    /// Handles the result of a write or flush. `wrote` is the number of
    /// bytes that went out: only that counts as activity, a flush with
    /// nothing to send must not restart the idle timeout. `all` says whether
    /// the peer took everything it was offered.
    fn written<T>(
        &mut self,
        cx: &mut Context<'_>,
        result: Poll<io::Result<T>>,
        wrote: usize,
        all: bool,
    ) -> Poll<io::Result<T>> {
        match result {
            Poll::Ready(result) => {
                if wrote > 0 {
                    self.conn.touch();
                }
                if let Some(slow) = &mut self.slow {
                    slow.bytes = slow.bytes.saturating_add(wrote);
                    if all && slow.caught_up.is_none() {
                        slow.caught_up = Some(Instant::now());
                    }
                }
                Poll::Ready(result)
            }
            Poll::Pending => {
                let slow = self.slow.get_or_insert_with(|| Slow {
                    timer: Box::pin(tokio::time::sleep(SEND_TIMEOUT)),
                    bytes: 0,
                    caught_up: None,
                });
                slow.caught_up = None;
                while slow.timer.as_mut().poll(cx).is_ready() {
                    if slow.bytes < MIN_SEND_BYTES {
                        self.slow = None;
                        return Poll::Ready(Err(io::ErrorKind::TimedOut.into()));
                    }
                    slow.bytes = 0;
                    slow.timer.as_mut().reset(Instant::now() + SEND_TIMEOUT);
                }
                Poll::Pending
            }
        }
    }
}

impl<S: AsyncRead + Unpin> AsyncRead for TimedIo<S> {
    fn poll_read(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        if self.prefix_pos < self.prefix.len() && buf.remaining() > 0 {
            let this = &mut *self;
            let n = (this.prefix.len() - this.prefix_pos).min(buf.remaining());
            buf.put_slice(&this.prefix[this.prefix_pos..this.prefix_pos + n]);
            this.prefix_pos += n;
            if this.prefix_pos == this.prefix.len() {
                this.prefix = Vec::new();
                this.prefix_pos = 0;
            }
            return Poll::Ready(Ok(()));
        }
        let before = buf.filled().len();
        let result = Pin::new(&mut self.inner).poll_read(cx, buf);
        if buf.filled().len() > before {
            self.conn.touch();
        }
        result
    }
}

impl<S: AsyncWrite + Unpin> AsyncWrite for TimedIo<S> {
    fn poll_write(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        data: &[u8],
    ) -> Poll<io::Result<usize>> {
        self.before_write();
        let result = Pin::new(&mut self.inner).poll_write(cx, data);
        let wrote = match result {
            Poll::Ready(Ok(n)) => n,
            _ => 0,
        };
        self.written(cx, result, wrote, wrote == data.len())
    }

    fn poll_write_vectored(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        bufs: &[io::IoSlice<'_>],
    ) -> Poll<io::Result<usize>> {
        self.before_write();
        let result = Pin::new(&mut self.inner).poll_write_vectored(cx, bufs);
        let wrote = match result {
            Poll::Ready(Ok(n)) => n,
            _ => 0,
        };
        let offered: usize = bufs.iter().map(|buf| buf.len()).sum();
        self.written(cx, result, wrote, wrote == offered)
    }

    fn is_write_vectored(&self) -> bool {
        self.inner.is_write_vectored()
    }

    fn poll_flush(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        let result = Pin::new(&mut self.inner).poll_flush(cx);
        let all = matches!(result, Poll::Ready(Ok(())));
        self.written(cx, result, 0, all)
    }

    fn poll_shutdown(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.inner).poll_shutdown(cx)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// A peer that takes `burst` bytes at once and `rate` bytes a second
    /// after that, or one that makes every write wait for `hiccup` first.
    struct Peer {
        burst: usize,
        rate: usize,
        hiccup: Option<Duration>,
        start: Instant,
        taken: usize,
        wait: Option<Pin<Box<Sleep>>>,
    }

    impl Peer {
        fn new(burst: usize, rate: usize) -> Self {
            Peer {
                burst,
                rate,
                hiccup: None,
                start: Instant::now(),
                taken: 0,
                wait: None,
            }
        }
    }

    impl AsyncWrite for Peer {
        fn poll_write(
            mut self: Pin<&mut Self>,
            cx: &mut Context<'_>,
            data: &[u8],
        ) -> Poll<io::Result<usize>> {
            let this = &mut *self;
            if let Some(hiccup) = this.hiccup {
                let wait = this
                    .wait
                    .get_or_insert_with(|| Box::pin(tokio::time::sleep(hiccup)));
                if wait.as_mut().poll(cx).is_pending() {
                    return Poll::Pending;
                }
                this.wait = None;
                return Poll::Ready(Ok(data.len()));
            }
            let earned = this.start.elapsed().as_millis() as usize * this.rate / 1000;
            let room = (this.burst + earned).saturating_sub(this.taken);
            if room == 0 {
                // A peer that takes nothing never wakes the writer
                if this.rate > 0 {
                    let mut wait = Box::pin(tokio::time::sleep(Duration::from_millis(100)));
                    let _ = wait.as_mut().poll(cx);
                    this.wait = Some(wait);
                }
                return Poll::Pending;
            }
            let n = room.min(data.len());
            this.taken += n;
            Poll::Ready(Ok(n))
        }

        fn poll_flush(self: Pin<&mut Self>, _: &mut Context<'_>) -> Poll<io::Result<()>> {
            Poll::Ready(Ok(()))
        }

        fn poll_shutdown(self: Pin<&mut Self>, _: &mut Context<'_>) -> Poll<io::Result<()>> {
            Poll::Ready(Ok(()))
        }
    }

    fn timed(peer: Peer) -> TimedIo<Peer> {
        let permit = Arc::new(Semaphore::new(1)).try_acquire_owned().unwrap();
        let conn = Conn::new(IpAddr::V4(Ipv4Addr::LOCALHOST), false, permit);
        TimedIo::new(peer, Arc::new(conn))
    }

    /// Writes `bytes` in chunks the way a response body is written. Returns
    /// the outcome and the seconds it took.
    async fn send(io: &mut TimedIo<Peer>, bytes: usize) -> (io::Result<()>, u64) {
        let start = Instant::now();
        let chunk = vec![0u8; 8 * 1024];
        let mut left = bytes;
        while left > 0 {
            let n = left.min(chunk.len());
            if let Err(err) = io.write_all(&chunk[..n]).await {
                return (Err(err), start.elapsed().as_secs());
            }
            left -= n;
        }
        (Ok(()), start.elapsed().as_secs())
    }

    #[tokio::test(start_paused = true)]
    async fn a_peer_that_takes_nothing_is_cut_after_the_send_timeout() {
        let mut io = timed(Peer::new(0, 0));
        let (result, seconds) = send(&mut io, 1024).await;
        assert_eq!(result.unwrap_err().kind(), io::ErrorKind::TimedOut);
        assert_eq!(seconds, SEND_TIMEOUT.as_secs());
    }

    #[tokio::test(start_paused = true)]
    async fn a_peer_that_takes_a_few_bytes_now_and_then_is_cut_too() {
        // 100 bytes a second is progress in every second, and 3000 bytes in
        // a send timeout
        let mut io = timed(Peer::new(0, 100));
        let (result, seconds) = send(&mut io, 1024 * 1024).await;
        assert_eq!(result.unwrap_err().kind(), io::ErrorKind::TimedOut);
        assert_eq!(seconds, SEND_TIMEOUT.as_secs());

        // What it took at first does not pay for the time after
        let mut io = timed(Peer::new(512 * 1024, 100));
        let (result, seconds) = send(&mut io, 1024 * 1024).await;
        assert_eq!(result.unwrap_err().kind(), io::ErrorKind::TimedOut);
        assert_eq!(seconds, SEND_TIMEOUT.as_secs());
    }

    #[tokio::test(start_paused = true)]
    async fn a_slow_peer_that_keeps_taking_data_is_served() {
        // 2 KiB a second: 60 KiB in a send timeout
        let mut io = timed(Peer::new(0, 2048));
        let (result, seconds) = send(&mut io, 400 * 1024).await;
        assert!(result.is_ok(), "{result:?}");
        assert!(seconds >= 199, "{seconds}");

        // Just above the minimum
        let rate = MIN_SEND_BYTES / SEND_TIMEOUT.as_secs() as usize + 64;
        let mut io = timed(Peer::new(0, rate));
        let (result, _) = send(&mut io, 100 * 1024).await;
        assert!(result.is_ok(), "{result:?}");
    }

    #[tokio::test(start_paused = true)]
    async fn pauses_of_the_server_are_not_held_against_the_peer() {
        // Every write waits a moment for the peer and then goes out whole.
        // Little is sent, with long pauses in between: the peer is not slow.
        let mut peer = Peer::new(0, 0);
        peer.hiccup = Some(Duration::from_millis(200));
        let mut io = timed(peer);
        for _ in 0..6 {
            let (result, _) = send(&mut io, 100).await;
            assert!(result.is_ok(), "{result:?}");
            tokio::time::sleep(SEND_TIMEOUT + Duration::from_secs(10)).await;
        }
        assert!(
            io.slow.is_none()
                || io
                    .slow
                    .as_ref()
                    .is_some_and(|slow| slow.caught_up.is_some())
        );
    }

    /// `Conn` counts real time, so this test does too.
    #[tokio::test]
    async fn a_connection_is_unused_by_its_own_rule() {
        let permit = Arc::new(Semaphore::new(1)).try_acquire_owned().unwrap();
        let conn = Conn::new(IpAddr::V4(Ipv4Addr::LOCALHOST), true, permit);
        // HTTP/2: bytes that move do not count, and the first request has its own limit
        let idle = Idle {
            first: Some(Duration::from_millis(300)),
            limit: Duration::from_secs(30),
            bytes_count: false,
        };
        conn.mark_quiet();
        let start = Instant::now();
        let toucher = async {
            loop {
                tokio::time::sleep(Duration::from_millis(50)).await;
                conn.touch();
            }
        };
        tokio::select! {
            () = idle_for(&conn, &idle) => {}
            () = toucher => unreachable!(),
        }
        let took = start.elapsed();
        assert!(
            took >= Duration::from_millis(300) && took < Duration::from_secs(2),
            "{took:?}"
        );

        // HTTP/1.x: nothing but the header timeout limits the first request
        let idle = Idle {
            first: None,
            limit: Duration::from_millis(100),
            bytes_count: true,
        };
        let waited = tokio::time::timeout(Duration::from_millis(600), idle_for(&conn, &idle)).await;
        assert!(waited.is_err());
    }
}
