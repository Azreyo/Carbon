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
use hyper_util::rt::{TokioExecutor, TokioIo, TokioTimer};
use rustls::ServerConfig;
use rustls::pki_types::pem::PemObject;
use rustls::pki_types::{CertificateDer, PrivateKeyDer};
use socket2::{Domain, Protocol, Socket, Type};
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt, ReadBuf};
use tokio::net::{TcpListener, TcpStream};
use tokio::signal::unix::{SignalKind, signal};
use tokio::sync::{OwnedSemaphorePermit, Semaphore, watch};
use tokio::time::Sleep;
use tokio_rustls::TlsAcceptor;

use crate::config::Config;
use crate::http::{self, Conn, Kernel};
use crate::logging::Category;
use crate::{log_debug, log_info, log_warn};

/// Idle time allowed between two requests on an HTTP/1.x connection.
const KEEP_ALIVE_TIMEOUT: Duration = Duration::from_secs(5);
/// Time allowed to deliver a full header block.
const REQUEST_HEADER_TIMEOUT: Duration = Duration::from_secs(10);
/// Time allowed for the peer to take data that is waiting to be sent.
const SEND_TIMEOUT: Duration = Duration::from_secs(30);
const TLS_HANDSHAKE_TIMEOUT: Duration = Duration::from_secs(10);
/// An HTTP/2 connection with no stream open for this long gets GOAWAY.
const HTTP2_IDLE_TIMEOUT: Duration = Duration::from_secs(30);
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
    drive(
        connection,
        |c| c.graceful_shutdown(),
        &conn,
        stopped,
        KEEP_ALIVE_TIMEOUT,
        true,
    )
    .await;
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
    let mut builder = http2::Builder::new(TokioExecutor::new());
    builder
        .timer(TokioTimer::new())
        .max_concurrent_streams(HTTP2_MAX_STREAMS)
        .max_header_list_size(MAX_HEADER_BYTES as u32);
    let connection = builder.serve_connection(io, service);
    drive(
        connection,
        |c| c.graceful_shutdown(),
        &conn,
        stopped,
        HTTP2_IDLE_TIMEOUT,
        false,
    )
    .await;
}

/// Runs a connection to its end. When it has been idle for `idle_limit` or
/// the server is stopping, it is told to finish what is in flight and close.
async fn drive<C>(
    connection: C,
    finish: fn(Pin<&mut C>),
    conn: &Conn,
    mut stopped: watch::Receiver<bool>,
    idle_limit: Duration,
    idle_after_first_request: bool,
) where
    C: Future<Output = hyper::Result<()>>,
{
    let mut connection = pin!(connection);
    let mut idle = pin!(idle_for(conn, idle_limit, idle_after_first_request));
    let mut closing = false;
    loop {
        tokio::select! {
            result = connection.as_mut() => {
                if let Err(err) = result {
                    log_debug!(Category::Network, "connection from {} ended: {err}", conn.ip);
                }
                return;
            }
            _ = &mut idle, if !closing => {
                closing = true;
                finish(connection.as_mut());
            }
            _ = stopped.changed(), if !closing => {
                closing = true;
                finish(connection.as_mut());
            }
        }
    }
}

/// Resolves once the connection has had no request in flight and no bytes
/// moving for `limit`.
async fn idle_for(conn: &Conn, limit: Duration, after_first_request: bool) {
    loop {
        let quiet = conn.active.load(Ordering::Relaxed) == 0
            && (!after_first_request || conn.requests.load(Ordering::Relaxed) > 0);
        let idle = Duration::from_millis(conn.idle_ms());
        if quiet && idle >= limit {
            return;
        }
        // A busy connection is looked at again soon, so the limit is not overshot by much
        let wait = if quiet {
            limit - idle
        } else {
            limit.min(Duration::from_secs(1))
        };
        tokio::time::sleep(wait.max(Duration::from_millis(20))).await;
    }
}

/// A stream that records activity for the idle timeout and fails a write
/// the peer does not take within `SEND_TIMEOUT`.
struct TimedIo<S> {
    inner: S,
    conn: Arc<Conn>,
    stalled: Option<Pin<Box<Sleep>>>,
    /// Bytes already taken from the stream, handed out before reading on.
    prefix: Vec<u8>,
    prefix_pos: usize,
}

impl<S> TimedIo<S> {
    fn new(inner: S, conn: Arc<Conn>) -> Self {
        TimedIo {
            inner,
            conn,
            stalled: None,
            prefix: Vec::new(),
            prefix_pos: 0,
        }
    }

    fn with_prefix(inner: S, conn: Arc<Conn>, prefix: Vec<u8>) -> Self {
        TimedIo {
            inner,
            conn,
            stalled: None,
            prefix,
            prefix_pos: 0,
        }
    }

    /// Handles the result of a write or flush. `wrote` says whether bytes
    /// went out: only that counts as activity, a flush with nothing to send
    /// must not restart the idle timeout.
    fn written<T>(
        &mut self,
        cx: &mut Context<'_>,
        result: Poll<io::Result<T>>,
        wrote: bool,
    ) -> Poll<io::Result<T>> {
        match result {
            Poll::Ready(result) => {
                self.stalled = None;
                if wrote {
                    self.conn.touch();
                }
                Poll::Ready(result)
            }
            Poll::Pending => {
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
        let result = Pin::new(&mut self.inner).poll_write(cx, data);
        let wrote = matches!(result, Poll::Ready(Ok(n)) if n > 0);
        self.written(cx, result, wrote)
    }

    fn poll_write_vectored(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        bufs: &[io::IoSlice<'_>],
    ) -> Poll<io::Result<usize>> {
        let result = Pin::new(&mut self.inner).poll_write_vectored(cx, bufs);
        let wrote = matches!(result, Poll::Ready(Ok(n)) if n > 0);
        self.written(cx, result, wrote)
    }

    fn is_write_vectored(&self) -> bool {
        self.inner.is_write_vectored()
    }

    fn poll_flush(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        let result = Pin::new(&mut self.inner).poll_flush(cx);
        self.written(cx, result, false)
    }

    fn poll_shutdown(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.inner).poll_shutdown(cx)
    }
}
