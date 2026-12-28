use std::ffi::OsStr;
use std::fmt;
use std::io;
use std::net::SocketAddr;
use std::pin::Pin;
use std::sync::Arc;
use std::task::{Context, Poll};
use std::time::Duration;

use tokio::io::{AsyncRead, AsyncWrite, ReadBuf};
use tokio::net::{TcpListener, TcpStream};
use tokio::sync::{OwnedSemaphorePermit, Semaphore, mpsc};
use tokio::time::{Instant, Sleep};
use tokio_rustls::server::{TlsAcceptor, TlsStream};

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Mode {
    Local,
    Connect,
    Space,
    Transport,
}

impl Mode {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Local => "local",
            Self::Connect => "connect",
            Self::Space => "space",
            Self::Transport => "transport",
        }
    }
}

impl fmt::Display for Mode {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

#[derive(Debug, PartialEq, Eq)]
pub enum ModeError {
    Missing,
    Unknown(String),
    InvalidUtf8,
}

impl fmt::Display for ModeError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Missing => write!(
                f,
                "no mode selected; pass `local`, `connect`, `space` or `transport` as the first argument or set HOME_HTTP_MODE"
            ),
            Self::Unknown(mode) => write!(
                f,
                "unknown mode '{mode}'; expected one of: local, connect, space, transport"
            ),
            Self::InvalidUtf8 => write!(f, "mode contains invalid UTF-8"),
        }
    }
}

impl std::error::Error for ModeError {}

fn parse(value: &OsStr) -> Result<Mode, ModeError> {
    let text = value.to_str().ok_or(ModeError::InvalidUtf8)?;
    match text {
        "local" => Ok(Mode::Local),
        "connect" => Ok(Mode::Connect),
        "space" => Ok(Mode::Space),
        "transport" => Ok(Mode::Transport),
        _ => Err(ModeError::Unknown(text.to_string())),
    }
}

/// Resolves the runtime mode from the first CLI argument, falling back to `HOME_HTTP_MODE`.
///
/// An invalid first argument is an error and never falls back to the environment variable.
pub fn resolve(cli_arg: Option<&OsStr>, env_value: Option<&OsStr>) -> Result<Mode, ModeError> {
    if let Some(value) = cli_arg {
        return parse(value);
    }
    if let Some(value) = env_value {
        return parse(value);
    }
    Err(ModeError::Missing)
}

// Both HTTPS modes use the same admission and I/O budgets. Upgrades and
// streaming responses keep their connection permit until the transport drops.
const MAX_TLS_CONNECTIONS: usize = 256;
const MAX_CONCURRENT_HANDSHAKES: usize = 128;
const MAX_PENDING_TLS_CONNECTIONS: usize = 64;
const HANDSHAKE_TIMEOUT: Duration = Duration::from_secs(10);
const FIRST_HEADER_TIMEOUT: Duration = Duration::from_secs(15);
const HTTP_IDLE_TIMEOUT: Duration = Duration::from_secs(60);

pub(crate) struct TlsListener {
    tcp: TcpListener,
    acceptor: TlsAcceptor,
    ready_tx: mpsc::Sender<(TlsConnection, SocketAddr)>,
    ready_rx: mpsc::Receiver<(TlsConnection, SocketAddr)>,
    handshakes: Arc<Semaphore>,
    connections: Arc<Semaphore>,
}

impl TlsListener {
    pub(crate) fn new(tcp: TcpListener, acceptor: TlsAcceptor) -> Self {
        let (ready_tx, ready_rx) = mpsc::channel(MAX_PENDING_TLS_CONNECTIONS);
        Self {
            tcp,
            acceptor,
            ready_tx,
            ready_rx,
            handshakes: Arc::new(Semaphore::new(MAX_CONCURRENT_HANDSHAKES)),
            connections: Arc::new(Semaphore::new(MAX_TLS_CONNECTIONS)),
        }
    }
}

impl axum::serve::Listener for TlsListener {
    type Io = TlsConnection;
    type Addr = SocketAddr;

    async fn accept(&mut self) -> (Self::Io, Self::Addr) {
        loop {
            let (stream, addr) = tokio::select! {
                biased;
                Some(ready) = self.ready_rx.recv() => return ready,
                incoming = axum::serve::Listener::accept(&mut self.tcp) => incoming,
            };
            // Never wait on a resource released by a connection we must drain.
            let Ok(handshake) = self.handshakes.clone().try_acquire_owned() else {
                continue;
            };
            let Ok(connection) = self.connections.clone().try_acquire_owned() else {
                continue;
            };
            let acceptor = self.acceptor.clone();
            let ready_tx = self.ready_tx.clone();
            tokio::spawn(async move {
                let result = tokio::time::timeout(HANDSHAKE_TIMEOUT, acceptor.accept(stream)).await;
                drop(handshake);
                let Ok(Ok(stream)) = result else {
                    tracing::debug!("TLS handshake failed or timed out");
                    return;
                };
                let Ok(slot) = ready_tx.try_reserve() else {
                    return;
                };
                let io = TlsConnection {
                    stream,
                    read_deadline: Box::pin(tokio::time::sleep(FIRST_HEADER_TIMEOUT)),
                    _connection: connection,
                };
                slot.send((io, addr));
            });
        }
    }

    fn local_addr(&self) -> io::Result<SocketAddr> {
        self.tcp.local_addr()
    }
}

pub(crate) struct TlsConnection {
    stream: TlsStream<TcpStream>,
    read_deadline: Pin<Box<Sleep>>,
    _connection: OwnedSemaphorePermit,
}

impl AsyncRead for TlsConnection {
    fn poll_read(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        if self.read_deadline.as_mut().poll(cx).is_ready() {
            return Poll::Ready(Err(io::ErrorKind::TimedOut.into()));
        }
        Pin::new(&mut self.stream).poll_read(cx, buf)
    }
}

impl TlsConnection {
    fn on_write(&mut self, result: Poll<io::Result<usize>>) -> Poll<io::Result<usize>> {
        // axum::serve exposes no HTTP/1 header timer. Only server progress
        // extends this deadline: keep SSE and WSS alive, not trickled headers.
        if matches!(result, Poll::Ready(Ok(n)) if n > 0) {
            self.read_deadline
                .as_mut()
                .reset(Instant::now() + HTTP_IDLE_TIMEOUT);
        }
        result
    }
}

impl AsyncWrite for TlsConnection {
    fn poll_write(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<io::Result<usize>> {
        let result = Pin::new(&mut self.stream).poll_write(cx, buf);
        self.on_write(result)
    }

    fn poll_write_vectored(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        bufs: &[io::IoSlice<'_>],
    ) -> Poll<io::Result<usize>> {
        let result = Pin::new(&mut self.stream).poll_write_vectored(cx, bufs);
        self.on_write(result)
    }

    fn is_write_vectored(&self) -> bool {
        self.stream.is_write_vectored()
    }

    fn poll_flush(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.stream).poll_flush(cx)
    }

    fn poll_shutdown(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.stream).poll_shutdown(cx)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::ffi::OsString;
    use std::os::unix::ffi::OsStringExt;

    #[test]
    fn cli_mode_takes_precedence_over_environment() {
        assert_eq!(
            resolve(Some(OsStr::new("connect")), Some(OsStr::new("space"))),
            Ok(Mode::Connect)
        );
    }

    #[test]
    fn environment_mode_is_used_when_cli_arg_is_absent() {
        assert_eq!(resolve(None, Some(OsStr::new("space"))), Ok(Mode::Space));
        assert_eq!(
            resolve(None, Some(OsStr::new("transport"))),
            Ok(Mode::Transport)
        );
    }

    #[test]
    fn unknown_cli_mode_does_not_fall_back_to_environment() {
        assert_eq!(
            resolve(Some(OsStr::new("nope")), Some(OsStr::new("local"))),
            Err(ModeError::Unknown("nope".to_string()))
        );
    }

    #[test]
    fn missing_mode_is_a_clear_error() {
        assert_eq!(resolve(None, None), Err(ModeError::Missing));
    }

    #[test]
    fn invalid_utf8_mode_is_a_clear_error() {
        assert_eq!(
            resolve(Some(&OsString::from_vec(vec![0xff])), None),
            Err(ModeError::InvalidUtf8)
        );
    }
}

#[cfg(test)]
mod tls_tests {
    use super::*;
    use axum::serve::Listener as _;
    use tokio::io::{AsyncReadExt as _, AsyncWriteExt as _};
    use tokio_rustls::TlsConnector;

    async fn fixture() -> (TlsListener, TlsConnector) {
        let cert = include_bytes!("../tests/fixtures/localhost.pem");
        let key = include_bytes!("../tests/fixtures/localhost-key.pem");
        let tcp = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let acceptor = TlsAcceptor::from(Arc::new(crate::tls::server_config(cert, key).unwrap()));
        let mut listener = TlsListener::new(tcp, acceptor);
        listener.handshakes = Arc::new(Semaphore::new(1));
        listener.connections = Arc::new(Semaphore::new(1));
        (listener.ready_tx, listener.ready_rx) = mpsc::channel(1);
        let mut roots = rustls::RootCertStore::empty();
        for cert in rustls_pemfile::certs(&mut &cert[..]) {
            roots.add(cert.unwrap()).unwrap();
        }
        let client = crate::tls::client_config_with_roots(roots).unwrap();
        (listener, TlsConnector::from(Arc::new(client)))
    }

    async fn connect(
        listener: &mut TlsListener,
        connector: &TlsConnector,
    ) -> (TlsConnection, tokio_rustls::client::TlsStream<TcpStream>) {
        let tcp = TcpStream::connect(listener.local_addr().unwrap())
            .await
            .unwrap();
        let client = connector.connect("localhost".try_into().unwrap(), tcp);
        let ((server, _), client) = tokio::time::timeout(Duration::from_secs(2), async {
            tokio::join!(listener.accept(), client)
        })
        .await
        .expect("listener stopped making progress");
        (server, client.unwrap())
    }

    async fn assert_excess_closed(listener: &mut TlsListener) {
        let mut tcp = TcpStream::connect(listener.local_addr().unwrap())
            .await
            .unwrap();
        tokio::select! {
            _ = listener.accept() => panic!("excess connection was admitted"),
            result = tokio::time::timeout(Duration::from_secs(2), tcp.read_u8()) => {
                assert!(result.expect("accept blocked on a permit").is_err());
            }
        }
    }

    #[tokio::test]
    async fn handshake_and_ready_queue_saturation_cannot_block_accept() {
        let (mut listener, connector) = fixture().await;
        let busy = listener.handshakes.clone().try_acquire_owned().unwrap();
        assert_excess_closed(&mut listener).await;
        drop(busy);

        // A completed handshake cannot wait for the consumer of a full queue.
        let full = listener.ready_tx.clone().try_reserve_owned().unwrap();
        let tcp = TcpStream::connect(listener.local_addr().unwrap())
            .await
            .unwrap();
        let client = async {
            let mut stream = connector
                .connect("localhost".try_into().unwrap(), tcp)
                .await
                .unwrap();
            assert!(stream.read_u8().await.is_err());
        };
        tokio::select! {
            _ = listener.accept() => panic!("full queue admitted an extra connection"),
            result = tokio::time::timeout(Duration::from_secs(2), client) => {
                result.expect("completed handshake is stuck sending to its own listener");
            }
        }
        drop(full);
        let (mut server, mut client) = connect(&mut listener, &connector).await;
        client.write_all(b"GET").await.unwrap();
        let mut header = [0; 3];
        server.read_exact(&mut header).await.unwrap();
        assert_eq!(&header, b"GET");
    }

    #[tokio::test]
    async fn successful_tls_writes_extend_reads_past_the_previous_deadline() {
        let (mut listener, connector) = fixture().await;
        let (mut server, mut client) = connect(&mut listener, &connector).await;
        for vectored in [false, true] {
            let original = Instant::now() + Duration::from_millis(5);
            server.read_deadline.as_mut().reset(original);
            let before = Instant::now();
            if vectored {
                let buffers = [io::IoSlice::new(b"R")];
                assert_eq!(server.write_vectored(&buffers).await.unwrap(), 1);
            } else {
                server.write_all(b"R").await.unwrap();
            }
            let deadline = server.read_deadline.deadline();
            assert!(
                (before + HTTP_IDLE_TIMEOUT..=Instant::now() + HTTP_IDLE_TIMEOUT)
                    .contains(&deadline)
            );
            tokio::time::timeout(Duration::from_secs(1), async {
                server.flush().await.unwrap();
                assert_eq!(client.read_u8().await.unwrap(), b'R');
                tokio::time::sleep_until(original).await;
                client.write_all(b"G").await.unwrap();
                client.flush().await.unwrap();
                assert_eq!(server.read_u8().await.unwrap(), b'G');
            })
            .await
            .expect("TLS connection did not survive the previous deadline");
        }
    }

    #[tokio::test]
    async fn established_connection_holds_its_slot_and_partial_headers_expire() {
        let (mut listener, connector) = fixture().await;
        let (mut server, mut client) = connect(&mut listener, &connector).await;
        assert_excess_closed(&mut listener).await;
        client.write_all(b"G").await.unwrap();
        assert_eq!(server.read_u8().await.unwrap(), b'G');
        server
            .read_deadline
            .as_mut()
            .reset(tokio::time::Instant::now());
        let error = tokio::time::timeout(Duration::from_secs(1), server.read_u8())
            .await
            .expect("partial header held the connection open")
            .unwrap_err();
        assert_eq!(error.kind(), std::io::ErrorKind::TimedOut);
        drop(server);
        let (mut server, mut next) = connect(&mut listener, &connector).await;
        next.write_all(b"H").await.unwrap();
        assert_eq!(server.read_u8().await.unwrap(), b'H');
    }
}
