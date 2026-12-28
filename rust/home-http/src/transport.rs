//! Device transport v1: one request and one response per Unix connection. Each
//! frame is a big-endian u32 length followed by exactly that many UTF-8 JSON
//! bytes. There is no request replay, proxy discovery, redirect or connection
//! reuse. A peer denied admission is closed before any request is read.

use std::fmt::Write as _;
use std::fs::{self, Permissions};
use std::io;
use std::net::{IpAddr, Ipv4Addr, SocketAddr, SocketAddrV6, ToSocketAddrs};
use std::os::unix::fs::PermissionsExt;
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::time::Duration;

use axum::http::header::HeaderName;
use rustls::RootCertStore;
use rustls::pki_types::ServerName;
use serde::{Deserialize, Serialize};
use tokio::io::{
    AsyncBufRead, AsyncBufReadExt, AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt, BufReader,
};
use tokio::net::{TcpStream, UnixListener, UnixSocket, UnixStream};
use tokio::sync::Semaphore;
use tokio::task::JoinSet;
use tokio::time::timeout;
use tokio_rustls::TlsConnector;

use crate::tls;
use crate::transport_dtls;

const DEFAULT_SOCKET: &str = "/run/home-http-transport/transport.sock";
pub(crate) const MAX_CONNECTIONS: usize = 8;
const BACKLOG: u32 = 16;
const IPC_TIMEOUT: Duration = Duration::from_secs(3);
const MAX_REQUEST: usize = 128 * 1024;
const MAX_BODY: usize = 4 * 1024 * 1024;
// JSON can encode one control byte as six bytes (\u00xx).
const MAX_RESPONSE: usize = 6 * MAX_BODY + 1024;
const MAX_HEADER_BYTES: usize = 32 * 1024;
const MAX_REQUEST_HEADERS: usize = 32;
const MAX_RESPONSE_HEADERS: usize = 64;
const MAX_ADDRESSES: usize = 32;

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Header {
    name: String,
    value: String,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Request {
    version: u8,
    request_id: u64,
    method: String,
    path: String,
    #[serde(alias = "host")]
    endpoint: String,
    port: u16,
    headers: Vec<Header>,
    body: String,
    timeout_ms: u32,
    tls: bool,
    tls_external_id: Option<String>,
    tls_certificate_sha256: Option<String>,
}

#[derive(Serialize)]
#[serde(rename_all = "snake_case")]
enum Failure {
    Unauthorized,
    Timeout,
    Transport,
    InvalidResponse,
    InvalidConfig,
}

use Failure::{InvalidConfig, InvalidResponse, Transport, Unauthorized};

#[derive(Serialize)]
struct Response {
    version: u8,
    request_id: u64,
    ok: bool,
    status: u16,
    body: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    verified_peer_id: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    error: Option<Failure>,
}

impl Response {
    fn failed(request_id: u64, error: Failure) -> Self {
        Self {
            version: 1,
            request_id,
            ok: false,
            status: 0,
            body: String::new(),
            verified_peer_id: None,
            error: Some(error),
        }
    }
}

#[derive(Default)]
struct HttpReply {
    status: u16,
    body: Vec<u8>,
    verified_peer_id: Option<String>,
}

pub async fn run() -> io::Result<()> {
    let uid = std::env::var("HOME_HTTP_TRANSPORT_PEER_UID")
        .ok()
        .filter(|s| s.bytes().all(|b| b.is_ascii_digit()))
        .and_then(|s| s.parse::<u32>().ok())
        .filter(|uid| *uid != u32::MAX)
        .ok_or_else(|| {
            io::Error::new(
                io::ErrorKind::InvalidInput,
                "invalid or missing HOME_HTTP_TRANSPORT_PEER_UID",
            )
        })?;
    let path = std::env::var_os("HOME_HTTP_TRANSPORT_SOCKET")
        .map_or_else(|| PathBuf::from(DEFAULT_SOCKET), PathBuf::from);
    let roots = RootCertStore::from_iter(webpki_roots::TLS_SERVER_ROOTS.iter().cloned());
    let service = Service::new(uid, roots)?;
    let mut term = tokio::signal::unix::signal(tokio::signal::unix::SignalKind::terminate())?;
    let listener = bind(&path)?;
    let result = tokio::select! {
        result = service.serve(listener) => result,
        result = tokio::signal::ctrl_c() => result,
        _ = term.recv() => Ok(()),
    };
    let _ = fs::remove_file(path);
    result
}

pub(crate) fn bind(path: &Path) -> io::Result<UnixListener> {
    if !path.is_absolute() {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "transport socket must be an absolute path",
        ));
    }
    // Never unlink an existing listener or an unrelated file. systemd owns
    // the private runtime directory and removes it between service starts.
    let socket = UnixSocket::new_stream()?;
    #[cfg(target_os = "linux")]
    socket.set_permissions(tokio::net::unix::Permissions::from_mode(0o660))?;
    socket.bind(path)?;
    // Also grant the intended group access under a more restrictive umask.
    fs::set_permissions(path, Permissions::from_mode(0o660))?;
    socket.listen(BACKLOG)
}

pub(crate) struct Service {
    peer_uid: u32,
    public_tls: TlsConnector,
    lookups: Arc<Semaphore>,
    dtls: transport_dtls::DtlsService,
    // Test servers use ephemeral loopback ports. Substitute the route only
    // after the real destination has passed all pre-connect policy checks.
    #[cfg(test)]
    pub(crate) simulator: Option<SocketAddr>,
}

impl Service {
    pub(crate) fn new(peer_uid: u32, roots: RootCertStore) -> io::Result<Self> {
        let config = tls::client_config_with_roots(roots).map_err(io::Error::other)?;
        Ok(Self {
            peer_uid,
            public_tls: TlsConnector::from(Arc::new(config)),
            lookups: Arc::new(Semaphore::new(MAX_CONNECTIONS)),
            dtls: transport_dtls::DtlsService::new(),
            #[cfg(test)]
            simulator: None,
        })
    }

    pub(crate) async fn serve(self, listener: UnixListener) -> io::Result<()> {
        let service = Arc::new(self);
        let mut active = JoinSet::new();
        loop {
            let (stream, _) = listener.accept().await?;
            while active.try_join_next().is_some() {}
            if active.len() == MAX_CONNECTIONS
                || !matches!(stream.peer_cred(), Ok(cred) if cred.uid() == service.peer_uid)
            {
                continue;
            }
            let service = service.clone();
            active.spawn(async move {
                // No network, TLS or JSON error text can reach diagnostics.
                let _ = service.session(stream).await;
            });
        }
    }

    async fn session(&self, mut stream: UnixStream) -> io::Result<()> {
        let bytes = timeout(IPC_TIMEOUT, async {
            let size = stream.read_u32().await? as usize;
            if !(1..=MAX_REQUEST).contains(&size) {
                return Err(io::ErrorKind::InvalidData.into());
            }
            let mut bytes = vec![0; size];
            stream.read_exact(&mut bytes).await?;
            Ok::<_, io::Error>(bytes)
        })
        .await??;
        let payload = if is_dtls_v2(&bytes) {
            self.dtls.handle(&bytes).await
        } else {
            let request = serde_json::from_slice::<Request>(&bytes).ok();
            let response = match request {
                Some(req) => self.dispatch(req).await,
                None => Response::failed(0, InvalidConfig),
            };
            serde_json::to_vec(&response).map_err(io::Error::other)?
        };
        if payload.len() > MAX_RESPONSE {
            return Err(io::ErrorKind::InvalidData.into());
        }
        timeout(IPC_TIMEOUT, async {
            stream.write_u32(payload.len() as u32).await?;
            stream.write_all(&payload).await
        })
        .await?
    }

    async fn dispatch(&self, req: Request) -> Response {
        let request_id = req.request_id;
        if !(1..=60_000).contains(&req.timeout_ms) {
            return Response::failed(request_id, InvalidConfig);
        }
        let deadline = Duration::from_millis(req.timeout_ms.into());
        let events = req.is_event_stream();
        let mut reply = HttpReply::default();
        match timeout(deadline, self.exchange(req, &mut reply)).await {
            Ok(Err(err)) => return Response::failed(request_id, err),
            Err(_) if !events || reply.status != 200 => {
                return Response::failed(request_id, Failure::Timeout);
            }
            _ => {}
        }
        if events && reply.status == 200 {
            // A new connection cannot supply the remainder of an incomplete
            // event. Return only complete blocks, even when a chunk was split.
            let end = reply
                .body
                .windows(2)
                .rposition(|w| w == b"\n\n")
                .map_or(0, |i| i + 2)
                .max(
                    reply
                        .body
                        .windows(4)
                        .rposition(|w| w == b"\r\n\r\n")
                        .map_or(0, |i| i + 4),
                );
            reply.body.truncate(end);
        }
        let Ok(body) = String::from_utf8(reply.body) else {
            return Response::failed(request_id, InvalidResponse);
        };
        Response {
            version: 1,
            request_id,
            ok: true,
            status: reply.status,
            body,
            verified_peer_id: reply.verified_peer_id,
            error: None,
        }
    }

    async fn exchange(&self, mut req: Request, reply: &mut HttpReply) -> Result<(), Failure> {
        let target = Target::parse(&req.endpoint, req.port)?;
        let head = req.http_head(target.host)?;
        let route = if req.tls_certificate_sha256.is_some() {
            Route::PinnedLan
        } else if !req.tls || req.tls_external_id.is_some() {
            Route::Lan
        } else {
            Route::PublicTls
        };
        let tcp = self.dial(&target, req.port, route).await?;
        if !req.tls {
            return exchange_http(tcp, &req, &head, reply).await;
        }
        let name = target.name.to_owned();
        let stream = if let Some(pin) = req.tls_certificate_sha256.take() {
            let id = req.tls_external_id.take().ok_or(Unauthorized)?;
            let (stream, verified) = tls::connect_device_pinned(tcp, name, id, pin)
                .await
                .map_err(|err| match err {
                    tls::TlsError::Io(err) => handshake_failure(err),
                    _ => Unauthorized,
                })?;
            reply.verified_peer_id = Some(verified);
            stream
        } else if let Some(id) = req.tls_external_id.take() {
            let (stream, verified) =
                tls::connect_device(tcp, name, id)
                    .await
                    .map_err(|err| match err {
                        tls::TlsError::Io(err) => handshake_failure(err),
                        _ => Unauthorized,
                    })?;
            reply.verified_peer_id = Some(verified);
            stream
        } else {
            self.public_tls
                .connect(name, tcp)
                .await
                .map_err(handshake_failure)?
        };
        exchange_http(stream, &req, &head, reply).await
    }

    async fn dial(
        &self,
        target: &Target<'_>,
        port: u16,
        route: Route,
    ) -> Result<TcpStream, Failure> {
        let resolved;
        let addresses = if let Some(addr) = &target.address {
            std::slice::from_ref(addr)
        } else {
            // getaddrinfo cannot be cancelled. Its permit stays with the
            // blocking operation even when the caller's deadline expires.
            let permit = self
                .lookups
                .clone()
                .try_acquire_owned()
                .map_err(|_| Transport)?;
            let host = target.host.to_owned();
            resolved = tokio::task::spawn_blocking(move || {
                let _permit = permit;
                (host.as_str(), port)
                    .to_socket_addrs()
                    .map(|iter| iter.take(MAX_ADDRESSES + 1).collect::<Vec<_>>())
            })
            .await
            .map_err(|_| Transport)?
            .map_err(|_| Transport)?;
            resolved.as_slice()
        };
        if addresses.is_empty() {
            return Err(Transport);
        }
        if addresses.len() > MAX_ADDRESSES || addresses.iter().any(|a| !allowed(a.ip(), route)) {
            return Err(InvalidConfig);
        }
        #[cfg(test)]
        let addresses = self
            .simulator
            .as_ref()
            .map_or(addresses, std::slice::from_ref);
        // Pass only the checked numeric results; never resolve a name twice.
        let tcp = TcpStream::connect(addresses).await.map_err(|_| Transport)?;
        if !addresses.contains(&tcp.peer_addr().map_err(|_| Transport)?) {
            return Err(Unauthorized);
        }
        Ok(tcp)
    }
}

fn is_dtls_v2(bytes: &[u8]) -> bool {
    let Ok(serde_json::Value::Object(map)) = serde_json::from_slice::<serde_json::Value>(bytes)
    else {
        return false;
    };
    map.get("v").and_then(serde_json::Value::as_u64) == Some(2)
        || map.get("protocol").and_then(serde_json::Value::as_str) == Some("dtls")
}

fn handshake_failure(error: io::Error) -> Failure {
    match error.kind() {
        io::ErrorKind::InvalidData | io::ErrorKind::PermissionDenied => Unauthorized,
        io::ErrorKind::TimedOut => Failure::Timeout,
        _ => Transport,
    }
}

struct Target<'a> {
    host: &'a str,
    name: ServerName<'a>,
    address: Option<SocketAddr>,
}

impl<'a> Target<'a> {
    fn parse(endpoint: &'a str, port: u16) -> Result<Self, Failure> {
        let bracketed = endpoint.strip_prefix('[').and_then(|s| s.strip_suffix(']'));
        let raw = bracketed.unwrap_or(endpoint);
        let (host, scope) = raw
            .split_once('%')
            .map_or((raw, None), |(host, scope)| (host, Some(scope)));
        let name = ServerName::try_from(host).map_err(|_| InvalidConfig)?;
        let address = match host.parse::<IpAddr>() {
            Ok(IpAddr::V6(v6)) => {
                let index = match (v6.is_unicast_link_local(), scope) {
                    (true, Some(zone)) => scope_index(zone)?,
                    (false, None) => 0,
                    _ => return Err(InvalidConfig),
                };
                Some(SocketAddr::V6(SocketAddrV6::new(v6, port, 0, index)))
            }
            _ if scope.is_some() || bracketed.is_some() => return Err(InvalidConfig),
            Ok(ip) => Some(SocketAddr::new(ip, port)),
            Err(_) => None,
        };
        Ok(Self {
            host,
            name,
            address,
        })
    }
}

fn scope_index(zone: &str) -> Result<u32, Failure> {
    // Linux IFNAMSIZ includes the trailing NUL. Only a single, validated
    // interface-name component may be inserted into the sysfs path.
    if !(1..=15).contains(&zone.len())
        || matches!(zone, "." | "..")
        || !zone
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'_' | b'-' | b'.'))
    {
        return Err(InvalidConfig);
    }
    let index = if zone.bytes().all(|b| b.is_ascii_digit()) {
        zone.parse::<u32>()
    } else {
        fs::read_to_string(format!("/sys/class/net/{zone}/ifindex"))
            .map_err(|_| InvalidConfig)?
            .trim_end()
            .parse::<u32>()
    };
    index.ok().filter(|n| *n != 0).ok_or(InvalidConfig)
}

fn metadata_ipv4(ip: Ipv4Addr) -> bool {
    matches!(
        ip.octets(),
        [169, 254, 169, 254] | [169, 254, 170, 2 | 23] | [100, 100, 100, 200]
    )
}

#[derive(Clone, Copy)]
enum Route {
    PublicTls,
    Lan,
    PinnedLan,
}

fn allowed(ip: IpAddr, route: Route) -> bool {
    let lan_only = !matches!(route, Route::PublicTls);
    let ip = ip.to_canonical();
    if ip.is_loopback() || ip.is_unspecified() || ip.is_multicast() {
        return false;
    }
    match ip {
        IpAddr::V4(v4) => {
            !v4.is_broadcast()
                && v4.octets()[0] != 0
                && !metadata_ipv4(v4)
                && !v4.is_link_local()
                // Mirror lan_address.localIpv4 plus discovery's benchmark network.
                && (!lan_only
                    || v4.is_private()
                    || v4.is_documentation()
                    || matches!(v4.octets(), [100, 64..=127, ..] | [198, 18 | 19, ..]))
        }
        IpAddr::V6(v6) => {
            let link_local = v6.is_unicast_link_local();
            !matches!(v6.segments(), [0xfd00, 0xec2, 0, 0, 0, 0, 0, 0x254 | 0x23])
                && !(link_local && metadata_ipv4(Ipv4Addr::from_bits(v6.to_bits() as u32)))
                && (!lan_only
                    || v6.is_unique_local()
                    // A certificate pin does not authorize an interface-local
                    // destination, including one returned by DNS.
                    || (link_local && matches!(route, Route::Lan))
                    || matches!(v6.segments(), [0x2001, 0x0db8, ..]))
        }
    }
}

impl Request {
    fn is_event_stream(&self) -> bool {
        self.method == "GET" && self.path == "/eventstream/clip/v2"
    }

    fn http_head(&self, host: &str) -> Result<String, Failure> {
        let bad_pin = self.tls_certificate_sha256.as_deref().is_some_and(|pin| {
            !self.tls
                || !matches!(self.port, 443 | 8443)
                || !tls::valid_certificate_pin(pin)
                || self
                    .tls_external_id
                    .as_deref()
                    .and_then(|id| id.strip_prefix("sha256:"))
                    != Some(pin)
        });
        if self.version != 1
            || !matches!(
                self.method.as_str(),
                "GET" | "HEAD" | "POST" | "PUT" | "PATCH" | "DELETE"
            )
            || !matches!((self.tls, self.port), (false, 80) | (true, 443 | 8443))
            || !self.path.starts_with('/')
            || self.path.starts_with("//")
            || !self
                .path
                .bytes()
                .all(|b| b.is_ascii_graphic() && !matches!(b, b'#' | b'\\'))
            || self.headers.len() > MAX_REQUEST_HEADERS
            || self.tls_external_id.as_deref().is_some_and(|id| {
                !self.tls
                    || !(1..=128).contains(&id.len())
                    || !id.bytes().all(|b| {
                        b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_' | b'.' | b':')
                    })
            })
            || bad_pin
        {
            return Err(InvalidConfig);
        }
        let mut head = format!("{} {} HTTP/1.1\r\nHost: ", self.method, self.path);
        if host.contains(':') {
            write!(head, "[{host}]").unwrap();
        } else {
            head.push_str(host);
        }
        if self.port == 8443 {
            head.push_str(":8443");
        }
        head.push_str("\r\nConnection: close\r\nAccept-Encoding: identity\r\n");
        let mut accept = false;
        let mut content_type = false;
        for header in &self.headers {
            let name = HeaderName::from_bytes(header.name.as_bytes()).map_err(|_| InvalidConfig)?;
            if !header.value.bytes().all(|b| (0x20..=0x7e).contains(&b)) {
                return Err(InvalidConfig);
            }
            match name.as_str() {
                "host"
                | "connection"
                | "content-length"
                | "transfer-encoding"
                | "te"
                | "trailer"
                | "upgrade"
                | "expect"
                | "proxy-authorization"
                | "proxy-connection"
                | "keep-alive"
                | "accept-encoding" => return Err(InvalidConfig),
                "authorization" | "cookie" | "hue-application-key" if !self.tls => {
                    return Err(InvalidConfig);
                }
                "accept" => accept = true,
                "content-type" => content_type = true,
                _ => {}
            }
            write!(head, "{}: {}\r\n", header.name, header.value).unwrap();
        }
        if !accept && self.is_event_stream() {
            head.push_str("Accept: text/event-stream\r\n");
        }
        if !content_type && self.body.starts_with(['{', '[']) {
            head.push_str("Content-Type: application/json\r\n");
        }
        write!(head, "Content-Length: {}\r\n\r\n", self.body.len()).unwrap();
        if head.len() > MAX_HEADER_BYTES {
            return Err(InvalidConfig);
        }
        Ok(head)
    }
}

enum Framing {
    Chunked,
    Length(usize),
    Close,
}

async fn exchange_http<S: AsyncRead + AsyncWrite + Unpin>(
    mut stream: S,
    req: &Request,
    head: &str,
    reply: &mut HttpReply,
) -> Result<(), Failure> {
    stream
        .write_all(head.as_bytes())
        .await
        .map_err(|_| Transport)?;
    stream
        .write_all(req.body.as_bytes())
        .await
        .map_err(|_| Transport)?;
    stream.flush().await.map_err(|_| Transport)?;
    let mut reader = BufReader::new(stream);
    let (status, framing) = read_head(&mut reader).await?;
    reply.status = status;
    if req.method == "HEAD" || matches!(status, 204 | 304) {
        return Ok(());
    }
    match framing {
        Framing::Chunked => read_chunks(&mut reader, &mut reply.body).await,
        Framing::Length(len) => read_data(&mut reader, &mut reply.body, Some(len)).await,
        Framing::Close => read_data(&mut reader, &mut reply.body, None).await,
    }
}

// Read through CRLF without allowing read_until to allocate an unbounded line.
async fn read_line<R: AsyncBufRead + Unpin>(
    reader: &mut R,
    bytes: &mut Vec<u8>,
    limit: usize,
) -> Result<bool, Failure> {
    let n = reader
        .take((limit - bytes.len()) as u64)
        .read_until(b'\n', bytes)
        .await
        .map_err(|_| InvalidResponse)?;
    if n < 2 || !bytes.ends_with(b"\r\n") {
        return Err(InvalidResponse);
    }
    Ok(n == 2)
}

async fn read_head<R: AsyncBufRead + Unpin>(reader: &mut R) -> Result<(u16, Framing), Failure> {
    let mut bytes = Vec::new();
    // A small number of provisional responses (e.g. 103) may precede the final one.
    for _ in 0..=4 {
        bytes.clear();
        while !read_line(reader, &mut bytes, MAX_HEADER_BYTES).await? {}
        let mut headers = [httparse::EMPTY_HEADER; MAX_RESPONSE_HEADERS];
        let mut parsed = httparse::Response::new(&mut headers);
        if parsed.parse(&bytes).map_err(|_| InvalidResponse)?
            != httparse::Status::Complete(bytes.len())
        {
            return Err(InvalidResponse);
        }
        let status = parsed.code.ok_or(InvalidResponse)?;
        match status {
            101 => return Err(InvalidResponse),
            100..=199 => continue,
            200..=599 => {}
            _ => return Err(InvalidResponse),
        }
        let mut framing = Framing::Close;
        for header in parsed.headers.iter() {
            if header.name.eq_ignore_ascii_case("content-length") {
                if !matches!(framing, Framing::Close)
                    || !header.value.iter().all(u8::is_ascii_digit)
                {
                    return Err(InvalidResponse);
                }
                let length = std::str::from_utf8(header.value)
                    .map_err(|_| InvalidResponse)?
                    .parse::<usize>()
                    .map_err(|_| InvalidResponse)?;
                framing = Framing::Length(length);
            } else if header.name.eq_ignore_ascii_case("transfer-encoding") {
                if !matches!(framing, Framing::Close)
                    || !header.value.eq_ignore_ascii_case(b"chunked")
                {
                    return Err(InvalidResponse);
                }
                framing = Framing::Chunked;
            } else if header.name.eq_ignore_ascii_case("content-encoding")
                && !header.value.eq_ignore_ascii_case(b"identity")
            {
                return Err(InvalidResponse);
            }
        }
        return Ok((status, framing));
    }
    Err(InvalidResponse)
}

async fn read_data<R: AsyncBufRead + Unpin>(
    reader: &mut R,
    body: &mut Vec<u8>,
    length: Option<usize>,
) -> Result<(), Failure> {
    if length.is_some_and(|len| len > MAX_BODY - body.len()) {
        return Err(InvalidResponse);
    }
    let mut remaining = length.unwrap_or(MAX_BODY - body.len() + 1);
    while remaining != 0 {
        let data = reader.fill_buf().await.map_err(|_| InvalidResponse)?;
        if data.is_empty() {
            return if length.is_none() {
                Ok(())
            } else {
                Err(InvalidResponse)
            };
        }
        let n = remaining.min(data.len());
        if n > MAX_BODY - body.len() {
            return Err(InvalidResponse);
        }
        body.extend_from_slice(&data[..n]);
        reader.consume(n);
        remaining -= n;
    }
    Ok(())
}

async fn read_chunks<R: AsyncBufRead + Unpin>(
    reader: &mut R,
    body: &mut Vec<u8>,
) -> Result<(), Failure> {
    let mut line = Vec::new();
    let mut delimiter = [0; 2];
    loop {
        line.clear();
        read_line(reader, &mut line, 1024).await?;
        let httparse::Status::Complete((used, size)) =
            httparse::parse_chunk_size(&line).map_err(|_| InvalidResponse)?
        else {
            return Err(InvalidResponse);
        };
        if used != line.len() || !line[0].is_ascii_hexdigit() {
            return Err(InvalidResponse);
        }
        if size == 0 {
            line.clear();
            while !read_line(reader, &mut line, MAX_HEADER_BYTES).await? {}
            let mut headers = [httparse::EMPTY_HEADER; MAX_RESPONSE_HEADERS];
            return match httparse::parse_headers(&line, &mut headers) {
                Ok(httparse::Status::Complete((used, _))) if used == line.len() => Ok(()),
                _ => Err(InvalidResponse),
            };
        }
        let size = usize::try_from(size).map_err(|_| InvalidResponse)?;
        read_data(reader, body, Some(size)).await?;
        reader
            .read_exact(&mut delimiter)
            .await
            .map_err(|_| InvalidResponse)?;
        if delimiter != *b"\r\n" {
            return Err(InvalidResponse);
        }
    }
}
