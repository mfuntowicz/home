//! OpenID Connect authorization-code flow with PKCE S256, state, nonce and strict
//! ID-token verification, plus the bounded HTTPS client used for OIDC and HF API calls.
//!
//! Cryptographic verification and OIDC claim checks are delegated to the maintained
//! `openidconnect` crate (RustCrypto backends). Transport uses the same rustls
//! TLS 1.3 / aws-lc-rs configuration as the rest of the service; redirects are
//! rejected and responses are bounded before allocation.

use std::fmt;
use std::future::Future;
use std::pin::Pin;
use std::sync::Arc;
use std::time::Duration;

use openidconnect::core::{
    CoreAuthenticationFlow, CoreClient, CoreJsonWebKeySet, CoreJwsSigningAlgorithm,
};
use openidconnect::http::header::{ACCEPT, CONTENT_LENGTH, HOST, LOCATION, TRANSFER_ENCODING};
use openidconnect::http::{
    HeaderMap, HeaderName, HeaderValue, Method, Request, Response, StatusCode,
};
use openidconnect::{
    AsyncHttpClient, AuthUrl, AuthorizationCode, ClientId, CsrfToken, EndpointNotSet, EndpointSet,
    HttpRequest, HttpResponse, IssuerUrl, Nonce, PkceCodeChallenge, PkceCodeVerifier, RedirectUrl,
    Scope, TokenResponse, TokenUrl,
};
use rustls::RootCertStore;
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpStream;

use crate::tls;

pub const DEFAULT_HTTP_TIMEOUT_MS: u64 = 10_000;
pub const MAX_HTTP_RESPONSE_BYTES: usize = 1024 * 1024;
pub const MAX_HTTP_HEADER_BYTES: usize = 32 * 1024;

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum OidcError {
    Config(&'static str),
    Http(&'static str),
    Jwks,
    TokenExchange,
    MissingIdToken,
    InvalidIdToken,
    IdentityNotAllowed,
    RedirectRejected,
}

impl fmt::Display for OidcError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Config(reason) => write!(f, "OIDC configuration error: {reason}"),
            Self::Http(reason) => write!(f, "OIDC HTTPS request failed: {reason}"),
            Self::Jwks => f.write_str("OIDC JWKS response was invalid"),
            Self::TokenExchange => f.write_str("OIDC token exchange failed"),
            Self::MissingIdToken => f.write_str("OIDC token response omitted the ID token"),
            Self::InvalidIdToken => f.write_str("OIDC ID token verification failed"),
            Self::IdentityNotAllowed => f.write_str("the OIDC identity is not allowlisted"),
            Self::RedirectRejected => f.write_str("redirect responses are not accepted"),
        }
    }
}

impl std::error::Error for OidcError {}

fn validate_https_url(raw: &str, allow_query: bool) -> Result<url::Url, OidcError> {
    let url = url::Url::parse(raw).map_err(|_| OidcError::Config("invalid URL"))?;
    if url.scheme() != "https" {
        return Err(OidcError::Config("endpoint must use https"));
    }
    if !url.username().is_empty() || url.password().is_some() {
        return Err(OidcError::Config("URL must not contain userinfo"));
    }
    if url.host_str().is_none() {
        return Err(OidcError::Config("URL must contain a host"));
    }
    if url.fragment().is_some() {
        return Err(OidcError::Config("URL must not contain a fragment"));
    }
    if !allow_query && url.query().is_some() {
        return Err(OidcError::Config("URL must not contain a query"));
    }
    Ok(url)
}

fn default_roots() -> RootCertStore {
    let mut roots = RootCertStore::empty();
    roots.extend(webpki_roots::TLS_SERVER_ROOTS.iter().cloned());
    roots
}

fn roots_with_pem(pem: &[u8]) -> Result<RootCertStore, OidcError> {
    let mut roots = default_roots();
    let certs = rustls_pemfile::certs(&mut &pem[..])
        .collect::<Result<Vec<_>, _>>()
        .map_err(|_| OidcError::Config("invalid CA PEM"))?;
    if certs.is_empty() {
        return Err(OidcError::Config("CA PEM contained no certificates"));
    }
    for cert in certs {
        roots
            .add(cert)
            .map_err(|_| OidcError::Config("invalid CA certificate"))?;
    }
    Ok(roots)
}

/// Minimal bounded HTTPS/1.1 client. It never follows redirects, never negotiates
/// compression, validates the server certificate and hostname through rustls, and
/// caps response headers and bodies before allocating.
#[derive(Clone)]
pub struct HttpsClient {
    tls: Arc<rustls::ClientConfig>,
    timeout: Duration,
    max_response_bytes: usize,
}

impl fmt::Debug for HttpsClient {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("HttpsClient")
            .field("timeout", &self.timeout)
            .field("max_response_bytes", &self.max_response_bytes)
            .finish()
    }
}

impl HttpsClient {
    pub fn new(roots: RootCertStore) -> Result<Self, OidcError> {
        let config = tls::client_config_with_roots(roots).map_err(|_| OidcError::Config("TLS"))?;
        Ok(Self {
            tls: Arc::new(config),
            timeout: Duration::from_millis(DEFAULT_HTTP_TIMEOUT_MS),
            max_response_bytes: MAX_HTTP_RESPONSE_BYTES,
        })
    }

    pub fn production() -> Result<Self, OidcError> {
        Self::new(default_roots())
    }

    pub fn production_with_ca_pem(pem: &[u8]) -> Result<Self, OidcError> {
        Self::new(roots_with_pem(pem)?)
    }

    pub fn with_roots(roots: RootCertStore) -> Result<Self, OidcError> {
        Self::new(roots)
    }

    pub fn with_timeout(mut self, timeout: Duration) -> Self {
        self.timeout = timeout;
        self
    }

    pub async fn send(&self, request: HttpRequest) -> Result<HttpResponse, OidcError> {
        let uri = request.uri().to_string();
        let url = validate_https_url(&uri, true)?;
        let host = url
            .host_str()
            .ok_or(OidcError::Config("missing host"))?
            .to_string();
        let port = url.port_or_known_default().unwrap_or(443);
        let authority = url.authority().to_string();

        let method = request.method().clone();
        let path = request
            .uri()
            .path_and_query()
            .map(|value| value.as_str().to_string())
            .unwrap_or_else(|| "/".to_string());

        let mut head = format!(
            "{} {} HTTP/1.1\r\nHost: {}\r\nConnection: close\r\nAccept-Encoding: identity\r\n",
            method.as_str(),
            path,
            authority
        );
        for (name, value) in request.headers() {
            if name == HOST
                || name == openidconnect::http::header::CONNECTION
                || name == CONTENT_LENGTH
                || name == TRANSFER_ENCODING
            {
                continue;
            }
            let value = value
                .to_str()
                .map_err(|_| OidcError::Http("invalid request header"))?;
            if value
                .bytes()
                .any(|byte| byte == b'\r' || byte == b'\n' || byte == 0)
            {
                return Err(OidcError::Http("invalid request header"));
            }
            head.push_str(name.as_str());
            head.push_str(": ");
            head.push_str(value);
            head.push_str("\r\n");
        }
        let body = request.body();
        if !body.is_empty() {
            head.push_str(&format!("Content-Length: {}\r\n", body.len()));
        }
        head.push_str("\r\n");

        let connector = tokio_rustls::TlsConnector::from(self.tls.clone());
        let server_name = rustls::pki_types::ServerName::try_from(host)
            .map_err(|_| OidcError::Http("invalid server name"))?;

        let tcp = tokio::time::timeout(
            self.timeout,
            TcpStream::connect((authority_host(&url)?, port)),
        )
        .await
        .map_err(|_| OidcError::Http("connect timeout"))?
        .map_err(|_| OidcError::Http("connect failed"))?;
        let mut stream = tokio::time::timeout(self.timeout, connector.connect(server_name, tcp))
            .await
            .map_err(|_| OidcError::Http("TLS timeout"))?
            .map_err(|_| OidcError::Http("TLS verification failed"))?;

        tokio::time::timeout(self.timeout, async {
            stream
                .write_all(head.as_bytes())
                .await
                .map_err(|_| OidcError::Http("write failed"))?;
            if !body.is_empty() {
                stream
                    .write_all(body)
                    .await
                    .map_err(|_| OidcError::Http("write failed"))?;
            }
            stream
                .flush()
                .await
                .map_err(|_| OidcError::Http("flush failed"))?;
            Ok::<_, OidcError>(())
        })
        .await
        .map_err(|_| OidcError::Http("write timeout"))??;

        let reader = BoundedHttpReader {
            stream,
            buffer: Vec::new(),
            max_body: self.max_response_bytes,
        };
        reader.read_response(self.timeout).await
    }
}

fn authority_host(url: &url::Url) -> Result<String, OidcError> {
    url.host_str()
        .map(str::to_string)
        .ok_or(OidcError::Config("missing host"))
}

struct BoundedHttpReader<S> {
    stream: S,
    buffer: Vec<u8>,
    max_body: usize,
}

impl<S: AsyncRead + Unpin> BoundedHttpReader<S> {
    async fn read_response(mut self, timeout: Duration) -> Result<HttpResponse, OidcError> {
        tokio::time::timeout(timeout, async {
            let mut chunk = [0u8; 4096];
            // Read headers with a hard cap.
            let header_end = loop {
                if let Some(position) = find_header_end(&self.buffer) {
                    break position;
                }
                if self.buffer.len() >= MAX_HTTP_HEADER_BYTES {
                    return Err(OidcError::Http("response headers too large"));
                }
                let read = self
                    .stream
                    .read(&mut chunk)
                    .await
                    .map_err(|_| OidcError::Http("read failed"))?;
                if read == 0 {
                    return Err(OidcError::Http("incomplete response headers"));
                }
                self.buffer.extend_from_slice(&chunk[..read]);
            };
            let head = self.buffer[..header_end].to_vec();
            let mut rest = self.buffer[header_end + 4..].to_vec();
            let (status, headers) = parse_response_head(&head)?;
            if (300..400).contains(&status) {
                return Err(OidcError::RedirectRejected);
            }
            if !(100..=599).contains(&status) {
                return Err(OidcError::Http("invalid status"));
            }
            let content_encoding = headers
                .iter()
                .find(|(name, _)| name == &HeaderName::from_static("content-encoding"))
                .and_then(|(_, value)| value.to_str().ok())
                .unwrap_or("identity");
            if !content_encoding.eq_ignore_ascii_case("identity") {
                return Err(OidcError::Http("compressed responses are not accepted"));
            }
            let chunked = headers.iter().any(|(name, value)| {
                name == TRANSFER_ENCODING
                    && value
                        .to_str()
                        .map(|text| text.eq_ignore_ascii_case("chunked"))
                        .unwrap_or(false)
            });
            let content_length = headers
                .iter()
                .find(|(name, _)| name == &CONTENT_LENGTH)
                .map(|(_, value)| {
                    value
                        .to_str()
                        .ok()
                        .and_then(|text| text.trim().parse::<usize>().ok())
                        .ok_or(OidcError::Http("invalid content-length"))
                })
                .transpose()?;
            if content_length.is_some() && chunked {
                return Err(OidcError::Http("conflicting framing headers"));
            }
            let body = if chunked {
                read_chunked_body(&mut self.stream, &mut rest, self.max_body).await?
            } else if let Some(length) = content_length {
                if length > self.max_body {
                    return Err(OidcError::Http("response body too large"));
                }
                while rest.len() < length {
                    let read = self
                        .stream
                        .read(&mut chunk)
                        .await
                        .map_err(|_| OidcError::Http("read failed"))?;
                    if read == 0 {
                        return Err(OidcError::Http("truncated response body"));
                    }
                    rest.extend_from_slice(&chunk[..read]);
                    if rest.len() > self.max_body {
                        return Err(OidcError::Http("response body too large"));
                    }
                }
                rest.truncate(length);
                rest
            } else {
                loop {
                    if rest.len() > self.max_body {
                        return Err(OidcError::Http("response body too large"));
                    }
                    let read = self
                        .stream
                        .read(&mut chunk)
                        .await
                        .map_err(|_| OidcError::Http("read failed"))?;
                    if read == 0 {
                        break;
                    }
                    rest.extend_from_slice(&chunk[..read]);
                }
                if rest.len() > self.max_body {
                    return Err(OidcError::Http("response body too large"));
                }
                rest
            };
            let mut builder = Response::builder().status(status);
            for (name, value) in headers.iter() {
                if *name == CONTENT_LENGTH
                    || *name == TRANSFER_ENCODING
                    || *name == openidconnect::http::header::CONNECTION
                {
                    continue;
                }
                builder = builder.header(name.clone(), value.clone());
            }
            builder
                .body(body)
                .map_err(|_| OidcError::Http("invalid response"))
        })
        .await
        .map_err(|_| OidcError::Http("response timeout"))?
    }
}

fn find_header_end(bytes: &[u8]) -> Option<usize> {
    bytes.windows(4).position(|window| window == b"\r\n\r\n")
}

fn parse_response_head(head: &[u8]) -> Result<(u16, HeaderMap), OidcError> {
    let text = std::str::from_utf8(head).map_err(|_| OidcError::Http("invalid headers"))?;
    let mut lines = text.split("\r\n");
    let status_line = lines.next().ok_or(OidcError::Http("missing status line"))?;
    let mut parts = status_line.split_whitespace();
    let version = parts.next().ok_or(OidcError::Http("invalid status line"))?;
    if !matches!(version, "HTTP/1.1" | "HTTP/1.0") {
        return Err(OidcError::Http("unsupported HTTP version"));
    }
    let status = parts
        .next()
        .and_then(|value| value.parse::<u16>().ok())
        .filter(|value| (100..=599).contains(value))
        .ok_or(OidcError::Http("invalid status code"))?;
    let mut headers = HeaderMap::new();
    for line in lines {
        if line.is_empty() {
            continue;
        }
        let (name, value) = line
            .split_once(':')
            .ok_or(OidcError::Http("invalid header"))?;
        let name = HeaderName::from_bytes(name.trim().as_bytes())
            .map_err(|_| OidcError::Http("invalid header name"))?;
        let value = header_value(value.trim())?;
        headers.append(name, value);
    }
    Ok((status, headers))
}

fn header_value(text: &str) -> Result<HeaderValue, OidcError> {
    if text.bytes().any(|byte| byte < 0x20 || byte == 0x7f) {
        return Err(OidcError::Http("invalid header value"));
    }
    HeaderValue::from_str(text).map_err(|_| OidcError::Http("invalid header value"))
}

async fn read_chunked_body<S: AsyncRead + Unpin>(
    stream: &mut S,
    buffer: &mut Vec<u8>,
    max_body: usize,
) -> Result<Vec<u8>, OidcError> {
    async fn read_line<S: AsyncRead + Unpin>(
        stream: &mut S,
        buffer: &mut Vec<u8>,
    ) -> Result<String, OidcError> {
        loop {
            if let Some(position) = buffer.windows(2).position(|window| window == b"\r\n") {
                let line = buffer[..position].to_vec();
                buffer.drain(..position + 2);
                return String::from_utf8(line).map_err(|_| OidcError::Http("invalid chunk line"));
            }
            if buffer.len() > 1024 {
                return Err(OidcError::Http("chunk line too large"));
            }
            let mut temp = [0u8; 1024];
            let read = stream
                .read(&mut temp)
                .await
                .map_err(|_| OidcError::Http("read failed"))?;
            if read == 0 {
                return Err(OidcError::Http("truncated chunked body"));
            }
            buffer.extend_from_slice(&temp[..read]);
        }
    }

    let mut out = Vec::new();
    let mut chunk = [0u8; 4096];
    loop {
        let line = read_line(stream, buffer).await?;
        let size_text = line.split(';').next().unwrap_or("").trim();
        let size = usize::from_str_radix(size_text, 16)
            .map_err(|_| OidcError::Http("invalid chunk size"))?;
        if size == 0 {
            loop {
                let trailer = read_line(stream, buffer).await?;
                if trailer.is_empty() {
                    return Ok(out);
                }
            }
        }
        if out.len().saturating_add(size) > max_body {
            return Err(OidcError::Http("response body too large"));
        }
        while buffer.len() < size + 2 {
            let read = stream
                .read(&mut chunk)
                .await
                .map_err(|_| OidcError::Http("read failed"))?;
            if read == 0 {
                return Err(OidcError::Http("truncated chunk"));
            }
            buffer.extend_from_slice(&chunk[..read]);
        }
        if &buffer[size..size + 2] != b"\r\n" {
            return Err(OidcError::Http("invalid chunk terminator"));
        }
        out.extend_from_slice(&buffer[..size]);
        buffer.drain(..size + 2);
    }
}

impl<'c> AsyncHttpClient<'c> for HttpsClient {
    type Error = OidcError;
    type Future = Pin<Box<dyn Future<Output = Result<HttpResponse, Self::Error>> + Send + 'c>>;

    fn call(&'c self, request: HttpRequest) -> Self::Future {
        Box::pin(async move { self.send(request).await })
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AllowedIdentity {
    pub issuer: String,
    pub subject: String,
    pub principal_id: String,
}

impl AllowedIdentity {
    pub fn new(
        issuer: impl Into<String>,
        subject: impl Into<String>,
        principal_id: impl Into<String>,
    ) -> Self {
        Self {
            issuer: issuer.into(),
            subject: subject.into(),
            principal_id: principal_id.into(),
        }
    }
}

#[derive(Debug, Clone)]
pub struct OidcConfig {
    pub issuer: String,
    pub client_id: String,
    pub redirect_uri: String,
    pub authorization_endpoint: String,
    pub token_endpoint: String,
    pub jwks_uri: String,
    pub scopes: Vec<String>,
    pub allowed_identities: Vec<AllowedIdentity>,
}

impl OidcConfig {
    pub fn new(
        issuer: impl Into<String>,
        client_id: impl Into<String>,
        redirect_uri: impl Into<String>,
        authorization_endpoint: impl Into<String>,
        token_endpoint: impl Into<String>,
        jwks_uri: impl Into<String>,
    ) -> Self {
        Self {
            issuer: issuer.into(),
            client_id: client_id.into(),
            redirect_uri: redirect_uri.into(),
            authorization_endpoint: authorization_endpoint.into(),
            token_endpoint: token_endpoint.into(),
            jwks_uri: jwks_uri.into(),
            scopes: vec![
                "openid".to_string(),
                "profile".to_string(),
                "email".to_string(),
            ],
            allowed_identities: Vec::new(),
        }
    }

    pub fn allow(mut self, identity: AllowedIdentity) -> Self {
        self.allowed_identities.push(identity);
        self
    }

    pub fn validate(&self) -> Result<(), OidcError> {
        if self.client_id.is_empty() || self.client_id.len() > 256 {
            return Err(OidcError::Config("invalid client id"));
        }
        if self.allowed_identities.is_empty() {
            return Err(OidcError::Config(
                "an explicit identity allowlist is required",
            ));
        }
        let issuer_url = validate_https_url(&self.issuer, false)?;
        let _ = issuer_url;
        validate_https_url(&self.authorization_endpoint, false)?;
        validate_https_url(&self.token_endpoint, false)?;
        validate_https_url(&self.jwks_uri, false)?;
        let redirect = validate_https_url(&self.redirect_uri, false)?;
        if redirect.path().is_empty() {
            return Err(OidcError::Config(
                "redirect URI must include the callback path",
            ));
        }
        if self.redirect_uri.contains('#') {
            return Err(OidcError::Config(
                "redirect URI must not contain a fragment",
            ));
        }
        for allowed in &self.allowed_identities {
            if allowed.issuer.is_empty()
                || allowed.subject.is_empty()
                || allowed.principal_id.is_empty()
            {
                return Err(OidcError::Config("allowlist entries must be complete"));
            }
        }
        if self.scopes.iter().any(|scope| scope.is_empty()) {
            return Err(OidcError::Config("scopes must be non-empty"));
        }
        Ok(())
    }
}

#[derive(Debug, Clone)]
pub struct LoginRedirect {
    pub redirect_url: String,
    pub state: String,
}

pub struct PendingLogin {
    pub state: String,
    pub redirect_uri: String,
    pub created_at_ms: u64,
    nonce: Nonce,
    verifier: PkceCodeVerifier,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct VerifiedIdentity {
    pub issuer: String,
    pub subject: String,
    pub principal_id: String,
}

pub struct OidcProvider {
    config: OidcConfig,
    client: CoreClient<
        EndpointSet,
        EndpointNotSet,
        EndpointNotSet,
        EndpointNotSet,
        EndpointSet,
        EndpointNotSet,
    >,
    http: Arc<HttpsClient>,
}

impl OidcProvider {
    pub async fn new(config: OidcConfig, http: Arc<HttpsClient>) -> Result<Self, OidcError> {
        config.validate()?;
        let jwks = fetch_jwks(&config.jwks_uri, &http).await?;
        let issuer = IssuerUrl::new(config.issuer.clone())
            .map_err(|_| OidcError::Config("invalid issuer"))?;
        let auth_url = AuthUrl::new(config.authorization_endpoint.clone())
            .map_err(|_| OidcError::Config("invalid authorization endpoint"))?;
        let token_url = TokenUrl::new(config.token_endpoint.clone())
            .map_err(|_| OidcError::Config("invalid token endpoint"))?;
        let redirect_url = RedirectUrl::new(config.redirect_uri.clone())
            .map_err(|_| OidcError::Config("invalid redirect URI"))?;
        let client = CoreClient::new(ClientId::new(config.client_id.clone()), issuer, jwks)
            .set_auth_uri(auth_url)
            .set_token_uri(token_url)
            .set_redirect_uri(redirect_url);
        Ok(Self {
            config,
            client,
            http,
        })
    }

    /// Constructs a provider with an explicitly supplied JWKS (used by offline tests).
    pub fn with_jwks(
        config: OidcConfig,
        http: Arc<HttpsClient>,
        jwks: CoreJsonWebKeySet,
    ) -> Result<Self, OidcError> {
        config.validate()?;
        if jwks.keys().is_empty() {
            return Err(OidcError::Jwks);
        }
        let issuer = IssuerUrl::new(config.issuer.clone())
            .map_err(|_| OidcError::Config("invalid issuer"))?;
        let auth_url = AuthUrl::new(config.authorization_endpoint.clone())
            .map_err(|_| OidcError::Config("invalid authorization endpoint"))?;
        let token_url = TokenUrl::new(config.token_endpoint.clone())
            .map_err(|_| OidcError::Config("invalid token endpoint"))?;
        let redirect_url = RedirectUrl::new(config.redirect_uri.clone())
            .map_err(|_| OidcError::Config("invalid redirect URI"))?;
        let client = CoreClient::new(ClientId::new(config.client_id.clone()), issuer, jwks)
            .set_auth_uri(auth_url)
            .set_token_uri(token_url)
            .set_redirect_uri(redirect_url);
        Ok(Self {
            config,
            client,
            http,
        })
    }

    pub fn config(&self) -> &OidcConfig {
        &self.config
    }

    pub fn start_login(&self, now_ms: u64) -> Result<(LoginRedirect, PendingLogin), OidcError> {
        let (pkce_challenge, pkce_verifier) = PkceCodeChallenge::new_random_sha256();
        let mut request = self
            .client
            .authorize_url(
                CoreAuthenticationFlow::AuthorizationCode,
                CsrfToken::new_random,
                Nonce::new_random,
            )
            .set_pkce_challenge(pkce_challenge);
        for scope in &self.config.scopes {
            request = request.add_scope(Scope::new(scope.clone()));
        }
        let (url, state, nonce) = request.url();
        let state_text = state.secret().clone();
        let redirect = LoginRedirect {
            redirect_url: url.to_string(),
            state: state_text.clone(),
        };
        let pending = PendingLogin {
            state: state_text,
            redirect_uri: self.config.redirect_uri.clone(),
            created_at_ms: now_ms,
            nonce,
            verifier: pkce_verifier,
        };
        Ok((redirect, pending))
    }

    pub fn is_allowed(&self, issuer: &str, subject: &str) -> Option<&str> {
        self.config
            .allowed_identities
            .iter()
            .find(|allowed| allowed.issuer == issuer && allowed.subject == subject)
            .map(|allowed| allowed.principal_id.as_str())
    }

    pub async fn finish_login(
        &self,
        pending: PendingLogin,
        code: &str,
    ) -> Result<VerifiedIdentity, OidcError> {
        if code.is_empty() || code.len() > 2048 {
            return Err(OidcError::Config("invalid authorization code"));
        }
        if pending.redirect_uri != self.config.redirect_uri {
            return Err(OidcError::Config("redirect URI mismatch"));
        }
        let exchange = self
            .client
            .exchange_code(AuthorizationCode::new(code.to_string()))
            .set_pkce_verifier(pending.verifier);
        let token_response = exchange
            .request_async(&*self.http)
            .await
            .map_err(|_| OidcError::TokenExchange)?;
        let id_token = token_response.id_token().ok_or(OidcError::MissingIdToken)?;
        let verifier = self.client.id_token_verifier().set_allowed_algs([
            CoreJwsSigningAlgorithm::RsaSsaPkcs1V15Sha256,
            CoreJwsSigningAlgorithm::EcdsaP256Sha256,
            CoreJwsSigningAlgorithm::EdDsa,
        ]);
        let claims = id_token
            .claims(&verifier, &pending.nonce)
            .map_err(|_| OidcError::InvalidIdToken)?;
        let issuer = claims.issuer().as_str().to_string();
        let subject = claims.subject().as_str().to_string();
        let principal_id = self
            .is_allowed(&issuer, &subject)
            .ok_or(OidcError::IdentityNotAllowed)?
            .to_string();
        Ok(VerifiedIdentity {
            issuer,
            subject,
            principal_id,
        })
    }
}

async fn fetch_jwks(jwks_uri: &str, http: &HttpsClient) -> Result<CoreJsonWebKeySet, OidcError> {
    validate_https_url(jwks_uri, false)?;
    let request = Request::builder()
        .method(Method::GET)
        .uri(jwks_uri)
        .header(ACCEPT, "application/json")
        .body(Vec::new())
        .map_err(|_| OidcError::Config("invalid JWKS request"))?;
    let response = http.send(request).await?;
    if response.status() != StatusCode::OK {
        return Err(OidcError::Jwks);
    }
    let content_type = response
        .headers()
        .get(openidconnect::http::header::CONTENT_TYPE)
        .and_then(|value| value.to_str().ok())
        .unwrap_or("");
    let essence = content_type.split(';').next().unwrap_or("").trim();
    if !essence.eq_ignore_ascii_case("application/json")
        && !essence.eq_ignore_ascii_case("application/jwk-set+json")
    {
        return Err(OidcError::Jwks);
    }
    let jwks: CoreJsonWebKeySet =
        serde_json::from_slice(response.body()).map_err(|_| OidcError::Jwks)?;
    if jwks.keys().is_empty() {
        return Err(OidcError::Jwks);
    }
    Ok(jwks)
}

// Allow callers to inspect a redirect Location without treating it as a secret.
pub fn redirect_location(headers: &HeaderMap) -> Option<String> {
    headers
        .get(LOCATION)
        .and_then(|value| value.to_str().ok())
        .map(str::to_string)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn validates_config_urls_and_allowlist() {
        let base = OidcConfig::new(
            "https://issuer.test",
            "home-space",
            "https://space.test/v1/auth/callback",
            "https://issuer.test/authorize",
            "https://issuer.test/token",
            "https://issuer.test/jwks.json",
        );
        assert!(base.validate().is_err(), "empty allowlist must fail");
        let config = base.allow(AllowedIdentity::new(
            "https://issuer.test",
            "sub-1",
            "owner-1",
        ));
        assert!(config.validate().is_ok());
        let mut bad = config.clone();
        bad.redirect_uri = "http://space.test/callback".to_string();
        assert!(bad.validate().is_err());
        let mut bad = config;
        bad.token_endpoint = "https://issuer.test/token?x=1".to_string();
        assert!(bad.validate().is_err());
    }

    #[test]
    fn rejects_http_endpoints() {
        assert!(validate_https_url("http://issuer.test", false).is_err());
        assert!(validate_https_url("https://user:pass@issuer.test", false).is_err());
    }
}
