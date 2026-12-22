use std::fmt;
use std::net::SocketAddr;
use std::path::PathBuf;
use std::sync::Arc;
use std::time::Duration;

use tokio::net::{TcpListener, TcpStream};
use tokio::sync::{mpsc, Semaphore};
use tokio_rustls::server::{TlsAcceptor, TlsStream};

use crate::api::{self, ApiConfig, AppState};
use crate::auth::{AuthConfig, AuthError, AuthService, SystemClock};
use crate::ipc_client::{IpcClient, IpcConfig};
use crate::tls;

const DEFAULT_LOCAL_ADDR: &str = "127.0.0.1:8787";
const DEFAULT_STATIC_DIR: &str = "ui/build";
const DEFAULT_LOCAL_SOCKET: &str = "/run/homed/local.sock";
const ACCEPT_RETRY_DELAY: Duration = Duration::from_millis(50);
const HANDSHAKE_TIMEOUT: Duration = Duration::from_secs(10);
const MAX_PENDING_TLS_CONNECTIONS: usize = 64;
const MAX_CONCURRENT_HANDSHAKES: usize = 128;

#[derive(Debug)]
pub enum LocalError {
    Tls(tls::TlsError),
    Io(std::io::Error),
    Auth(AuthError),
    MissingEnv(&'static str),
    NonUtf8Env(&'static str),
    EmptyEnv(&'static str),
    InvalidListen(String),
    NonLoopback(SocketAddr),
    InvalidConfig(String),
    ReadFile { path: PathBuf, source: std::io::Error },
}

impl fmt::Display for LocalError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Tls(err) => write!(f, "{err}"),
            Self::Io(err) => write!(f, "local server I/O error: {err}"),
            Self::Auth(err) => write!(f, "local authentication setup failed: {err}"),
            Self::MissingEnv(name) => write!(f, "missing environment variable {name}"),
            Self::NonUtf8Env(name) => write!(f, "environment variable {name} contains invalid UTF-8"),
            Self::EmptyEnv(name) => write!(f, "environment variable {name} is empty"),
            Self::InvalidListen(value) => write!(
                f,
                "HOME_HTTP_LOCAL_ADDR must be an IP socket address, got '{value}'"
            ),
            Self::NonLoopback(addr) => write!(f, "local mode must bind a loopback address, got {addr}"),
            Self::InvalidConfig(reason) => write!(f, "invalid local configuration: {reason}"),
            Self::ReadFile { path, source } => write!(f, "failed to read {path:?}: {source}"),
        }
    }
}

impl std::error::Error for LocalError {
    fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
        match self {
            Self::Tls(err) => Some(err),
            Self::Io(err) => Some(err),
            Self::Auth(err) => Some(err),
            Self::ReadFile { source, .. } => Some(source),
            Self::MissingEnv(_)
            | Self::NonUtf8Env(_)
            | Self::EmptyEnv(_)
            | Self::InvalidListen(_)
            | Self::NonLoopback(_)
            | Self::InvalidConfig(_) => None,
        }
    }
}

impl From<tls::TlsError> for LocalError {
    fn from(err: tls::TlsError) -> Self {
        Self::Tls(err)
    }
}

impl From<std::io::Error> for LocalError {
    fn from(err: std::io::Error) -> Self {
        Self::Io(err)
    }
}

impl From<AuthError> for LocalError {
    fn from(err: AuthError) -> Self {
        Self::Auth(err)
    }
}

#[derive(Debug)]
struct LocalConfig {
    listen: SocketAddr,
    cert_file: PathBuf,
    key_file: PathBuf,
    static_dir: PathBuf,
    local_socket: PathBuf,
    allowed_hosts: Vec<String>,
    allowed_origins: Vec<String>,
    rp_id: String,
    rp_origin: String,
    auth_state_file: Option<PathBuf>,
    remote_rp_id: Option<String>,
    remote_origin: Option<String>,
    remote_state_file: Option<PathBuf>,
    machine_token: Option<String>,
    enrollment_code: Option<String>,
}

fn env_value(name: &'static str, default: Option<&str>) -> Result<String, LocalError> {
    let Some(raw) = std::env::var_os(name) else {
        return default.map(str::to_string).ok_or(LocalError::MissingEnv(name));
    };
    let value = raw.to_str().ok_or(LocalError::NonUtf8Env(name))?;
    if value.is_empty() {
        return Err(LocalError::EmptyEnv(name));
    }
    Ok(value.to_string())
}

fn env_optional(name: &'static str) -> Result<Option<String>, LocalError> {
    let Some(raw) = std::env::var_os(name) else {
        return Ok(None);
    };
    let value = raw.to_str().ok_or(LocalError::NonUtf8Env(name))?;
    if value.is_empty() {
        return Err(LocalError::EmptyEnv(name));
    }
    Ok(Some(value.to_string()))
}

fn parse_listen_addr(value: &str) -> Result<SocketAddr, LocalError> {
    let addr = value
        .parse::<SocketAddr>()
        .map_err(|_| LocalError::InvalidListen(value.to_string()))?;
    if !addr.ip().is_loopback() {
        return Err(LocalError::NonLoopback(addr));
    }
    Ok(addr)
}

fn parse_csv_list(value: &str) -> Vec<String> {
    value
        .split(',')
        .map(str::trim)
        .filter(|item| !item.is_empty())
        .map(str::to_string)
        .collect()
}

fn config_from_env() -> Result<LocalConfig, LocalError> {
    let listen = env_value("HOME_HTTP_LOCAL_ADDR", Some(DEFAULT_LOCAL_ADDR))?;
    let listen = parse_listen_addr(&listen)?;
    let cert_file = env_value("HOME_HTTP_TLS_CERT_FILE", None)?;
    let key_file = env_value("HOME_HTTP_TLS_KEY_FILE", None)?;
    let static_dir = env_value("HOME_HTTP_STATIC_DIR", Some(DEFAULT_STATIC_DIR))?;
    let local_socket = match env_optional("HOME_HTTP_LOCAL_SOCKET")? {
        Some(value) => value,
        None => match env_optional("HOME_HTTP_IPC_SOCKET")? {
            Some(value) => value,
            None => DEFAULT_LOCAL_SOCKET.to_string(),
        },
    };
    let port = listen.port();
    let default_hosts = format!("localhost:{port},127.0.0.1:{port},[::1]:{port}");
    let mut allowed_hosts = match env_optional("HOME_HTTP_ALLOWED_HOSTS")? {
        Some(raw) => {
            let hosts = parse_csv_list(&raw);
            if hosts.is_empty() {
                return Err(LocalError::InvalidConfig(
                    "HOME_HTTP_ALLOWED_HOSTS contains no hosts".to_string(),
                ));
            }
            hosts
        }
        None => parse_csv_list(&default_hosts),
    };
    let rp_id = env_value("HOME_HTTP_RP_ID", Some("localhost"))?;
    let default_origin = format!("https://localhost:{port}");
    let rp_origin = env_value("HOME_HTTP_RP_ORIGIN", Some(&default_origin))?;
    if let Ok(parsed) = url::Url::parse(&rp_origin) {
        if let Some(host) = parsed.host_str() {
            let authority = match parsed.port() {
                Some(port) => format!("{host}:{port}"),
                None => host.to_string(),
            };
            if !allowed_hosts
                .iter()
                .any(|allowed| allowed.eq_ignore_ascii_case(&authority))
            {
                allowed_hosts.push(authority);
            }
        }
    }
    let mut allowed_origins = match env_optional("HOME_HTTP_ALLOWED_ORIGINS")? {
        Some(raw) => parse_csv_list(&raw),
        None => allowed_hosts
            .iter()
            .map(|host| format!("https://{host}"))
            .collect(),
    };
    if !allowed_origins
        .iter()
        .any(|origin| origin.eq_ignore_ascii_case(&rp_origin))
    {
        allowed_origins.push(rp_origin.clone());
    }
    let auth_state_file = env_optional("HOME_HTTP_AUTH_STATE_FILE")?.map(PathBuf::from);
    let remote_rp_id = env_optional("HOME_HTTP_REMOTE_RP_ID")?;
    let remote_origin = env_optional("HOME_HTTP_REMOTE_ORIGIN")?;
    let remote_state_file = env_optional("HOME_HTTP_REMOTE_CREDENTIAL_FILE")?.map(PathBuf::from);
    let machine_token = env_optional("HOME_HTTP_MACHINE_TOKEN")?;
    let enrollment_code = env_optional("HOME_HTTP_ENROLLMENT_CODE")?;

    Ok(LocalConfig {
        listen,
        cert_file: PathBuf::from(cert_file),
        key_file: PathBuf::from(key_file),
        static_dir: PathBuf::from(static_dir),
        local_socket: PathBuf::from(local_socket),
        allowed_hosts,
        allowed_origins,
        rp_id,
        rp_origin,
        auth_state_file,
        remote_rp_id,
        remote_origin,
        remote_state_file,
        machine_token,
        enrollment_code,
    })
}

struct TlsListener {
    tcp: TcpListener,
    acceptor: TlsAcceptor,
    ready_tx: mpsc::Sender<(TlsStream<TcpStream>, SocketAddr)>,
    ready_rx: mpsc::Receiver<(TlsStream<TcpStream>, SocketAddr)>,
    handshakes: Arc<Semaphore>,
}

impl TlsListener {
    fn new(tcp: TcpListener, acceptor: TlsAcceptor) -> Self {
        let (ready_tx, ready_rx) = mpsc::channel(MAX_PENDING_TLS_CONNECTIONS);
        Self {
            tcp,
            acceptor,
            ready_tx,
            ready_rx,
            handshakes: Arc::new(Semaphore::new(MAX_CONCURRENT_HANDSHAKES)),
        }
    }
}

impl axum::serve::Listener for TlsListener {
    type Io = TlsStream<TcpStream>;
    type Addr = SocketAddr;

    async fn accept(&mut self) -> (Self::Io, Self::Addr) {
        loop {
            tokio::select! {
                ready = self.ready_rx.recv() => {
                    match ready {
                        Some(connection) => return connection,
                        None => {
                            tracing::error!("local TLS connection channel closed");
                            tokio::time::sleep(ACCEPT_RETRY_DELAY).await;
                        }
                    }
                }
                accepted = self.tcp.accept() => {
                    match accepted {
                        Err(err) => {
                            tracing::warn!(error = %err, "local TCP accept failed");
                            tokio::time::sleep(ACCEPT_RETRY_DELAY).await;
                        }
                        Ok((stream, addr)) => {
                            let Ok(permit) = self.handshakes.clone().acquire_owned().await else {
                                tracing::error!("local TLS handshake semaphore closed");
                                continue;
                            };
                            let acceptor = self.acceptor.clone();
                            let ready_tx = self.ready_tx.clone();
                            tokio::spawn(async move {
                                let _permit = permit;
                                match tokio::time::timeout(HANDSHAKE_TIMEOUT, acceptor.accept(stream)).await {
                                    Ok(Ok(tls_stream)) => {
                                        if ready_tx.send((tls_stream, addr)).await.is_err() {
                                            tracing::debug!("local TLS listener receiver stopped");
                                        }
                                    }
                                    Ok(Err(err)) => {
                                        tracing::debug!(error = %err, %addr, "TLS handshake failed");
                                    }
                                    Err(_) => {
                                        tracing::debug!(%addr, "TLS handshake timed out");
                                    }
                                }
                            });
                        }
                    }
                }
            }
        }
    }

    fn local_addr(&self) -> std::io::Result<Self::Addr> {
        self.tcp.local_addr()
    }
}

async fn shutdown_signal() {
    if let Err(err) = tokio::signal::ctrl_c().await {
        tracing::error!(error = %err, "failed to wait for shutdown signal");
    }
}

pub async fn run() -> Result<(), LocalError> {
    let config = config_from_env()?;
    let cert_pem = std::fs::read(&config.cert_file).map_err(|source| LocalError::ReadFile {
        path: config.cert_file.clone(),
        source,
    })?;
    let key_pem = std::fs::read(&config.key_file).map_err(|source| LocalError::ReadFile {
        path: config.key_file.clone(),
        source,
    })?;

    let tls_config = tls::server_config(&cert_pem, &key_pem)?;
    let acceptor = TlsAcceptor::from(Arc::new(tls_config));
    let tcp = TcpListener::bind(config.listen).await?;

    let mut auth_config = AuthConfig::new(config.rp_id.clone(), config.rp_origin.clone());
    auth_config.state_file = config.auth_state_file.clone();
    auth_config.remote_rp_id = config.remote_rp_id.clone();
    auth_config.remote_origin = config.remote_origin.clone();
    auth_config.remote_state_file = config.remote_state_file.clone();
    let auth = AuthService::new(auth_config, Arc::new(SystemClock))?;
    if let Some(code) = config.enrollment_code.clone() {
        auth.set_enrollment_code(code);
    } else {
        let code = auth.issue_enrollment_code()?;
        eprintln!(
            "home-http owner enrollment code (single-use, short-lived): {code}"
        );
    }
    let ipc = IpcClient::start(IpcConfig::new(config.local_socket.clone()));
    let ipc_shutdown = ipc.clone();

    let mut api_config = ApiConfig::new(config.static_dir.clone());
    api_config.allowed_hosts = config.allowed_hosts.clone();
    api_config.allowed_origins = config.allowed_origins.clone();
    api_config.machine_token = config.machine_token.clone();
    let state = AppState::new(ipc, Arc::new(auth), api_config);
    let router = api::build_router(state);

    tracing::info!(
        addr = %config.listen,
        rp_id = %config.rp_id,
        "local HTTPS listener bound"
    );
    let listener = TlsListener::new(tcp, acceptor);
    axum::serve(listener, router)
        .with_graceful_shutdown(shutdown_signal())
        .await?;
    ipc_shutdown.shutdown();
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn listen_address_must_be_loopback() {
        assert_eq!(
            parse_listen_addr("127.0.0.1:8787").unwrap(),
            "127.0.0.1:8787".parse().unwrap()
        );
        assert_eq!(
            parse_listen_addr("[::1]:8787").unwrap(),
            "[::1]:8787".parse().unwrap()
        );
        assert!(matches!(
            parse_listen_addr("0.0.0.0:8787"),
            Err(LocalError::NonLoopback(_))
        ));
        assert!(matches!(
            parse_listen_addr("localhost:8787"),
            Err(LocalError::InvalidListen(_))
        ));
    }

    #[test]
    fn csv_list_trims_empty_items() {
        assert_eq!(
            parse_csv_list(" home.local:8443 ,, localhost:8443 "),
            vec!["home.local:8443".to_string(), "localhost:8443".to_string()]
        );
    }

}
