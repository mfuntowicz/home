mod api;
mod auth;
mod connect;
mod ipc_client;
mod local;
mod mode;
mod oidc;
mod replica;
mod replication;
mod space;
mod tls;
mod transport;
mod transport_dtls;

use std::fmt;
use std::process::ExitCode;

use mode::Mode;

#[derive(Debug)]
enum RunError {
    Local(local::LocalError),
    Connect(connect::ConnectError),
    Space(space::SpaceError),
    Tls(tls::TlsError),
    Io(std::io::Error),
}

impl fmt::Display for RunError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Local(err) => write!(f, "{err}"),
            Self::Connect(err) => write!(f, "{err}"),
            Self::Space(err) => write!(f, "{err}"),
            Self::Tls(err) => write!(f, "{err}"),
            Self::Io(err) => write!(f, "I/O error: {err}"),
        }
    }
}

impl std::error::Error for RunError {
    fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
        match self {
            Self::Local(err) => Some(err),
            Self::Connect(err) => Some(err),
            Self::Space(err) => Some(err),
            Self::Tls(err) => Some(err),
            Self::Io(err) => Some(err),
        }
    }
}

fn init_tracing() {
    let filter = tracing_subscriber::EnvFilter::try_from_default_env()
        .unwrap_or_else(|_| tracing_subscriber::EnvFilter::new("info"));
    tracing_subscriber::fmt().with_env_filter(filter).init();
}

async fn wait_for_shutdown() -> Result<(), std::io::Error> {
    tokio::signal::ctrl_c().await.map(|_| ())
}

async fn run(mode: Mode) -> Result<(), RunError> {
    match mode {
        Mode::Local => local::run().await.map_err(RunError::Local),
        Mode::Connect => connect::run().await.map_err(RunError::Connect),
        Mode::Space => space::run().await.map_err(RunError::Space),
        Mode::Transport => transport::run().await.map_err(RunError::Io),
    }
}

#[tokio::main]
async fn main() -> ExitCode {
    let cli_mode = std::env::args_os().nth(1);
    let env_mode = std::env::var_os("HOME_HTTP_MODE");
    let mode = match mode::resolve(cli_mode.as_deref(), env_mode.as_deref()) {
        Ok(mode) => mode,
        Err(err) => {
            eprintln!("home-http: {err}");
            return ExitCode::from(2);
        }
    };

    init_tracing();
    tracing::info!(
        service = "home-http",
        version = env!("CARGO_PKG_VERSION"),
        mode = %mode,
        "home-http starting"
    );

    match run(mode).await {
        Ok(()) => ExitCode::SUCCESS,
        Err(err) => {
            tracing::error!(error = %err, "home-http stopped");
            ExitCode::FAILURE
        }
    }
}
