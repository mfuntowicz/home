use std::fmt;
use std::sync::Arc;

use rustls::crypto::aws_lc_rs;
use rustls::crypto::CryptoProvider;
use rustls::{ClientConfig, RootCertStore, ServerConfig};

/// TLS configuration failures that prevent the process from serving or connecting.
#[derive(Debug)]
pub enum TlsError {
    Io(std::io::Error),
    Rustls(rustls::Error),
    NoCertificates,
    NoPrivateKey,
}

impl fmt::Display for TlsError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Io(err) => write!(f, "TLS input/output error: {err}"),
            Self::Rustls(err) => write!(f, "TLS configuration error: {err}"),
            Self::NoCertificates => write!(f, "certificate PEM contains no certificates"),
            Self::NoPrivateKey => write!(f, "private key PEM contains no private key"),
        }
    }
}

impl std::error::Error for TlsError {
    fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
        match self {
            Self::Io(err) => Some(err),
            Self::Rustls(err) => Some(err),
            Self::NoCertificates | Self::NoPrivateKey => None,
        }
    }
}

impl From<std::io::Error> for TlsError {
    fn from(err: std::io::Error) -> Self {
        Self::Io(err)
    }
}

impl From<rustls::Error> for TlsError {
    fn from(err: rustls::Error) -> Self {
        Self::Rustls(err)
    }
}

fn provider() -> Arc<CryptoProvider> {
    Arc::new(aws_lc_rs::default_provider())
}

/// Builds the outbound TLS client configuration.
///
/// The configuration is TLS 1.3 only, disables 0-RTT and presents no client certificate.
/// Trust anchors are intentionally empty until the later Space transport phase provisions them,
/// which makes certificate verification fail closed.
pub fn client_config() -> Result<ClientConfig, TlsError> {
    client_config_with_roots(RootCertStore::empty())
}

/// Builds the outbound TLS client configuration with the supplied trust anchors.
///
/// The configuration is TLS 1.3 only, disables 0-RTT and presents no client certificate.
/// Certificate chain and hostname verification are always performed by `rustls`.
pub fn client_config_with_roots(roots: RootCertStore) -> Result<ClientConfig, TlsError> {
    let mut config = ClientConfig::builder_with_provider(provider())
        .with_protocol_versions(&[&rustls::version::TLS13])?
        .with_root_certificates(roots)
        .with_no_client_auth();
    config.enable_early_data = false;
    Ok(config)
}

/// Builds the local HTTPS server configuration from PEM-encoded certificate and key inputs.
///
/// The configuration is TLS 1.3 only, disables 0-RTT and does not accept client certificates.
pub fn server_config(cert_pem: &[u8], key_pem: &[u8]) -> Result<ServerConfig, TlsError> {
    let cert_chain = rustls_pemfile::certs(&mut &cert_pem[..])
        .collect::<Result<Vec<_>, _>>()?;
    if cert_chain.is_empty() {
        return Err(TlsError::NoCertificates);
    }
    let private_key = rustls_pemfile::private_key(&mut &key_pem[..])?
        .ok_or(TlsError::NoPrivateKey)?;

    let mut config = ServerConfig::builder_with_provider(provider())
        .with_protocol_versions(&[&rustls::version::TLS13])?
        .with_no_client_auth()
        .with_single_cert(cert_chain, private_key)?;
    config.max_early_data_size = 0;
    config.alpn_protocols = vec![b"http/1.1".to_vec()];
    Ok(config)
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::time::Duration;

    const CERT_PEM: &str = include_str!("../tests/fixtures/localhost.pem");
    const KEY_PEM: &str = include_str!("../tests/fixtures/localhost-key.pem");

    fn assert_aws_lc_rs_provider(provider: &Arc<CryptoProvider>) {
        let expected = aws_lc_rs::default_provider();
        assert!(std::ptr::eq(provider.secure_random, expected.secure_random));
        assert!(std::ptr::eq(provider.key_provider, expected.key_provider));
    }

    #[test]
    fn client_config_uses_aws_lc_rs_provider() {
        let config = client_config().expect("client config");
        assert_aws_lc_rs_provider(config.crypto_provider());
    }

    #[test]
    fn server_config_uses_aws_lc_rs_provider() {
        let config = server_config(CERT_PEM.as_bytes(), KEY_PEM.as_bytes()).expect("server config");
        assert_aws_lc_rs_provider(config.crypto_provider());
    }

    #[test]
    fn configs_disable_early_data_and_use_tls13_only_provider() {
        let client = client_config().expect("client config");
        let server = server_config(CERT_PEM.as_bytes(), KEY_PEM.as_bytes()).expect("server config");

        assert!(!client.enable_early_data);
        assert_eq!(server.max_early_data_size, 0);

        assert!(
            client
                .crypto_provider()
                .cipher_suites
                .iter()
                .all(|suite| matches!(suite, rustls::SupportedCipherSuite::Tls13(_)))
        );
        assert!(
            server
                .crypto_provider()
                .cipher_suites
                .iter()
                .all(|suite| matches!(suite, rustls::SupportedCipherSuite::Tls13(_)))
        );
    }

    #[test]
    fn server_config_rejects_invalid_pem() {
        let err = server_config(b"not a certificate", KEY_PEM.as_bytes()).unwrap_err();
        assert!(matches!(err, TlsError::NoCertificates));
    }
    async fn server_handshake(server_io: tokio::io::DuplexStream) {
        let config = server_config(CERT_PEM.as_bytes(), KEY_PEM.as_bytes()).expect("server config");
        let acceptor = tokio_rustls::server::TlsAcceptor::from(Arc::new(config));
        let _ = acceptor.accept(server_io).await;
    }

    async fn try_client_connect(roots: RootCertStore, hostname: &str) -> Result<(), String> {
        let config = client_config_with_roots(roots).expect("client config");
        let connector = tokio_rustls::TlsConnector::from(Arc::new(config));
        let (client_io, server_io) = tokio::io::duplex(64 * 1024);
        let server = tokio::spawn(server_handshake(server_io));
        let server_name = rustls::pki_types::ServerName::try_from(hostname.to_string())
            .map_err(|err| format!("server name error: {err}"))?;
        let result = tokio::time::timeout(
            Duration::from_secs(5),
            connector.connect(server_name, client_io),
        )
        .await
        .map_err(|_| "handshake timeout".to_string())?;
        let outcome = match result {
            Ok(_) => Ok(()),
            Err(err) => Err(err.to_string()),
        };
        server.abort();
        outcome
    }

    #[tokio::test]
    async fn client_rejects_untrusted_certificate() {
        let error = try_client_connect(RootCertStore::empty(), "localhost")
            .await
            .expect_err("self-signed certificate must be rejected without a trust anchor");
        let lower = error.to_ascii_lowercase();
        assert!(
            lower.contains("certificate") || lower.contains("unknownissuer") || lower.contains("invalid peer"),
            "unexpected error: {error}"
        );
    }

    #[tokio::test]
    async fn client_verifies_hostname_when_certificate_is_trusted() {
        let mut roots = RootCertStore::empty();
        let certs: Vec<_> = rustls_pemfile::certs(&mut &CERT_PEM.as_bytes()[..])
            .collect::<Result<Vec<_>, _>>()
            .expect("fixture certs");
        for cert in certs {
            roots.add(cert).expect("trusted fixture cert");
        }
        try_client_connect(roots.clone(), "localhost")
            .await
            .expect("matching hostname should verify");
        let error = try_client_connect(roots, "wrong-host.example")
            .await
            .expect_err("mismatched hostname must be rejected");
        let lower = error.to_ascii_lowercase();
        assert!(
            lower.contains("name") || lower.contains("certificate") || lower.contains("notvalidforname"),
            "unexpected error: {error}"
        );
    }

}
