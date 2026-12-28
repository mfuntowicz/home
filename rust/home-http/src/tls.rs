use std::fmt;
use std::sync::{Arc, OnceLock};

use rustls::client::danger::{HandshakeSignatureValid, ServerCertVerified, ServerCertVerifier};
use rustls::crypto::{self, CryptoProvider, WebPkiSupportedAlgorithms, aws_lc_rs};
use rustls::pki_types::{CertificateDer, ServerName, UnixTime};
use rustls::{
    CertificateError, ClientConfig, DigitallySignedStruct, RootCertStore, ServerConfig,
    SignatureScheme, SupportedCipherSuite,
};
use sha2::{Digest, Sha256};
use subtle::ConstantTimeEq;
use tokio::net::TcpStream;
use tokio_rustls::{TlsConnector, client::TlsStream};
use x509_cert::Certificate;
use x509_cert::der::{Decode, asn1::ObjectIdentifier};
use x509_cert::ext::pkix::{SubjectAltName, name::GeneralName};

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
    let mut provider = aws_lc_rs::default_provider();
    provider
        .cipher_suites
        .retain(|suite| matches!(suite, SupportedCipherSuite::Tls13(_)));
    Arc::new(provider)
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
    let cert_chain = rustls_pemfile::certs(&mut &cert_pem[..]).collect::<Result<Vec<_>, _>>()?;
    if cert_chain.is_empty() {
        return Err(TlsError::NoCertificates);
    }
    let private_key =
        rustls_pemfile::private_key(&mut &key_pem[..])?.ok_or(TlsError::NoPrivateKey)?;

    let mut config = ServerConfig::builder_with_provider(provider())
        .with_protocol_versions(&[&rustls::version::TLS13])?
        .with_no_client_auth()
        .with_single_cert(cert_chain, private_key)?;
    config.max_early_data_size = 0;
    config.alpn_protocols = vec![b"http/1.1".to_vec()];
    Ok(config)
}

// One verifier per explicit LAN identity. Some bridges send only a leaf
// issued by an unavailable vendor root. The trust decision here is the
// configured exact device name plus TLS proof of key possession, not a
// publicly trusted issuer. Never install this verifier on a shared client.
struct DeviceVerifier {
    expected: String,
    verified: OnceLock<String>,
    algorithms: WebPkiSupportedAlgorithms,
}

impl fmt::Debug for DeviceVerifier {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("DeviceVerifier")
    }
}

impl ServerCertVerifier for DeviceVerifier {
    fn verify_server_cert(
        &self,
        leaf: &CertificateDer<'_>,
        _intermediates: &[CertificateDer<'_>],
        _server_name: &ServerName<'_>,
        _ocsp: &[u8],
        now: UnixTime,
    ) -> Result<ServerCertVerified, rustls::Error> {
        let cert =
            Certificate::from_der(leaf.as_ref()).map_err(|_| CertificateError::BadEncoding)?;
        let tbs = cert.tbs_certificate();
        let validity = tbs.validity();
        if now.as_secs() < validity.not_before.to_unix_duration().as_secs() {
            return Err(CertificateError::NotValidYet.into());
        }
        if now.as_secs() > validity.not_after.to_unix_duration().as_secs() {
            return Err(CertificateError::Expired.into());
        }

        const CN: ObjectIdentifier = ObjectIdentifier::new_unwrap("2.5.4.3");
        if tbs.subject().iter().filter(|attr| attr.oid == CN).count() != 1 {
            return Err(CertificateError::NotValidForName.into());
        }
        let cn = tbs
            .subject()
            .common_name()
            .map_err(|_| CertificateError::BadEncoding)?
            .ok_or(CertificateError::NotValidForName)?;
        let name = cn.value();
        if name != self.expected {
            return Err(CertificateError::NotValidForName.into());
        }
        if let Some((_, san)) = tbs
            .get_extension::<SubjectAltName>()
            .map_err(|_| CertificateError::BadEncoding)?
        {
            let names = san.as_ref();
            if names.is_empty() || !names.iter().all(|entry| {
                matches!(entry, GeneralName::DnsName(dns) if dns.as_str() == self.expected)
            }) {
                return Err(CertificateError::NotValidForName.into());
            }
        }
        if tbs.subject() == tbs.issuer() {
            // A self-signed leaf must actually verify with its own key.
            let mut roots = RootCertStore::empty();
            roots.add(CertificateDer::from(leaf.as_ref()))?;
            rustls::client::verify_server_cert_signed_by_trust_anchor(
                &rustls::server::ParsedCertificate::try_from(leaf)?,
                &roots,
                &[],
                now,
                self.algorithms.all,
            )?;
        }
        self.verified
            .set(name.into_owned())
            .map_err(|_| CertificateError::ApplicationVerificationFailure)?;
        Ok(ServerCertVerified::assertion())
    }

    fn verify_tls12_signature(
        &self,
        message: &[u8],
        cert: &CertificateDer<'_>,
        dss: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, rustls::Error> {
        crypto::verify_tls12_signature(message, cert, dss, &self.algorithms)
    }

    fn verify_tls13_signature(
        &self,
        message: &[u8],
        cert: &CertificateDer<'_>,
        dss: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, rustls::Error> {
        crypto::verify_tls13_signature(message, cert, dss, &self.algorithms)
    }

    fn supported_verify_schemes(&self) -> Vec<SignatureScheme> {
        self.algorithms.supported_schemes()
    }
}

pub(crate) fn valid_certificate_pin(pin: &str) -> bool {
    pin.len() == 64
        && pin
            .bytes()
            .all(|byte| matches!(byte, b'0'..=b'9' | b'a'..=b'f'))
}

fn decode_certificate_pin(pin: &str) -> Option<[u8; 32]> {
    fn nibble(byte: u8) -> Option<u8> {
        match byte {
            b'0'..=b'9' => Some(byte - b'0'),
            b'a'..=b'f' => Some(byte - b'a' + 10),
            _ => None,
        }
    }

    if !valid_certificate_pin(pin) {
        return None;
    }
    let mut decoded = [0u8; 32];
    for (byte, &[high, low]) in decoded.iter_mut().zip(pin.as_bytes().as_chunks::<2>().0) {
        *byte = (nibble(high)? << 4) | nibble(low)?;
    }
    Some(decoded)
}

// A pinned device is authenticated by the exact leaf DER and its validity
// window, without requiring a particular CN or SAN. The TLS handshake still
// verifies key possession using the provider's signature algorithms.
struct PinnedDeviceVerifier {
    expected_pin: [u8; 32],
    external_id: String,
    verified: OnceLock<String>,
    algorithms: WebPkiSupportedAlgorithms,
}

impl fmt::Debug for PinnedDeviceVerifier {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("PinnedDeviceVerifier")
    }
}

impl ServerCertVerifier for PinnedDeviceVerifier {
    fn verify_server_cert(
        &self,
        leaf: &CertificateDer<'_>,
        _intermediates: &[CertificateDer<'_>],
        _server_name: &ServerName<'_>,
        _ocsp: &[u8],
        now: UnixTime,
    ) -> Result<ServerCertVerified, rustls::Error> {
        let cert =
            Certificate::from_der(leaf.as_ref()).map_err(|_| CertificateError::BadEncoding)?;
        let validity = cert.tbs_certificate().validity();
        if now.as_secs() < validity.not_before.to_unix_duration().as_secs() {
            return Err(CertificateError::NotValidYet.into());
        }
        if now.as_secs() > validity.not_after.to_unix_duration().as_secs() {
            return Err(CertificateError::Expired.into());
        }

        let digest: [u8; 32] = Sha256::digest(leaf.as_ref()).into();
        if !bool::from(digest.ct_eq(&self.expected_pin)) {
            return Err(CertificateError::ApplicationVerificationFailure.into());
        }
        self.verified
            .set(self.external_id.clone())
            .map_err(|_| CertificateError::ApplicationVerificationFailure)?;
        Ok(ServerCertVerified::assertion())
    }

    fn verify_tls12_signature(
        &self,
        message: &[u8],
        cert: &CertificateDer<'_>,
        dss: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, rustls::Error> {
        crypto::verify_tls12_signature(message, cert, dss, &self.algorithms)
    }

    fn verify_tls13_signature(
        &self,
        message: &[u8],
        cert: &CertificateDer<'_>,
        dss: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, rustls::Error> {
        crypto::verify_tls13_signature(message, cert, dss, &self.algorithms)
    }

    fn supported_verify_schemes(&self) -> Vec<SignatureScheme> {
        self.algorithms.supported_schemes()
    }
}

/// Return the leaf's actual CN only after rustls has verified the handshake.
pub(crate) async fn connect_device(
    tcp: TcpStream,
    name: ServerName<'static>,
    external_id: String,
) -> Result<(TlsStream<TcpStream>, String), TlsError> {
    let provider = aws_lc_rs::default_provider();
    let verifier = Arc::new(DeviceVerifier {
        expected: external_id,
        verified: OnceLock::new(),
        algorithms: provider.signature_verification_algorithms,
    });
    let mut config = ClientConfig::builder_with_provider(Arc::new(provider))
        .with_protocol_versions(&[&rustls::version::TLS13, &rustls::version::TLS12])?
        .dangerous()
        .with_custom_certificate_verifier(verifier.clone())
        .with_no_client_auth();
    config.resumption = rustls::client::Resumption::disabled();
    config.enable_early_data = false;
    let stream = TlsConnector::from(Arc::new(config))
        .connect(name, tcp)
        .await?;
    let identity = verifier.verified.get().ok_or(TlsError::NoCertificates)?;
    Ok((stream, identity.clone()))
}

/// Authenticate a device by its exact pinned leaf certificate and validity
/// dates, then return the configured external identity only after verification.
pub(crate) async fn connect_device_pinned(
    tcp: TcpStream,
    name: ServerName<'static>,
    external_id: String,
    certificate_sha256: String,
) -> Result<(TlsStream<TcpStream>, String), TlsError> {
    if external_id.strip_prefix("sha256:") != Some(certificate_sha256.as_str()) {
        return Err(TlsError::Rustls(rustls::Error::General(
            "invalid certificate pin binding".into(),
        )));
    }
    let expected_pin = decode_certificate_pin(&certificate_sha256).ok_or_else(|| {
        TlsError::Rustls(rustls::Error::General("invalid certificate pin".into()))
    })?;
    let provider = aws_lc_rs::default_provider();
    let verifier = Arc::new(PinnedDeviceVerifier {
        expected_pin,
        external_id,
        verified: OnceLock::new(),
        algorithms: provider.signature_verification_algorithms,
    });
    let mut config = ClientConfig::builder_with_provider(Arc::new(provider))
        .with_protocol_versions(&[&rustls::version::TLS13, &rustls::version::TLS12])?
        .dangerous()
        .with_custom_certificate_verifier(verifier.clone())
        .with_no_client_auth();
    config.resumption = rustls::client::Resumption::disabled();
    config.enable_early_data = false;
    let stream = TlsConnector::from(Arc::new(config))
        .connect(name, tcp)
        .await?;
    let identity = verifier.verified.get().ok_or(TlsError::NoCertificates)?;
    Ok((stream, identity.clone()))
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
            lower.contains("certificate")
                || lower.contains("unknownissuer")
                || lower.contains("invalid peer"),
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
            lower.contains("name")
                || lower.contains("certificate")
                || lower.contains("notvalidforname"),
            "unexpected error: {error}"
        );
    }
}
