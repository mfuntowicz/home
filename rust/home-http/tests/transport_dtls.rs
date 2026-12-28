#![cfg(test)]

#[path = "../src/tls.rs"]
mod tls;
#[path = "../src/transport.rs"]
pub mod transport;

// Keep loopback trust overrides and the test peer in this target only. Including
// the implementation here gives the fixture access to its private AWS-LC guards.
mod transport_dtls {
    use std::os::raw::c_long;

    const DTLS_MTU_DEFAULT: u16 = 1200;

    impl DtlsService {
        pub(crate) fn new_with_root(root_pem: Vec<u8>) -> Self {
            Self {
                registry: Mutex::new(Registry::default()),
                root_pem: Cow::Owned(root_pem),
                allow_loopback: true,
            }
        }

        pub(crate) fn new_ocf_loopback() -> Self {
            Self {
                registry: Mutex::new(Registry::default()),
                root_pem: Cow::Borrowed(OCF_ROOT_CA_PEM.as_bytes()),
                allow_loopback: true,
            }
        }
    }

    struct EcGuard(*mut ffi::EC_KEY);

    impl EcGuard {
        fn new(ptr: *mut ffi::EC_KEY) -> Result<Self, DtlsError> {
            if ptr.is_null() {
                Err(DtlsError::Transport)
            } else {
                Ok(Self(ptr))
            }
        }
    }

    impl Drop for EcGuard {
        fn drop(&mut self) {
            unsafe { ffi::EC_KEY_free(self.0) };
        }
    }

    fn generate_ec_key() -> Result<PkeyGuard, DtlsError> {
        let ec = EcGuard::new(unsafe { ffi::EC_KEY_new_by_curve_name(ffi::NID_X9_62_prime256v1) })?;
        if unsafe { ffi::EC_KEY_generate_key(ec.0) } != 1 {
            return Err(DtlsError::Transport);
        }
        let key = PkeyGuard::new(unsafe { ffi::EVP_PKEY_new() })?;
        if unsafe { ffi::EVP_PKEY_assign_EC_KEY(key.0, ec.0) } != 1 {
            return Err(DtlsError::Transport);
        }
        std::mem::forget(ec);
        Ok(key)
    }

    #[derive(Clone)]
    pub(crate) struct TestPki {
        pub(crate) root_pem: String,
        pub(crate) server_cert_pem: String,
        pub(crate) server_key_pem: String,
    }

    pub(crate) fn make_test_pki() -> Result<TestPki, DtlsError> {
        let root_key = generate_ec_key()?;
        let root = new_test_certificate(&root_key, "Test Root", None, 1, true)?;
        let server_key = generate_ec_key()?;
        let server =
            new_test_certificate(&server_key, "localhost", Some((&root, &root_key)), 2, false)?;
        Ok(TestPki {
            root_pem: certificate_pem(root.0)?,
            server_cert_pem: certificate_pem(server.0)?,
            server_key_pem: private_key_pem(server_key.0)?,
        })
    }

    fn new_test_certificate(
        key: &PkeyGuard,
        common_name: &str,
        issuer: Option<(&X509Guard, &PkeyGuard)>,
        serial: c_long,
        ca: bool,
    ) -> Result<X509Guard, DtlsError> {
        let cert = X509Guard::new(unsafe { ffi::X509_new() })?;
        unsafe {
            ffi::ERR_clear_error();
            if ffi::X509_set_version(cert.0, 2) != 1 {
                return Err(DtlsError::Transport);
            }
            let serial_number = ffi::X509_get_serialNumber(cert.0);
            if serial_number.is_null() || ffi::ASN1_INTEGER_set(serial_number, serial) != 1 {
                return Err(DtlsError::Transport);
            }
            if ffi::X509_gmtime_adj(ffi::X509_getm_notBefore(cert.0), 0).is_null()
                || ffi::X509_gmtime_adj(ffi::X509_getm_notAfter(cert.0), 365 * 24 * 3600).is_null()
            {
                return Err(DtlsError::Transport);
            }
        }
        let name = NameGuard::new(unsafe { ffi::X509_NAME_new() })?;
        add_name(name.0, c"CN", common_name)?;
        if unsafe { ffi::X509_set_subject_name(cert.0, name.0) } != 1 {
            return Err(DtlsError::Transport);
        }
        let issuer_name = match issuer {
            Some((issuer_cert, _)) => unsafe { ffi::X509_get_subject_name(issuer_cert.0) },
            None => name.0,
        };
        if issuer_name.is_null() || unsafe { ffi::X509_set_issuer_name(cert.0, issuer_name) } != 1 {
            return Err(DtlsError::Transport);
        }
        if unsafe { ffi::X509_set_pubkey(cert.0, key.0) } != 1 {
            return Err(DtlsError::Transport);
        }
        add_ext(
            cert.0,
            ffi::NID_basic_constraints,
            if ca {
                c"critical,CA:TRUE"
            } else {
                c"critical,CA:FALSE"
            },
        )?;
        if ca {
            add_ext(cert.0, ffi::NID_key_usage, c"critical,keyCertSign,cRLSign")?;
        } else {
            add_ext(
                cert.0,
                ffi::NID_key_usage,
                c"critical,digitalSignature,keyEncipherment",
            )?;
            add_ext(cert.0, ffi::NID_ext_key_usage, c"serverAuth")?;
            add_ext(cert.0, ffi::NID_subject_alt_name, c"DNS:localhost")?;
        }
        let signing_key = issuer.map_or(key.0, |(_, signing_key)| signing_key.0);
        if unsafe { ffi::X509_sign(cert.0, signing_key, ffi::EVP_sha256()) } <= 0 {
            return Err(DtlsError::Transport);
        }
        Ok(cert)
    }

    pub(crate) struct TestServer {
        pub(crate) addr: SocketAddr,
        pub(crate) received: mpsc::Receiver<Vec<u8>>,
        stop: Option<oneshot::Sender<()>>,
        task: Option<JoinHandle<()>>,
    }

    impl TestServer {
        pub(crate) async fn stop(&mut self) {
            if let Some(stop) = self.stop.take() {
                let _ = stop.send(());
            }
            if let Some(task) = self.task.take() {
                let _ = tokio::time::timeout(Duration::from_secs(1), task).await;
            }
        }
    }

    struct DgramServerConnection {
        ssl: SslGuard,
        _ctx: CtxGuard,
    }

    unsafe extern "C" fn accept_any_cert(_ok: c_int, _ctx: *mut ffi::X509_STORE_CTX) -> c_int {
        1
    }

    fn new_dgram_server(
        certificate_pem: &[u8],
        private_key_pem: &[u8],
        udp: &std::net::UdpSocket,
        peer: SocketAddr,
    ) -> Result<DgramServerConnection, DtlsError> {
        use std::os::unix::io::AsRawFd;

        let ctx = CtxGuard::new(unsafe { ffi::SSL_CTX_new(ffi::DTLS_server_method()) })?;
        configure_common(ctx.0)?;
        configure_certificate(ctx.0, certificate_pem, private_key_pem, false)?;
        unsafe {
            ffi::SSL_CTX_set_verify(
                ctx.0,
                ffi::SSL_VERIFY_PEER | ffi::SSL_VERIFY_FAIL_IF_NO_PEER_CERT,
                Some(accept_any_cert),
            );
        }
        let ssl = SslGuard::new(unsafe { ffi::SSL_new(ctx.0) })?;
        unsafe {
            ffi::SSL_set_accept_state(ssl.0);
            if ffi::SSL_set_mtu(ssl.0, u32::from(DTLS_MTU_DEFAULT)) != 1 {
                return Err(DtlsError::Transport);
            }
            ffi::DTLSv1_set_initial_timeout_duration(ssl.0, DTLS_INITIAL_TIMEOUT_MS);
        }
        let bio = unsafe { ffi::BIO_new_dgram(udp.as_raw_fd(), 0) };
        if bio.is_null() {
            return Err(DtlsError::Transport);
        }
        let address = unsafe { ffi::BIO_ADDR_new() };
        if address.is_null() {
            unsafe { ffi::BIO_free(bio) };
            return Err(DtlsError::Transport);
        }
        // Linux AF_INET/AF_INET6, matching the working AWS-LC probe.
        let (family, bytes): (c_int, Vec<u8>) = match peer.ip() {
            IpAddr::V4(ip) => (2, ip.octets().to_vec()),
            IpAddr::V6(ip) => (10, ip.octets().to_vec()),
        };
        let made = unsafe {
            ffi::BIO_ADDR_rawmake(
                address,
                family,
                bytes.as_ptr().cast::<c_void>(),
                bytes.len(),
                peer.port().to_be(),
            )
        };
        let connected = made == 1 && unsafe { ffi::BIO_ctrl_set_connected(bio, address) } == 1;
        unsafe { ffi::BIO_ADDR_free(address) };
        if !connected {
            unsafe { ffi::BIO_free(bio) };
            return Err(DtlsError::Transport);
        }
        // The close flag is zero: the std::net::UdpSocket retains fd ownership.
        unsafe { ffi::SSL_set_bio(ssl.0, bio, bio) };
        Ok(DgramServerConnection { ssl, _ctx: ctx })
    }

    pub(crate) async fn start_test_server(
        certificate_pem: String,
        private_key_pem: String,
    ) -> Result<TestServer, DtlsError> {
        let udp = std::net::UdpSocket::bind("127.0.0.1:0").map_err(|_| DtlsError::Transport)?;
        let addr = udp.local_addr().map_err(|_| DtlsError::Transport)?;
        let (received, receiver) = mpsc::channel(16);
        let (stop, stop_receiver) = oneshot::channel();
        let task = tokio::spawn(async move {
            let _ = tokio::task::spawn_blocking(move || {
                run_dgram_server(
                    udp,
                    certificate_pem,
                    private_key_pem,
                    received,
                    stop_receiver,
                );
            })
            .await;
        });
        Ok(TestServer {
            addr,
            received: receiver,
            stop: Some(stop),
            task: Some(task),
        })
    }

    fn run_dgram_server(
        udp: std::net::UdpSocket,
        certificate_pem: String,
        private_key_pem: String,
        received: mpsc::Sender<Vec<u8>>,
        mut stop: oneshot::Receiver<()>,
    ) {
        if udp.set_read_timeout(Some(Duration::from_secs(5))).is_err() {
            return;
        }
        let mut datagram = vec![0u8; 65_535];
        let (_, peer) = match udp.peek_from(&mut datagram) {
            Ok(result) => result,
            Err(_) => return,
        };
        if udp.connect(peer).is_err() {
            return;
        }
        let connection = match new_dgram_server(
            certificate_pem.as_bytes(),
            private_key_pem.as_bytes(),
            &udp,
            peer,
        ) {
            Ok(connection) => connection,
            Err(_) => return,
        };
        if unsafe { ffi::SSL_accept(connection.ssl.0) } != 1 {
            return;
        }
        if udp
            .set_read_timeout(Some(Duration::from_millis(100)))
            .is_err()
        {
            return;
        }
        let mut application = vec![0u8; MAX_APP_PAYLOAD];
        loop {
            if stop.try_recv().is_ok() {
                let _ = unsafe { ffi::SSL_shutdown(connection.ssl.0) };
                return;
            }
            unsafe { ffi::ERR_clear_error() };
            let result = unsafe {
                ffi::SSL_read(
                    connection.ssl.0,
                    application.as_mut_ptr().cast::<c_void>(),
                    application.len() as c_int,
                )
            };
            if result > 0 {
                let payload = application[..result as usize].to_vec();
                if received.try_send(payload.clone()).is_err() {
                    return;
                }
                let written = unsafe {
                    ffi::SSL_write(
                        connection.ssl.0,
                        payload.as_ptr().cast::<c_void>(),
                        payload.len() as c_int,
                    )
                };
                if written <= 0 || written as usize != payload.len() {
                    return;
                }
                continue;
            }
            let error = unsafe { ffi::SSL_get_error(connection.ssl.0, result) };
            if !matches!(error, ffi::SSL_ERROR_WANT_READ | ffi::SSL_ERROR_WANT_WRITE) {
                return;
            }
        }
    }

    include!("../src/transport_dtls.rs");
}

use std::os::raw::c_int;
use std::path::PathBuf;
use std::ptr;
use std::time::Duration;

use aws_lc_sys as ffi;
use base64::{Engine as _, engine::general_purpose::STANDARD};
use rustls::RootCertStore;
use serde_json::{Value, json};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{UdpSocket, UnixStream};
use tokio::time::timeout;
use transport_dtls::{DtlsService, make_test_pki, start_test_server};

const UUID: &str = "ab0b0ac4-aae9-4958-a04d-8ec36fe1b2f9";

fn request(operation: &str) -> Value {
    json!({
        "v": 2,
        "request_id": 42,
        "protocol": "dtls",
        "operation": operation,
    })
}

async fn call(service: &DtlsService, request: Value) -> Value {
    let bytes = serde_json::to_vec(&request).unwrap();
    let reply = service.handle(&bytes).await;
    serde_json::from_slice(&reply).unwrap()
}

fn assert_error(reply: &Value, expected: &str) {
    let object = reply.as_object().unwrap();
    assert_eq!(object.len(), 5, "{reply}");
    assert_eq!(reply["v"], 2);
    assert_eq!(reply["request_id"], 42);
    assert_eq!(reply["protocol"], "dtls");
    assert_eq!(reply["ok"], false);
    assert_eq!(reply["error"], expected);
}

fn assert_keys(reply: &Value, expected: &[&str]) {
    let mut keys = reply
        .as_object()
        .unwrap()
        .keys()
        .map(String::as_str)
        .collect::<Vec<_>>();
    keys.sort_unstable();
    let mut expected = expected.to_vec();
    expected.sort_unstable();
    assert_eq!(keys, expected, "{reply}");
}

fn open_request(port: u16, certificate: &str, key: &str) -> Value {
    let mut request = request("open");
    request["endpoint"] = json!("127.0.0.1");
    request["port"] = json!(port);
    request["timeout_ms"] = json!(5000);
    request["mtu"] = json!(1200);
    request["certificate_chain_pem"] = json!(certificate);
    request["private_key_pem"] = json!(key);
    request
}

async fn mint(service: &DtlsService) -> (String, String) {
    let reply = call(service, request("mint_certificate")).await;
    assert_eq!(reply["ok"], true, "{reply}");
    assert_keys(
        &reply,
        &[
            "v",
            "request_id",
            "protocol",
            "ok",
            "certificate_pem_b64",
            "private_key_pem_b64",
        ],
    );
    (
        reply["certificate_pem_b64"].as_str().unwrap().to_owned(),
        reply["private_key_pem_b64"].as_str().unwrap().to_owned(),
    )
}

#[tokio::test]
async fn strict_v2_validation_rejects_unknown_wrong_and_out_of_range_fields() {
    let service = DtlsService::new();
    for (field, value) in [
        ("extra", json!(true)),
        ("endpoint", json!(null)),
        ("v", json!(1)),
        ("protocol", json!("http")),
        ("operation", json!("unknown")),
    ] {
        let mut req = request("mint_certificate");
        req[field] = value;
        assert_error(&call(&service, req).await, "invalid_config");
    }
    let mut wrong_id = request("mint_certificate");
    wrong_id["request_id"] = json!("42");
    let wrong_id_reply = call(&service, wrong_id).await;
    assert_eq!(wrong_id_reply["error"], "invalid_config");
    assert_eq!(wrong_id_reply["request_id"], 0);

    let duplicate = br#"{"v":2,"request_id":42,"request_id":42,"protocol":"dtls","operation":"mint_certificate"}"#;
    let reply: Value = serde_json::from_slice(&service.handle(duplicate).await).unwrap();
    assert_error(&reply, "invalid_config");

    for (field, value) in [
        ("timeout_ms", json!(0)),
        ("timeout_ms", json!(60_001)),
        ("mtu", json!(575)),
        ("mtu", json!(1501)),
        ("port", json!(0)),
        ("endpoint", json!("bad host")),
        ("certificate_chain_pem", json!("not a certificate")),
        ("private_key_pem", json!("not a key")),
    ] {
        let mut req = open_request(9, "bad", "bad");
        req[field] = value;
        assert_error(&call(&service, req).await, "invalid_config");
    }

    for (field, value) in [
        ("payload_b64", json!("not base64")),
        ("payload_b64", json!("AA")),
        ("timeout_ms", json!(0)),
    ] {
        let mut req = request("send");
        req["session_id"] = json!(999);
        req["payload_b64"] = json!("AA==");
        req["timeout_ms"] = json!(10);
        req[field] = value;
        assert_error(&call(&service, req).await, "invalid_config");
    }
    for (field, value) in [
        ("wait_ms", json!(51)),
        ("max_events", json!(0)),
        ("max_events", json!(9)),
    ] {
        let mut req = request("poll");
        req["session_id"] = json!(999);
        req["after_seq"] = json!(0);
        req["wait_ms"] = json!(0);
        req["max_events"] = json!(1);
        req[field] = value;
        assert_error(&call(&service, req).await, "invalid_config");
    }
    for operation in ["send", "poll", "close"] {
        let mut req = request(operation);
        req["session_id"] = json!(999);
        match operation {
            "send" => {
                req["payload_b64"] = json!("AA==");
                req["timeout_ms"] = json!(10);
            }
            "poll" => {
                req["after_seq"] = json!(0);
                req["wait_ms"] = json!(0);
                req["max_events"] = json!(1);
            }
            "close" => req["timeout_ms"] = json!(10),
            _ => unreachable!(),
        }
        assert_error(&call(&service, req).await, "closed");
    }
}

#[tokio::test]
async fn mint_certificate_has_exact_samsung_profile_and_matching_rsa_key() {
    let service = DtlsService::new();
    let (certificate_b64, private_key_b64) = mint(&service).await;
    let certificate_der_pem = STANDARD.decode(certificate_b64.as_bytes()).unwrap();
    let private_key_pem = STANDARD.decode(private_key_b64.as_bytes()).unwrap();
    assert_eq!(STANDARD.encode(&certificate_der_pem), certificate_b64);
    assert_eq!(STANDARD.encode(&private_key_pem), private_key_b64);
    assert!(certificate_der_pem.starts_with(b"-----BEGIN CERTIFICATE-----\n"));
    assert!(
        private_key_pem
            .windows(b"PRIVATE KEY".len())
            .any(|w| w == b"PRIVATE KEY")
    );

    let certificate = unsafe { parse_certificate(&certificate_der_pem) };
    let private_key = unsafe { parse_private_key(&private_key_pem) };
    unsafe {
        assert_eq!(ffi::X509_get_version(certificate), 2);
        assert_eq!(
            ffi::ASN1_INTEGER_get(ffi::X509_get_serialNumber(certificate)),
            1
        );
        assert_eq!(
            ffi::X509_get_signature_nid(certificate),
            ffi::NID_sha256WithRSAEncryption
        );
        let subject = ffi::X509_get_subject_name(certificate);
        let issuer = ffi::X509_get_issuer_name(certificate);
        assert_eq!(ffi::X509_NAME_cmp(subject, issuer), 0);
        assert_eq!(
            name_value(subject, ffi::NID_countryName).as_deref(),
            Some("KR")
        );
        assert_eq!(
            name_value(subject, ffi::NID_organizationName).as_deref(),
            Some("Samsung Electronics")
        );
        assert_eq!(
            name_value(subject, ffi::NID_organizationalUnitName).unwrap(),
            format!("uuid:{UUID}")
        );
        assert_eq!(
            name_value(subject, ffi::NID_commonName).unwrap(),
            format!("urn:uuid:{UUID}")
        );
        assert_eq!(
            name_value(issuer, ffi::NID_countryName).as_deref(),
            Some("KR")
        );
        let public_key = ffi::X509_get_pubkey(certificate);
        assert!(!public_key.is_null());
        assert_eq!(ffi::EVP_PKEY_id(public_key), ffi::EVP_PKEY_RSA);
        assert_eq!(ffi::EVP_PKEY_bits(public_key), 2048);
        assert_eq!(ffi::EVP_PKEY_id(private_key), ffi::EVP_PKEY_RSA);
        assert_eq!(ffi::EVP_PKEY_bits(private_key), 2048);
        assert_eq!(ffi::X509_verify(certificate, public_key), 1);
        assert_eq!(ffi::X509_check_private_key(certificate, private_key), 1);
        ffi::EVP_PKEY_free(public_key);

        let (critical, basic) = extension_text(certificate, ffi::NID_basic_constraints);
        assert!(critical);
        assert!(basic.contains("CA:FALSE"), "{basic}");
        let (critical, usage) = extension_text(certificate, ffi::NID_key_usage);
        assert!(critical);
        let usage = usage.to_ascii_lowercase();
        assert!(
            usage.contains("digital signature") || usage.contains("digitalsignature"),
            "{usage}"
        );
        assert!(
            usage.contains("key encipherment") || usage.contains("keyencipherment"),
            "{usage}"
        );
        let (_, eku) = extension_text(certificate, ffi::NID_ext_key_usage);
        assert!(eku.to_ascii_lowercase().contains("client"), "{eku}");
        let (_, san) = extension_text(certificate, ffi::NID_subject_alt_name);
        for value in [
            format!("URI:urn:uuid:{UUID}"),
            format!("URI:uri:uuid:{UUID}"),
            format!("URI:uuid:{UUID}"),
            format!("DNS:{UUID}"),
        ] {
            assert!(san.contains(&value), "{value} missing from {san}");
        }
        ffi::X509_free(certificate);
        ffi::EVP_PKEY_free(private_key);
    }
}

#[tokio::test]
async fn loopback_dtls12_handshake_send_poll_and_close() {
    let pki = make_test_pki().unwrap();
    let mut server = start_test_server(pki.server_cert_pem.clone(), pki.server_key_pem.clone())
        .await
        .unwrap();
    let service = DtlsService::new_with_root(pki.root_pem.clone().into_bytes());
    let (certificate_b64, private_key_b64) = mint(&service).await;
    let certificate = String::from_utf8(STANDARD.decode(certificate_b64).unwrap()).unwrap();
    let private_key = String::from_utf8(STANDARD.decode(private_key_b64).unwrap()).unwrap();
    let open = call(
        &service,
        open_request(server.addr.port(), &certificate, &private_key),
    )
    .await;
    assert_eq!(open["ok"], true, "{open}");
    assert_keys(
        &open,
        &[
            "v",
            "request_id",
            "protocol",
            "ok",
            "session_id",
            "dtls_version",
            "cipher_suite",
        ],
    );
    assert_eq!(open["dtls_version"], "DTLSv1.2");
    assert_eq!(open["cipher_suite"], "ECDHE-ECDSA-AES128-GCM-SHA256");
    let session_id = open["session_id"].as_u64().unwrap();

    let mut send = request("send");
    send["session_id"] = json!(session_id);
    send["payload_b64"] = json!(STANDARD.encode(b"ping"));
    send["timeout_ms"] = json!(2000);
    let sent = call(&service, send).await;
    assert_eq!(sent["ok"], true, "{sent}");
    assert_keys(&sent, &["v", "request_id", "protocol", "ok", "sent"]);
    assert_eq!(sent["sent"], true);
    let received = timeout(Duration::from_secs(3), server.received.recv())
        .await
        .unwrap()
        .unwrap();
    assert_eq!(received, b"ping");

    let mut poll = request("poll");
    poll["session_id"] = json!(session_id);
    poll["after_seq"] = json!(0);
    poll["wait_ms"] = json!(50);
    poll["max_events"] = json!(8);
    let reply = call(&service, poll).await;
    assert_eq!(reply["ok"], true, "{reply}");
    assert_keys(
        &reply,
        &[
            "v",
            "request_id",
            "protocol",
            "ok",
            "events",
            "latest_seq",
            "gap",
            "close_reason",
        ],
    );
    assert_eq!(reply["latest_seq"], 1);
    assert_eq!(reply["gap"], Value::Null);
    assert_eq!(reply["close_reason"], Value::Null);
    assert_eq!(reply["events"].as_array().unwrap().len(), 1);
    assert_eq!(reply["events"][0]["seq"], 1);
    assert_eq!(reply["events"][0]["payload_b64"], STANDARD.encode(b"ping"));

    server.stop().await;
    let mut peer_poll = request("poll");
    peer_poll["session_id"] = json!(session_id);
    peer_poll["after_seq"] = json!(1);
    peer_poll["wait_ms"] = json!(50);
    peer_poll["max_events"] = json!(1);
    let peer_reply = call(&service, peer_poll).await;
    assert_eq!(peer_reply["ok"], true, "{peer_reply}");
    assert_eq!(peer_reply["close_reason"], "peer");

    let mut close = request("close");
    close["session_id"] = json!(session_id);
    close["timeout_ms"] = json!(1000);
    let closed = call(&service, close).await;
    assert_eq!(closed["ok"], true, "{closed}");
    assert_keys(&closed, &["v", "request_id", "protocol", "ok"]);
    server.stop().await;
}

#[tokio::test]
async fn open_rejects_untrusted_server_and_times_out_without_response() {
    let pki = make_test_pki().unwrap();
    let mut server = start_test_server(pki.server_cert_pem.clone(), pki.server_key_pem.clone())
        .await
        .unwrap();
    let service = DtlsService::new_ocf_loopback();
    let (certificate_b64, private_key_b64) = mint(&service).await;
    let certificate = String::from_utf8(STANDARD.decode(certificate_b64).unwrap()).unwrap();
    let private_key = String::from_utf8(STANDARD.decode(private_key_b64).unwrap()).unwrap();
    let reply = call(
        &service,
        open_request(server.addr.port(), &certificate, &private_key),
    )
    .await;
    assert_error(&reply, "unauthorized");
    server.stop().await;

    let quiet = UdpSocket::bind("127.0.0.1:0").await.unwrap();
    let mut request = open_request(
        quiet.local_addr().unwrap().port(),
        &certificate,
        &private_key,
    );
    request["timeout_ms"] = json!(50);
    let reply = call(&service, request).await;
    assert_error(&reply, "timeout");
    drop(quiet);
}

#[tokio::test]
async fn unix_socket_routes_v2_and_keeps_peer_uid_admission() {
    fn uid() -> u32 {
        UnixStream::pair().unwrap().0.peer_cred().unwrap().uid()
    }

    async fn start(allowed_uid: u32) -> (PathBuf, tokio::task::JoinHandle<std::io::Result<()>>) {
        let dir = std::env::temp_dir().join(format!("home-dtls-{}", uuid::Uuid::new_v4()));
        std::fs::create_dir(&dir).unwrap();
        let path = dir.join("transport.sock");
        let listener = transport::bind(&path).unwrap();
        let service = transport::Service::new(allowed_uid, RootCertStore::empty()).unwrap();
        (path, tokio::spawn(service.serve(listener)))
    }

    async fn call(path: &PathBuf, request: &Value) -> Value {
        let bytes = serde_json::to_vec(request).unwrap();
        let mut stream = UnixStream::connect(path).await.unwrap();
        stream.write_u32(bytes.len() as u32).await.unwrap();
        stream.write_all(&bytes).await.unwrap();
        let size = stream.read_u32().await.unwrap() as usize;
        let mut reply = vec![0; size];
        stream.read_exact(&mut reply).await.unwrap();
        serde_json::from_slice(&reply).unwrap()
    }

    let (path, worker) = start(uid()).await;
    let reply = call(&path, &request("mint_certificate")).await;
    assert_eq!(reply["v"], 2);
    assert_eq!(reply["protocol"], "dtls");
    assert_eq!(reply["ok"], true, "{reply}");
    assert!(
        reply["certificate_pem_b64"]
            .as_str()
            .is_some_and(|value| !value.is_empty())
    );
    worker.abort();
    let _ = std::fs::remove_file(&path);
    let _ = std::fs::remove_dir(path.parent().unwrap());

    let (denied_path, denied_worker) = start(uid() ^ 1).await;
    let mut denied = UnixStream::connect(&denied_path).await.unwrap();
    assert_eq!(
        timeout(Duration::from_secs(1), denied.read(&mut [0]))
            .await
            .unwrap()
            .unwrap(),
        0
    );
    denied_worker.abort();
    let _ = std::fs::remove_file(&denied_path);
    let _ = std::fs::remove_dir(denied_path.parent().unwrap());
}

unsafe fn parse_certificate(pem: &[u8]) -> *mut ffi::X509 {
    unsafe {
        let bio = ffi::BIO_new_mem_buf(pem.as_ptr().cast(), pem.len() as isize);
        assert!(!bio.is_null());
        let cert = ffi::PEM_read_bio_X509(bio, ptr::null_mut(), None, ptr::null_mut());
        ffi::BIO_free(bio);
        assert!(!cert.is_null());
        cert
    }
}

unsafe fn parse_private_key(pem: &[u8]) -> *mut ffi::EVP_PKEY {
    unsafe {
        let bio = ffi::BIO_new_mem_buf(pem.as_ptr().cast(), pem.len() as isize);
        assert!(!bio.is_null());
        let key = ffi::PEM_read_bio_PrivateKey(bio, ptr::null_mut(), None, ptr::null_mut());
        ffi::BIO_free(bio);
        assert!(!key.is_null());
        key
    }
}

unsafe fn name_value(name: *mut ffi::X509_NAME, nid: c_int) -> Option<String> {
    unsafe {
        for index in 0..ffi::X509_NAME_entry_count(name) {
            let entry = ffi::X509_NAME_get_entry(name, index);
            if entry.is_null() {
                continue;
            }
            if ffi::OBJ_obj2nid(ffi::X509_NAME_ENTRY_get_object(entry)) != nid {
                continue;
            }
            let data = ffi::X509_NAME_ENTRY_get_data(entry);
            let length = ffi::ASN1_STRING_length(data);
            let bytes = ffi::ASN1_STRING_get0_data(data);
            if length < 0 || bytes.is_null() {
                return None;
            }
            return Some(
                String::from_utf8_lossy(std::slice::from_raw_parts(bytes, length as usize))
                    .into_owned(),
            );
        }
    }
    None
}

unsafe fn extension_text(cert: *mut ffi::X509, wanted: c_int) -> (bool, String) {
    unsafe {
        for index in 0..ffi::X509_get_ext_count(cert) {
            let extension = ffi::X509_get_ext(cert, index);
            if extension.is_null()
                || ffi::OBJ_obj2nid(ffi::X509_EXTENSION_get_object(extension)) != wanted
            {
                continue;
            }
            let critical = ffi::X509_EXTENSION_get_critical(extension) == 1;
            let bio = ffi::BIO_new(ffi::BIO_s_mem());
            assert!(!bio.is_null());
            assert_eq!(ffi::X509V3_EXT_print(bio, extension, 0, 0), 1);
            let mut bytes = Vec::new();
            let mut buffer = [0u8; 1024];
            loop {
                let pending = ffi::BIO_ctrl_pending(bio);
                if pending == 0 {
                    break;
                }
                let size = pending.min(buffer.len());
                let read = ffi::BIO_read(bio, buffer.as_mut_ptr().cast(), size as c_int);
                assert!(read > 0);
                bytes.extend_from_slice(&buffer[..read as usize]);
            }
            ffi::BIO_free(bio);
            return (critical, String::from_utf8(bytes).unwrap());
        }
    }
    panic!("missing extension {wanted}")
}
