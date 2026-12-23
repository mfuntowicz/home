# Local httpx.zig patch

Vendored from `muhammad-fiaz/httpx.zig` tag `0.2.6` (MIT, see `LICENSE`).

## Changes from upstream 0.2.6

- `src/protocols/tls/tlsEngine.zig`: advertise `ecdsa_secp384r1_sha384` and
  `rsa_pss_rsae_sha256/384/512` in the default TLS 1.3
  `signature_algorithms` list (new and resumption ClientHello), verify server
  `CertificateVerify` signatures for P-384 and RSA-PSS against the matching
  leaf certificate curve/key, and offer only verifiable schemes and SHA-256
  cipher suites. P-256 verification is unchanged and mismatched
  scheme/key pairs still fail closed.
- `src/protocols/tls/tlsClient.zig`: require an ordered, exactly-once
  `EncryptedExtensions -> optional CertificateRequest -> Certificate ->
  verified CertificateVerify -> Finished` full-handshake flight. Missing or
  out-of-order CertificateVerify is rejected; PSK-resumed handshakes must not
  carry Certificate/CertificateVerify.
- `src/protocols/tls/trustStore.zig`,
  `src/protocols/tls/tlsTransport.zig`: use wall-clock `.real` for system
  certificate bundle rescans (expiry filtering), not monotonic `.awake`.
- `src/protocols/tls/certificate.zig`: replace the byte-pattern BasicConstraints
  scan in `isCa` with a structural X.509 DER parser that only accepts the
  extension inside `tbsCertificate.extensions` and rejects malformed or
  duplicate extensions.
- `src/protocols/tls/tlsHandshake.zig`: reject malformed, duplicate, or
  multi-protocol ALPN selections in `EncryptedExtensions` instead of silently
  treating them as an absent selection.
- `src/sockets/tcp.zig`: enforce absolute read/write deadlines before and
  after I/O, fail closed when timed I/O is unavailable (no unbounded
  `operate` fallback), and support an optional caller cancellation flag
  checked around socket operations.

FDN's `ns0.fdn.fr` DoH endpoint uses an ECDSA P-384 certificate; upstream
0.2.6 only verified P-256 server CertificateVerify signatures. No trust,
hostname, or ALPN checks were weakened.

## Trimmed module

The vendored module exposes the public `httpx` module used by `dnsd` and keeps
only its required `zigantic` and `tint` dependencies. Unused examples, web
assets, compression and parsing dependencies are not vendored.
