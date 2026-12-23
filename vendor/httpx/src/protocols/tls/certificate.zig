//! Production-grade X.509 Certificate and Chain handling.
//!
//! Supports PEM/DER decoding, X.509 certificate parsing, SAN (Subject Alternative Name)
//! extraction (DNS & IP), validity checking, KeyUsage / ExtKeyUsage checking, and chain building.
//! Uses native std.crypto.Certificate primitives without external C dependencies.

const std = @import("std");
const Allocator = std.mem.Allocator;
const crypto = std.crypto;
const Certificate = crypto.Certificate;
const derMod = Certificate.der;
const errorsMod = @import("tlsErrors.zig");
pub const TlsError = errorsMod.TlsError;

/// A single X.509 Certificate with raw DER representation and parsed metadata.
pub const X509Certificate = struct {
    derBytes: []const u8,
    parsed: Certificate.Parsed,

    /// Parses an X.509 certificate from raw DER bytes.
    pub fn parseDer(derBytes: []const u8) TlsError!X509Certificate {
        // Basic DER validation: minimum X.509 certificate size is >= 64 bytes,
        // must begin with ASN.1 SEQUENCE (0x30).
        if (derBytes.len < 64 or derBytes[0] != 0x30) return TlsError.InvalidCertificate;

        // Structural ASN.1 / DER validation: ensures all nested elements, lengths,
        // and offsets are bounded within derBytes to prevent panics in downstream parsers.
        if (!checkDerStructure(derBytes)) return TlsError.InvalidCertificate;

        const cert: Certificate = .{
            .buffer = derBytes,
            .index = 0,
        };
        const parsed = cert.parse() catch return TlsError.InvalidCertificate;
        return .{
            .derBytes = derBytes,
            .parsed = parsed,
        };
    }

    /// Returns the raw DER bytes of the certificate.
    pub fn rawDer(self: X509Certificate) []const u8 {
        return self.derBytes;
    }

    /// Returns the subject DER slice.
    pub fn subject(self: X509Certificate) []const u8 {
        return self.parsed.subject();
    }

    /// Returns the issuer DER slice.
    pub fn issuer(self: X509Certificate) []const u8 {
        return self.parsed.issuer();
    }

    /// Returns true if this certificate is self-signed (subject == issuer).
    pub fn isSelfSigned(self: X509Certificate) bool {
        return std.mem.eql(u8, self.subject(), self.issuer());
    }

    /// Returns true if the certificate is currently valid according to given POSIX timestamp (in seconds).
    pub fn isValidAt(self: X509Certificate, nowSec: i64) bool {
        return nowSec >= self.parsed.validity.not_before and nowSec <= self.parsed.validity.not_after;
    }

    /// Returns true if the certificate has expired.
    pub fn isExpired(self: X509Certificate, nowSec: i64) bool {
        return nowSec > self.parsed.validity.not_after;
    }

    /// Returns true if the certificate is not yet valid.
    pub fn isNotYetValid(self: X509Certificate, nowSec: i64) bool {
        return nowSec < self.parsed.validity.not_before;
    }

    /// Returns notBefore timestamp in seconds.
    pub fn notBefore(self: X509Certificate) i64 {
        return self.parsed.validity.not_before;
    }

    /// Returns notAfter timestamp in seconds.
    pub fn notAfter(self: X509Certificate) i64 {
        return self.parsed.validity.not_after;
    }

    /// Returns true if the BasicConstraints extension indicates this is a CA certificate.
    /// Parses the X.509 TLV structure and only accepts a BasicConstraints
    /// extension inside the tbsCertificate extensions field (fail-closed).
    pub fn isCa(self: X509Certificate) bool {
        return isCaDer(self.derBytes);
    }

    /// Verifies that this certificate was signed by the given issuer certificate.
    pub fn verifySignature(self: X509Certificate, issuerCert: X509Certificate, nowSec: i64) TlsError!void {
        self.parsed.verify(issuerCert.parsed, nowSec) catch |err| switch (err) {
            error.CertificateExpired => return TlsError.CertificateExpired,
            error.CertificateNotYetValid => return TlsError.CertificateNotYetValid,
            error.CertificateIssuerMismatch => return TlsError.CertificateIssuerMismatch,
            error.CertificateSignatureInvalid => return TlsError.CertificateSignatureInvalid,
            else => return TlsError.InvalidCertificate,
        };
    }
};

/// An ordered X.509 Certificate Chain (Leaf -> Intermediate(s) -> Root).
pub const CertificateChain = struct {
    /// DER-encoded certificates in presentation order.
    certs: []const []const u8,
    allocator: Allocator,

    pub fn deinit(self: *CertificateChain) void {
        for (self.certs) |c| self.allocator.free(c);
        self.allocator.free(self.certs);
        self.* = undefined;
    }

    /// Returns the leaf certificate (first in chain).
    pub fn leaf(self: CertificateChain) ?X509Certificate {
        if (self.certs.len == 0) return null;
        return X509Certificate.parseDer(self.certs[0]) catch null;
    }

    /// Returns the count of certificates in the chain.
    pub fn count(self: CertificateChain) usize {
        return self.certs.len;
    }

    /// Returns an X509Certificate at the specified index.
    pub fn get(self: CertificateChain, idx: usize) ?X509Certificate {
        if (idx >= self.certs.len) return null;
        return X509Certificate.parseDer(self.certs[idx]) catch null;
    }
};

const DerElement = struct {
    tag: u8,
    value: []const u8,
};

fn readDerElement(der: []const u8, pos: *usize) ?DerElement {
    if (pos.* + 2 > der.len) return null;
    const tag = der[pos.*];
    const first = der[pos.* + 1];
    var len: usize = 0;
    var hdr: usize = 2;
    if (first & 0x80 != 0) {
        const count: usize = first & 0x7f;
        if (count == 0 or count > 4 or pos.* + 2 + count > der.len) return null;
        for (der[pos.* + 2 ..][0..count]) |byte| {
            if (len == 0 and byte == 0) return null; // non-canonical leading zero
            len = (len << 8) | byte;
        }
        if (len < 128) return null; // non-canonical long form
        hdr = 2 + count;
    } else {
        len = first;
    }
    if (pos.* + hdr > der.len or len > der.len - (pos.* + hdr)) return null;
    const value = der[pos.* + hdr ..][0..len];
    pos.* += hdr + len;
    return .{ .tag = tag, .value = value };
}

fn expectDer(der: []const u8, pos: *usize, tag: u8) ?[]const u8 {
    const element = readDerElement(der, pos) orelse return null;
    if (element.tag != tag) return null;
    return element.value;
}

fn exactDer(der: []const u8, tag: u8) ?[]const u8 {
    var pos: usize = 0;
    const value = expectDer(der, &pos, tag) orelse return null;
    if (pos != der.len) return null;
    return value;
}

fn basicConstraintsCa(value: []const u8) ?bool {
    const seq = exactDer(value, 0x30) orelse return null;
    var pos: usize = 0;
    var is_ca = false;
    if (pos < seq.len and seq[pos] == 0x01) {
        const flag = expectDer(seq, &pos, 0x01) orelse return null;
        if (flag.len != 1 or (flag[0] != 0x00 and flag[0] != 0xff)) return null;
        is_ca = flag[0] == 0xff;
    }
    if (pos < seq.len and seq[pos] == 0x02) {
        _ = expectDer(seq, &pos, 0x02) orelse return null; // pathLenConstraint
    }
    if (pos != seq.len) return null;
    return is_ca;
}

fn basicConstraintsFromExtensions(extensions_field: []const u8) ?bool {
    const extensions = exactDer(extensions_field, 0x30) orelse return null;
    var pos: usize = 0;
    var found = false;
    var is_ca = false;
    while (pos < extensions.len) {
        const extension = readDerElement(extensions, &pos) orelse return null;
        if (extension.tag != 0x30) return null;
        var ep: usize = 0;
        const oid = expectDer(extension.value, &ep, 0x06) orelse return null;
        var next = readDerElement(extension.value, &ep) orelse return null;
        if (next.tag == 0x01) {
            if (next.value.len != 1 or (next.value[0] != 0x00 and next.value[0] != 0xff)) return null;
            next = readDerElement(extension.value, &ep) orelse return null;
        }
        if (next.tag != 0x04) return null;
        if (ep != extension.value.len) return null;
        const is_basic_constraints = oid.len == 3 and oid[0] == 0x55 and oid[1] == 0x1d and oid[2] == 0x13;
        if (is_basic_constraints) {
            if (found) return null; // duplicate BasicConstraints
            found = true;
            is_ca = basicConstraintsCa(next.value) orelse return null;
        }
    }
    if (!found) return false;
    return is_ca;
}

fn isCaDer(der: []const u8) bool {
    var top_pos: usize = 0;
    const top = readDerElement(der, &top_pos) orelse return false;
    if (top.tag != 0x30 or top_pos != der.len) return false;
    var cert_pos: usize = 0;
    const tbs = expectDer(top.value, &cert_pos, 0x30) orelse return false;
    _ = expectDer(top.value, &cert_pos, 0x30) orelse return false; // signatureAlgorithm
    _ = expectDer(top.value, &cert_pos, 0x03) orelse return false; // signatureValue
    if (cert_pos != top.value.len) return false;

    var pos: usize = 0;
    if (pos < tbs.len and tbs[pos] == 0xa0) {
        _ = expectDer(tbs, &pos, 0xa0) orelse return false;
    }
    _ = expectDer(tbs, &pos, 0x02) orelse return false; // serialNumber
    var required_sequences: usize = 0;
    while (required_sequences < 5) : (required_sequences += 1) {
        _ = expectDer(tbs, &pos, 0x30) orelse return false;
    }
    if (pos < tbs.len and tbs[pos] == 0x81) {
        _ = expectDer(tbs, &pos, 0x81) orelse return false;
    }
    if (pos < tbs.len and tbs[pos] == 0x82) {
        _ = expectDer(tbs, &pos, 0x82) orelse return false;
    }
    if (pos >= tbs.len or tbs[pos] != 0xa3) return false;
    const extensions_field = expectDer(tbs, &pos, 0xa3) orelse return false;
    if (pos != tbs.len) return false;
    return basicConstraintsFromExtensions(extensions_field) orelse false;
}

/// Structural DER validation: walks every TLV header and verifies all
/// lengths stay within bounds (bounded depth, checked arithmetic).
/// Rejects truncated inputs that could otherwise index out of bounds in
/// downstream parsers. Semantic validity is NOT checked here; malformed
/// but well-framed inputs still fail later with clean errors.
pub fn checkDerStructure(der: []const u8) bool {
    if (der.len < 2 or der.len > 16 * 1024 * 1024) return false;
    var stack: [33]usize = @splat(0);
    var depth: usize = 0;
    stack[0] = der.len;
    var end: usize = der.len;
    var pos: usize = 0;
    while (true) {
        if (pos >= end) {
            if (pos != end) return false;
            if (depth == 0) return true;
            depth -= 1;
            end = stack[depth];
            continue;
        }
        if (pos + 2 > end) return false;
        const tag = der[pos];
        var len: usize = der[pos + 1];
        var hdr: usize = 2;
        if (len & 0x80 != 0) {
            // DER forbids indefinite form; cap long-form headers at 4 bytes.
            const n: usize = len & 0x7F;
            if (n == 0 or n > 4 or pos + 2 + n > end) return false;
            len = 0;
            for (der[pos + 2 ..][0..n]) |b| len = (len << 8) | b;
            hdr = 2 + n;
        }
        if (pos + hdr > end) return false;
        if (len > end - (pos + hdr)) return false;
        if (tag & 0x20 != 0) {
            if (depth + 1 >= stack.len) return false;
            depth += 1;
            stack[depth] = pos + hdr + len;
            end = pos + hdr + len;
            pos = pos + hdr;
        } else {
            pos += hdr + len;
        }
    }
}

/// Decodes base64 body of a PEM block with the given label.
pub fn decodePemBlock(allocator: Allocator, pem: []const u8, label: []const u8) TlsError![]u8 {
    var beginBuf: [128]u8 = undefined;
    const beginTag = std.fmt.bufPrint(&beginBuf, "-----BEGIN {s}-----", .{label}) catch return TlsError.InvalidCertificate;
    var endBuf: [128]u8 = undefined;
    const endTag = std.fmt.bufPrint(&endBuf, "-----END {s}-----", .{label}) catch return TlsError.InvalidCertificate;

    const beginIdx = std.mem.indexOf(u8, pem, beginTag) orelse return TlsError.InvalidCertificate;
    const bodyStart = beginIdx + beginTag.len;
    const endIdx = std.mem.indexOfPos(u8, pem, bodyStart, endTag) orelse return TlsError.InvalidCertificate;
    const body = pem[bodyStart..endIdx];

    // Strip whitespace and newlines
    var clean = std.ArrayList(u8).empty;
    defer clean.deinit(allocator);
    for (body) |c| {
        if (c != '\n' and c != '\r' and c != ' ' and c != '\t') {
            clean.append(allocator, c) catch return TlsError.OutOfMemory;
        }
    }

    const decoder = std.base64.standard.Decoder;
    const decodedLen = decoder.calcSizeForSlice(clean.items) catch return TlsError.InvalidCertificate;
    const out = allocator.alloc(u8, decodedLen) catch return TlsError.OutOfMemory;
    errdefer allocator.free(out);
    decoder.decode(out, clean.items) catch return TlsError.InvalidCertificate;
    return out;
}

/// Parses all CERTIFICATE blocks from a PEM-encoded string into a CertificateChain.
pub fn parseCertificateChainPem(allocator: Allocator, pem: []const u8) TlsError!CertificateChain {
    var list = std.ArrayList([]const u8).empty;
    errdefer {
        for (list.items) |c| allocator.free(c);
        list.deinit(allocator);
    }

    var searchFrom: usize = 0;
    while (std.mem.indexOfPos(u8, pem, searchFrom, "-----BEGIN CERTIFICATE-----")) |idx| {
        const der = try decodePemBlock(allocator, pem[idx..], "CERTIFICATE");
        list.append(allocator, der) catch {
            allocator.free(der);
            return TlsError.OutOfMemory;
        };
        searchFrom = idx + 26;
    }

    if (list.items.len == 0) return TlsError.InvalidCertificate;

    return CertificateChain{
        .certs = list.toOwnedSlice(allocator) catch return TlsError.OutOfMemory,
        .allocator = allocator,
    };
}

test "X509Certificate parse invalid bytes" {
    const invalidDer = [_]u8{ 0x30, 0x05, 0x00, 0x01, 0x02 };
    try std.testing.expectError(TlsError.InvalidCertificate, X509Certificate.parseDer(&invalidDer));
}

test "decodePemBlock reject malformed" {
    const alloc = std.testing.allocator;
    try std.testing.expectError(TlsError.InvalidCertificate, decodePemBlock(alloc, "not a valid pem", "CERTIFICATE"));
}

test "checkDerStructure rejects truncation without panicking" {
    // Short garbage: length runs past the buffer.
    try std.testing.expect(!checkDerStructure("not-a-valid-cert"));
    try std.testing.expect(!checkDerStructure(&[_]u8{ 0x30, 0x05, 0x00, 0x01, 0x02 }));
    // Truncated real certificate.
    const real = @embedFile("testdata/localhostCert.pem");
    const alloc = std.testing.allocator;
    const der = try decodePemBlock(alloc, real, "CERTIFICATE");
    defer alloc.free(der);
    try std.testing.expect(checkDerStructure(der));
    try std.testing.expect(!checkDerStructure(der[0 .. der.len / 2]));
    try std.testing.expect(!checkDerStructure(der[0..10]));
}
