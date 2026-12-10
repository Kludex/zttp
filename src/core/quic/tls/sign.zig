//! The TLS 1.3 CertificateVerify signature (RFC 8446 4.4.3). The server proves it
//! holds the certificate's private key by signing a context string concatenated
//! with the handshake transcript hash. We use ecdsa_secp256r1_sha256, the QUIC
//! mandatory-to-implement scheme. Sans-IO: the signing key is integrator config
//! and the signature is deterministic (RFC 6979), so no entropy is consumed.

const std = @import("std");
const transcript = @import("transcript.zig");

const EcdsaP256 = std.crypto.sign.ecdsa.EcdsaP256Sha256;
const EcdsaP384 = std.crypto.sign.ecdsa.EcdsaP384Sha384;
const Ed25519 = std.crypto.sign.Ed25519;
const rsa = std.crypto.Certificate.rsa;
const Sha256 = std.crypto.hash.sha2.Sha256;
const Sha384 = std.crypto.hash.sha2.Sha384;
const Sha512 = std.crypto.hash.sha2.Sha512;

/// SignatureScheme constants (RFC 8446 4.2.3).
pub const SCHEME: u16 = 0x0403;
pub const SCHEME_ECDSA_P256_SHA256: u16 = 0x0403;
pub const SCHEME_ECDSA_P384_SHA384: u16 = 0x0503;
pub const SCHEME_RSA_PSS_RSAE_SHA256: u16 = 0x0804;
pub const SCHEME_RSA_PSS_RSAE_SHA384: u16 = 0x0805;
pub const SCHEME_RSA_PSS_RSAE_SHA512: u16 = 0x0806;
pub const SCHEME_ED25519: u16 = 0x0807;
pub const SCHEME_RSA_PSS_PSS_SHA256: u16 = 0x0809;
pub const SCHEME_RSA_PSS_PSS_SHA384: u16 = 0x080a;
pub const SCHEME_RSA_PSS_PSS_SHA512: u16 = 0x080b;

pub const CLIENT_SCHEMES = [_]u16{
    SCHEME_ECDSA_P256_SHA256,
    SCHEME_ECDSA_P384_SHA384,
    SCHEME_ED25519,
    SCHEME_RSA_PSS_RSAE_SHA256,
    SCHEME_RSA_PSS_RSAE_SHA384,
    SCHEME_RSA_PSS_RSAE_SHA512,
    SCHEME_RSA_PSS_PSS_SHA256,
    SCHEME_RSA_PSS_PSS_SHA384,
    SCHEME_RSA_PSS_PSS_SHA512,
};

/// The widest DER ECDSA P-256 signature, the scratch a builder sizes for `sign`.
pub const SIG_DER_MAX = EcdsaP256.Signature.der_encoded_length_max;

/// The SEC1-uncompressed P-256 public point length (0x04 || X || Y).
pub const PUBLIC_SEC1_LEN = EcdsaP256.PublicKey.uncompressed_sec1_encoded_length;
const PUBLIC_P384_SEC1_LEN = EcdsaP384.PublicKey.uncompressed_sec1_encoded_length;

/// The 64 spaces + context label + separator prefixed to the transcript hash
/// before signing (RFC 8446 4.4.3). "server" side, hence the server label.
const SERVER_CONTEXT = (" " ** 64) ++ "TLS 1.3, server CertificateVerify" ++ "\x00";

const OID_EC_PUBLIC_KEY = [_]u8{ 0x2a, 0x86, 0x48, 0xce, 0x3d, 0x02, 0x01 };
const OID_PRIME256V1 = [_]u8{ 0x2a, 0x86, 0x48, 0xce, 0x3d, 0x03, 0x01, 0x07 };
const OID_SECP384R1 = [_]u8{ 0x2b, 0x81, 0x04, 0x00, 0x22 };
const OID_RSA_ENCRYPTION = [_]u8{ 0x2a, 0x86, 0x48, 0x86, 0xf7, 0x0d, 0x01, 0x01, 0x01 };
const OID_RSASSA_PSS = [_]u8{ 0x2a, 0x86, 0x48, 0x86, 0xf7, 0x0d, 0x01, 0x01, 0x0a };
const OID_MGF1 = [_]u8{ 0x2a, 0x86, 0x48, 0x86, 0xf7, 0x0d, 0x01, 0x01, 0x08 };
const OID_SHA256 = [_]u8{ 0x60, 0x86, 0x48, 0x01, 0x65, 0x03, 0x04, 0x02, 0x01 };
const OID_SHA384 = [_]u8{ 0x60, 0x86, 0x48, 0x01, 0x65, 0x03, 0x04, 0x02, 0x02 };
const OID_SHA512 = [_]u8{ 0x60, 0x86, 0x48, 0x01, 0x65, 0x03, 0x04, 0x02, 0x03 };
const OID_ED25519 = [_]u8{ 0x2b, 0x65, 0x70 };

pub const PssHash = enum {
    sha256,
    sha384,
    sha512,

    fn digestLen(self: PssHash) usize {
        return switch (self) {
            .sha256 => 32,
            .sha384 => 48,
            .sha512 => 64,
        };
    }

    fn fromScheme(scheme: u16) ?PssHash {
        return switch (scheme) {
            SCHEME_RSA_PSS_RSAE_SHA256, SCHEME_RSA_PSS_PSS_SHA256 => .sha256,
            SCHEME_RSA_PSS_RSAE_SHA384, SCHEME_RSA_PSS_PSS_SHA384 => .sha384,
            SCHEME_RSA_PSS_RSAE_SHA512, SCHEME_RSA_PSS_PSS_SHA512 => .sha512,
            else => null,
        };
    }
};

pub const PublicKey = union(enum) {
    ecdsa_p256: []const u8,
    ecdsa_p384: []const u8,
    ed25519: [Ed25519.PublicKey.encoded_length]u8,
    rsa: struct {
        modulus: []const u8,
        exponent: []const u8,
        pss_only: bool,
        pss_hash: ?PssHash = null,
    },
};

pub const Signer = struct {
    key_pair: EcdsaP256.KeyPair,

    /// Derive a signing key from an injected 32-byte seed - a test/sans-IO hook.
    /// Production wires in a real certificate key via `fromSeed` over its scalar.
    pub fn fromSeed(seed: [EcdsaP256.KeyPair.seed_length]u8) !Signer {
        return .{ .key_pair = try EcdsaP256.KeyPair.generateDeterministic(seed) };
    }

    /// Load the raw big-endian P-256 private scalar used by an existing certificate.
    pub fn fromPrivateKey(private_key: [EcdsaP256.SecretKey.encoded_length]u8) !Signer {
        const secret_key = try EcdsaP256.SecretKey.fromBytes(private_key);
        return .{ .key_pair = try EcdsaP256.KeyPair.fromSecretKey(secret_key) };
    }

    /// The SEC1-uncompressed public point (0x04 || X || Y), what a server
    /// Certificate message carries for ecdsa_secp256r1.
    pub fn publicKeySec1(self: Signer) [PUBLIC_SEC1_LEN]u8 {
        return self.key_pair.public_key.toUncompressedSec1();
    }

    /// Sign the CertificateVerify content for a transcript hash, returning the
    /// DER-encoded ECDSA signature the message carries (RFC 8446 4.4.3). The
    /// caller copies the returned slice; it points into `buf`.
    pub fn sign(self: Signer, transcript_hash: [transcript.LEN]u8, buf: *[SIG_DER_MAX]u8) ![]u8 {
        const sig = try self.key_pair.sign(&content(transcript_hash), null);
        return sig.toDer(buf);
    }
};

/// Verify a DER ECDSA P-256 CertificateVerify signature against a SEC1 public
/// key and the transcript hash (RFC 8446 4.4.3).
pub fn verify(public_sec1: []const u8, transcript_hash: [transcript.LEN]u8, der_sig: []const u8) !void {
    const pk = try EcdsaP256.PublicKey.fromSec1(public_sec1);
    const sig = try EcdsaP256.Signature.fromDer(der_sig);
    try sig.verify(&content(transcript_hash), pk);
}

/// Verify a TLS 1.3 server CertificateVerify signature against the leaf
/// certificate's public key using the negotiated SignatureScheme (RFC 8446 4.4.3).
pub fn verifyCertificateVerify(
    cert: []const u8,
    scheme: u16,
    transcript_hash: [transcript.LEN]u8,
    signature: []const u8,
) !void {
    const key = try certificatePublicKey(cert);
    const msg = content(transcript_hash);
    switch (scheme) {
        SCHEME_ECDSA_P256_SHA256 => {
            const point = switch (key) {
                .ecdsa_p256 => |p| p,
                else => return error.SignatureSchemeMismatch,
            };
            const pk = try EcdsaP256.PublicKey.fromSec1(point);
            const sig = try EcdsaP256.Signature.fromDer(signature);
            try sig.verify(&msg, pk);
        },
        SCHEME_ECDSA_P384_SHA384 => {
            const point = switch (key) {
                .ecdsa_p384 => |p| p,
                else => return error.SignatureSchemeMismatch,
            };
            const pk = try EcdsaP384.PublicKey.fromSec1(point);
            const sig = try EcdsaP384.Signature.fromDer(signature);
            try sig.verify(&msg, pk);
        },
        SCHEME_ED25519 => {
            const raw_pk = switch (key) {
                .ed25519 => |p| p,
                else => return error.SignatureSchemeMismatch,
            };
            if (signature.len != Ed25519.Signature.encoded_length) return error.SignatureVerificationFailed;
            const pk = try Ed25519.PublicKey.fromBytes(raw_pk);
            const sig = Ed25519.Signature.fromBytes(signature[0..Ed25519.Signature.encoded_length].*);
            try sig.verify(&msg, pk);
        },
        SCHEME_RSA_PSS_RSAE_SHA256,
        SCHEME_RSA_PSS_RSAE_SHA384,
        SCHEME_RSA_PSS_RSAE_SHA512,
        SCHEME_RSA_PSS_PSS_SHA256,
        SCHEME_RSA_PSS_PSS_SHA384,
        SCHEME_RSA_PSS_PSS_SHA512,
        => {
            const rsa_key = switch (key) {
                .rsa => |r| r,
                else => return error.SignatureSchemeMismatch,
            };
            const is_pss_scheme = scheme == SCHEME_RSA_PSS_PSS_SHA256 or
                scheme == SCHEME_RSA_PSS_PSS_SHA384 or
                scheme == SCHEME_RSA_PSS_PSS_SHA512;
            if (rsa_key.pss_only != is_pss_scheme) return error.SignatureSchemeMismatch;
            if (rsa_key.pss_hash) |required_hash| {
                if (PssHash.fromScheme(scheme) != required_hash) return error.SignatureSchemeMismatch;
            }
            try verifyRsaPss(scheme, rsa_key.modulus, rsa_key.exponent, &msg, signature);
        },
        else => return error.UnsupportedSignatureScheme,
    }
}

fn verifyRsaPss(scheme: u16, modulus: []const u8, exponent: []const u8, msg: []const u8, signature: []const u8) !void {
    switch (modulus.len) {
        inline 128, 256, 384, 512 => |mlen| {
            if (signature.len != mlen) return error.SignatureVerificationFailed;
            // std's EMSA_PSS_VERIFY asserts emLen == modulus_len, which requires bits >= 8*mlen - 6.
            if (modulus[0] < 0x02) return error.UnsupportedCertificate;
            const pk = rsa.PublicKey.fromBytes(exponent, modulus) catch return error.UnsupportedCertificate;
            const sig_arr: [mlen]u8 = signature[0..mlen].*;
            switch (scheme) {
                SCHEME_RSA_PSS_RSAE_SHA256, SCHEME_RSA_PSS_PSS_SHA256 => try rsa.PSSSignature.verify(mlen, sig_arr, msg, pk, Sha256),
                SCHEME_RSA_PSS_RSAE_SHA384, SCHEME_RSA_PSS_PSS_SHA384 => try rsa.PSSSignature.verify(mlen, sig_arr, msg, pk, Sha384),
                SCHEME_RSA_PSS_RSAE_SHA512, SCHEME_RSA_PSS_PSS_SHA512 => try rsa.PSSSignature.verify(mlen, sig_arr, msg, pk, Sha512),
                else => return error.UnsupportedSignatureScheme,
            }
        },
        else => return error.UnsupportedCertificate,
    }
}

/// Extract a P-256 SEC1 public key from a raw SEC1 point or X.509 DER certificate.
pub fn certificatePublicKeySec1(cert: []const u8) ![]const u8 {
    return switch (try certificatePublicKey(cert)) {
        .ecdsa_p256 => |point| point,
        else => error.UnsupportedCertificate,
    };
}

/// Extract the SubjectPublicKeyInfo public key from an X.509 DER certificate
/// (or zttp's 65-byte raw SEC1 P-256 test form) using a bounded, no-panic DER parser.
pub fn certificatePublicKey(cert: []const u8) !PublicKey {
    if (cert.len == PUBLIC_SEC1_LEN and cert[0] == 0x04) {
        _ = try EcdsaP256.PublicKey.fromSec1(cert);
        return .{ .ecdsa_p256 = cert };
    }

    // Try full X.509 Certificate ::= SEQUENCE { tbsCertificate, signatureAlgorithm, signatureValue }.
    if (parseCertificateSpki(cert)) |spki| return parseSpki(spki);
    // Also accept a bare SubjectPublicKeyInfo SEQUENCE (used by low-level unit tests).
    var r = DerReader{ .buf = cert };
    const top = r.expect(0x30) catch return error.UnsupportedCertificate;
    if (r.pos != cert.len) return error.UnsupportedCertificate;
    return parseSpki(top.content);
}

const DerElement = struct { tag: u8, content: []const u8 };

const DerReader = struct {
    buf: []const u8,
    pos: usize = 0,

    fn next(self: *DerReader) !DerElement {
        if (self.pos >= self.buf.len) return error.InvalidDer;
        const tag = self.buf[self.pos];
        self.pos += 1;
        const len = try derLength(self.buf, &self.pos);
        if (len > self.buf.len - self.pos) return error.InvalidDer;
        const content_slice = self.buf[self.pos .. self.pos + len];
        self.pos += len;
        return .{ .tag = tag, .content = content_slice };
    }

    fn expect(self: *DerReader, tag: u8) !DerElement {
        const el = try self.next();
        if (el.tag != tag) return error.InvalidDer;
        return el;
    }

    fn peekTag(self: *const DerReader) ?u8 {
        if (self.pos >= self.buf.len) return null;
        return self.buf[self.pos];
    }
};

fn parseCertificateSpki(der: []const u8) ?[]const u8 {
    var outer = DerReader{ .buf = der };
    const cert_seq = outer.expect(0x30) catch return null;
    if (outer.pos != der.len) return null;
    var cert = DerReader{ .buf = cert_seq.content };
    const tbs_seq = cert.expect(0x30) catch return null;
    // Certificate must also contain signatureAlgorithm (SEQUENCE) and signatureValue (BIT STRING).
    _ = cert.expect(0x30) catch return null;
    _ = cert.expect(0x03) catch return null;
    if (cert.pos != cert_seq.content.len) return null;

    var tbs = DerReader{ .buf = tbs_seq.content };
    if (tbs.peekTag() == 0xa0) _ = tbs.next() catch return null; // optional [0] EXPLICIT version
    _ = tbs.expect(0x02) catch return null; // serialNumber INTEGER
    _ = tbs.expect(0x30) catch return null; // signature AlgorithmIdentifier
    _ = tbs.expect(0x30) catch return null; // issuer Name
    _ = tbs.expect(0x30) catch return null; // validity Validity
    _ = tbs.expect(0x30) catch return null; // subject Name
    const spki = tbs.expect(0x30) catch return null; // subjectPublicKeyInfo SEQUENCE
    return spki.content;
}

fn parseSpki(spki_content: []const u8) !PublicKey {
    var spki = DerReader{ .buf = spki_content };
    const algo_seq = spki.expect(0x30) catch return error.UnsupportedCertificate;
    const key_bits = spki.expect(0x03) catch return error.UnsupportedCertificate;
    if (spki.pos != spki_content.len) return error.UnsupportedCertificate;
    if (key_bits.content.len < 2 or key_bits.content[0] != 0x00) return error.UnsupportedCertificate;
    const raw_key = key_bits.content[1..];

    var algo = DerReader{ .buf = algo_seq.content };
    const algo_oid = algo.expect(0x06) catch return error.UnsupportedCertificate;

    if (std.mem.eql(u8, algo_oid.content, &OID_EC_PUBLIC_KEY)) {
        const curve_oid = algo.expect(0x06) catch return error.UnsupportedCertificate;
        if (std.mem.eql(u8, curve_oid.content, &OID_PRIME256V1)) {
            if (raw_key.len != PUBLIC_SEC1_LEN or raw_key[0] != 0x04) return error.UnsupportedCertificate;
            _ = EcdsaP256.PublicKey.fromSec1(raw_key) catch return error.UnsupportedCertificate;
            return .{ .ecdsa_p256 = raw_key };
        }
        if (std.mem.eql(u8, curve_oid.content, &OID_SECP384R1)) {
            if (raw_key.len != PUBLIC_P384_SEC1_LEN or raw_key[0] != 0x04) return error.UnsupportedCertificate;
            _ = EcdsaP384.PublicKey.fromSec1(raw_key) catch return error.UnsupportedCertificate;
            return .{ .ecdsa_p384 = raw_key };
        }
        return error.UnsupportedCertificate;
    }

    if (std.mem.eql(u8, algo_oid.content, &OID_ED25519)) {
        if (algo.pos != algo_seq.content.len) return error.UnsupportedCertificate; // RFC 8410: parameters MUST be absent
        if (raw_key.len != Ed25519.PublicKey.encoded_length) return error.UnsupportedCertificate;
        const raw_arr: [Ed25519.PublicKey.encoded_length]u8 = raw_key[0..Ed25519.PublicKey.encoded_length].*;
        _ = Ed25519.PublicKey.fromBytes(raw_arr) catch return error.UnsupportedCertificate;
        return .{ .ed25519 = raw_arr };
    }

    const is_rsa_enc = std.mem.eql(u8, algo_oid.content, &OID_RSA_ENCRYPTION);
    const is_rsa_pss = std.mem.eql(u8, algo_oid.content, &OID_RSASSA_PSS);
    if (is_rsa_enc or is_rsa_pss) {
        var pss_hash: ?PssHash = null;
        if (is_rsa_enc and algo.pos < algo_seq.content.len) {
            const null_el = algo.expect(0x05) catch return error.UnsupportedCertificate;
            if (null_el.content.len != 0 or algo.pos != algo_seq.content.len) return error.UnsupportedCertificate;
        } else if (is_rsa_pss and algo.pos < algo_seq.content.len) {
            const params_el = algo.expect(0x30) catch return error.UnsupportedCertificate;
            if (algo.pos != algo_seq.content.len) return error.UnsupportedCertificate;
            pss_hash = parseRsaPssParams(params_el.content) orelse return error.UnsupportedCertificate;
        }
        var key_reader = DerReader{ .buf = raw_key };
        const rsa_seq = key_reader.expect(0x30) catch return error.UnsupportedCertificate;
        if (key_reader.pos != raw_key.len) return error.UnsupportedCertificate;
        var rsa_fields = DerReader{ .buf = rsa_seq.content };
        const mod_el = rsa_fields.expect(0x02) catch return error.UnsupportedCertificate;
        const exp_el = rsa_fields.expect(0x02) catch return error.UnsupportedCertificate;
        if (rsa_fields.pos != rsa_seq.content.len) return error.UnsupportedCertificate;
        const modulus = trimPositiveDerInt(mod_el.content) orelse return error.UnsupportedCertificate;
        const exponent = trimPositiveDerInt(exp_el.content) orelse return error.UnsupportedCertificate;
        return .{ .rsa = .{ .modulus = modulus, .exponent = exponent, .pss_only = is_rsa_pss, .pss_hash = pss_hash } };
    }

    return error.UnsupportedCertificate;
}

fn parseHashAlgorithmIdentifier(der: []const u8) ?PssHash {
    var seq_r = DerReader{ .buf = der };
    const seq = seq_r.expect(0x30) catch return null;
    if (seq_r.pos != der.len) return null;
    var r = DerReader{ .buf = seq.content };
    const oid = r.expect(0x06) catch return null;
    if (r.pos < seq.content.len) {
        const null_el = r.expect(0x05) catch return null;
        if (null_el.content.len != 0 or r.pos != seq.content.len) return null;
    }
    if (std.mem.eql(u8, oid.content, &OID_SHA256)) return .sha256;
    if (std.mem.eql(u8, oid.content, &OID_SHA384)) return .sha384;
    if (std.mem.eql(u8, oid.content, &OID_SHA512)) return .sha512;
    return null;
}

/// Parse RSASSA-PSS-params (RFC 8017 A.2.3) in a SubjectPublicKeyInfo and require
/// TLS 1.3-compatible SHA-256/384/512 parameters (matching MGF1 hash, saltLength
/// equal to hash digest length, and trailerField = 1).
fn parseRsaPssParams(params_content: []const u8) ?PssHash {
    var r = DerReader{ .buf = params_content };
    var hash: ?PssHash = null;
    var mgf_hash: ?PssHash = null;
    var salt_len: ?usize = null;

    if (r.peekTag() == 0xa0) {
        const el = r.next() catch return null;
        hash = parseHashAlgorithmIdentifier(el.content) orelse return null;
    }
    if (r.peekTag() == 0xa1) {
        const el = r.next() catch return null;
        var mgf_outer = DerReader{ .buf = el.content };
        const mgf_seq = mgf_outer.expect(0x30) catch return null;
        if (mgf_outer.pos != el.content.len) return null;
        var mgf_r = DerReader{ .buf = mgf_seq.content };
        const mgf_oid = mgf_r.expect(0x06) catch return null;
        if (!std.mem.eql(u8, mgf_oid.content, &OID_MGF1)) return null;
        mgf_hash = parseHashAlgorithmIdentifier(mgf_seq.content[mgf_r.pos..]) orelse return null;
    }
    if (r.peekTag() == 0xa2) {
        const el = r.next() catch return null;
        var int_r = DerReader{ .buf = el.content };
        const int_el = int_r.expect(0x02) catch return null;
        if (int_r.pos != el.content.len) return null;
        const val = trimPositiveDerInt(int_el.content) orelse return null;
        if (val.len > 2) return null;
        var s: usize = 0;
        for (val) |b| s = (s << 8) | b;
        salt_len = s;
    }
    if (r.peekTag() == 0xa3) {
        const el = r.next() catch return null;
        var int_r = DerReader{ .buf = el.content };
        const int_el = int_r.expect(0x02) catch return null;
        if (int_r.pos != el.content.len) return null;
        if (int_el.content.len != 1 or int_el.content[0] != 1) return null;
    }
    if (r.pos != params_content.len) return null;

    // Default hash in RFC 8017 is SHA-1, which TLS 1.3 forbids for RSASSA-PSS.
    const h = hash orelse return null;
    if (mgf_hash != h) return null;
    if (salt_len != h.digestLen()) return null;
    return h;
}

fn trimPositiveDerInt(bytes: []const u8) ?[]const u8 {
    if (bytes.len == 0 or (bytes[0] & 0x80) != 0) return null; // must be positive ASN.1 INTEGER
    var i: usize = 0;
    while (i < bytes.len and bytes[i] == 0) : (i += 1) {}
    if (i == bytes.len) return null;
    return bytes[i..];
}

fn derLength(buf: []const u8, pos: *usize) !usize {
    if (pos.* >= buf.len) return error.InvalidDer;
    const first = buf[pos.*];
    pos.* += 1;
    if ((first & 0x80) == 0) return first;

    const n = first & 0x7f;
    if (n == 0 or n > @sizeOf(usize) or pos.* + n > buf.len) return error.InvalidDer;
    var len: usize = 0;
    for (buf[pos.* .. pos.* + n]) |b| {
        len = (len << 8) | b;
    }
    pos.* += n;
    return len;
}

/// The signed octet string (RFC 8446 4.4.3): the context prefix then the hash.
fn content(transcript_hash: [transcript.LEN]u8) [SERVER_CONTEXT.len + transcript.LEN]u8 {
    var out: [SERVER_CONTEXT.len + transcript.LEN]u8 = undefined;
    @memcpy(out[0..SERVER_CONTEXT.len], SERVER_CONTEXT);
    @memcpy(out[SERVER_CONTEXT.len..], &transcript_hash);
    return out;
}

const testing = std.testing;

test "CertificateVerify round-trips through the client's verify" {
    const signer = try Signer.fromSeed([_]u8{0x42} ** 32);
    const th = [_]u8{0xAB} ** 32;
    var buf: [EcdsaP256.Signature.der_encoded_length_max]u8 = undefined;
    const der = try signer.sign(th, &buf);
    try verify(&signer.publicKeySec1(), th, der);
    try verifyCertificateVerify(&signer.publicKeySec1(), SCHEME_ECDSA_P256_SHA256, th, der);
}

test "Signer loads a raw private scalar" {
    const private_key = [_]u8{0x42} ** EcdsaP256.SecretKey.encoded_length;
    const signer = try Signer.fromPrivateKey(private_key);
    const expected = (try EcdsaP256.KeyPair.fromSecretKey(try EcdsaP256.SecretKey.fromBytes(private_key))).public_key;
    try testing.expectEqualSlices(u8, &expected.toUncompressedSec1(), &signer.publicKeySec1());
}

test "certificatePublicKeySec1 extracts a P-256 key from DER SubjectPublicKeyInfo" {
    const signer = try Signer.fromSeed([_]u8{0x42} ** 32);
    const public_key = signer.publicKeySec1();
    const prefix = [_]u8{
        0x30, 0x59, // SubjectPublicKeyInfo SEQUENCE
        0x30, 0x13, // AlgorithmIdentifier SEQUENCE
        0x06, 0x07, 0x2a, 0x86, 0x48, 0xce, 0x3d, 0x02, 0x01, // id-ecPublicKey
        0x06, 0x08, 0x2a, 0x86, 0x48, 0xce, 0x3d, 0x03, 0x01, 0x07, // prime256v1
        0x03, 0x42, 0x00, // subjectPublicKey BIT STRING, no unused bits
    };
    var der: [prefix.len + PUBLIC_SEC1_LEN]u8 = undefined;
    @memcpy(der[0..prefix.len], &prefix);
    @memcpy(der[prefix.len..], &public_key);

    try testing.expectEqualSlices(u8, &public_key, try certificatePublicKeySec1(&der));
    try testing.expectError(error.UnsupportedCertificate, certificatePublicKeySec1(&[_]u8{0xcc} ** 48));
}

test "verifyCertificateVerify supports ECDSA P-384 and Ed25519 SPKI keys" {
    const th = [_]u8{0xCD} ** 32;
    const msg = content(th);

    // ECDSA P-384
    const p384_kp = try EcdsaP384.KeyPair.generateDeterministic([_]u8{0x33} ** EcdsaP384.KeyPair.seed_length);
    const p384_pub = p384_kp.public_key.toUncompressedSec1();
    var p384_sig_buf: [EcdsaP384.Signature.der_encoded_length_max]u8 = undefined;
    const p384_sig = (try p384_kp.sign(&msg, null)).toDer(&p384_sig_buf);
    const p384_prefix = [_]u8{
        0x30, 0x76, // SubjectPublicKeyInfo SEQUENCE (118 bytes)
        0x30, 0x10, // AlgorithmIdentifier SEQUENCE (16 bytes)
        0x06, 0x07, 0x2a, 0x86, 0x48, 0xce, 0x3d, 0x02, 0x01, // id-ecPublicKey
        0x06, 0x05, 0x2b, 0x81, 0x04, 0x00, 0x22, // secp384r1
        0x03, 0x62, 0x00, // BIT STRING (98 bytes = 0x00 || 97-byte SEC1)
    };
    var p384_spki: [p384_prefix.len + PUBLIC_P384_SEC1_LEN]u8 = undefined;
    @memcpy(p384_spki[0..p384_prefix.len], &p384_prefix);
    @memcpy(p384_spki[p384_prefix.len..], &p384_pub);
    try verifyCertificateVerify(&p384_spki, SCHEME_ECDSA_P384_SHA384, th, p384_sig);
    try testing.expectError(error.SignatureSchemeMismatch, verifyCertificateVerify(&p384_spki, SCHEME_ECDSA_P256_SHA256, th, p384_sig));

    // Ed25519
    const ed_kp = try Ed25519.KeyPair.generateDeterministic([_]u8{0x55} ** Ed25519.KeyPair.seed_length);
    const ed_pub = ed_kp.public_key.toBytes();
    const ed_sig = (try ed_kp.sign(&msg, null)).toBytes();
    const ed_prefix = [_]u8{
        0x30, 0x2a, // SubjectPublicKeyInfo SEQUENCE (42 bytes)
        0x30, 0x05, // AlgorithmIdentifier SEQUENCE (5 bytes)
        0x06, 0x03, 0x2b, 0x65, 0x70, // id-Ed25519
        0x03, 0x21, 0x00, // BIT STRING (33 bytes = 0x00 || 32-byte pubkey)
    };
    var ed_spki: [ed_prefix.len + 32]u8 = undefined;
    @memcpy(ed_spki[0..ed_prefix.len], &ed_prefix);
    @memcpy(ed_spki[ed_prefix.len..], &ed_pub);
    try verifyCertificateVerify(&ed_spki, SCHEME_ED25519, th, &ed_sig);
    try testing.expectError(error.SignatureSchemeMismatch, verifyCertificateVerify(&ed_spki, SCHEME_ECDSA_P256_SHA256, th, &ed_sig));
    const other_th = [_]u8{0xCE} ** 32;
    try testing.expectError(error.SignatureVerificationFailed, verifyCertificateVerify(&ed_spki, SCHEME_ED25519, other_th, &ed_sig));
    var bad_ed_sig = ed_sig;
    bad_ed_sig[0] ^= 0xff;
    try testing.expectError(error.InvalidEncoding, verifyCertificateVerify(&ed_spki, SCHEME_ED25519, th, &bad_ed_sig));
}

test "verifyCertificateVerify supports RSA-PSS SHA-256 and enforces pss_only and PSS parameters" {
    const th = [_]u8{0xCD} ** 32;
    const spki_hex =
        "30820122300d06092a864886f70d01010105000382010f003082010a02820101" ++
        "00b0d5030621f985892c24fba8cb9a87652ec261e8e6944bc969763856cbe79e" ++
        "f5ec1de8df477a25df2ff06158c205f99f4a350993b3ec89d91f799de3a24ed0" ++
        "2c7690551b5da54ae65dd93a37059d5621d94f9487fff84e3617eb8163434e3c" ++
        "a0fc9d82fe6182f935d99e7e45e50dafa186b704eea8e9a2a7c6d0abbc104ee8" ++
        "275a2fd1fd0e5cc523fcccadcc53f7d70cff13fe88c7af6f6ec4357abf7c1fab" ++
        "7aadd88516c8521ed994dbba315506630f34413970d898a637eaa7832753a556" ++
        "04d66fb84731f2d796c2b9b903989f4419faaa25d2a87e2eca04b43210b1dab6" ++
        "521802155232cdec65fbb6d43ba5ca0b3e65de717a1d2eb2d62098de19220b19" ++
        "a30203010001";
    const sig_hex =
        "07b796f391fd94691622aa3dd09ddb5992066033734b6ded0c997cb8482e6835" ++
        "ade22ff5c94766b83a8d224fbd2bfc324826f47c444813ee0590a5065b6c7248" ++
        "64342d702e2bfb910e725f3973c7f8b6e3ee4b54fdec70369eee1b73b6e67849" ++
        "13dae26d93575930bc37300c114f1232b5a60a339f8e7544569eb56657a62464" ++
        "3c21abcf9bfa75676fe611aec245a7120778df13b6be2201f7b2bfedf6c9867e" ++
        "3b10f593f2592ae670dc8b0a48af9bbc46e07056ee022a683a39baaba98edc5b" ++
        "8470c65f6e243367fc35f35441f6047e91a48fd4f5aa160ac5befdffb88f40c1" ++
        "a86d3e5371ea45b5bf0ea84874166813c71bdded138549decb2eca53eed3edca";
    var spki: [spki_hex.len / 2]u8 = undefined;
    _ = try std.fmt.hexToBytes(&spki, spki_hex);
    var sig: [sig_hex.len / 2]u8 = undefined;
    _ = try std.fmt.hexToBytes(&sig, sig_hex);

    // Valid rsaEncryption + rsa_pss_rsae_sha256.
    try verifyCertificateVerify(&spki, SCHEME_RSA_PSS_RSAE_SHA256, th, &sig);
    // rsaEncryption key must reject rsa_pss_pss_* scheme.
    try testing.expectError(error.SignatureSchemeMismatch, verifyCertificateVerify(&spki, SCHEME_RSA_PSS_PSS_SHA256, th, &sig));
    // Tampered transcript hash fails verification.
    try testing.expectError(error.InvalidSignature, verifyCertificateVerify(&spki, SCHEME_RSA_PSS_RSAE_SHA256, [_]u8{0xCE} ** 32, &sig));

    // Swap OID from rsaEncryption (..01) to id-RSASSA-PSS (..0a) with absent params (drop NULL 05 00).
    // Original header: 30 82 01 22 | 30 0d | 06 09 <oid> | 05 00 | <bitstring>
    var pss_spki: [spki.len - 2]u8 = undefined;
    pss_spki[0] = 0x30;
    pss_spki[1] = 0x82;
    pss_spki[2] = 0x01;
    pss_spki[3] = 0x20; // total len reduced by 2
    pss_spki[4] = 0x30;
    pss_spki[5] = 0x0b; // algo len reduced by 2
    @memcpy(pss_spki[6..17], spki[6..17]);
    pss_spki[16] = 0x0a; // id-RSASSA-PSS
    @memcpy(pss_spki[17..], spki[19..]);

    // pss_only key rejects RSAE scheme and accepts PSS scheme.
    try testing.expectError(error.SignatureSchemeMismatch, verifyCertificateVerify(&pss_spki, SCHEME_RSA_PSS_RSAE_SHA256, th, &sig));
    try verifyCertificateVerify(&pss_spki, SCHEME_RSA_PSS_PSS_SHA256, th, &sig);

    // Parameterized RSASSA-PSS-params with SHA-256 + MGF1(SHA-256) + saltLength=32.
    const sha256_params = [_]u8{
        0xa0, 0x0d, 0x30, 0x0b, 0x06, 0x09, 0x60, 0x86, 0x48, 0x01, 0x65, 0x03, 0x04, 0x02, 0x01, // [0] SHA-256
        0xa1, 0x1a, 0x30, 0x18, 0x06, 0x09, 0x2a, 0x86, 0x48, 0x86, 0xf7, 0x0d, 0x01, 0x01, 0x08, // [1] MGF1
        0x30, 0x0b, 0x06, 0x09, 0x60, 0x86, 0x48, 0x01, 0x65, 0x03, 0x04, 0x02, 0x01, // SHA-256
        0xa2, 0x03, 0x02, 0x01, 0x20, // [2] saltLength = 32
    };
    try testing.expectEqual(@as(?PssHash, .sha256), parseRsaPssParams(&sha256_params));
    // Wrong saltLength (20 != 32) is rejected.
    var bad_salt = sha256_params;
    bad_salt[bad_salt.len - 1] = 20;
    try testing.expectEqual(@as(?PssHash, null), parseRsaPssParams(&bad_salt));

    // A 2041-bit modulus (256 bytes, top byte 0x01 < 0x02) must be rejected cleanly
    // instead of tripping std's emLen == modulus_len assertion.
    var short_mod_spki = spki;
    // In spki: modulus bytes start at offset 33 (after 02 82 01 01 00).
    // Replace top byte with 0x01 and clear middle bytes, keeping lowest byte 0x01 (odd).
    @memset(short_mod_spki[33 .. 33 + 256], 0x00);
    short_mod_spki[33] = 0x01;
    short_mod_spki[33 + 255] = 0x01;
    try testing.expectError(error.UnsupportedCertificate, verifyCertificateVerify(&short_mod_spki, SCHEME_RSA_PSS_RSAE_SHA256, th, &sig));
}

test "a tampered transcript hash fails verification" {
    const signer = try Signer.fromSeed([_]u8{0x42} ** 32);
    const th = [_]u8{0xAB} ** 32;
    var buf: [EcdsaP256.Signature.der_encoded_length_max]u8 = undefined;
    const der = try signer.sign(th, &buf);
    const other = [_]u8{0xAC} ** 32;
    try testing.expectError(error.SignatureVerificationFailed, verify(&signer.publicKeySec1(), other, der));
}
