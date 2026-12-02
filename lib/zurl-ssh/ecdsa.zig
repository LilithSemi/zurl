//! ECDSA over NIST P-256, P-384 and P-521 in the SSH wire format, RFC 5656.
//!
//! P-256 and P-384 use `std.crypto.sign.ecdsa`, and P-521 uses `p521.zig`.
//! The hash of each curve is the one from RFC 5656 section 6.2.1.

const std = @import("std");

const p521 = @import("p521.zig");
const wire = @import("wire.zig");

const ecdsa = std.crypto.sign.ecdsa;
const P256 = ecdsa.EcdsaP256Sha256;
const P384 = ecdsa.EcdsaP384Sha384;

pub const Curve = enum { p256, p384, p521 };

pub const Error = error{
    CurveMismatch,
    PointInvalid,
    ScalarInvalid,
    SignatureInvalid,
    SignatureMalformed,
    BufferTooSmall,
};

pub const max_point_bytes = 1 + 2 * p521.scalar_bytes;
pub const max_scalar_bytes = p521.scalar_bytes;

pub fn curveName(c: Curve) []const u8 {
    return switch (c) {
        .p256 => "nistp256",
        .p384 => "nistp384",
        .p521 => "nistp521",
    };
}

pub fn keyTypeName(c: Curve) []const u8 {
    return switch (c) {
        .p256 => "ecdsa-sha2-nistp256",
        .p384 => "ecdsa-sha2-nistp384",
        .p521 => "ecdsa-sha2-nistp521",
    };
}

/// The size of an uncompressed point: `04 || x || y`.
pub fn pointBytes(c: Curve) usize {
    return 1 + 2 * scalarBytes(c);
}

pub fn scalarBytes(c: Curve) usize {
    return switch (c) {
        .p256 => 32,
        .p384 => 48,
        .p521 => 66,
    };
}

pub const PublicKey = struct {
    curve: Curve,
    point: [max_point_bytes]u8,
    point_len: usize,

    pub fn sec1(pk: *const PublicKey) []const u8 {
        return pk.point[0..pk.point_len];
    }
};

/// Reads the curve name and the point of a key blob. Only an uncompressed
/// point on the curve is taken.
pub fn parsePublic(curve: Curve, curve_name: []const u8, q: []const u8) Error!PublicKey {
    if (!std.mem.eql(u8, curve_name, curveName(curve))) return error.CurveMismatch;
    if (q.len != pointBytes(curve) or q[0] != 4) return error.PointInvalid;
    switch (curve) {
        .p256 => _ = P256.PublicKey.fromSec1(q) catch return error.PointInvalid,
        .p384 => _ = P384.PublicKey.fromSec1(q) catch return error.PointInvalid,
        .p521 => _ = p521.PublicKey.fromSec1(q) catch return error.PointInvalid,
    }
    var pk: PublicKey = .{ .curve = curve, .point = undefined, .point_len = q.len };
    @memset(&pk.point, 0);
    @memcpy(pk.point[0..q.len], q);
    return pk;
}

/// Reads one mpint of a signature into a scalar the size of `out`. Zero, and
/// a value wider than the scalar, are refused.
fn readScalar(mpint: []const u8, out: []u8) Error!void {
    const magnitude = wire.mpintMagnitude(mpint) catch return error.SignatureMalformed;
    if (magnitude.len == 0 or magnitude.len > out.len) return error.SignatureMalformed;
    @memset(out, 0);
    @memcpy(out[out.len - magnitude.len ..], magnitude);
}

/// Checks `sig_body`, the two mpints r and s one after the other, over `msg`.
pub fn verify(pk: *const PublicKey, msg: []const u8, sig_body: []const u8) Error!void {
    var reader = wire.Reader.init(sig_body);
    const r_mpint = reader.string() catch return error.SignatureMalformed;
    const s_mpint = reader.string() catch return error.SignatureMalformed;
    if (!reader.atEnd()) return error.SignatureMalformed;

    const n = scalarBytes(pk.curve);
    var r_bytes: [max_scalar_bytes]u8 = undefined;
    var s_bytes: [max_scalar_bytes]u8 = undefined;
    try readScalar(r_mpint, r_bytes[0..n]);
    try readScalar(s_mpint, s_bytes[0..n]);

    switch (pk.curve) {
        .p256 => try verifyStd(P256, pk, msg, r_bytes[0..32], s_bytes[0..32]),
        .p384 => try verifyStd(P384, pk, msg, r_bytes[0..48], s_bytes[0..48]),
        .p521 => {
            const key = p521.PublicKey.fromSec1(pk.sec1()) catch return error.PointInvalid;
            const sig: p521.Signature = .{ .r = r_bytes[0..66].*, .s = s_bytes[0..66].* };
            p521.verify(key, msg, sig) catch |err| return switch (err) {
                error.ScalarOutOfRange => error.SignatureMalformed,
                error.SignatureInvalid => error.SignatureInvalid,
                else => error.PointInvalid,
            };
        },
    }
}

fn verifyStd(comptime E: type, pk: *const PublicKey, msg: []const u8, r: *const [E.Curve.scalar.encoded_length]u8, s: *const [E.Curve.scalar.encoded_length]u8) Error!void {
    const key = E.PublicKey.fromSec1(pk.sec1()) catch return error.PointInvalid;
    const sig = E.Signature.fromBytes(r.* ++ s.*);
    sig.verify(msg, key) catch |err| return switch (err) {
        error.NonCanonical, error.IdentityElement => error.SignatureMalformed,
        else => error.SignatureInvalid,
    };
}

pub const SecretKey = struct {
    curve: Curve,
    /// Big-endian in the first `scalarBytes(curve)` bytes.
    d: [max_scalar_bytes]u8,
    public: PublicKey,

    pub fn deinit(sk: *SecretKey) void {
        std.crypto.secureZero(u8, &sk.d);
    }
};

/// Builds a key from the point and the private mpint of an SSH key file.
/// The point must be d * G.
pub fn secretFromParts(curve: Curve, q: []const u8, d_mpint: []const u8) Error!SecretKey {
    const public = try parsePublic(curve, curveName(curve), q);
    const n = scalarBytes(curve);
    const magnitude = wire.mpintMagnitude(d_mpint) catch return error.ScalarInvalid;
    if (magnitude.len == 0 or magnitude.len > n) return error.ScalarInvalid;
    var sk: SecretKey = .{ .curve = curve, .d = @splat(0), .public = public };
    errdefer sk.deinit();
    @memcpy(sk.d[n - magnitude.len .. n], magnitude);

    const derived = try pointOf(&sk);
    if (!std.mem.eql(u8, derived.sec1(), q)) return error.ScalarInvalid;
    return sk;
}

fn pointOf(sk: *const SecretKey) Error!PublicKey {
    var out: PublicKey = .{ .curve = sk.curve, .point = undefined, .point_len = pointBytes(sk.curve) };
    @memset(&out.point, 0);
    switch (sk.curve) {
        .p256 => try pointOfStd(P256, sk, out.point[0..65]),
        .p384 => try pointOfStd(P384, sk, out.point[0..97]),
        .p521 => {
            var secret: p521.SecretKey = .{ .d = sk.d[0..66].* };
            defer std.crypto.secureZero(u8, &secret.d);
            const key = p521.publicFromSecret(&secret) catch return error.ScalarInvalid;
            out.point[0..133].* = key.toSec1();
        },
    }
    return out;
}

fn pointOfStd(comptime E: type, sk: *const SecretKey, out: *[1 + 2 * E.Curve.Fe.encoded_length]u8) Error!void {
    var pair = try stdPair(E, sk);
    defer std.crypto.secureZero(u8, std.mem.asBytes(&pair));
    out.* = pair.public_key.toUncompressedSec1();
}

/// The std key pair of `sk`. The caller wipes it.
fn stdPair(comptime E: type, sk: *const SecretKey) Error!E.KeyPair {
    const len = E.SecretKey.encoded_length;
    var bytes: [len]u8 = sk.d[0..len].*;
    defer std.crypto.secureZero(u8, &bytes);
    var d = E.Curve.scalar.Scalar.fromBytes(bytes, .big) catch return error.ScalarInvalid;
    defer std.crypto.secureZero(u8, std.mem.asBytes(&d));
    if (d.isZero()) return error.ScalarInvalid;
    var secret = E.SecretKey.fromBytes(bytes) catch return error.ScalarInvalid;
    defer std.crypto.secureZero(u8, &secret.bytes);
    return E.KeyPair.fromSecretKey(secret) catch error.ScalarInvalid;
}

/// Signs `msg` and writes the mpints r and s to `out`. The nonce is
/// deterministic. The signature is checked with the public key before it
/// returns.
pub fn sign(sk: *const SecretKey, msg: []const u8, out: []u8) Error![]u8 {
    const n = scalarBytes(sk.curve);
    var r: [max_scalar_bytes]u8 = undefined;
    var s: [max_scalar_bytes]u8 = undefined;
    defer std.crypto.secureZero(u8, &r);
    defer std.crypto.secureZero(u8, &s);
    switch (sk.curve) {
        .p256 => try signStd(P256, sk, msg, r[0..32], s[0..32]),
        .p384 => try signStd(P384, sk, msg, r[0..48], s[0..48]),
        .p521 => {
            var secret: p521.SecretKey = .{ .d = sk.d[0..66].* };
            defer std.crypto.secureZero(u8, &secret.d);
            const sig = p521.sign(&secret, msg) catch |err| return switch (err) {
                error.ScalarOutOfRange => error.ScalarInvalid,
                else => error.SignatureInvalid,
            };
            r[0..66].* = sig.r;
            s[0..66].* = sig.s;
        },
    }
    var w = wire.Writer.init(out);
    w.mpint(r[0..n]) catch return error.BufferTooSmall;
    w.mpint(s[0..n]) catch return error.BufferTooSmall;
    verify(&sk.public, msg, w.written()) catch |err| {
        std.crypto.secureZero(u8, out[0..w.written().len]);
        return err;
    };
    return w.written();
}

fn signStd(comptime E: type, sk: *const SecretKey, msg: []const u8, r: *[E.Curve.scalar.encoded_length]u8, s: *[E.Curve.scalar.encoded_length]u8) Error!void {
    var pair = try stdPair(E, sk);
    defer std.crypto.secureZero(u8, std.mem.asBytes(&pair));
    const sig = pair.sign(msg, null) catch return error.ScalarInvalid;
    r.* = sig.r;
    s.* = sig.s;
}

const testing = std.testing;
const fixture = @import("ecdsa_fixtures.zig");

fn unhex(comptime len: usize, text: []const u8) [len]u8 {
    var out: [len]u8 = undefined;
    _ = std.fmt.hexToBytes(&out, text) catch unreachable;
    return out;
}

fn vectorOf(curve: Curve) fixture.Vector {
    return switch (curve) {
        .p256 => fixture.p256,
        .p384 => fixture.p384,
        .p521 => fixture.p521,
    };
}

const all_curves = [_]Curve{ .p256, .p384, .p521 };

/// Writes `string(mpint r) string(mpint s)` for hex values.
fn body(buf: []u8, r_hex: []const u8, s_hex: []const u8) []u8 {
    var r: [max_scalar_bytes]u8 = undefined;
    var s: [max_scalar_bytes]u8 = undefined;
    const r_len = r_hex.len / 2;
    const s_len = s_hex.len / 2;
    _ = std.fmt.hexToBytes(&r, r_hex) catch unreachable;
    _ = std.fmt.hexToBytes(&s, s_hex) catch unreachable;
    var w = wire.Writer.init(buf);
    w.mpint(r[0..r_len]) catch unreachable;
    w.mpint(s[0..s_len]) catch unreachable;
    return w.written();
}

fn publicOf(curve: Curve) !PublicKey {
    var q: [max_point_bytes]u8 = undefined;
    const v = vectorOf(curve);
    const bytes = try std.fmt.hexToBytes(&q, v.q);
    return parsePublic(curve, curveName(curve), bytes);
}

test "an openssl signature verifies on every curve" {
    for (all_curves) |curve| {
        const v = vectorOf(curve);
        const pk = try publicOf(curve);
        var buf: [200]u8 = undefined;
        try verify(&pk, v.msg, body(&buf, v.r, v.s));
    }
}

test "the key of each fixture signs and the result verifies" {
    for (all_curves) |curve| {
        const v = vectorOf(curve);
        var q: [max_point_bytes]u8 = undefined;
        const q_bytes = try std.fmt.hexToBytes(&q, v.q);
        var d_buf: [80]u8 = undefined;
        var w = wire.Writer.init(&d_buf);
        var d: [max_scalar_bytes]u8 = undefined;
        const d_bytes = try std.fmt.hexToBytes(&d, v.d);
        try w.mpint(d_bytes);
        var sk = try secretFromParts(curve, q_bytes, w.written()[4..]);
        defer sk.deinit();

        var out: [200]u8 = undefined;
        const sig = try sign(&sk, v.msg, &out);
        try verify(&sk.public, v.msg, sig);
        try testing.expectError(error.SignatureInvalid, verify(&sk.public, "other", sig));
    }
}

test "the p521 signature is the pinned one and equals the p521 module signature" {
    const v = fixture.p521;
    var q: [133]u8 = undefined;
    const q_bytes = try std.fmt.hexToBytes(&q, v.q);
    var d_buf: [80]u8 = undefined;
    var w = wire.Writer.init(&d_buf);
    try w.mpint(&unhex(66, v.d));
    var sk = try secretFromParts(.p521, q_bytes, w.written()[4..]);
    defer sk.deinit();
    var out: [200]u8 = undefined;
    const got = try sign(&sk, v.msg, &out);
    var pinned: [140]u8 = undefined;
    _ = try std.fmt.hexToBytes(&pinned, "000000420176c13ef9dc4729b2719117766854004d2b0f1a841171cc7a1f98b9c3e67156808fc41a1e83f285a8f2f104e3cc6039d353049f8b45e85866c2113967e13869c0c800000042012afe9afc35ce5634e0f9d2894992af9291c6e7c99fa33ac5bbf530568166c91d198dfd0e5f9543471a76acc930142b380d224ee0b3d384a0cad5397df5c80b0116");
    try testing.expectEqualSlices(u8, &pinned, got);

    const raw = try p521.sign(&.{ .d = unhex(66, v.d) }, v.msg);
    var want_buf: [200]u8 = undefined;
    var ww = wire.Writer.init(&want_buf);
    try ww.mpint(&raw.r);
    try ww.mpint(&raw.s);
    try testing.expectEqualSlices(u8, ww.written(), got);
}

test "many signatures are minimal mpints that verify" {
    const v = fixture.p256;
    var q: [65]u8 = undefined;
    _ = try std.fmt.hexToBytes(&q, v.q);
    var d_buf: [80]u8 = undefined;
    var w = wire.Writer.init(&d_buf);
    try w.mpint(&unhex(32, v.d));
    var sk = try secretFromParts(.p256, &q, w.written()[4..]);
    defer sk.deinit();
    var seen_pad = false;
    for (0..64) |i| {
        var msg: [8]u8 = undefined;
        std.mem.writeInt(u64, &msg, i, .big);
        var out: [200]u8 = undefined;
        const sig = try sign(&sk, &msg, &out);
        try verify(&sk.public, &msg, sig);
        if (sig[4] == 0) seen_pad = true;
    }
    try testing.expect(seen_pad);
}

test "a point is refused for another curve, compressed, off the curve or empty" {
    const v = fixture.p256;
    const q = unhex(65, v.q);
    try testing.expectError(error.CurveMismatch, parsePublic(.p256, "nistp384", &q));
    try testing.expectError(error.PointInvalid, parsePublic(.p384, "nistp384", &q));

    var compressed: [33]u8 = undefined;
    compressed[0] = 2 + (q[64] & 1);
    @memcpy(compressed[1..], q[1..33]);
    try testing.expectError(error.PointInvalid, parsePublic(.p256, "nistp256", &compressed));

    var hybrid = q;
    hybrid[0] = 6 + (q[64] & 1);
    try testing.expectError(error.PointInvalid, parsePublic(.p256, "nistp256", &hybrid));

    var off = q;
    off[64] ^= 1;
    try testing.expectError(error.PointInvalid, parsePublic(.p256, "nistp256", &off));
    var off521 = unhex(133, fixture.p521.q);
    off521[132] ^= 1;
    try testing.expectError(error.PointInvalid, parsePublic(.p521, "nistp521", &off521));
    try testing.expectError(error.PointInvalid, parsePublic(.p256, "nistp256", "\x00"));
}

test "a malformed signature body is refused" {
    const v = fixture.p256;
    const pk = try publicOf(.p256);
    var buf: [200]u8 = undefined;

    // r has a zero byte that has no use, since 6f is below 80.
    var padded: [200]u8 = undefined;
    var pw = wire.Writer.init(&padded);
    try pw.uint32(33);
    try pw.byte(0);
    try pw.bytes(&unhex(32, v.r));
    try pw.string(&.{});
    try testing.expectError(error.SignatureMalformed, verify(&pk, v.msg, pw.written()));

    // s has its top bit set and no zero byte, which reads as negative.
    var neg: [200]u8 = undefined;
    var nw = wire.Writer.init(&neg);
    try nw.mpint(&unhex(32, v.r));
    try nw.string(&unhex(32, v.s));
    try testing.expectError(error.SignatureMalformed, verify(&pk, v.msg, nw.written()));

    const good = body(&buf, v.r, v.s);
    const zero_r = body(buf[100..], "00", v.s);
    try testing.expectError(error.SignatureMalformed, verify(&pk, v.msg, zero_r));
    const n_s = body(buf[100..], v.r, fixture.p256_n);
    try testing.expectError(error.SignatureMalformed, verify(&pk, v.msg, n_s));
    const wide = body(buf[100..], "010000000000000000000000000000000000000000000000000000000000000000", v.s);
    try testing.expectError(error.SignatureMalformed, verify(&pk, v.msg, wide));

    var trailing: [200]u8 = undefined;
    @memcpy(trailing[0..good.len], good);
    trailing[good.len] = 0;
    try testing.expectError(error.SignatureMalformed, verify(&pk, v.msg, trailing[0 .. good.len + 1]));
    try testing.expectError(error.SignatureMalformed, verify(&pk, v.msg, good[0 .. good.len - 1]));
}

test "a flipped bit is refused on every curve" {
    for (all_curves) |curve| {
        const v = vectorOf(curve);
        const pk = try publicOf(curve);
        var buf: [200]u8 = undefined;
        const good = body(&buf, v.r, v.s);
        var bad: [200]u8 = undefined;
        @memcpy(bad[0..good.len], good);
        bad[good.len - 1] ^= 1;
        try testing.expectError(error.SignatureInvalid, verify(&pk, v.msg, bad[0..good.len]));
        var msg: [64]u8 = undefined;
        @memcpy(msg[0..v.msg.len], v.msg);
        msg[0] ^= 1;
        try testing.expectError(error.SignatureInvalid, verify(&pk, msg[0..v.msg.len], good));
    }
}

test "a private value that does not give the point is refused" {
    for (all_curves) |curve| {
        const v = vectorOf(curve);
        var q: [max_point_bytes]u8 = undefined;
        const q_bytes = try std.fmt.hexToBytes(&q, v.q);
        var d: [max_scalar_bytes]u8 = undefined;
        const d_bytes = try std.fmt.hexToBytes(&d, v.d);
        d_bytes[d_bytes.len - 1] ^= 1;
        var buf: [80]u8 = undefined;
        var w = wire.Writer.init(&buf);
        try w.mpint(d_bytes);
        try testing.expectError(error.ScalarInvalid, secretFromParts(curve, q_bytes, w.written()[4..]));
        try testing.expectError(error.ScalarInvalid, secretFromParts(curve, q_bytes, ""));
        try testing.expectError(error.ScalarInvalid, secretFromParts(curve, q_bytes, "\x80"));
    }
}

test "sign refuses a buffer that is too small" {
    const v = fixture.p384;
    var q: [97]u8 = undefined;
    _ = try std.fmt.hexToBytes(&q, v.q);
    var d_buf: [80]u8 = undefined;
    var w = wire.Writer.init(&d_buf);
    try w.mpint(&unhex(48, v.d));
    var sk = try secretFromParts(.p384, &q, w.written()[4..]);
    defer sk.deinit();
    var out: [50]u8 = undefined;
    try testing.expectError(error.BufferTooSmall, sign(&sk, v.msg, &out));
}
