//! ECDSA over NIST P-521 with SHA-512, SEC 1 and RFC 6979.
//!
//! The field arithmetic comes from `std.crypto.ff`. Points use the complete
//! projective formulas of Renes, Costello and Batina (2016) for a = -3.
//! They have no exceptional case, so the scalar ladder has no branch on a
//! secret. Nothing here allocates.

const std = @import("std");

const ff = std.crypto.ff;
const Sha512 = std.crypto.hash.sha2.Sha512;
const HmacSha512 = std.crypto.auth.hmac.sha2.HmacSha512;

/// ceil(521 / 8)
pub const scalar_bytes = 66;
/// Uncompressed SEC 1: `04 || x || y`.
pub const point_bytes = 1 + 2 * scalar_bytes;

pub const Error = error{
    NotOnCurve,
    IdentityElement,
    NonCanonical,
    PointEncodingUnsupported,
    SignatureInvalid,
    ScalarOutOfRange,
};

const Modulus = ff.Modulus(521);
const Fe = Modulus.Fe;
const Uint = ff.Uint(521);

// SEC 2 version 2, section 2.6.1, secp521r1.
const p_hex = "01ffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff";
const n_hex = "01fffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffa51868783bf2f966b7fcc0148f709a5d03bb5c9b8899c47aebb6fb71e91386409";
const b_hex = "0051953eb9618e1c9a1f929a21a0b68540eea2da725b99b315f3b8b489918ef109e156193951ec7e937b1652c0bd3bb1bf073573df883d2c34f1ef451fd46b503f00";
const gx_hex = "00c6858e06b70404e9cd9e3ecb662395b4429c648139053fb521f828af606b4d3dbaa14b5e77efe75928fe1dc127a2ffa8de3348b3c1856a429bf97e7e31c2e5bd66";
const gy_hex = "011839296a789a3bc0045c8a5fb42c7d1bd998f54449579b446817afbd17273e662c97ee72995ef42640c550b9013fad0761353c7086a272c24088be94769fd16650";

fn hex(comptime s: []const u8) [scalar_bytes]u8 {
    comptime std.debug.assert(s.len == 2 * scalar_bytes);
    var out: [scalar_bytes]u8 = undefined;
    _ = std.fmt.hexToBytes(&out, s) catch unreachable;
    return out;
}

const p_bytes = hex(p_hex);
const n_bytes = hex(n_hex);
const b_bytes = hex(b_hex);
const gx_bytes = hex(gx_hex);
const gy_bytes = hex(gy_hex);

/// The exponents of Fermat inversion in the field and in the scalars.
const p_minus_2 = minusTwo(p_bytes);
const n_minus_2 = minusTwo(n_bytes);

fn minusTwo(comptime m: [scalar_bytes]u8) [scalar_bytes]u8 {
    comptime std.debug.assert(m[scalar_bytes - 1] >= 2);
    var out = m;
    out[scalar_bytes - 1] -= 2;
    return out;
}

const Point = struct { x: Fe, y: Fe, z: Fe };

/// The two moduli and the constants of the curve. Field elements are held
/// in Montgomery form.
const Curve = struct {
    p: Modulus,
    n: Modulus,
    b: Fe,

    fn init() Curve {
        const p = Modulus.fromBytes(&p_bytes, .big) catch unreachable;
        const n = Modulus.fromBytes(&n_bytes, .big) catch unreachable;
        var b = Fe.fromBytes(p, &b_bytes, .big) catch unreachable;
        p.toMontgomery(&b) catch unreachable;
        return .{ .p = p, .n = n, .b = b };
    }

    fn field(c: *const Curve, bytes: []const u8) Error!Fe {
        var fe = Fe.fromBytes(c.p, bytes, .big) catch return error.NonCanonical;
        c.p.toMontgomery(&fe) catch unreachable;
        return fe;
    }

    fn fieldZero(c: *const Curve) Fe {
        var z = c.p.zero;
        z.montgomery = true;
        return z;
    }

    fn fieldOne(c: *const Curve) Fe {
        var o = c.p.one();
        c.p.toMontgomery(&o) catch unreachable;
        return o;
    }

    fn generator(c: *const Curve) Point {
        return .{
            .x = c.field(&gx_bytes) catch unreachable,
            .y = c.field(&gy_bytes) catch unreachable,
            .z = c.fieldOne(),
        };
    }

    fn identity(c: *const Curve) Point {
        return .{ .x = c.fieldZero(), .y = c.fieldOne(), .z = c.fieldZero() };
    }

    /// Checks y^2 = x^3 - 3x + b and returns the affine point.
    fn affine(c: *const Curve, x_bytes: []const u8, y_bytes: []const u8) Error!Point {
        const m = c.p;
        const x = try c.field(x_bytes);
        const y = try c.field(y_bytes);
        const x3 = m.mul(m.sq(x), x);
        var rhs = m.sub(x3, m.add(m.add(x, x), x));
        rhs = m.add(rhs, c.b);
        if (!m.sq(y).eql(rhs)) return error.NotOnCurve;
        return .{ .x = x, .y = y, .z = c.fieldOne() };
    }

    /// Algorithm 4 of https://eprint.iacr.org/2015/1060.pdf
    fn add(c: *const Curve, p: Point, q: Point) Point {
        const m = c.p;
        var t0 = m.mul(p.x, q.x);
        var t1 = m.mul(p.y, q.y);
        var t2 = m.mul(p.z, q.z);
        var t3 = m.add(p.x, p.y);
        var t4 = m.add(q.x, q.y);
        t3 = m.mul(t3, t4);
        t4 = m.add(t0, t1);
        t3 = m.sub(t3, t4);
        t4 = m.add(p.y, p.z);
        var x3 = m.add(q.y, q.z);
        t4 = m.mul(t4, x3);
        x3 = m.add(t1, t2);
        t4 = m.sub(t4, x3);
        x3 = m.add(p.x, p.z);
        var y3 = m.add(q.x, q.z);
        x3 = m.mul(x3, y3);
        y3 = m.add(t0, t2);
        y3 = m.sub(x3, y3);
        var z3 = m.mul(c.b, t2);
        x3 = m.sub(y3, z3);
        z3 = m.add(x3, x3);
        x3 = m.add(x3, z3);
        z3 = m.sub(t1, x3);
        x3 = m.add(t1, x3);
        y3 = m.mul(c.b, y3);
        t1 = m.add(t2, t2);
        t2 = m.add(t1, t2);
        y3 = m.sub(y3, t2);
        y3 = m.sub(y3, t0);
        t1 = m.add(y3, y3);
        y3 = m.add(t1, y3);
        t1 = m.add(t0, t0);
        t0 = m.add(t1, t0);
        t0 = m.sub(t0, t2);
        t1 = m.mul(t4, y3);
        t2 = m.mul(t0, y3);
        y3 = m.mul(x3, z3);
        y3 = m.add(y3, t2);
        x3 = m.mul(t3, x3);
        x3 = m.sub(x3, t1);
        z3 = m.mul(t4, z3);
        t1 = m.mul(t3, t0);
        z3 = m.add(z3, t1);
        return .{ .x = x3, .y = y3, .z = z3 };
    }

    /// Algorithm 6 of https://eprint.iacr.org/2015/1060.pdf
    fn double(c: *const Curve, p: Point) Point {
        const m = c.p;
        var t0 = m.sq(p.x);
        const t1 = m.sq(p.y);
        var t2 = m.sq(p.z);
        var t3 = m.mul(p.x, p.y);
        t3 = m.add(t3, t3);
        var z3 = m.mul(p.x, p.z);
        z3 = m.add(z3, z3);
        var y3 = m.mul(c.b, t2);
        y3 = m.sub(y3, z3);
        var x3 = m.add(y3, y3);
        y3 = m.add(x3, y3);
        x3 = m.sub(t1, y3);
        y3 = m.add(t1, y3);
        y3 = m.mul(x3, y3);
        x3 = m.mul(x3, t3);
        t3 = m.add(t2, t2);
        t2 = m.add(t2, t3);
        z3 = m.mul(c.b, z3);
        z3 = m.sub(z3, t2);
        z3 = m.sub(z3, t0);
        t3 = m.add(z3, z3);
        z3 = m.add(z3, t3);
        t3 = m.add(t0, t0);
        t0 = m.add(t3, t0);
        t0 = m.sub(t0, t2);
        t0 = m.mul(t0, z3);
        y3 = m.add(y3, t0);
        t0 = m.mul(p.y, p.z);
        t0 = m.add(t0, t0);
        z3 = m.mul(t0, z3);
        x3 = m.sub(x3, z3);
        z3 = m.mul(t0, t1);
        z3 = m.add(z3, z3);
        z3 = m.add(z3, z3);
        return .{ .x = x3, .y = y3, .z = z3 };
    }

    /// Computes k * p over all 521 bits, with the same operations for
    /// every k. `k` is big-endian and below 2^521.
    fn ladder(c: *const Curve, p: Point, k: *const [scalar_bytes]u8) Point {
        var r0 = c.identity();
        var r1 = p;
        defer std.crypto.secureZero(u8, std.mem.asBytes(&r1));
        defer std.crypto.secureZero(u8, std.mem.asBytes(&r0));
        var i: usize = 521;
        while (i > 0) {
            i -= 1;
            const bit: u1 = @truncate(k[scalar_bytes - 1 - i / 8] >> @as(u3, @truncate(i)));
            swap(&r0, &r1, bit);
            r1 = c.add(r0, r1);
            r0 = c.double(r0);
            swap(&r0, &r1, bit);
        }
        return r0;
    }

    /// The x coordinate reduced modulo n, as a scalar. Fails on the
    /// identity.
    fn affineXModN(c: *const Curve, p: Point) Error!Fe {
        if (p.z.isZero()) return error.IdentityElement;
        var zinv = c.p.powWithEncodedPublicExponent(p.z, &p_minus_2, .big) catch unreachable;
        defer std.crypto.secureZero(u8, std.mem.asBytes(&zinv));
        var x = c.p.mul(p.x, zinv);
        defer std.crypto.secureZero(u8, std.mem.asBytes(&x));
        c.p.fromMontgomery(&x) catch unreachable;
        return c.n.reduce(x.v);
    }

    fn affineBytes(c: *const Curve, p: Point) Error![2][scalar_bytes]u8 {
        if (p.z.isZero()) return error.IdentityElement;
        var zinv = c.p.powWithEncodedPublicExponent(p.z, &p_minus_2, .big) catch unreachable;
        defer std.crypto.secureZero(u8, std.mem.asBytes(&zinv));
        var out: [2][scalar_bytes]u8 = undefined;
        var coords = [2]Fe{ p.x, p.y };
        defer std.crypto.secureZero(u8, std.mem.asBytes(&coords));
        for (coords, 0..) |coord, i| {
            var v = c.p.mul(coord, zinv);
            defer std.crypto.secureZero(u8, std.mem.asBytes(&v));
            c.p.fromMontgomery(&v) catch unreachable;
            v.toBytes(&out[i], .big) catch unreachable;
        }
        return out;
    }

    /// A scalar in [1, n - 1].
    fn scalar(c: *const Curve, bytes: []const u8) Error!Fe {
        const fe = Fe.fromBytes(c.n, bytes, .big) catch return error.ScalarOutOfRange;
        if (fe.isZero()) return error.ScalarOutOfRange;
        return fe;
    }

    fn invert(c: *const Curve, k: Fe) Fe {
        return c.n.powWithEncodedPublicExponent(k, &n_minus_2, .big) catch unreachable;
    }
};

/// Swaps `a` and `b` when `bit` is 1, with masks and no branch.
fn swap(a: *Point, b: *Point, bit: u1) void {
    const mask: usize = 0 -% @as(usize, bit);
    inline for (.{ "x", "y", "z" }) |name| {
        const la = &@field(a, name).v.limbs_buffer;
        const lb = &@field(b, name).v.limbs_buffer;
        for (la, lb) |*xa, *xb| {
            const t = mask & (xa.* ^ xb.*);
            xa.* ^= t;
            xb.* ^= t;
        }
    }
}

pub const PublicKey = struct {
    x: [scalar_bytes]u8,
    y: [scalar_bytes]u8,

    /// Reads an uncompressed point, `04 || x || y`. The point must lie on
    /// the curve, and the coordinates must be below p.
    pub fn fromSec1(sec1: []const u8) Error!PublicKey {
        if (sec1.len == 1 and sec1[0] == 0) return error.IdentityElement;
        if (sec1.len != point_bytes or sec1[0] != 4) return error.PointEncodingUnsupported;
        const key: PublicKey = .{
            .x = sec1[1..][0..scalar_bytes].*,
            .y = sec1[1 + scalar_bytes ..][0..scalar_bytes].*,
        };
        const c = Curve.init();
        _ = try c.affine(&key.x, &key.y);
        return key;
    }

    pub fn toSec1(pk: PublicKey) [point_bytes]u8 {
        var out: [point_bytes]u8 = undefined;
        out[0] = 4;
        out[1..][0..scalar_bytes].* = pk.x;
        out[1 + scalar_bytes ..][0..scalar_bytes].* = pk.y;
        return out;
    }
};

pub const SecretKey = struct {
    /// Big-endian, 1 <= d < n. The caller wipes it.
    d: [scalar_bytes]u8,
};

pub const Signature = struct {
    /// Big-endian, 1 <= r < n.
    r: [scalar_bytes]u8,
    /// Big-endian, 1 <= s < n.
    s: [scalar_bytes]u8,
};

/// Computes Q = d * G.
pub fn publicFromSecret(sk: *const SecretKey) Error!PublicKey {
    const c = Curve.init();
    var d = try c.scalar(&sk.d);
    defer std.crypto.secureZero(u8, std.mem.asBytes(&d));
    var q = c.ladder(c.generator(), &sk.d);
    defer std.crypto.secureZero(u8, std.mem.asBytes(&q));
    const xy = try c.affineBytes(q);
    return .{ .x = xy[0], .y = xy[1] };
}

/// The leftmost 512 bits of the hash fit in 521, so bits2int of RFC 6979
/// section 2.3 only pads on the left.
fn hashToScalarBytes(msg: []const u8) [scalar_bytes]u8 {
    var out: [scalar_bytes]u8 = @splat(0);
    Sha512.hash(msg, out[scalar_bytes - Sha512.digest_length ..], .{});
    return out;
}

/// Checks `sig` over `msg` with SHA-512.
pub fn verify(pk: PublicKey, msg: []const u8, sig: Signature) Error!void {
    const c = Curve.init();
    const q = try c.affine(&pk.x, &pk.y);
    const r = try c.scalar(&sig.r);
    const s = try c.scalar(&sig.s);
    const h = hashToScalarBytes(msg);
    const z = Fe.fromBytes(c.n, &h, .big) catch unreachable;

    const w = c.invert(s);
    var u1_bytes: [scalar_bytes]u8 = undefined;
    var u2_bytes: [scalar_bytes]u8 = undefined;
    c.n.mul(z, w).toBytes(&u1_bytes, .big) catch unreachable;
    c.n.mul(r, w).toBytes(&u2_bytes, .big) catch unreachable;

    const sum = c.add(c.ladder(c.generator(), &u1_bytes), c.ladder(q, &u2_bytes));
    const x = c.affineXModN(sum) catch return error.SignatureInvalid;
    if (!x.eql(r)) return error.SignatureInvalid;
}

/// HMAC_DRBG of RFC 6979 section 3.2 with HMAC-SHA-512.
const Drbg = struct {
    k: [HmacSha512.mac_length]u8,
    v: [HmacSha512.mac_length]u8,
    retry: bool = false,

    fn init(d: *const [scalar_bytes]u8, h1: *const [scalar_bytes]u8) Drbg {
        var g: Drbg = .{ .k = @splat(0), .v = @splat(1) };
        g.reseed(0, d, h1);
        g.reseed(1, d, h1);
        return g;
    }

    fn deinit(g: *Drbg) void {
        std.crypto.secureZero(u8, &g.k);
        std.crypto.secureZero(u8, &g.v);
    }

    /// HMAC of the concatenated `parts` under `key`, written to `out`. The
    /// context holds the key and the data, so it is wiped.
    fn hmac(out: *[HmacSha512.mac_length]u8, key: *const [HmacSha512.mac_length]u8, parts: []const []const u8) void {
        var mac = HmacSha512.init(key);
        defer std.crypto.secureZero(u8, std.mem.asBytes(&mac));
        for (parts) |part| mac.update(part);
        mac.final(out);
    }

    /// Steps d and f of section 3.2, and the retry step h.3.
    fn reseed(g: *Drbg, sep: u8, d: []const u8, h1: []const u8) void {
        hmac(&g.k, &g.k, &.{ &g.v, &.{sep}, d, h1 });
        hmac(&g.v, &g.k, &.{&g.v});
    }

    /// The next candidate k, as 66 big-endian bytes.
    fn next(g: *Drbg) [scalar_bytes]u8 {
        if (g.retry) g.reseed(0, "", "");
        g.retry = true;
        var t: [2 * Sha512.digest_length]u8 = undefined;
        defer std.crypto.secureZero(u8, &t);
        var filled: usize = 0;
        while (filled < scalar_bytes) : (filled += Sha512.digest_length) {
            hmac(&g.v, &g.k, &.{&g.v});
            t[filled..][0..Sha512.digest_length].* = g.v;
        }
        // bits2int keeps the leftmost 521 of the 528 bits.
        var out: [scalar_bytes]u8 = undefined;
        out[0] = t[0] >> 7;
        for (1..scalar_bytes) |i| out[i] = (t[i - 1] << 1) | (t[i] >> 7);
        return out;
    }
};

/// Signs `msg` with SHA-512 and the nonce of RFC 6979. The result is
/// verified with the public key before it returns.
pub fn sign(sk: *const SecretKey, msg: []const u8) Error!Signature {
    return signChecked(sk, msg, .none);
}

/// A `Fault` stands in for a failure in the arithmetic, for tests.
const Fault = enum { none, flip_s, reject_nonce };

/// A nonce that RFC 6979 rejects is about 2^-260 likely, so a few attempts
/// show a broken arithmetic path.
const max_attempts = 8;

fn signChecked(sk: *const SecretKey, msg: []const u8, comptime fault: Fault) Error!Signature {
    const c = Curve.init();
    var d = try c.scalar(&sk.d);
    defer std.crypto.secureZero(u8, std.mem.asBytes(&d));
    const h = hashToScalarBytes(msg);
    const z = Fe.fromBytes(c.n, &h, .big) catch unreachable;

    var drbg = Drbg.init(&sk.d, &h);
    defer drbg.deinit();

    var sig: Signature = undefined;
    errdefer std.crypto.secureZero(u8, std.mem.asBytes(&sig));
    var done = false;
    for (0..max_attempts) |_| {
        var k_bytes = drbg.next();
        defer std.crypto.secureZero(u8, &k_bytes);
        if (fault == .reject_nonce) continue;
        var k = c.scalar(&k_bytes) catch continue;
        defer std.crypto.secureZero(u8, std.mem.asBytes(&k));

        var point = c.ladder(c.generator(), &k_bytes);
        defer std.crypto.secureZero(u8, std.mem.asBytes(&point));
        const r = c.affineXModN(point) catch continue;
        if (r.isZero()) continue;

        var kinv = c.invert(k);
        defer std.crypto.secureZero(u8, std.mem.asBytes(&kinv));
        var rd = c.n.mul(r, d);
        defer std.crypto.secureZero(u8, std.mem.asBytes(&rd));
        var s = c.n.mul(kinv, c.n.add(z, rd));
        defer std.crypto.secureZero(u8, std.mem.asBytes(&s));
        if (s.isZero()) continue;

        r.toBytes(&sig.r, .big) catch unreachable;
        s.toBytes(&sig.s, .big) catch unreachable;
        done = true;
        break;
    }
    if (!done) return error.SignatureInvalid;

    if (fault == .flip_s) sig.s[scalar_bytes - 1] ^= 0x01;
    const pk = try publicFromSecret(sk);
    verify(pk, msg, sig) catch return error.SignatureInvalid;
    return sig;
}

const testing = std.testing;
const fixture = @import("p521_fixtures.zig");

fn unhex(comptime s: []const u8) [s.len / 2]u8 {
    var out: [s.len / 2]u8 = undefined;
    _ = std.fmt.hexToBytes(&out, s) catch unreachable;
    return out;
}

fn encodePoint(x: []const u8, y: []const u8) [point_bytes]u8 {
    var out: [point_bytes]u8 = undefined;
    out[0] = 4;
    out[1..][0..scalar_bytes].* = x[0..scalar_bytes].*;
    out[1 + scalar_bytes ..][0..scalar_bytes].* = y[0..scalar_bytes].*;
    return out;
}

fn rfcKey() SecretKey {
    return .{ .d = unhex(fixture.rfc_x) };
}

test "the base point is on the curve and n times it is the identity" {
    const c = Curve.init();
    _ = try c.affine(&gx_bytes, &gy_bytes);
    const q = c.ladder(c.generator(), &n_bytes);
    try testing.expect(q.z.isZero());
    const n_minus_1 = n_bytes[0 .. scalar_bytes - 1].* ++ [1]u8{n_bytes[scalar_bytes - 1] - 1};
    const g = c.add(c.ladder(c.generator(), &n_minus_1), c.generator());
    try testing.expect(g.z.isZero());
}

test "the public key of the RFC 6979 key is the RFC value" {
    const pk = try publicFromSecret(&rfcKey());
    try testing.expectEqualSlices(u8, &unhex(fixture.rfc_ux), &pk.x);
    try testing.expectEqualSlices(u8, &unhex(fixture.rfc_uy), &pk.y);
    const encoded = pk.toSec1();
    try testing.expectEqualDeep(pk, try PublicKey.fromSec1(&encoded));
}

test "the nonce of RFC 6979 A.2.7 is the RFC value" {
    const h = hashToScalarBytes("sample");
    var drbg = Drbg.init(&unhex(fixture.rfc_x), &h);
    try testing.expectEqualSlices(u8, &unhex(fixture.rfc_sample.k), &drbg.next());
    const h2 = hashToScalarBytes("test");
    var drbg2 = Drbg.init(&unhex(fixture.rfc_x), &h2);
    try testing.expectEqualSlices(u8, &unhex(fixture.rfc_test.k), &drbg2.next());
}

test "sign gives the RFC 6979 A.2.7 signatures" {
    const cases = [_]struct { msg: []const u8, want: fixture.Rfc6979 }{
        .{ .msg = "sample", .want = fixture.rfc_sample },
        .{ .msg = "test", .want = fixture.rfc_test },
    };
    inline for (cases) |case| {
        const sig = try sign(&rfcKey(), case.msg);
        try testing.expectEqualSlices(u8, &unhex(case.want.r), &sig.r);
        try testing.expectEqualSlices(u8, &unhex(case.want.s), &sig.s);
        const pk = try publicFromSecret(&rfcKey());
        try verify(pk, case.msg, sig);
    }
}

test "verify follows the NIST CAVP P-521 SHA-512 vectors" {
    var msg: [256]u8 = undefined;
    const expected = [_]?Error{ error.SignatureInvalid, null, error.SignatureInvalid, null };
    inline for (fixture.cavp, expected) |v, want| {
        const m = try std.fmt.hexToBytes(&msg, v.msg);
        const pk: PublicKey = .{ .x = unhex(v.qx), .y = unhex(v.qy) };
        const sig: Signature = .{ .r = unhex(v.r), .s = unhex(v.s) };
        if (want) |err| {
            try testing.expectError(err, verify(pk, m, sig));
        } else {
            try verify(pk, m, sig);
        }
        try testing.expectEqual(want == null, v.valid);
    }
}

test "an openssl signature verifies and the key signs the same message" {
    const pk = try PublicKey.fromSec1(&unhex(fixture.openssl_pub));
    const sig: Signature = .{ .r = unhex(fixture.openssl_r), .s = unhex(fixture.openssl_s) };
    try verify(pk, fixture.openssl_msg, sig);
    const sk: SecretKey = .{ .d = unhex(fixture.openssl_d) };
    try testing.expectEqualDeep(pk, try publicFromSecret(&sk));
    const mine = try sign(&sk, fixture.openssl_msg);
    try verify(pk, fixture.openssl_msg, mine);
}

test "a point off the curve, the identity or a compressed point is refused" {
    const good = encodePoint(&unhex(fixture.rfc_ux), &unhex(fixture.rfc_uy));
    _ = try PublicKey.fromSec1(&good);

    var bent = good;
    bent[point_bytes - 1] ^= 0x01;
    try testing.expectError(error.NotOnCurve, PublicKey.fromSec1(&bent));
    const zeros: [scalar_bytes]u8 = @splat(0);
    try testing.expectError(error.NotOnCurve, PublicKey.fromSec1(&encodePoint(&zeros, &zeros)));

    try testing.expectError(error.IdentityElement, PublicKey.fromSec1("\x00"));

    var compressed = good;
    compressed[0] = 2;
    try testing.expectError(error.PointEncodingUnsupported, PublicKey.fromSec1(compressed[0 .. 1 + scalar_bytes]));
    try testing.expectError(error.PointEncodingUnsupported, PublicKey.fromSec1(&compressed));
    compressed[0] = 3;
    try testing.expectError(error.PointEncodingUnsupported, PublicKey.fromSec1(compressed[0 .. 1 + scalar_bytes]));
    try testing.expectError(error.PointEncodingUnsupported, PublicKey.fromSec1(good[0 .. point_bytes - 1]));
    try testing.expectError(error.PointEncodingUnsupported, PublicKey.fromSec1(""));
}

test "a coordinate at or above p is refused" {
    var big = encodePoint(&unhex(fixture.rfc_ux), &unhex(fixture.rfc_uy));
    @memcpy(big[1..][0..scalar_bytes], &p_bytes);
    try testing.expectError(error.NonCanonical, PublicKey.fromSec1(&big));
    big[1] = 0x02;
    try testing.expectError(error.NonCanonical, PublicKey.fromSec1(&big));
    var y_big = encodePoint(&unhex(fixture.rfc_ux), &p_bytes);
    try testing.expectError(error.NonCanonical, PublicKey.fromSec1(&y_big));
    y_big[1 + scalar_bytes] = 0xff;
    try testing.expectError(error.NonCanonical, PublicKey.fromSec1(&y_big));
}

test "an r or s of zero or at least n is refused" {
    const pk = try publicFromSecret(&rfcKey());
    const good = try sign(&rfcKey(), "sample");
    const zero: [scalar_bytes]u8 = @splat(0);
    const ones: [scalar_bytes]u8 = @splat(0xff);
    const bad = [_][scalar_bytes]u8{ zero, n_bytes, ones };
    for (bad) |value| {
        try testing.expectError(error.ScalarOutOfRange, verify(pk, "sample", .{ .r = value, .s = good.s }));
        try testing.expectError(error.ScalarOutOfRange, verify(pk, "sample", .{ .r = good.r, .s = value }));
    }
    try testing.expectError(error.ScalarOutOfRange, sign(&.{ .d = zero }, "sample"));
    try testing.expectError(error.ScalarOutOfRange, sign(&.{ .d = n_bytes }, "sample"));
    try testing.expectError(error.ScalarOutOfRange, publicFromSecret(&.{ .d = zero }));
}

test "a flipped bit in the message or the signature is refused" {
    const pk = try publicFromSecret(&rfcKey());
    const sig = try sign(&rfcKey(), "sample");
    try verify(pk, "sample", sig);
    try testing.expectError(error.SignatureInvalid, verify(pk, "samplf", sig));

    var r = sig;
    r.r[scalar_bytes - 1] ^= 0x01;
    try testing.expectError(error.SignatureInvalid, verify(pk, "sample", r));
    var s = sig;
    s.s[10] ^= 0x01;
    try testing.expectError(error.SignatureInvalid, verify(pk, "sample", s));

    var other = pk;
    other.x = gx_bytes;
    other.y = gy_bytes;
    try testing.expectError(error.SignatureInvalid, verify(other, "sample", sig));
}

test "a public key that is not on the curve is refused by verify" {
    var pk = try publicFromSecret(&rfcKey());
    const sig = try sign(&rfcKey(), "sample");
    pk.y[0] ^= 0x01;
    try testing.expectError(error.NotOnCurve, verify(pk, "sample", sig));
}

test "a signature that fails the self check is not returned" {
    try testing.expectError(error.SignatureInvalid, signChecked(&rfcKey(), "sample", .flip_s));
    _ = try signChecked(&rfcKey(), "sample", .none);
}

test "sign gives up after a bounded number of rejected nonces" {
    try testing.expectError(error.SignatureInvalid, signChecked(&rfcKey(), "sample", .reject_nonce));
}
