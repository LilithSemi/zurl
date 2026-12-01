//! RSASSA-PKCS1-v1_5 sign and verify for SSH, RFC 8017 and RFC 8332.
//!
//! The two hashes are SHA-256 (`rsa-sha2-256`) and SHA-512
//! (`rsa-sha2-512`). SHA-1 `ssh-rsa` signatures are not made here. The
//! modular arithmetic comes from `std.crypto.ff`, which runs the secret
//! exponent in constant time. Nothing here allocates.

const std = @import("std");

const ff = std.crypto.ff;
const Sha256 = std.crypto.hash.sha2.Sha256;
const Sha512 = std.crypto.hash.sha2.Sha512;

const wire = @import("wire.zig");

/// The largest modulus OpenSSH accepts.
pub const max_modulus_bits = 16384;
/// The smallest modulus OpenSSH accepts.
pub const min_modulus_bits = 1024;
pub const max_modulus_bytes = max_modulus_bits / 8;

const Modulus = ff.Modulus(max_modulus_bits);

pub const Hash = enum { sha256, sha512 };

pub const Error = error{
    RsaModulusTooSmall,
    RsaModulusTooLarge,
    RsaModulusEven,
    /// A negative mpint, or a leading zero byte that has no use.
    RsaMpintInvalid,
    /// The exponent is below 3, even, or wider than the modulus.
    RsaExponentInvalid,
    /// The signature is empty or longer than the modulus.
    RsaSignatureLength,
    /// The signature value is not below the modulus.
    RsaSignatureOutOfRange,
    RsaSignatureInvalid,
    /// A private key whose self check failed.
    RsaKeyInconsistent,
};

const sha256_prefix = [_]u8{
    0x30, 0x31, 0x30, 0x0d, 0x06, 0x09, 0x60, 0x86, 0x48, 0x01,
    0x65, 0x03, 0x04, 0x02, 0x01, 0x05, 0x00, 0x04, 0x20,
};

const sha512_prefix = [_]u8{
    0x30, 0x51, 0x30, 0x0d, 0x06, 0x09, 0x60, 0x86, 0x48, 0x01,
    0x65, 0x03, 0x04, 0x02, 0x03, 0x05, 0x00, 0x04, 0x40,
};

/// Writes EMSA-PKCS1-v1_5 of `message` into `em`, RFC 8017 section 9.2.
/// `em.len` is the modulus length and holds the whole encoded block.
fn encode(em: []u8, hash: Hash, message: []const u8) void {
    var digest: [Sha512.digest_length]u8 = undefined;
    const prefix: []const u8 = switch (hash) {
        .sha256 => &sha256_prefix,
        .sha512 => &sha512_prefix,
    };
    const digest_len: usize = switch (hash) {
        .sha256 => Sha256.digest_length,
        .sha512 => Sha512.digest_length,
    };
    switch (hash) {
        .sha256 => Sha256.hash(message, digest[0..Sha256.digest_length], .{}),
        .sha512 => Sha512.hash(message, &digest, .{}),
    }
    const t_len = prefix.len + digest_len;
    std.debug.assert(em.len >= t_len + 11);
    em[0] = 0x00;
    em[1] = 0x01;
    @memset(em[2 .. em.len - t_len - 1], 0xff);
    em[em.len - t_len - 1] = 0x00;
    @memcpy(em[em.len - t_len ..][0..prefix.len], prefix);
    @memcpy(em[em.len - digest_len ..], digest[0..digest_len]);
}

/// The magnitude inside an SSH mpint. OpenSSH refuses a negative value, and
/// a leading zero byte is legal only in front of a byte of 0x80 or more.
fn mpintMagnitude(mpint: []const u8) Error![]const u8 {
    if (mpint.len == 0) return mpint;
    if (mpint[0] >= 0x80) return error.RsaMpintInvalid;
    if (mpint[0] != 0) return mpint;
    if (mpint.len < 2 or mpint[1] < 0x80) return error.RsaMpintInvalid;
    return mpint[1..];
}

fn modulusFrom(n: []const u8) Error!Modulus {
    return Modulus.fromBytes(n, .big) catch |err| switch (err) {
        error.EvenModulus => error.RsaModulusEven,
        error.ModulusTooSmall => error.RsaModulusTooSmall,
        error.Overflow => error.RsaModulusTooLarge,
    };
}

fn bitLength(magnitude: []const u8) usize {
    if (magnitude.len == 0) return 0;
    return (magnitude.len - 1) * 8 + (8 - @clz(magnitude[0]));
}

pub const PublicKey = struct {
    /// The modulus as big-endian bytes, leading zeros removed.
    n: []const u8,
    /// The public exponent in the same form.
    e: []const u8,

    /// Reads `n` and `e` in the SSH `mpint` form, which can carry one
    /// leading zero byte. The result points into the two inputs.
    pub fn fromMpints(n_mpint: []const u8, e_mpint: []const u8) Error!PublicKey {
        const n = try mpintMagnitude(n_mpint);
        const e = try mpintMagnitude(e_mpint);
        const bits = bitLength(n);
        if (bits < min_modulus_bits) return error.RsaModulusTooSmall;
        if (bits > max_modulus_bits) return error.RsaModulusTooLarge;
        if (n[n.len - 1] & 1 == 0) return error.RsaModulusEven;
        if (e.len == 0 or e.len > n.len) return error.RsaExponentInvalid;
        if (e[e.len - 1] & 1 == 0) return error.RsaExponentInvalid;
        if (e.len == 1 and e[0] < 3) return error.RsaExponentInvalid;
        return .{ .n = n, .e = e };
    }

    pub fn modulusBytes(k: PublicKey) usize {
        return k.n.len;
    }

    /// Checks `signature` over `message`. A signature shorter than the
    /// modulus has lost leading zero bytes and is padded back, the way
    /// OpenSSH reads one.
    pub fn verify(
        k: PublicKey,
        hash: Hash,
        message: []const u8,
        signature: []const u8,
    ) Error!void {
        const len = k.n.len;
        if (signature.len == 0 or signature.len > len) return error.RsaSignatureLength;
        const modulus = try modulusFrom(k.n);

        var padded: [max_modulus_bytes]u8 = @splat(0);
        @memcpy(padded[len - signature.len .. len], signature);
        const s = Modulus.Fe.fromBytes(modulus, padded[0..len], .big) catch
            return error.RsaSignatureOutOfRange;
        const m = modulus.powWithEncodedPublicExponent(s, k.e, .big) catch
            return error.RsaExponentInvalid;

        var decoded: [max_modulus_bytes]u8 = @splat(0);
        m.toBytes(decoded[0..len], .big) catch return error.RsaSignatureInvalid;
        var expected: [max_modulus_bytes]u8 = @splat(0);
        encode(expected[0..len], hash, message);
        if (!std.crypto.timing_safe.eql([max_modulus_bytes]u8, decoded, expected)) {
            return error.RsaSignatureInvalid;
        }
    }
};

pub const PrivateKey = struct {
    public: PublicKey,
    /// The private exponent, big-endian. The caller owns it and wipes it.
    d: []const u8,

    /// Writes the signature over `message` to `out[0..modulusBytes()]`
    /// and returns that slice. The result is verified before it returns,
    /// so a fault in the arithmetic never gives out a bad signature.
    pub fn sign(k: PrivateKey, hash: Hash, message: []const u8, out: []u8) Error![]u8 {
        const len = k.public.n.len;
        std.debug.assert(out.len >= len);
        const result = out[0..len];
        errdefer std.crypto.secureZero(u8, result);

        const modulus = try modulusFrom(k.public.n);
        var em: [max_modulus_bytes]u8 = undefined;
        defer std.crypto.secureZero(u8, &em);
        encode(em[0..len], hash, message);
        var x = Modulus.Fe.fromBytes(modulus, em[0..len], .big) catch return error.RsaKeyInconsistent;
        defer std.crypto.secureZero(u8, std.mem.asBytes(&x));

        const d = wire.trimLeadingZeros(k.d);
        var y = modulus.powWithEncodedExponent(x, d, .big) catch return error.RsaKeyInconsistent;
        defer std.crypto.secureZero(u8, std.mem.asBytes(&y));
        y.toBytes(result, .big) catch return error.RsaKeyInconsistent;

        k.public.verify(hash, message, result) catch return error.RsaKeyInconsistent;
        return result;
    }

    /// Signs a fixed message and verifies it, which fails when the
    /// exponents do not belong to the modulus.
    pub fn check(k: PrivateKey) Error!void {
        var out: [max_modulus_bytes]u8 = undefined;
        defer std.crypto.secureZero(u8, &out);
        _ = try k.sign(.sha256, "zurl rsa self check", &out);
    }
};

const testing = std.testing;
const fixture = @import("rsa_fixtures.zig");

const Loaded = struct {
    n: [max_modulus_bytes]u8 = undefined,
    n_mpint: [max_modulus_bytes + 1]u8 = undefined,
    e: [4]u8 = undefined,
    d: [max_modulus_bytes]u8 = undefined,
    sig256: [max_modulus_bytes]u8 = undefined,
    sig512: [max_modulus_bytes]u8 = undefined,
    n_len: usize = 0,
    e_len: usize = 0,
    d_len: usize = 0,
    sig_len: usize = 0,

    fn load(f: fixture.Fixture) !Loaded {
        var l: Loaded = .{};
        l.n_len = (try std.fmt.hexToBytes(&l.n, f.n)).len;
        l.e_len = (try std.fmt.hexToBytes(&l.e, f.e)).len;
        l.d_len = (try std.fmt.hexToBytes(&l.d, f.d)).len;
        l.sig_len = (try std.fmt.hexToBytes(&l.sig256, f.sha256)).len;
        _ = try std.fmt.hexToBytes(&l.sig512, f.sha512);
        std.debug.assert(l.n[0] >= 0x80);
        l.n_mpint[0] = 0;
        @memcpy(l.n_mpint[1..][0..l.n_len], l.n[0..l.n_len]);
        return l;
    }

    fn mpint(l: *const Loaded) []const u8 {
        return l.n_mpint[0 .. l.n_len + 1];
    }

    fn public(l: *const Loaded) PublicKey {
        return PublicKey.fromMpints(l.mpint(), l.e[0..l.e_len]) catch unreachable;
    }

    fn sig(l: *const Loaded, hash: Hash) []const u8 {
        return switch (hash) {
            .sha256 => l.sig256[0..l.sig_len],
            .sha512 => l.sig512[0..l.sig_len],
        };
    }
};

const hashes = [_]Hash{ .sha256, .sha512 };

test "every fixture signature verifies" {
    for (fixture.fixtures) |f| {
        const l = try Loaded.load(f);
        const key = l.public();
        try testing.expectEqual(f.bits / 8, key.modulusBytes());
        for (hashes) |h| try key.verify(h, fixture.message, l.sig(h));
    }
}

test "sign gives the bytes openssl gave" {
    for (fixture.fixtures) |f| {
        const l = try Loaded.load(f);
        const key: PrivateKey = .{ .public = l.public(), .d = l.d[0..l.d_len] };
        if (f.bits < 8192) try key.check();
        for (hashes) |h| {
            if (f.bits >= 8192 and h == .sha512) continue;
            var out: [max_modulus_bytes]u8 = undefined;
            const sig = try key.sign(h, fixture.message, &out);
            try testing.expectEqualSlices(u8, l.sig(h), sig);
        }
    }
}

test "a flipped bit in the message, the signature or n is refused" {
    const l = try Loaded.load(fixture.fixtures[1]);
    const key = l.public();
    var message: [fixture.message.len]u8 = undefined;
    @memcpy(&message, fixture.message);
    message[3] ^= 0x01;
    try testing.expectError(error.RsaSignatureInvalid, key.verify(.sha256, &message, l.sig(.sha256)));

    var sig: [max_modulus_bytes]u8 = undefined;
    @memcpy(sig[0..l.sig_len], l.sig(.sha256));
    sig[l.sig_len - 1] ^= 0x01;
    try testing.expectError(error.RsaSignatureInvalid, key.verify(.sha256, fixture.message, sig[0..l.sig_len]));

    var n = l.n_mpint;
    n[l.n_len - 1] ^= 0x01;
    const bent = try PublicKey.fromMpints(n[0 .. l.n_len + 1], l.e[0..l.e_len]);
    try testing.expectError(error.RsaSignatureInvalid, bent.verify(.sha256, fixture.message, l.sig(.sha256)));
}

test "a signature that is the wrong length or at least n is refused" {
    const l = try Loaded.load(fixture.fixtures[1]);
    const key = l.public();
    try testing.expectError(error.RsaSignatureLength, key.verify(.sha256, fixture.message, ""));

    var long: [max_modulus_bytes]u8 = undefined;
    long[0] = 0;
    @memcpy(long[1..][0..l.sig_len], l.sig(.sha256));
    try testing.expectError(error.RsaSignatureLength, key.verify(.sha256, fixture.message, long[0 .. l.sig_len + 1]));

    try testing.expectError(error.RsaSignatureOutOfRange, key.verify(.sha256, fixture.message, l.n[0..l.n_len]));
    var ones: [max_modulus_bytes]u8 = undefined;
    @memset(&ones, 0xff);
    try testing.expectError(error.RsaSignatureOutOfRange, key.verify(.sha256, fixture.message, ones[0..l.n_len]));
}

test "a signature with its leading zero byte removed still verifies" {
    const l = try Loaded.load(fixture.fixtures[0]);
    const key = l.public();
    var sig: [128]u8 = undefined;
    _ = try std.fmt.hexToBytes(&sig, fixture.zero_lead_signature);
    try testing.expectEqual(@as(u8, 0), sig[0]);
    try key.verify(.sha256, fixture.zero_lead_message, &sig);
    try key.verify(.sha256, fixture.zero_lead_message, sig[1..]);
}

test "a key that OpenSSH would refuse is refused by name" {
    const l = try Loaded.load(fixture.fixtures[0]);
    const e = l.e[0..l.e_len];

    var small = l.n;
    small[0] = 0x7f;
    try testing.expectError(error.RsaModulusTooSmall, PublicKey.fromMpints(small[0..l.n_len], e));
    try testing.expectError(error.RsaModulusTooSmall, PublicKey.fromMpints("", e));

    var even = l.n_mpint;
    even[l.n_len] &= 0xfe;
    try testing.expectError(error.RsaModulusEven, PublicKey.fromMpints(even[0 .. l.n_len + 1], e));

    var huge: [max_modulus_bytes + 1]u8 = @splat(0xff);
    huge[0] = 0x7f;
    try testing.expectError(error.RsaModulusTooLarge, PublicKey.fromMpints(&huge, e));

    for ([_][]const u8{ "", "\x01", "\x02", "\x04", "\x01\x00" }) |bad| {
        try testing.expectError(error.RsaExponentInvalid, PublicKey.fromMpints(l.mpint(), bad));
    }
    const wide: [129]u8 = @splat(0x01);
    try testing.expectError(error.RsaExponentInvalid, PublicKey.fromMpints(l.mpint(), &wide));
}

test "an mpint with its sign byte reads as the same key" {
    const l = try Loaded.load(fixture.fixtures[0]);
    const key = try PublicKey.fromMpints(l.mpint(), "\x01\x00\x01");
    try testing.expectEqualSlices(u8, l.n[0..l.n_len], key.n);
    try testing.expectEqualSlices(u8, "\x01\x00\x01", key.e);
    try key.verify(.sha512, fixture.message, l.sig(.sha512));
}

test "a negative mpint or a useless leading zero is refused" {
    const l = try Loaded.load(fixture.fixtures[0]);
    const e = l.e[0..l.e_len];
    try testing.expectError(error.RsaMpintInvalid, PublicKey.fromMpints(l.n[0..l.n_len], e));
    try testing.expectError(error.RsaMpintInvalid, PublicKey.fromMpints(l.mpint(), "\x80"));

    var zeros: [max_modulus_bytes + 2]u8 = undefined;
    zeros[0] = 0;
    @memcpy(zeros[1..][0 .. l.n_len + 1], l.mpint());
    try testing.expectError(error.RsaMpintInvalid, PublicKey.fromMpints(zeros[0 .. l.n_len + 2], e));
    try testing.expectError(error.RsaMpintInvalid, PublicKey.fromMpints(l.mpint(), "\x00\x01\x00\x01"));
    try testing.expectError(error.RsaMpintInvalid, PublicKey.fromMpints(l.mpint(), "\x00"));
}

test "a private key that does not agree with its public key is refused and zeroes the output" {
    const l = try Loaded.load(fixture.fixtures[1]);
    var d = l.d;
    d[l.d_len - 1] ^= 0x02;
    const key: PrivateKey = .{ .public = l.public(), .d = d[0..l.d_len] };
    try testing.expectError(error.RsaKeyInconsistent, key.check());
    var out: [max_modulus_bytes]u8 = @splat(0xaa);
    try testing.expectError(error.RsaKeyInconsistent, key.sign(.sha256, fixture.message, &out));
    try testing.expect(std.mem.allEqual(u8, out[0..key.public.modulusBytes()], 0));
}
