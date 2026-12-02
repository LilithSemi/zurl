//! The server's host key: what this build reads, what it refuses by name,
//! and where the trust decision is made.
//!
//! **Verifying the signature is not the same as trusting the key.** A
//! signature over the exchange hash proves that the peer holds the private
//! key for the public key it just presented. It proves nothing at all
//! about whether that key belongs to the host the user asked for. An
//! attacker in the middle presents a key it does hold, signs with it, and
//! passes every check in this file. The missing half is a record of which
//! key that host had before, which is what `known_hosts` is.
//!
//! So **this module makes the trust decision the caller's, and it gives no
//! way to skip it.** `Verifier` has no default and there is no "accept
//! anything" value in this package. `zurl_ssh.Transport.Options.verifier`
//! has no default value either, so a caller that forgets it does not
//! compile. A later task that adds `known_hosts` writes a `Verifier` and
//! changes nothing else.
//!
//! **What this build supports, and what it refuses by name.** Five key
//! types, `ssh-ed25519`, `ssh-rsa` and the three NIST ECDSA curves, and
//! six signature algorithms.
//! `KeyType` names what a key is and `Algorithm` names how it signs, so
//! one RSA key gives `rsa-sha2-512` and `rsa-sha2-256`. The SHA-1
//! `ssh-rsa` signature is a refusal, and so are DSA and the host
//! certificates. `refusalFor` names each one and says why, so a user gets
//! a reason instead of a blank negotiation failure.
//!
//! What this module does not own: it reads no file and it asks no
//! question. `known_hosts` parsing is not here yet, and the `Verifier`
//! shape is what keeps a place for it.

const std = @import("std");

const ecdsa = @import("ecdsa.zig");
const rsa = @import("rsa.zig");
const wire = @import("wire.zig");

const Ed25519 = std.crypto.sign.Ed25519;
const Sha256 = std.crypto.hash.sha2.Sha256;

/// What a host key is. The key type decides the blob and the
/// `known_hosts` type field.
pub const KeyType = enum {
    ed25519,
    rsa,
    ecdsa_p256,
    ecdsa_p384,
    ecdsa_p521,
};

/// A set of key types.
pub const KeyTypes = std.EnumSet(KeyType);

/// The name of `t` in a key blob and in a `known_hosts` line.
pub fn keyTypeName(t: KeyType) []const u8 {
    return switch (t) {
        .ed25519 => "ssh-ed25519",
        .rsa => "ssh-rsa",
        .ecdsa_p256 => "ecdsa-sha2-nistp256",
        .ecdsa_p384 => "ecdsa-sha2-nistp384",
        .ecdsa_p521 => "ecdsa-sha2-nistp521",
    };
}

/// The key type `text` names, or null.
pub fn keyTypeFromName(text: []const u8) ?KeyType {
    inline for (@typeInfo(KeyType).@"enum".field_names) |field_name| {
        const candidate: KeyType = @field(KeyType, field_name);
        if (std.mem.eql(u8, text, keyTypeName(candidate))) return candidate;
    }
    return null;
}

/// The host key signature algorithms this build can verify.
pub const Algorithm = enum {
    ssh_ed25519,
    rsa_sha2_512,
    rsa_sha2_256,
    ecdsa_sha2_nistp256,
    ecdsa_sha2_nistp384,
    ecdsa_sha2_nistp521,
};

/// The name of `a` on the wire.
pub fn name(a: Algorithm) []const u8 {
    return switch (a) {
        .ssh_ed25519 => "ssh-ed25519",
        .rsa_sha2_512 => "rsa-sha2-512",
        .rsa_sha2_256 => "rsa-sha2-256",
        .ecdsa_sha2_nistp256 => "ecdsa-sha2-nistp256",
        .ecdsa_sha2_nistp384 => "ecdsa-sha2-nistp384",
        .ecdsa_sha2_nistp521 => "ecdsa-sha2-nistp521",
    };
}

/// The algorithm `text` names, or null.
pub fn fromName(text: []const u8) ?Algorithm {
    inline for (@typeInfo(Algorithm).@"enum".field_names) |field_name| {
        const candidate: Algorithm = @field(Algorithm, field_name);
        if (std.mem.eql(u8, text, name(candidate))) return candidate;
    }
    return null;
}

/// The type of key that signs with `a`.
pub fn keyTypeOf(a: Algorithm) KeyType {
    return switch (a) {
        .ssh_ed25519 => .ed25519,
        .rsa_sha2_512, .rsa_sha2_256 => .rsa,
        .ecdsa_sha2_nistp256 => .ecdsa_p256,
        .ecdsa_sha2_nistp384 => .ecdsa_p384,
        .ecdsa_sha2_nistp521 => .ecdsa_p521,
    };
}

/// The curve of an ECDSA key type, or null for any other type.
pub fn curveOf(t: KeyType) ?ecdsa.Curve {
    return switch (t) {
        .ecdsa_p256 => .p256,
        .ecdsa_p384 => .p384,
        .ecdsa_p521 => .p521,
        .ed25519, .rsa => null,
    };
}

fn rsaHash(a: Algorithm) rsa.Hash {
    return switch (a) {
        .rsa_sha2_512 => .sha512,
        .rsa_sha2_256 => .sha256,
        .ssh_ed25519, .ecdsa_sha2_nistp256, .ecdsa_sha2_nistp384, .ecdsa_sha2_nistp521 => unreachable,
    };
}

/// Why this build cannot use a host key algorithm a server offered, in
/// words a user can act on.
///
/// **A negotiation that fails with no reason is a bug report nobody can
/// answer.** A server that offers `ssh-rsa` and nothing else gets a
/// message that says which algorithm and why, so the user knows to add an
/// `rsa-sha2-512` or Ed25519 host key rather than to guess.
///
/// Null for a name this build has never heard of, which needs no
/// explanation past "not offered".
pub fn refusalFor(text: []const u8) ?[]const u8 {
    const row = refusalRow(text) orelse return null;
    return row.reason;
}

/// An algorithm this build refuses, and why.
pub const Refusal = struct {
    algorithm: []const u8,
    reason: []const u8,
};

/// The row of the refusal table for `text`, or null. Both strings are
/// static, so a caller can keep them after the buffer that held `text`
/// is gone.
pub fn refusalRow(text: []const u8) ?Refusal {
    const table = [_]Refusal{
        .{
            .algorithm = "ssh-rsa",
            .reason = "an RSA signature with SHA-1 is broken, and OpenSSH 8.8 turned it off, so the server needs rsa-sha2-512 or rsa-sha2-256",
        },
        .{
            .algorithm = "ssh-dss",
            .reason = "DSA with a 1024 bit key is too weak, and OpenSSH removed it",
        },
        .{
            .algorithm = "ssh-ed25519-cert-v01@openssh.com",
            .reason = "zurl reads no certificate host key, so the plain ssh-ed25519 key is needed",
        },
    };
    for (table) |row| {
        if (std.mem.eql(u8, text, row.algorithm)) return row;
    }
    return null;
}

/// Why a host key blob or a signature blob was refused.
pub const ParseError = wire.ReadError || error{
    /// The blob names an algorithm this build does not verify. The name
    /// is inside the blob, and it must match the one the negotiation
    /// chose.
    HostKeyAlgorithmUnsupported,
    /// The blob names one algorithm and the negotiation chose another. A
    /// server that does this is presenting a key for a question nobody
    /// asked.
    HostKeyAlgorithmMismatch,
    /// The key or the signature is not the size its algorithm gives.
    HostKeyMalformed,
    /// The key bytes are not a point on the curve, or they are not the
    /// canonical form of one.
    HostKeyNotCanonical,
    /// The RSA modulus has fewer than `rsa.min_modulus_bits` bits.
    HostKeyRsaModulusTooSmall,
    /// The RSA modulus has more than `rsa.max_modulus_bits` bits.
    HostKeyRsaModulusTooLarge,
};

/// How many bytes of public exponent a host key may carry. Real keys use
/// 65537 or 3.
pub const max_exponent_bytes = 4;

/// An RSA host key, with its own copy of the bytes.
///
/// The transport keeps the key after it reuses the buffer the blob came
/// in, so the key cannot point into the blob.
pub const RsaKey = struct {
    n_storage: [rsa.max_modulus_bytes]u8,
    n_len: usize,
    e_storage: [max_exponent_bytes]u8,
    e_len: usize,

    /// A view for `rsa.PublicKey` calls. It points into `k`.
    pub fn view(k: *const RsaKey) rsa.PublicKey {
        return .{ .n = k.n_storage[0..k.n_len], .e = k.e_storage[0..k.e_len] };
    }
};

/// A server's host key, read out of the blob it sent.
pub const PublicKey = union(KeyType) {
    ed25519: Ed25519.PublicKey,
    rsa: RsaKey,
    ecdsa_p256: ecdsa.PublicKey,
    ecdsa_p384: ecdsa.PublicKey,
    ecdsa_p521: ecdsa.PublicKey,

    /// Which type of key this is.
    pub fn keyType(key: PublicKey) KeyType {
        return std.meta.activeTag(key);
    }
};

/// The most bytes a host key blob can have, for `ssh-rsa` at
/// `rsa.max_modulus_bytes`.
///
/// The parts are the type name, the exponent, and the modulus with the
/// zero byte an `mpint` puts in front of a value with its top bit set.
/// Each is a string with a four byte length.
pub const max_blob_bytes = string_head + "ssh-rsa".len +
    string_head + 1 + max_exponent_bytes +
    string_head + 1 + rsa.max_modulus_bytes;

/// The most bytes a signature blob can have, for `rsa-sha2-512` at
/// `rsa.max_modulus_bytes`.
pub const max_signature_blob_bytes = string_head + "rsa-sha2-512".len +
    string_head + rsa.max_modulus_bytes;

const string_head = 4;

comptime {
    for (std.enums.values(ecdsa.Curve)) |curve| {
        const blob = string_head + ecdsa.keyTypeName(curve).len +
            string_head + ecdsa.curveName(curve).len +
            string_head + ecdsa.pointBytes(curve);
        const signature = string_head + ecdsa.keyTypeName(curve).len +
            string_head + 2 * (string_head + 1 + ecdsa.scalarBytes(curve));
        std.debug.assert(blob <= max_blob_bytes);
        std.debug.assert(signature <= max_signature_blob_bytes);
    }
}

/// Reads a host key blob, RFC 4253 section 6.6 and RFC 8709 section 4.
///
/// `expected` is the algorithm the negotiation chose. The blob names its
/// own key type, and that must be the type `expected` signs with.
///
/// The blob is the byte string the server sent as `K_S`, and it goes into
/// the exchange hash exactly as it arrived. This function reads it and
/// never rewrites it.
pub fn parse(blob: []const u8, expected: Algorithm) ParseError!PublicKey {
    var r: wire.Reader = .init(blob);
    const declared = try r.string();
    const found = keyTypeFromName(declared) orelse return error.HostKeyAlgorithmUnsupported;
    if (found != keyTypeOf(expected)) return error.HostKeyAlgorithmMismatch;

    switch (found) {
        .ed25519 => {
            const bytes = try r.string();
            if (bytes.len != Ed25519.PublicKey.encoded_length) return error.HostKeyMalformed;
            if (!r.atEnd()) return error.HostKeyMalformed;
            const key = Ed25519.PublicKey.fromBytes(bytes[0..Ed25519.PublicKey.encoded_length].*) catch
                return error.HostKeyNotCanonical;
            return .{ .ed25519 = key };
        },
        .rsa => {
            const e_mpint = try r.string();
            const n_mpint = try r.string();
            if (!r.atEnd()) return error.HostKeyMalformed;
            const parsed = rsa.PublicKey.fromMpints(n_mpint, e_mpint) catch |err| return switch (err) {
                error.RsaModulusTooSmall => error.HostKeyRsaModulusTooSmall,
                error.RsaModulusTooLarge => error.HostKeyRsaModulusTooLarge,
                else => error.HostKeyMalformed,
            };
            if (parsed.e.len > max_exponent_bytes) return error.HostKeyMalformed;
            var key: RsaKey = undefined;
            key.n_len = parsed.n.len;
            key.e_len = parsed.e.len;
            @memcpy(key.n_storage[0..key.n_len], parsed.n);
            @memcpy(key.e_storage[0..key.e_len], parsed.e);
            return .{ .rsa = key };
        },
        .ecdsa_p256, .ecdsa_p384, .ecdsa_p521 => {
            const curve = curveOf(found).?;
            const curve_name = try r.string();
            const q = try r.string();
            if (!r.atEnd()) return error.HostKeyMalformed;
            const parsed = ecdsa.parsePublic(curve, curve_name, q) catch |err| return switch (err) {
                error.PointInvalid => error.HostKeyNotCanonical,
                else => error.HostKeyMalformed,
            };
            return switch (curve) {
                .p256 => .{ .ecdsa_p256 = parsed },
                .p384 => .{ .ecdsa_p384 = parsed },
                .p521 => .{ .ecdsa_p521 = parsed },
            };
        },
    }
}

/// Why a signature did not verify.
pub const VerifyError = ParseError || error{
    /// The signature does not match the message under this key. The peer
    /// does not hold the private key it claimed, or something changed the
    /// exchange hash between the two sides.
    HostKeySignatureInvalid,
};

/// Checks `signature_blob` against `message` under `key`.
///
/// `algorithm` is the one the negotiation chose, and the blob must name
/// exactly it. A blob that names `ssh-rsa` is the SHA-1 signature, and it
/// is refused.
///
/// `message` is the exchange hash `H`. RFC 4253 section 8 says the server
/// signs `H` and nothing else, so a caller that passed anything else here
/// would prove nothing.
///
/// **This proves the peer holds the private key. It does not prove the key
/// belongs to the host.** See the module comment, and see `Verifier`.
pub fn verify(
    key: PublicKey,
    algorithm: Algorithm,
    signature_blob: []const u8,
    message: []const u8,
) VerifyError!void {
    var r: wire.Reader = .init(signature_blob);
    const declared = try r.string();
    const found = fromName(declared) orelse return error.HostKeyAlgorithmUnsupported;
    if (found != algorithm) return error.HostKeyAlgorithmMismatch;
    if (key.keyType() != keyTypeOf(algorithm)) return error.HostKeyAlgorithmMismatch;

    switch (key) {
        .ed25519 => |public| {
            const bytes = try r.string();
            if (bytes.len != Ed25519.Signature.encoded_length) return error.HostKeyMalformed;
            if (!r.atEnd()) return error.HostKeyMalformed;
            const signature: Ed25519.Signature = .fromBytes(bytes[0..Ed25519.Signature.encoded_length].*);
            signature.verify(message, public) catch return error.HostKeySignatureInvalid;
        },
        .rsa => |*public| {
            const bytes = try r.string();
            if (!r.atEnd()) return error.HostKeyMalformed;
            public.view().verify(rsaHash(algorithm), message, bytes) catch
                return error.HostKeySignatureInvalid;
        },
        .ecdsa_p256, .ecdsa_p384, .ecdsa_p521 => |*public| {
            const body = try r.string();
            if (!r.atEnd()) return error.HostKeyMalformed;
            ecdsa.verify(public, message, body) catch |err| return switch (err) {
                error.SignatureInvalid => error.HostKeySignatureInvalid,
                else => error.HostKeyMalformed,
            };
        },
    }
}

/// How many bytes `fingerprintText` writes at most.
///
/// `SHA256:` and 43 base64 characters for 32 bytes with no padding.
pub const max_fingerprint_bytes = "SHA256:".len + 43;

/// The SHA-256 of a host key blob, which is what OpenSSH fingerprints.
pub fn fingerprint(blob: []const u8) [Sha256.digest_length]u8 {
    var digest: [Sha256.digest_length]u8 = undefined;
    Sha256.hash(blob, &digest, .{});
    return digest;
}

/// Writes the fingerprint of `blob` the way `ssh-keygen -l` prints it.
///
/// The form is `SHA256:` and the base64 of the digest with no padding.
/// `out` must hold `max_fingerprint_bytes`, which is a rule this build's
/// own callers keep, so it is an assert.
///
/// **This is what a caller shows a person who has to make the trust
/// decision.** A `Verifier` that asks a user anything asks it about this
/// string.
pub fn fingerprintText(out: []u8, blob: []const u8) []u8 {
    std.debug.assert(out.len >= max_fingerprint_bytes);
    const digest = fingerprint(blob);
    @memcpy(out[0..7], "SHA256:");
    const encoder = std.base64.standard_no_pad.Encoder;
    const text = encoder.encode(out[7..], &digest);
    return out[0 .. 7 + text.len];
}

/// Which host a key was presented for.
///
/// A `Verifier` needs both, because `known_hosts` keys a record on the
/// host name and on the port when the port is not 22.
pub const Peer = struct {
    host: []const u8,
    port: u16,
};

/// Why a host key was not trusted.
pub const TrustError = error{
    /// The verifier has no record of this host. This is the first
    /// connection, and nothing here can say whether the key is right.
    HostKeyUnknown,
    /// The verifier has a record, and this key is not it. **An attacker
    /// between the client and the host looks like this.**
    HostKeyChanged,
    /// The verifier has a record of this host, and every key in it is of a
    /// type this build cannot verify.
    ///
    /// **It is not `HostKeyUnknown`, and the difference is what a user
    /// does next.** A message that told the user to add the key would tell
    /// them to write the key that is in front of them beside a record they
    /// already hold, which is what an attacker in the middle needs.
    HostKeyAlgorithmUnknown,
    /// The verifier has a record of this host under another key type than
    /// the one presented, and no record of this type.
    ///
    /// **It is not `HostKeyUnknown`.** OpenSSH also keeps it apart from a
    /// new host: "keys of a different type are already known". A message
    /// that told the user to add the key would write the key in front of
    /// them beside a record they already hold, which is the downgrade an
    /// attacker in the middle needs.
    HostKeyOtherTypeKnown,
    /// The verifier refused for a reason of its own. A user that said no
    /// lands here.
    HostKeyRejected,
    /// The verifier could not read what it needed. A `known_hosts` file
    /// that cannot be opened lands here.
    HostKeyCheckFailed,
};

/// The trust decision, which belongs to the caller.
///
/// **There is no default and no "accept anything" value in this package.**
/// A transport takes one of these and calls it with the key the server
/// presented, after the signature check has passed and before any secret
/// goes out. A verifier that returns without an error says the key belongs
/// to the host. Anything else ends the connection.
///
/// `blob` is the bytes the server sent, which is what a `known_hosts` line
/// holds in base64 and what `fingerprintText` reads.
pub const Verifier = struct {
    /// Passed back to `decide`.
    ctx: ?*anyopaque = null,
    decide: *const fn (
        ctx: ?*anyopaque,
        peer: Peer,
        key: PublicKey,
        blob: []const u8,
    ) TrustError!void,
    /// The key types the caller already holds for `peer`. The transport
    /// offers the matching host key algorithms first. Null means no
    /// preference.
    known_types: ?*const fn (ctx: ?*anyopaque, peer: Peer) KeyTypes = null,

    /// Asks the verifier about `key`.
    pub fn check(v: Verifier, peer: Peer, key: PublicKey, blob: []const u8) TrustError!void {
        return v.decide(v.ctx, peer, key, blob);
    }
};

const testing = std.testing;

/// A host key `ssh-keygen -t ed25519` produced, as the blob a server puts
/// on the wire. The fingerprint below is what `ssh-keygen -lf` printed for
/// the same key.
///
/// **Both values come from OpenSSH and not from this build**, so they
/// check the blob grammar and the fingerprint form against the program
/// every user compares zurl against.
const openssh_blob =
    "\x00\x00\x00\x0bssh-ed25519" ++
    "\x00\x00\x00\x20\x14\x97\x39\x67\xdd\xb9\x45\xf7\x9e\x21\xf5\x7c\xe5\x2c\xeb\x9a" ++
    "\xfc\x2d\x7c\xed\x69\xac\xbf\x13\x33\x6f\x68\x27\x18\x1c\x9f\xb4";
const openssh_fingerprint = "SHA256:BzhBXnUyS2UW9f+4rUVYltsPpuosxGA+oJO3dvUPSD0";

test "a host key blob OpenSSH wrote reads, and its fingerprint matches" {
    const key = try parse(openssh_blob, .ssh_ed25519);
    try testing.expectEqual(KeyType.ed25519, key.keyType());
    try testing.expectEqualSlices(
        u8,
        openssh_blob[19..51],
        &key.ed25519.toBytes(),
    );

    var text: [max_fingerprint_bytes]u8 = undefined;
    try testing.expectEqualStrings(openssh_fingerprint, fingerprintText(&text, openssh_blob));
}

test "a blob that names another key type is refused by name" {
    const rsa_blob = "\x00\x00\x00\x07ssh-rsa\x00\x00\x00\x01\x03";
    try testing.expectError(error.HostKeyAlgorithmMismatch, parse(rsa_blob, .ssh_ed25519));
    try testing.expectError(
        error.HostKeyAlgorithmUnsupported,
        parse("\x00\x00\x00\x03abc", .ssh_ed25519),
    );
    try testing.expectError(error.HostKeyAlgorithmMismatch, parse(openssh_blob, .rsa_sha2_512));

    try testing.expectEqual(@as(?Algorithm, null), fromName("ssh-rsa"));
    try testing.expectEqual(Algorithm.ssh_ed25519, fromName("ssh-ed25519").?);
    try testing.expectEqual(Algorithm.rsa_sha2_256, fromName("rsa-sha2-256").?);
    try testing.expectEqual(KeyType.rsa, keyTypeFromName("ssh-rsa").?);
    try testing.expectEqual(@as(?KeyType, null), keyTypeFromName("rsa-sha2-512"));
    try testing.expectEqual(KeyType.rsa, keyTypeOf(.rsa_sha2_512));
    try testing.expectEqualStrings("ssh-rsa", keyTypeName(.rsa));
}

test "a malformed host key blob is refused and never read past" {
    try testing.expectError(error.Truncated, parse("", .ssh_ed25519));
    try testing.expectError(error.LengthOutOfRange, parse("\x00\x00\xff\xff", .ssh_ed25519));
    // The right name, and a key of the wrong size.
    try testing.expectError(
        error.HostKeyMalformed,
        parse("\x00\x00\x00\x0bssh-ed25519\x00\x00\x00\x02ab", .ssh_ed25519),
    );
    // The right name and the right size, with bytes behind it.
    try testing.expectError(
        error.HostKeyMalformed,
        parse(openssh_blob ++ "extra", .ssh_ed25519),
    );
}

test "the signature check passes for the right key and fails for every other" {
    // A deterministic key pair, so the test is the same on every run.
    var seed: [Ed25519.KeyPair.seed_length]u8 = undefined;
    @memset(&seed, 0x2b);
    const pair = try Ed25519.KeyPair.generateDeterministic(seed);

    var blob_storage: [128]u8 = undefined;
    var blob_writer: wire.Writer = .init(&blob_storage);
    try blob_writer.string("ssh-ed25519");
    try blob_writer.string(&pair.public_key.toBytes());
    const blob = blob_writer.written();

    const exchange_hash = "a thirty two byte exchange hash!";
    const signature = try pair.sign(exchange_hash, null);

    var signature_storage: [128]u8 = undefined;
    var signature_writer: wire.Writer = .init(&signature_storage);
    try signature_writer.string("ssh-ed25519");
    try signature_writer.string(&signature.toBytes());
    const signature_blob = signature_writer.written();

    const key = try parse(blob, .ssh_ed25519);
    try verify(key, .ssh_ed25519, signature_blob, exchange_hash);

    // **A different message is a different hash, and the check must
    // fail.** This is what stops a signature captured from one session
    // from proving anything about another.
    try testing.expectError(
        error.HostKeySignatureInvalid,
        verify(key, .ssh_ed25519, signature_blob, "a thirty two byte exchange hash?"),
    );

    // A flipped bit anywhere in the signature fails too.
    for (0..Ed25519.Signature.encoded_length) |i| {
        var tampered: [128]u8 = undefined;
        @memcpy(tampered[0..signature_blob.len], signature_blob);
        tampered[19 + i] ^= 0x01;
        try testing.expectError(
            error.HostKeySignatureInvalid,
            verify(key, .ssh_ed25519, tampered[0..signature_blob.len], exchange_hash),
        );
    }

    // And a signature under another key fails, which is the whole point.
    var other_seed: [Ed25519.KeyPair.seed_length]u8 = undefined;
    @memset(&other_seed, 0x2c);
    const other = try Ed25519.KeyPair.generateDeterministic(other_seed);
    var other_blob_storage: [128]u8 = undefined;
    var other_blob_writer: wire.Writer = .init(&other_blob_storage);
    try other_blob_writer.string("ssh-ed25519");
    try other_blob_writer.string(&other.public_key.toBytes());
    const other_key = try parse(other_blob_writer.written(), .ssh_ed25519);
    try testing.expectError(
        error.HostKeySignatureInvalid,
        verify(other_key, .ssh_ed25519, signature_blob, exchange_hash),
    );
}

test "a signature blob of the wrong shape is refused before any curve work" {
    var seed: [Ed25519.KeyPair.seed_length]u8 = undefined;
    @memset(&seed, 0x31);
    const pair = try Ed25519.KeyPair.generateDeterministic(seed);
    var blob_storage: [128]u8 = undefined;
    var blob_writer: wire.Writer = .init(&blob_storage);
    try blob_writer.string("ssh-ed25519");
    try blob_writer.string(&pair.public_key.toBytes());
    const key = try parse(blob_writer.written(), .ssh_ed25519);

    try testing.expectError(error.Truncated, verify(key, .ssh_ed25519, "", "x"));
    try testing.expectError(
        error.HostKeyAlgorithmUnsupported,
        verify(key, .ssh_ed25519, "\x00\x00\x00\x07ssh-rsa\x00\x00\x00\x00", "x"),
    );
    try testing.expectError(
        error.HostKeyMalformed,
        verify(key, .ssh_ed25519, "\x00\x00\x00\x0bssh-ed25519\x00\x00\x00\x03abc", "x"),
    );
}

test "every algorithm this build refuses gives a reason a user can act on" {
    // **A refusal with no reason is what this table exists to prevent.**
    const refused = [_][]const u8{
        "ssh-rsa",
        "ssh-dss",
        "ssh-ed25519-cert-v01@openssh.com",
    };
    for (refused) |algorithm| {
        const reason = refusalFor(algorithm) orelse return error.TestExpectedReason;
        try testing.expect(reason.len != 0);
        try testing.expectEqual(@as(?Algorithm, null), fromName(algorithm));
    }
    // A name nobody has heard of needs no reason.
    try testing.expectEqual(@as(?[]const u8, null), refusalFor("made-up"));
    // And an algorithm this build supports is never in the table.
    try testing.expectEqual(@as(?[]const u8, null), refusalFor("ssh-ed25519"));
    try testing.expectEqual(@as(?[]const u8, null), refusalFor("rsa-sha2-512"));
    try testing.expectEqual(@as(?[]const u8, null), refusalFor("rsa-sha2-256"));
    try testing.expectEqual(@as(?[]const u8, null), refusalFor("ecdsa-sha2-nistp256"));
    try testing.expectEqual(@as(?[]const u8, null), refusalFor("ecdsa-sha2-nistp384"));
    try testing.expectEqual(@as(?[]const u8, null), refusalFor("ecdsa-sha2-nistp521"));
}

test "a Verifier is called with the peer, the key, and the blob" {
    const Record = struct {
        host: []const u8 = "",
        port: u16 = 0,
        blob_len: usize = 0,
        answer: TrustError!void = {},

        fn decide(
            ctx: ?*anyopaque,
            peer: Peer,
            key: PublicKey,
            blob: []const u8,
        ) TrustError!void {
            const self: *@This() = @ptrCast(@alignCast(ctx.?));
            self.host = peer.host;
            self.port = peer.port;
            self.blob_len = blob.len;
            std.debug.assert(key.keyType() == .ed25519);
            return self.answer;
        }
    };

    var record: Record = .{};
    const verifier: Verifier = .{ .ctx = &record, .decide = Record.decide };
    const key = try parse(openssh_blob, .ssh_ed25519);

    try verifier.check(.{ .host = "example.test", .port = 2222 }, key, openssh_blob);
    try testing.expectEqualStrings("example.test", record.host);
    try testing.expectEqual(@as(u16, 2222), record.port);
    try testing.expectEqual(openssh_blob.len, record.blob_len);

    // **A verifier that says no ends the connection.** Every one of the
    // six answers is a refusal, and none of them is a value the
    // transport may carry on past.
    for ([_]TrustError{
        error.HostKeyUnknown,
        error.HostKeyChanged,
        error.HostKeyRejected,
        error.HostKeyCheckFailed,
        error.HostKeyAlgorithmUnknown,
        error.HostKeyOtherTypeKnown,
    }) |answer| {
        record.answer = answer;
        try testing.expectError(
            answer,
            verifier.check(.{ .host = "example.test", .port = 22 }, key, openssh_blob),
        );
    }
}

const fixtures = @import("rsa_fixtures.zig");

/// The `.pub` file of `ssh-keygen -t rsa -b 3072 -N ''`, base64 field only,
/// and what `ssh-keygen -lf` printed for it.
const openssh_rsa_base64 = "AAAAB3NzaC1yc2EAAAADAQABAAABgQDAFY4+EUwPSxIOBshd82XPpylMz0tKNto9EylP3z++RY/e1aTAYht2v8HfZe3tMxIgmtR3VYoW62y+7Y4hLN+CjjWEp0+2XqQCsZrZdfgraxAdTy6Yj/7vhEAz/sX1KDFIvArhFlxvHgmdNRtjlbKFe3S5jbqNo7a0zid3ZpfD5bYvzWbBiWW5z1JBZWz+pzbhEFPllMPDPbQvDCdle2cL1IMaNHpBjv9WmWNFoqRlxtIRJSdyt/7RrnQ+O0MO/68UtdkPhK+dHDlzDLoNeMfXBf+EWX99+xsrpqjIFukFKOoUe7it3J2MM+Loi5BCEglUDLmxrnGYziNkf6/grw8zFk+iixuxPegb4JSaWGkH2KEj6j5/a1CmbKnmEk/eo8vZAC+QA8+T0Hgb1eWMfxyEcLYOcQtK7xzbK2FGKM1vA+q4EjelPSnYvui3kQPqUCGgd5bip8YkhEjmcik1tj9BudlTNEXGhUm7av32g82pJgz15vhkwv2BINNy2qiDaRE=";
const openssh_rsa_fingerprint = "SHA256:pMfEVePLfoI7nTrK7hfgnMg0dH0taVimP0bxm20NSuY";

test "an RSA host key blob OpenSSH wrote reads under both rsa-sha2 algorithms" {
    var blob_storage: [max_blob_bytes]u8 = undefined;
    const decoder = std.base64.standard.Decoder;
    const size = try decoder.calcSizeForSlice(openssh_rsa_base64);
    const blob = blob_storage[0..size];
    try decoder.decode(blob, openssh_rsa_base64);

    for ([_]Algorithm{ .rsa_sha2_512, .rsa_sha2_256 }) |algorithm| {
        const key = try parse(blob, algorithm);
        try testing.expectEqual(KeyType.rsa, key.keyType());
        try testing.expectEqual(@as(usize, 384), key.rsa.view().modulusBytes());
        try testing.expectEqualSlices(u8, "\x01\x00\x01", key.rsa.view().e);
    }

    var text: [max_fingerprint_bytes]u8 = undefined;
    try testing.expectEqualStrings(openssh_rsa_fingerprint, fingerprintText(&text, blob));
}

const RsaFixture = struct {
    blob_storage: [max_blob_bytes]u8 = undefined,
    blob_len: usize = 0,
    sig_storage: [rsa.max_modulus_bytes]u8 = undefined,
    sig_len: usize = 0,

    fn load(bits: usize, hash: rsa.Hash) !RsaFixture {
        var f: RsaFixture = .{};
        for (fixtures.fixtures) |fx| {
            if (fx.bits != bits) continue;
            var n: [rsa.max_modulus_bytes]u8 = undefined;
            var e: [4]u8 = undefined;
            const n_len = (try std.fmt.hexToBytes(&n, fx.n)).len;
            const e_len = (try std.fmt.hexToBytes(&e, fx.e)).len;
            var w: wire.Writer = .init(&f.blob_storage);
            try w.string("ssh-rsa");
            try w.mpint(e[0..e_len]);
            try w.mpint(n[0..n_len]);
            f.blob_len = w.written().len;
            const hex = if (hash == .sha512) fx.sha512 else fx.sha256;
            f.sig_len = (try std.fmt.hexToBytes(&f.sig_storage, hex)).len;
            return f;
        }
        return error.TestFixtureMissing;
    }

    fn blob(f: *const RsaFixture) []const u8 {
        return f.blob_storage[0..f.blob_len];
    }

    /// A signature blob that carries `algorithm_text` as its name.
    fn signatureBlob(f: *const RsaFixture, out: []u8, algorithm_text: []const u8) ![]const u8 {
        var w: wire.Writer = .init(out);
        try w.string(algorithm_text);
        try w.string(f.sig_storage[0..f.sig_len]);
        return w.written();
    }
};

test "an RSA signature blob verifies under the algorithm it names" {
    const cases = [_]struct { algorithm: Algorithm, hash: rsa.Hash }{
        .{ .algorithm = .rsa_sha2_512, .hash = .sha512 },
        .{ .algorithm = .rsa_sha2_256, .hash = .sha256 },
    };
    for (cases) |c| {
        const f = try RsaFixture.load(2048, c.hash);
        const key = try parse(f.blob(), c.algorithm);
        var out: [max_signature_blob_bytes]u8 = undefined;
        const signature_blob = try f.signatureBlob(&out, name(c.algorithm));
        try verify(key, c.algorithm, signature_blob, fixtures.message);
        try testing.expectError(
            error.HostKeySignatureInvalid,
            verify(key, c.algorithm, signature_blob, "another message"),
        );
    }
}

test "an RSA signature is refused when its name does not match the negotiation" {
    const f = try RsaFixture.load(2048, .sha512);
    const key = try parse(f.blob(), .rsa_sha2_512);
    var out: [max_signature_blob_bytes]u8 = undefined;

    // A genuine SHA-256 signature under its own name, with SHA-512 negotiated.
    const f256 = try RsaFixture.load(2048, .sha256);
    try testing.expectError(
        error.HostKeyAlgorithmMismatch,
        verify(key, .rsa_sha2_512, try f256.signatureBlob(&out, "rsa-sha2-256"), fixtures.message),
    );
    // The SHA-1 name is refused for itself.
    try testing.expectError(
        error.HostKeyAlgorithmUnsupported,
        verify(key, .rsa_sha2_512, try f.signatureBlob(&out, "ssh-rsa"), fixtures.message),
    );
    // An RSA signature does not verify under an ed25519 key.
    const ed_key = try parse(openssh_blob, .ssh_ed25519);
    try testing.expectError(
        error.HostKeyAlgorithmMismatch,
        verify(ed_key, .rsa_sha2_512, try f.signatureBlob(&out, "rsa-sha2-512"), fixtures.message),
    );
    // An RSA blob does not read under the ed25519 algorithm.
    try testing.expectError(
        error.HostKeyAlgorithmMismatch,
        parse(f.blob(), .ssh_ed25519),
    );
}

test "an RSA host key under 1024 bits is refused" {
    var n: [128]u8 = undefined;
    const n_len = (try std.fmt.hexToBytes(&n, fixtures.fixtures[0].n)).len;
    try testing.expectEqual(@as(usize, 128), n_len);
    // Clear the top bit so the modulus has 1023 bits. It stays odd.
    n[0] = 0x5a;

    var storage: [256]u8 = undefined;
    var w: wire.Writer = .init(&storage);
    try w.string("ssh-rsa");
    try w.mpint("\x01\x00\x01");
    try w.mpint(&n);
    try testing.expectError(
        error.HostKeyRsaModulusTooSmall,
        parse(w.written(), .rsa_sha2_512),
    );
}

test "the largest ssh-rsa blob fits max_blob_bytes" {
    var storage: [max_blob_bytes + 16]u8 = undefined;
    var n: [rsa.max_modulus_bytes]u8 = @splat(0xff);
    var w: wire.Writer = .init(&storage);
    try w.string("ssh-rsa");
    try w.mpint("\xff\xff\xff\xff");
    try w.mpint(&n);
    try testing.expectEqual(max_blob_bytes, w.written().len);
}

const ecdsa_fixtures = @import("ecdsa_fixtures.zig");

const EcdsaCase = struct {
    algorithm: Algorithm,
    vector: ecdsa_fixtures.Vector,
};

const ecdsa_cases = [_]EcdsaCase{
    .{ .algorithm = .ecdsa_sha2_nistp256, .vector = ecdsa_fixtures.p256 },
    .{ .algorithm = .ecdsa_sha2_nistp384, .vector = ecdsa_fixtures.p384 },
    .{ .algorithm = .ecdsa_sha2_nistp521, .vector = ecdsa_fixtures.p521 },
};

/// A key blob with a type name, a curve name and a point of its own.
fn ecdsaBlob(out: []u8, type_name: []const u8, curve_name: []const u8, q_hex: []const u8) ![]const u8 {
    var q: [ecdsa.max_point_bytes]u8 = undefined;
    const point = try std.fmt.hexToBytes(&q, q_hex);
    var w: wire.Writer = .init(out);
    try w.string(type_name);
    try w.string(curve_name);
    try w.string(point);
    return w.written();
}

/// A signature blob that carries `name_text` over the r and s of `v`.
fn ecdsaSignature(out: []u8, name_text: []const u8, v: ecdsa_fixtures.Vector) ![]const u8 {
    var r: [ecdsa.max_scalar_bytes]u8 = undefined;
    var s: [ecdsa.max_scalar_bytes]u8 = undefined;
    const r_bytes = try std.fmt.hexToBytes(&r, v.r);
    const s_bytes = try std.fmt.hexToBytes(&s, v.s);
    var body_storage: [2 * (4 + 1 + ecdsa.max_scalar_bytes)]u8 = undefined;
    var body: wire.Writer = .init(&body_storage);
    try body.mpint(r_bytes);
    try body.mpint(s_bytes);
    var w: wire.Writer = .init(out);
    try w.string(name_text);
    try w.string(body.written());
    return w.written();
}

test "an ECDSA signature blob verifies under the curve of its key" {
    for (ecdsa_cases) |c| {
        const type_name = name(c.algorithm);
        const curve = curveOf(keyTypeOf(c.algorithm)).?;
        var blob_storage: [max_blob_bytes]u8 = undefined;
        const blob = try ecdsaBlob(&blob_storage, type_name, ecdsa.curveName(curve), c.vector.q);
        const key = try parse(blob, c.algorithm);
        try testing.expectEqual(keyTypeOf(c.algorithm), key.keyType());

        var out: [max_signature_blob_bytes]u8 = undefined;
        const signature_blob = try ecdsaSignature(&out, type_name, c.vector);
        try verify(key, c.algorithm, signature_blob, c.vector.msg);
        try testing.expectError(
            error.HostKeySignatureInvalid,
            verify(key, c.algorithm, signature_blob, "another message"),
        );
    }
}

test "an ECDSA blob whose curve does not match its type is refused" {
    var storage: [max_blob_bytes]u8 = undefined;
    // The type says nistp256, and the curve name and the point are P-384.
    try testing.expectError(error.HostKeyMalformed, parse(
        try ecdsaBlob(&storage, "ecdsa-sha2-nistp256", "nistp384", ecdsa_fixtures.p384.q),
        .ecdsa_sha2_nistp256,
    ));
    // The type and the curve name say nistp256, and the point is P-384.
    try testing.expectError(error.HostKeyNotCanonical, parse(
        try ecdsaBlob(&storage, "ecdsa-sha2-nistp256", "nistp256", ecdsa_fixtures.p384.q),
        .ecdsa_sha2_nistp256,
    ));
    // A blob of one curve does not read under the algorithm of another.
    try testing.expectError(error.HostKeyAlgorithmMismatch, parse(
        try ecdsaBlob(&storage, "ecdsa-sha2-nistp384", "nistp384", ecdsa_fixtures.p384.q),
        .ecdsa_sha2_nistp256,
    ));
    // Bytes behind the point.
    var longer: [max_blob_bytes + 8]u8 = undefined;
    const good = try ecdsaBlob(&longer, "ecdsa-sha2-nistp256", "nistp256", ecdsa_fixtures.p256.q);
    @memcpy(longer[good.len..][0..1], "x");
    try testing.expectError(
        error.HostKeyMalformed,
        parse(longer[0 .. good.len + 1], .ecdsa_sha2_nistp256),
    );
}

test "an ECDSA signature blob of another curve is refused" {
    var blob_storage: [max_blob_bytes]u8 = undefined;
    const key = try parse(
        try ecdsaBlob(&blob_storage, "ecdsa-sha2-nistp384", "nistp384", ecdsa_fixtures.p384.q),
        .ecdsa_sha2_nistp384,
    );
    var out: [max_signature_blob_bytes]u8 = undefined;

    // A genuine P-256 signature under its own name, with nistp384 negotiated.
    try testing.expectError(error.HostKeyAlgorithmMismatch, verify(
        key,
        .ecdsa_sha2_nistp384,
        try ecdsaSignature(&out, "ecdsa-sha2-nistp256", ecdsa_fixtures.p256),
        ecdsa_fixtures.p256.msg,
    ));
    // The right name with the r and s of a P-256 signature.
    try testing.expectError(error.HostKeySignatureInvalid, verify(
        key,
        .ecdsa_sha2_nistp384,
        try ecdsaSignature(&out, "ecdsa-sha2-nistp384", ecdsa_fixtures.p256),
        ecdsa_fixtures.p256.msg,
    ));
    // An ECDSA signature does not verify under an ed25519 key.
    const ed_key = try parse(openssh_blob, .ssh_ed25519);
    try testing.expectError(error.HostKeyAlgorithmMismatch, verify(
        ed_key,
        .ecdsa_sha2_nistp384,
        try ecdsaSignature(&out, "ecdsa-sha2-nistp384", ecdsa_fixtures.p384),
        ecdsa_fixtures.p384.msg,
    ));
    // A body that is not two mpints.
    var bad: [64]u8 = undefined;
    var w: wire.Writer = .init(&bad);
    try w.string("ecdsa-sha2-nistp384");
    try w.string("junk");
    try testing.expectError(
        error.HostKeyMalformed,
        verify(key, .ecdsa_sha2_nistp384, w.written(), ecdsa_fixtures.p384.msg),
    );
}
