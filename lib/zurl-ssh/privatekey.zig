//! The `openssh-key-v1` private key format, the PKCS#1 `RSAPrivateKey` PEM
//! format and the SEC1 `ECPrivateKey` PEM format. Pure bytes, and testable
//! against files `ssh-keygen` wrote.
//!
//! What this module owns: the PEM wrapper, the base64 body, the container
//! of the format, the `bcrypt` key derivation, the `aes256-ctr` decryption
//! of an encrypted key, and the `ssh-ed25519`, `ssh-rsa` or `ecdsa-sha2-nistp*`
//! key inside it.
//! It also owns the signature a `publickey` attempt sends.
//!
//! What this module does not own: it opens no file and it reads no
//! directory. `zurl_ssh.keyfile` finds a key on disk and hands the text
//! here.
//!
//! **A private key file is a secret at rest, and every buffer that touches
//! it is wiped.** The decoded container, the private section, the derived
//! key and initialisation vector, and the key pair itself all pass through
//! `std.crypto.secureZero` before the memory goes back. `PrivateKey.deinit`
//! is the one a caller must not forget, and the rest happens inside
//! `parse` whichever way it leaves.
//!
//! **The passphrase belongs to the caller.** This module reads it, derives
//! from it, and keeps no copy. A caller that read a passphrase from a
//! terminal or a file wipes its own buffer.
//!
//! **What this build reads, and what it refuses by name.** `ssh-ed25519`,
//! `ssh-rsa` and ECDSA keys on the curves P-256, P-384 and P-521. RSA is
//! signed by `zurl_ssh.rsa` and ECDSA by `zurl_ssh.ecdsa`. A PKCS#1 or
//! SEC1 PEM file that is not encrypted is read as well. `refusalFor` names
//! every other key type and says why, so a user with a security key sees
//! which key was found rather than a blank failure. `cipherRefusalFor` and
//! `kdfRefusalFor` do the same for an encrypted key this build cannot
//! open, and an encrypted PEM file is refused with `pem_encrypted_reason`.
//!
//! The format, which OpenSSH's `PROTOCOL.key` describes:
//!
//!     "openssh-key-v1\0"
//!     string    cipher name
//!     string    kdf name
//!     string    kdf options
//!     uint32    number of keys, which is always 1
//!     string    public key blob
//!     string    the private section, encrypted and padded
//!
//! and the private section, once it is open:
//!
//!     uint32    check integer
//!     uint32    the same check integer
//!     string    key type
//!     ...       the key itself
//!     string    comment
//!     byte[n]   padding, 1, 2, 3, and so on
//!
//! **The two check integers are how the format catches a wrong
//! passphrase.** They are one random value written twice. A wrong key
//! decrypts them to two unrelated numbers, and the odds of a false match
//! are one in 2^32.

const std = @import("std");

const der = @import("der.zig");
const ecdsa = @import("ecdsa.zig");
const hostkey = @import("hostkey.zig");
const rsa = @import("rsa.zig");
const signer_seam = @import("signer.zig");
const wire = @import("wire.zig");

const Signer = signer_seam.Signer;
const SignerError = signer_seam.Error;

const Aes256 = std.crypto.core.aes.Aes256;
const Allocator = std.mem.Allocator;
const Ed25519 = std.crypto.sign.Ed25519;
const bcrypt = std.crypto.pwhash.bcrypt;
const ctr = std.crypto.core.modes.ctr;

/// The first bytes of the container, with the zero byte at the end.
pub const magic = "openssh-key-v1\x00";

/// The first line of the PEM wrapper.
pub const pem_begin = "-----BEGIN OPENSSH PRIVATE KEY-----";

/// The last line of the PEM wrapper.
pub const pem_end = "-----END OPENSSH PRIVATE KEY-----";

/// The first line of a PKCS#1 `RSAPrivateKey` PEM file.
pub const pem_rsa_begin = "-----BEGIN RSA PRIVATE KEY-----";

/// The last line of a PKCS#1 `RSAPrivateKey` PEM file.
pub const pem_rsa_end = "-----END RSA PRIVATE KEY-----";

/// The first line of a SEC1 `ECPrivateKey` PEM file.
pub const pem_ec_begin = "-----BEGIN EC PRIVATE KEY-----";

/// The last line of a SEC1 `ECPrivateKey` PEM file.
pub const pem_ec_end = "-----END EC PRIVATE KEY-----";

/// Why an encrypted PKCS#1 or SEC1 PEM file is refused, in words a user can act on.
pub const pem_encrypted_reason =
    "this PEM key is encrypted with a legacy cipher, so run `ssh-keygen -p -f <file>` to convert it";

/// The bound on a key file, in bytes of text.
///
/// An `ssh-ed25519` key file is under 500 bytes. A 16384 bit RSA key file
/// from `ssh-keygen -t rsa -b 16384 -N ""` is 12729 bytes in the
/// `openssh-key-v1` form and 12603 bytes in the PKCS#1 form. The bound
/// leaves 3655 bytes for a longer comment, and it stops a file that is
/// not a key at all from costing this process anything.
pub const max_text_bytes = 16384;

/// The bound on the container, after the base64 comes off.
///
/// The 16384 bit file above holds 9358 bytes in the `openssh-key-v1` form
/// and 9261 bytes of DER in the PKCS#1 form. The bound leaves 2930 bytes
/// for a longer comment or a key file from another tool.
pub const max_container_bytes = 12288;

/// The bound on the public key blob inside a key file.
pub const max_public_blob_bytes = hostkey.max_blob_bytes;

/// How many bytes of the comment are kept.
pub const max_comment_bytes = 255;

/// The rounds a `bcrypt` key derivation may ask for.
///
/// `ssh-keygen -a` writes 16 by default and a user may ask for more. Each
/// round is real work, so a file that asks for a million is a file that
/// stops this process, and the bound is what refuses it.
pub const max_kdf_rounds = 1024;

/// Why this build cannot sign with a key type it found, in words a user
/// can act on.
///
/// Null for a name this build has never heard of.
pub fn refusalFor(text: []const u8) ?[]const u8 {
    const table = [_]struct { key_type: []const u8, reason: []const u8 }{
        .{
            .key_type = "ssh-dss",
            .reason = "DSA with a 1024 bit key is too weak, and OpenSSH removed it",
        },
        .{
            .key_type = "sk-ssh-ed25519@openssh.com",
            .reason = "a security key needs a USB token this build cannot talk to",
        },
        .{
            .key_type = "sk-ecdsa-sha2-nistp256@openssh.com",
            .reason = "a security key needs a USB token this build cannot talk to",
        },
        .{
            .key_type = "ssh-ed25519-cert-v01@openssh.com",
            .reason = "zurl sends no certificate, so the plain ssh-ed25519 key is needed",
        },
    };
    for (table) |row| {
        if (std.mem.eql(u8, text, row.key_type)) return row.reason;
    }
    return null;
}

/// Why this build cannot open a key encrypted with a cipher it found.
///
/// Null for a name this build has never heard of.
pub fn cipherRefusalFor(text: []const u8) ?[]const u8 {
    const table = [_]struct { cipher: []const u8, reason: []const u8 }{
        .{
            .cipher = "aes128-ctr",
            .reason = "ssh-keygen writes aes256-ctr, so a 128 bit key came from another tool",
        },
        .{
            .cipher = "aes192-ctr",
            .reason = "ssh-keygen writes aes256-ctr, so a 192 bit key came from another tool",
        },
        .{
            .cipher = "aes128-cbc",
            .reason = "zurl opens aes256-ctr only, which is what ssh-keygen writes",
        },
        .{
            .cipher = "aes192-cbc",
            .reason = "zurl opens aes256-ctr only, which is what ssh-keygen writes",
        },
        .{
            .cipher = "aes256-cbc",
            .reason = "zurl opens aes256-ctr only, which is what ssh-keygen writes",
        },
        .{
            .cipher = "3des-cbc",
            .reason = "triple DES is too weak, and OpenSSH stopped writing it",
        },
        .{
            .cipher = "aes128-gcm@openssh.com",
            .reason = "zurl opens aes256-ctr only, which is what ssh-keygen writes",
        },
        .{
            .cipher = "aes256-gcm@openssh.com",
            .reason = "zurl opens aes256-ctr only, which is what ssh-keygen writes",
        },
        .{
            .cipher = "chacha20-poly1305@openssh.com",
            .reason = "zurl opens aes256-ctr only, which is what ssh-keygen writes",
        },
    };
    for (table) |row| {
        if (std.mem.eql(u8, text, row.cipher)) return row.reason;
    }
    return null;
}

/// Why this build cannot run a key derivation it found.
///
/// Null for a name this build has never heard of.
pub fn kdfRefusalFor(text: []const u8) ?[]const u8 {
    if (std.mem.eql(u8, text, "sha256")) {
        return "zurl runs the bcrypt derivation only, which is what ssh-keygen writes";
    }
    return null;
}

/// Why a key file was refused.
pub const ParseError = Allocator.Error || error{
    /// The text has no `-----BEGIN OPENSSH PRIVATE KEY-----` line, or no
    /// end line. A PEM key of another kind lands here, and so does a
    /// public key file given where a private key was wanted.
    PrivateKeyNotOpenSsh,
    /// The text is longer than `max_text_bytes`, or the container is
    /// longer than `max_container_bytes`.
    PrivateKeyTooLong,
    /// The base64 body holds a character that is not base64, or its
    /// length is not a whole number of groups.
    PrivateKeyBase64Invalid,
    /// The container does not start with `openssh-key-v1\0`.
    PrivateKeyMagicWrong,
    /// A length field runs past the container, or the container stops in
    /// the middle of a field.
    PrivateKeyMalformed,
    /// The file holds a number of keys that is not one. `ssh-keygen`
    /// writes one.
    PrivateKeyCountUnsupported,
    /// The key type is one this build cannot sign with. `refusalFor`
    /// names it.
    PrivateKeyAlgorithmUnsupported,
    /// The key is encrypted with a cipher this build cannot open.
    /// `cipherRefusalFor` names it.
    PrivateKeyCipherUnsupported,
    /// The key uses a derivation this build cannot run. `kdfRefusalFor`
    /// names it.
    PrivateKeyKdfUnsupported,
    /// The derivation asks for more rounds than `max_kdf_rounds`, or for
    /// none at all.
    PrivateKeyKdfRoundsOutOfRange,
    /// The derivation refused its own input for a reason the checks above
    /// do not cover. No file this build accepts reaches it, and the error
    /// is here because an error set is a promise the compiler checks and
    /// not a claim in a comment.
    PrivateKeyKdfFailed,
    /// The key is encrypted and no passphrase was given.
    PrivateKeyPassphraseRequired,
    /// **The two check integers do not match, and the key is
    /// encrypted.** That is what a wrong passphrase looks like. It is
    /// also what a file damaged in the encrypted part looks like, and the
    /// format cannot tell the two apart.
    PrivateKeyPassphraseWrong,
    /// The two check integers do not match and the key is not encrypted,
    /// or the padding is not the run the format writes, or the public key
    /// inside does not match the one outside.
    PrivateKeyCorrupt,
    /// The Ed25519 or ECDSA point is not valid, or the private half and
    /// the public half do not belong together.
    PrivateKeyNotCanonical,
    /// A PKCS#1 or SEC1 PEM file has `Proc-Type: 4,ENCRYPTED`. `pem_encrypted_reason`
    /// says what to run.
    PrivateKeyPemEncrypted,
    /// The RSA modulus is below 1024 bits or above 16384 bits.
    PrivateKeyRsaSizeUnsupported,
    /// The RSA numbers or the ECDSA key parsed and do not belong together, so a
    /// signature made with them does not verify.
    PrivateKeyInconsistent,
};

/// The numbers of one RSA private key, as big-endian magnitudes with no
/// leading zero byte.
pub const RsaSecret = struct {
    n: [rsa.max_modulus_bytes]u8,
    n_len: usize,
    e: [rsa.max_modulus_bytes]u8,
    e_len: usize,
    d: [rsa.max_modulus_bytes]u8,
    d_len: usize,

    /// A view for `rsa` calls. It points into `s`.
    fn view(s: *const RsaSecret) rsa.PrivateKey {
        return .{
            .public = .{ .n = s.n[0..s.n_len], .e = s.e[0..s.e_len] },
            .d = s.d[0..s.d_len],
        };
    }
};

/// The secret half of a key, by type.
pub const Secret = union(hostkey.KeyType) {
    ed25519: Ed25519.KeyPair,
    rsa: RsaSecret,
    ecdsa_p256: ecdsa.SecretKey,
    ecdsa_p384: ecdsa.SecretKey,
    ecdsa_p521: ecdsa.SecretKey,
};

/// One private key, ready to sign with.
///
/// **This value holds a secret.** `deinit` wipes it, and a caller that
/// forgets leaves a key in memory for as long as the process runs. Keep
/// one where it will stay and pass a pointer: `publicBlob` and `comment`
/// point into this value.
pub const PrivateKey = struct {
    secret: Secret,
    public_blob_storage: [max_public_blob_bytes]u8,
    public_blob_len: usize,
    comment_storage: [max_comment_bytes]u8,
    comment_len: usize,
    /// Whether the comment was longer than `max_comment_bytes` and was
    /// cut. **Recovery is never silent**, and a comment is only ever
    /// shown to a person.
    comment_truncated: bool,

    /// The public key blob, in the form RFC 4253 section 6.6 gives.
    ///
    /// This is what a `publickey` request sends and what the signature
    /// covers.
    pub fn publicBlob(k: *const PrivateKey) []const u8 {
        return k.public_blob_storage[0..k.public_blob_len];
    }

    /// The comment the key file carries, cut to `max_comment_bytes`.
    ///
    /// **Untrusted text**: the file may not be one this user wrote. A
    /// caller that shows it to a person makes it safe first, the way
    /// `zurl_ssh.userauth.sanitizeBanner` does.
    pub fn comment(k: *const PrivateKey) []const u8 {
        return k.comment_storage[0..k.comment_len];
    }

    /// The type of this key.
    pub fn keyType(k: *const PrivateKey) hostkey.KeyType {
        return std.meta.activeTag(k.secret);
    }

    /// Signs `message` with `algorithm` and writes the signature blob into
    /// `out`.
    ///
    /// The blob is the form RFC 4253 section 6.6 gives: the algorithm
    /// name and the signature, each as a string. `out` must hold
    /// `signer.max_signature_bytes`. An algorithm that another type of key
    /// signs with is `SignatureFailed`.
    ///
    /// **`message` must be the blob of RFC 4252 section 7**, which starts
    /// with the session identifier. See
    /// `zurl_ssh.userauth.writeSignatureBlob` for why.
    pub fn sign(
        k: *const PrivateKey,
        algorithm: hostkey.Algorithm,
        message: []const u8,
        out: []u8,
    ) SignError![]u8 {
        if (hostkey.keyTypeOf(algorithm) != k.keyType()) return error.SignatureFailed;
        var w: wire.Writer = .init(out);
        switch (k.secret) {
            .ed25519 => |*pair| {
                // No noise, so the signature is the deterministic one RFC
                // 8032 gives. OpenSSH signs the same way, and a
                // deterministic signature needs no entropy source at the
                // moment of signing.
                const signature = pair.sign(message, null) catch return error.SignatureFailed;
                try w.string(hostkey.name(algorithm));
                try w.string(&signature.toBytes());
            },
            .rsa => |*s| {
                const hash: rsa.Hash = switch (algorithm) {
                    .rsa_sha2_512 => .sha512,
                    .rsa_sha2_256 => .sha256,
                    .ssh_ed25519,
                    .ecdsa_sha2_nistp256,
                    .ecdsa_sha2_nistp384,
                    .ecdsa_sha2_nistp521,
                    => return error.SignatureFailed,
                };
                var storage: [rsa.max_modulus_bytes]u8 = undefined;
                defer std.crypto.secureZero(u8, &storage);
                const signature = s.view().sign(hash, message, &storage) catch
                    return error.SignatureFailed;
                try w.string(hostkey.name(algorithm));
                try w.string(signature);
            },
            .ecdsa_p256, .ecdsa_p384, .ecdsa_p521 => |*s| {
                var storage: ecdsa_body_storage = undefined;
                const body = ecdsa.sign(s, message, &storage) catch return error.SignatureFailed;
                try w.string(hostkey.name(algorithm));
                try w.string(body);
            },
        }
        return w.written();
    }

    /// This key, as the signer `zurl_ssh.Authenticator` takes.
    ///
    /// **The key must outlive the signer**, and the signer holds a
    /// pointer to it. `deinit` wipes what the two slices point into, so a
    /// signer that outlived its key would name a key that is gone.
    pub fn signer(k: *const PrivateKey) Signer {
        return .{
            .ctx = @constCast(k),
            .key_type = k.keyType(),
            .public_blob = k.publicBlob(),
            .sign = signForSigner,
        };
    }

    /// Wipes the key material.
    ///
    /// **Every byte, and not only the secret half.** The public blob and
    /// the comment say which key this was, and a key file that a user
    /// wanted kept private is one whose name is worth keeping private
    /// too.
    pub fn deinit(k: *PrivateKey) void {
        switch (k.secret) {
            .ed25519 => |*pair| {
                std.crypto.secureZero(u8, &pair.secret_key.bytes);
                // `PublicKey` keeps its own copy of the 32 bytes, beside
                // the one inside the secret key. Both go.
                std.crypto.secureZero(u8, &pair.public_key.bytes);
            },
            .rsa => |*s| std.crypto.secureZero(u8, std.mem.asBytes(s)),
            .ecdsa_p256, .ecdsa_p384, .ecdsa_p521 => |*s| s.deinit(),
        }
        std.crypto.secureZero(u8, &k.public_blob_storage);
        std.crypto.secureZero(u8, &k.comment_storage);
        k.public_blob_len = 0;
        k.comment_len = 0;
        k.comment_truncated = false;
    }
};

/// The room for the two mpints of one ECDSA signature.
const ecdsa_body_storage = [2 * (4 + 1 + ecdsa.max_scalar_bytes)]u8;

/// `PrivateKey.sign` behind the function pointer a `Signer` carries.
///
/// The faults of `SignError` are names `zurl_ssh.signer.Error` already
/// has, so nothing is lost on the way through.
fn signForSigner(
    ctx: ?*anyopaque,
    algorithm: hostkey.Algorithm,
    message: []const u8,
    out: []u8,
) SignerError![]u8 {
    const k: *const PrivateKey = @ptrCast(@alignCast(ctx.?));
    return k.sign(algorithm, message, out);
}

/// Why a signature could not be built.
pub const SignError = wire.WriteError || error{
    /// The algorithm belongs to another type of key, or the key refused
    /// to sign. A key that parsed cannot reach the second case, and the
    /// error set carries it because the compiler checks an error set and
    /// not a comment.
    SignatureFailed,
};

/// Reads a key file.
///
/// `text` is the whole file, the PEM wrapper included. `passphrase` is
/// null for a key that is not encrypted. `gpa` holds the container while
/// the parse runs, and every byte of it is wiped before it goes back,
/// whichever way this function leaves.
///
/// `out` is written in place, and not returned, because it is most of
/// eight kilobytes and because a caller must be able to `deinit` it from a
/// known address.
pub fn parse(
    out: *PrivateKey,
    gpa: Allocator,
    text: []const u8,
    passphrase: ?[]const u8,
) ParseError!void {
    if (text.len > max_text_bytes) return error.PrivateKeyTooLong;

    const openssh = std.mem.indexOf(u8, text, pem_begin) != null;
    const pkcs1 = !openssh and std.mem.indexOf(u8, text, pem_rsa_begin) != null;
    const sec1 = !openssh and !pkcs1 and std.mem.indexOf(u8, text, pem_ec_begin) != null;
    const body = if (pkcs1)
        try findBody(text, pem_rsa_begin, pem_rsa_end)
    else if (sec1)
        try findBody(text, pem_ec_begin, pem_ec_end)
    else
        try findBody(text, pem_begin, pem_end);
    if ((pkcs1 or sec1) and isEncryptedPem(body)) return error.PrivateKeyPemEncrypted;

    // The base64 body is wrapped across lines, and the whitespace is not
    // part of it. The characters are gathered first so that the decoder
    // sees one run.
    const packed_len = countBase64(body);
    if (packed_len > max_text_bytes) return error.PrivateKeyTooLong;
    const packed_text = try gpa.alloc(u8, packed_len);
    defer {
        std.crypto.secureZero(u8, packed_text);
        gpa.free(packed_text);
    }
    gatherBase64(packed_text, body);

    const decoder = std.base64.standard.Decoder;
    const container_len = decoder.calcSizeForSlice(packed_text) catch
        return error.PrivateKeyBase64Invalid;
    if (container_len > max_container_bytes) return error.PrivateKeyTooLong;
    const container = try gpa.alloc(u8, container_len);
    defer {
        std.crypto.secureZero(u8, container);
        gpa.free(container);
    }
    decoder.decode(container, packed_text) catch return error.PrivateKeyBase64Invalid;

    if (pkcs1) return parsePkcs1(out, container);
    if (sec1) return parseSec1(out, container);
    return parseContainer(out, container, passphrase);
}

/// Reads the container, once the PEM wrapper and the base64 are off.
///
/// `container` is written to in place when the key is encrypted, so the
/// caller's buffer holds the private section in the clear until it is
/// wiped. `parse` wipes it.
pub fn parseContainer(
    out: *PrivateKey,
    container: []u8,
    passphrase: ?[]const u8,
) ParseError!void {
    if (container.len < magic.len) return error.PrivateKeyMagicWrong;
    if (!std.mem.eql(u8, container[0..magic.len], magic)) return error.PrivateKeyMagicWrong;

    var r: wire.Reader = .init(container[magic.len..]);
    const cipher_name = r.string() catch return error.PrivateKeyMalformed;
    const kdf_name = r.string() catch return error.PrivateKeyMalformed;
    const kdf_options = r.string() catch return error.PrivateKeyMalformed;
    const key_count = r.uint32() catch return error.PrivateKeyMalformed;
    // `ssh-keygen` writes one key per file, and every reader in the wild
    // expects one. A file with another number is not something this build
    // guesses at.
    if (key_count != 1) return error.PrivateKeyCountUnsupported;

    const public_blob = r.string() catch return error.PrivateKeyMalformed;
    if (public_blob.len > max_public_blob_bytes) return error.PrivateKeyTooLong;

    // **The key type is read before any decryption work.** A user with a
    // security key gets the name of the key type rather than a passphrase
    // prompt for a key this build could never use.
    var public_reader: wire.Reader = .init(public_blob);
    const declared = public_reader.string() catch return error.PrivateKeyMalformed;
    const key_type = hostkey.keyTypeFromName(declared) orelse
        return error.PrivateKeyAlgorithmUnsupported;

    const private_section = r.string() catch return error.PrivateKeyMalformed;
    if (!r.atEnd()) return error.PrivateKeyMalformed;

    // The section sits inside `container`, so this is the same memory the
    // caller owns and the decryption happens in place. The offset comes
    // from the reader's own position and not from pointer arithmetic: `r`
    // walks `container[magic.len..]`, and `r.at` is the byte right behind
    // the string it just read.
    const start = magic.len + r.at - private_section.len;
    const section = container[start..][0..private_section.len];
    std.debug.assert(section.ptr == private_section.ptr);

    const encrypted = !std.mem.eql(u8, cipher_name, "none");
    if (encrypted) {
        try decryptSection(section, cipher_name, kdf_name, kdf_options, passphrase);
    } else {
        // A file that says `none` and then names a derivation is a file
        // nothing wrote. Refusing it is cheaper than guessing which field
        // to believe.
        if (!std.mem.eql(u8, kdf_name, "none")) return error.PrivateKeyMalformed;
        if (section.len % 8 != 0) return error.PrivateKeyCorrupt;
    }

    return readSection(out, section, key_type, public_blob, encrypted);
}

/// Opens the private section in place.
fn decryptSection(
    section: []u8,
    cipher_name: []const u8,
    kdf_name: []const u8,
    kdf_options: []const u8,
    passphrase: ?[]const u8,
) ParseError!void {
    if (!std.mem.eql(u8, cipher_name, "aes256-ctr")) {
        return error.PrivateKeyCipherUnsupported;
    }
    if (!std.mem.eql(u8, kdf_name, "bcrypt")) {
        return error.PrivateKeyKdfUnsupported;
    }
    const pass = passphrase orelse return error.PrivateKeyPassphraseRequired;
    if (pass.len == 0) return error.PrivateKeyPassphraseRequired;

    // `aes256-ctr` runs a whole number of 16 byte blocks. A section of
    // another length was not written by this cipher.
    if (section.len % 16 != 0) return error.PrivateKeyCorrupt;
    if (section.len == 0) return error.PrivateKeyCorrupt;

    var options: wire.Reader = .init(kdf_options);
    const salt = options.string() catch return error.PrivateKeyMalformed;
    const rounds = options.uint32() catch return error.PrivateKeyMalformed;
    if (!options.atEnd()) return error.PrivateKeyMalformed;
    if (salt.len == 0) return error.PrivateKeyMalformed;
    // **Each round is real work, and the file chooses the number.** A file
    // that asks for four thousand million rounds would stop this process
    // for the rest of the day.
    if (rounds == 0 or rounds > max_kdf_rounds) return error.PrivateKeyKdfRoundsOutOfRange;

    // 32 bytes of key and 16 bytes of initialisation vector, in one run,
    // which is what OpenSSH's `sshkey.c` asks the derivation for.
    var material: [48]u8 = undefined;
    defer std.crypto.secureZero(u8, &material);
    // The rounds, the passphrase, and the salt are all checked above, so
    // nothing left here is about the round count. It gets its own name for
    // that reason.
    bcrypt.opensshKdf(pass, salt, &material, rounds) catch
        return error.PrivateKeyKdfFailed;

    var key: [32]u8 = material[0..32].*;
    defer std.crypto.secureZero(u8, &key);
    var iv: [16]u8 = material[32..48].*;
    defer std.crypto.secureZero(u8, &iv);

    // The counter is the whole 16 byte block, big-endian, which is what
    // RFC 4344 section 4 gives `aes256-ctr`.
    const context = Aes256.initEnc(key);
    ctr(@TypeOf(context), context, section, section, iv, .big);
}

/// Reads the private section, once it is in the clear.
fn readSection(
    out: *PrivateKey,
    section: []const u8,
    key_type: hostkey.KeyType,
    public_blob: []const u8,
    encrypted: bool,
) ParseError!void {
    var r: wire.Reader = .init(section);
    const check1 = r.uint32() catch return error.PrivateKeyMalformed;
    const check2 = r.uint32() catch return error.PrivateKeyMalformed;
    // **This is the whole wrong-passphrase test the format has.** See the
    // module comment.
    if (check1 != check2) {
        return if (encrypted) error.PrivateKeyPassphraseWrong else error.PrivateKeyCorrupt;
    }

    const declared = r.string() catch return error.PrivateKeyMalformed;
    // The type inside must be the type outside. A file that names one
    // algorithm in the open and another under the passphrase is a file
    // that would have this build sign with a key nobody asked for.
    if (!std.mem.eql(u8, declared, hostkey.keyTypeName(key_type))) return error.PrivateKeyCorrupt;

    switch (key_type) {
        .ecdsa_p256, .ecdsa_p384, .ecdsa_p521 => {
            const curve = hostkey.curveOf(key_type).?;
            const curve_name = r.string() catch return error.PrivateKeyMalformed;
            const q = r.string() catch return error.PrivateKeyMalformed;
            const d = r.string() catch return error.PrivateKeyMalformed;
            const comment = r.string() catch return error.PrivateKeyMalformed;
            try checkPadding(r.rest());

            // The curve name is the type's own. A file that pairs one
            // with the other would have this build sign under a name the
            // server never saw.
            if (!std.mem.eql(u8, curve_name, ecdsa.curveName(curve))) return error.PrivateKeyCorrupt;

            // The public blob outside the encryption must be the one
            // these numbers give, for the reason the ed25519 case gives.
            var blob_storage: [max_public_blob_bytes]u8 = undefined;
            const blob = ecdsaBlob(&blob_storage, curve, q) catch return error.PrivateKeyCorrupt;
            if (!std.mem.eql(u8, blob, public_blob)) return error.PrivateKeyCorrupt;

            try loadEcdsa(out, curve, q, d);
            setPublic(out, public_blob, comment);
            try checkEcdsa(out);
        },
        .ed25519 => {
            const public = r.string() catch return error.PrivateKeyMalformed;
            const secret = r.string() catch return error.PrivateKeyMalformed;
            if (public.len != Ed25519.PublicKey.encoded_length) return error.PrivateKeyCorrupt;
            if (secret.len != Ed25519.SecretKey.encoded_length) return error.PrivateKeyCorrupt;
            // OpenSSH writes the seed and the public key, in that order,
            // as one 64 byte string. The second half must be the public
            // key that came with it.
            if (!std.mem.eql(u8, secret[32..64], public)) return error.PrivateKeyCorrupt;

            const comment = r.string() catch return error.PrivateKeyMalformed;
            try checkPadding(r.rest());

            // The public blob outside the encryption must hold the same
            // key. It is what a `publickey` request sends, and a mismatch
            // would send one key and sign with another.
            var blob_reader: wire.Reader = .init(public_blob);
            _ = blob_reader.string() catch return error.PrivateKeyMalformed;
            const blob_public = blob_reader.string() catch return error.PrivateKeyMalformed;
            if (!blob_reader.atEnd()) return error.PrivateKeyCorrupt;
            if (!std.mem.eql(u8, blob_public, public)) return error.PrivateKeyCorrupt;

            // **The pair is rebuilt from the seed and checked here, and
            // not by `KeyPair.fromSecretKey`.** That function checks the
            // two halves only when runtime safety is on, so a
            // `ReleaseFast` build would take a file whose halves do not
            // belong together and sign with a key the server was never
            // shown.
            var pair = Ed25519.KeyPair.generateDeterministic(secret[0..32].*) catch
                return error.PrivateKeyNotCanonical;
            // **This frame holds a copy of the secret key.** `out` gets
            // one of its own below, and this one has to go whichever way
            // the function leaves.
            defer std.crypto.secureZero(u8, &pair.secret_key.bytes);
            if (!std.mem.eql(u8, &pair.public_key.toBytes(), public)) {
                return error.PrivateKeyCorrupt;
            }

            out.secret = .{ .ed25519 = pair };
            setPublic(out, public_blob, comment);
        },
        .rsa => {
            const n = r.string() catch return error.PrivateKeyMalformed;
            const e = r.string() catch return error.PrivateKeyMalformed;
            const d = r.string() catch return error.PrivateKeyMalformed;
            // The three CRT values are not used. Each is read to reach the
            // comment, and the section is wiped by the caller.
            _ = r.string() catch return error.PrivateKeyMalformed;
            _ = r.string() catch return error.PrivateKeyMalformed;
            _ = r.string() catch return error.PrivateKeyMalformed;
            const comment = r.string() catch return error.PrivateKeyMalformed;
            try checkPadding(r.rest());

            // The public blob is `ssh-rsa`, e, n. It must hold the numbers
            // of the private section, for the reason the ed25519 case
            // gives.
            var blob_reader: wire.Reader = .init(public_blob);
            _ = blob_reader.string() catch return error.PrivateKeyMalformed;
            const blob_e = blob_reader.string() catch return error.PrivateKeyMalformed;
            const blob_n = blob_reader.string() catch return error.PrivateKeyMalformed;
            if (!blob_reader.atEnd()) return error.PrivateKeyCorrupt;
            if (!std.mem.eql(u8, blob_e, e)) return error.PrivateKeyCorrupt;
            if (!std.mem.eql(u8, blob_n, n)) return error.PrivateKeyCorrupt;

            try loadRsa(out, n, e, d);
            setPublic(out, public_blob, comment);
            try checkRsa(out);
        },
    }
}

/// Copies the public blob and the comment into `out`.
fn setPublic(out: *PrivateKey, public_blob: []const u8, comment: []const u8) void {
    @memcpy(out.public_blob_storage[0..public_blob.len], public_blob);
    out.public_blob_len = public_blob.len;
    const take = @min(comment.len, max_comment_bytes);
    @memcpy(out.comment_storage[0..take], comment[0..take]);
    out.comment_len = take;
    out.comment_truncated = comment.len > max_comment_bytes;
}

/// The magnitude of an `mpint` or a DER `INTEGER`, which share one rule:
/// two's complement, and a leading zero byte only in front of a byte with
/// the top bit set. A negative number, a zero, and a number with a useless
/// leading byte are all `PrivateKeyMalformed`.
fn magnitudeOf(bytes: []const u8) ParseError![]const u8 {
    if (bytes.len == 0) return error.PrivateKeyMalformed;
    if (bytes[0] >= 0x80) return error.PrivateKeyMalformed;
    if (bytes[0] != 0) return bytes;
    if (bytes.len < 2 or bytes[1] < 0x80) return error.PrivateKeyMalformed;
    return bytes[1..];
}

/// Puts the RSA numbers into `out`. The three inputs are in the `mpint`
/// form, with the sign byte if they need one.
///
/// `out` is untouched when this returns an error. On success it holds a
/// secret, and `checkRsa` wipes it when the self check fails.
fn loadRsa(out: *PrivateKey, n_mpint: []const u8, e_mpint: []const u8, d_mpint: []const u8) ParseError!void {
    const public = rsa.PublicKey.fromMpints(n_mpint, e_mpint) catch |err| return switch (err) {
        error.RsaModulusTooSmall, error.RsaModulusTooLarge => error.PrivateKeyRsaSizeUnsupported,
        else => error.PrivateKeyMalformed,
    };
    if (public.e.len > hostkey.max_exponent_bytes) return error.PrivateKeyMalformed;
    const d = try magnitudeOf(d_mpint);
    if (d.len > public.n.len) return error.PrivateKeyMalformed;

    out.secret = .{ .rsa = std.mem.zeroes(RsaSecret) };
    const s = &out.secret.rsa;
    @memcpy(s.n[0..public.n.len], public.n);
    s.n_len = public.n.len;
    @memcpy(s.e[0..public.e.len], public.e);
    s.e_len = public.e.len;
    @memcpy(s.d[0..d.len], d);
    s.d_len = d.len;
}

/// Signs and verifies once with the RSA key in `out`. A key whose numbers
/// do not belong together is wiped and refused.
fn checkRsa(out: *PrivateKey) ParseError!void {
    out.secret.rsa.view().check() catch {
        out.deinit();
        return error.PrivateKeyInconsistent;
    };
}

/// Puts the ECDSA key of `q` and `d_mpint` into `out`. `out` is untouched
/// when this returns an error.
fn loadEcdsa(out: *PrivateKey, curve: ecdsa.Curve, q: []const u8, d_mpint: []const u8) ParseError!void {
    _ = wire.mpintMagnitude(d_mpint) catch return error.PrivateKeyMalformed;
    var sk = ecdsa.secretFromParts(curve, q, d_mpint) catch |err| return switch (err) {
        error.PointInvalid, error.CurveMismatch => error.PrivateKeyNotCanonical,
        else => error.PrivateKeyInconsistent,
    };
    defer sk.deinit();
    out.secret = switch (curve) {
        .p256 => .{ .ecdsa_p256 = sk },
        .p384 => .{ .ecdsa_p384 = sk },
        .p521 => .{ .ecdsa_p521 = sk },
    };
}

/// Signs and verifies once with the ECDSA key in `out`. A key that does
/// not sign is wiped and refused.
fn checkEcdsa(out: *PrivateKey) ParseError!void {
    const sk = switch (out.secret) {
        .ecdsa_p256, .ecdsa_p384, .ecdsa_p521 => |*s| s,
        else => unreachable,
    };
    const message = "zurl self check";
    var storage: ecdsa_body_storage = undefined;
    const body = ecdsa.sign(sk, message, &storage) catch {
        out.deinit();
        return error.PrivateKeyInconsistent;
    };
    ecdsa.verify(&sk.public, message, body) catch {
        out.deinit();
        return error.PrivateKeyInconsistent;
    };
}

/// Writes the public blob of an ECDSA key: the type, the curve name, and
/// the point.
fn ecdsaBlob(storage: []u8, curve: ecdsa.Curve, q: []const u8) wire.WriteError![]u8 {
    var w: wire.Writer = .init(storage);
    try w.string(ecdsa.keyTypeName(curve));
    try w.string(ecdsa.curveName(curve));
    try w.string(q);
    return w.written();
}

comptime {
    // The blob of the largest curve fits the bound the RSA keys set.
    std.debug.assert(4 + ecdsa.keyTypeName(.p521).len + 4 + ecdsa.curveName(.p521).len + 4 + ecdsa.max_point_bytes <= max_public_blob_bytes);
}

/// Checks the padding run the format writes at the end of the section.
///
/// The bytes are 1, 2, 3, and so on, up to the cipher's block size. A run
/// of anything else means the section did not decrypt to what was written.
fn checkPadding(tail: []const u8) ParseError!void {
    // The padding never reaches a whole block. A longer run means a length
    // field inside the section was read wrong.
    if (tail.len >= 16) return error.PrivateKeyCorrupt;
    for (tail, 1..) |byte, expected| {
        if (byte != @as(u8, @intCast(expected))) return error.PrivateKeyCorrupt;
    }
}

/// The base64 body between the two PEM lines.
fn findBody(text: []const u8, begin_line: []const u8, end_line: []const u8) ParseError![]const u8 {
    const begin = std.mem.indexOf(u8, text, begin_line) orelse
        return error.PrivateKeyNotOpenSsh;
    const body_at = begin + begin_line.len;
    const end_offset = std.mem.indexOf(u8, text[body_at..], end_line) orelse
        return error.PrivateKeyNotOpenSsh;
    return text[body_at..][0..end_offset];
}

/// Whether the body of a PKCS#1 PEM file starts with the `Proc-Type`
/// header of RFC 1421 that says the key is encrypted.
fn isEncryptedPem(body: []const u8) bool {
    var lines = std.mem.tokenizeAny(u8, body, "\r\n");
    while (lines.next()) |line| {
        const trimmed = std.mem.trim(u8, line, " \t");
        if (std.mem.startsWith(u8, trimmed, "Proc-Type:")) {
            return std.mem.indexOf(u8, trimmed, "ENCRYPTED") != null;
        }
    }
    return false;
}

/// The content of the next DER element, which must have `tag`.
fn element(d: *der.Reader, tag: u8) ParseError![]const u8 {
    return d.element(tag) catch error.PrivateKeyMalformed;
}

/// Writes `ssh-rsa`, e, n, which is the public blob of a PKCS#1 key.
fn writePkcs1Blob(w: *wire.Writer, e: []const u8, n: []const u8) wire.WriteError!void {
    try w.string(hostkey.keyTypeName(.rsa));
    try w.string(e);
    try w.string(n);
}

/// Reads a PKCS#1 `RSAPrivateKey`, once the PEM wrapper and the base64
/// are off. `der` is read and never written, and the caller wipes it.
fn parsePkcs1(out: *PrivateKey, bytes: []const u8) ParseError!void {
    var outer: der.Reader = .{ .bytes = bytes };
    const body = try element(&outer, der.tag_sequence);
    if (!outer.atEnd()) return error.PrivateKeyMalformed;

    var d: der.Reader = .{ .bytes = body };
    const version = try element(&d, der.tag_integer);
    // Version 1 is the multi prime form, which no RSA key from
    // `ssh-keygen` has.
    if (version.len != 1 or version[0] != 0) return error.PrivateKeyMalformed;
    const n = try element(&d, der.tag_integer);
    const e = try element(&d, der.tag_integer);
    const private_exponent = try element(&d, der.tag_integer);
    // p, q, dp, dq and qinv. They are not used, and each must still be
    // a number.
    for (0..5) |_| _ = try magnitudeOf(try element(&d, der.tag_integer));
    if (!d.atEnd()) return error.PrivateKeyMalformed;

    try loadRsa(out, n, e, private_exponent);

    // The blob is built here and not read from the file, because a PKCS#1
    // file has none: `ssh-rsa`, e, n.
    var w: wire.Writer = .init(&out.public_blob_storage);
    writePkcs1Blob(&w, e, n) catch {
        out.deinit();
        return error.PrivateKeyTooLong;
    };
    out.public_blob_len = w.at;
    out.comment_len = 0;
    out.comment_truncated = false;
    try checkRsa(out);
}

/// The OID of each curve, as the content bytes of a DER `OBJECT IDENTIFIER`.
fn curveOfOid(oid: []const u8) ?ecdsa.Curve {
    const table = [_]struct { oid: []const u8, curve: ecdsa.Curve }{
        .{ .oid = "\x2a\x86\x48\xce\x3d\x03\x01\x07", .curve = .p256 },
        .{ .oid = "\x2b\x81\x04\x00\x22", .curve = .p384 },
        .{ .oid = "\x2b\x81\x04\x00\x23", .curve = .p521 },
    };
    for (table) |row| {
        if (std.mem.eql(u8, oid, row.oid)) return row.curve;
    }
    return null;
}

/// Reads a SEC1 `ECPrivateKey`, RFC 5915, once the PEM wrapper and the
/// base64 are off. `bytes` is read and never written, and the caller wipes
/// it.
///
/// The curve and the public point are both required. OpenSSH writes them,
/// and a key without the point cannot pass the self check.
fn parseSec1(out: *PrivateKey, bytes: []const u8) ParseError!void {
    var outer: der.Reader = .{ .bytes = bytes };
    const body = try element(&outer, der.tag_sequence);
    if (!outer.atEnd()) return error.PrivateKeyMalformed;

    var d: der.Reader = .{ .bytes = body };
    const version = try element(&d, der.tag_integer);
    if (version.len != 1 or version[0] != 1) return error.PrivateKeyMalformed;
    const private = try element(&d, der.tag_octet_string);

    var parameters: der.Reader = .{ .bytes = try element(&d, der.tag_context_0) };
    const oid = try element(&parameters, der.tag_oid);
    if (!parameters.atEnd()) return error.PrivateKeyMalformed;
    const curve = curveOfOid(oid) orelse return error.PrivateKeyAlgorithmUnsupported;

    var public: der.Reader = .{ .bytes = try element(&d, der.tag_context_1) };
    const q = public.bitString() catch return error.PrivateKeyMalformed;
    if (!public.atEnd() or !d.atEnd()) return error.PrivateKeyMalformed;

    // OpenSSL before 1.1.0 dropped the leading zero bytes of the scalar.
    if (private.len == 0 or private.len > ecdsa.scalarBytes(curve)) return error.PrivateKeyMalformed;

    // The scalar becomes an `mpint` for `ecdsa`: no leading zero bytes,
    // and one sign byte when the top bit is set.
    var mpint: [1 + ecdsa.max_scalar_bytes]u8 = undefined;
    defer std.crypto.secureZero(u8, &mpint);
    const magnitude = std.mem.trimStart(u8, private, "\x00");
    var len: usize = 0;
    if (magnitude.len != 0 and magnitude[0] >= 0x80) {
        mpint[0] = 0;
        len = 1;
    }
    @memcpy(mpint[len..][0..magnitude.len], magnitude);
    len += magnitude.len;

    try loadEcdsa(out, curve, q, mpint[0..len]);

    const blob = ecdsaBlob(&out.public_blob_storage, curve, q) catch {
        out.deinit();
        return error.PrivateKeyTooLong;
    };
    out.public_blob_len = blob.len;
    out.comment_len = 0;
    out.comment_truncated = false;
    try checkEcdsa(out);
}

/// How many base64 characters `body` holds.
fn countBase64(body: []const u8) usize {
    var total: usize = 0;
    for (body) |byte| {
        if (!isSpace(byte)) total += 1;
    }
    return total;
}

/// Copies the base64 characters of `body` into `out`, with the line
/// endings left behind.
fn gatherBase64(out: []u8, body: []const u8) void {
    var at: usize = 0;
    for (body) |byte| {
        if (isSpace(byte)) continue;
        out[at] = byte;
        at += 1;
    }
    std.debug.assert(at == out.len);
}

/// Whether `byte` is whitespace a PEM body may hold.
fn isSpace(byte: u8) bool {
    return byte == '\n' or byte == '\r' or byte == ' ' or byte == '\t';
}

const testing = std.testing;
const ecdsa_fixtures = @import("ecdsa_key_fixtures.zig");

/// An `ssh-ed25519` key `ssh-keygen -t ed25519 -N ""` wrote, with no
/// passphrase.
///
/// **This file came from OpenSSH and not from this build**, so it checks
/// the container grammar against the program that writes it.
pub const test_plain_key =
    \\-----BEGIN OPENSSH PRIVATE KEY-----
    \\b3BlbnNzaC1rZXktdjEAAAAABG5vbmUAAAAEbm9uZQAAAAAAAAABAAAAMwAAAAtzc2gtZW
    \\QyNTUxOQAAACCN+pB+R1cVn1bKynhV2VfdUGCxwz82bw0J0CVKxJpBVgAAAJhmdLzLZnS8
    \\ywAAAAtzc2gtZWQyNTUxOQAAACCN+pB+R1cVn1bKynhV2VfdUGCxwz82bw0J0CVKxJpBVg
    \\AAAECohTFPaYx4Ld8w+qZQKWtFa16+fuGlu6cdOGHoNzeREo36kH5HVxWfVsrKeFXZV91Q
    \\YLHDPzZvDQnQJUrEmkFWAAAAD3BsYWluQHp1cmwudGVzdAECAwQFBg==
    \\-----END OPENSSH PRIVATE KEY-----
    \\
;

/// The `.pub` file `ssh-keygen` wrote beside `test_plain_key`, without the
/// `ssh-ed25519 ` prefix and without the comment.
pub const test_plain_public_base64 =
    "AAAAC3NzaC1lZDI1NTE5AAAAII36kH5HVxWfVsrKeFXZV91QYLHDPzZvDQnQJUrEmkFW";

/// An `ssh-ed25519` key with a passphrase, `aes256-ctr` and `bcrypt` with
/// the 16 rounds `ssh-keygen` writes by default.
pub const test_encrypted_key =
    \\-----BEGIN OPENSSH PRIVATE KEY-----
    \\b3BlbnNzaC1rZXktdjEAAAAACmFlczI1Ni1jdHIAAAAGYmNyeXB0AAAAGAAAABCXNWcvV/
    \\Pu18s50BMo7pzHAAAAGAAAAAEAAAAzAAAAC3NzaC1lZDI1NTE5AAAAIL8W9MmdDo1EZb7R
    \\eHNwlfgbAWzHTVCzK7HSD2USOZO4AAAAkELpkg/yLzHz0zDNouE68WQYnSnR7ovx8RheL3
    \\ZKZWjl8XLvVUtVmZSxrO32dSYF2GgtI0xKGk2RdkRw/QHCI5ZIOhv+R5ij+192H5TrRgsd
    \\1b091wb6l+3F5L586wTZmCCa+TFHL3FZ3MtigUrHq4t+pzuCnM6FHx6YCW0Qs8+J+bTz8G
    \\wyltOU2rBxC1Vy6g==
    \\-----END OPENSSH PRIVATE KEY-----
    \\
;

/// The passphrase of `test_encrypted_key`.
pub const test_encrypted_passphrase = "correct horse battery staple";

/// The public half of `test_encrypted_key`, in base64.
pub const test_encrypted_public_base64 =
    "AAAAC3NzaC1lZDI1NTE5AAAAIL8W9MmdDo1EZb7ReHNwlfgbAWzHTVCzK7HSD2USOZO4";

/// The same key material as `test_encrypted_key`, with a different
/// passphrase and 8 rounds instead of 16, so the round count is read and
/// not assumed.
const test_encrypted_key_8 =
    \\-----BEGIN OPENSSH PRIVATE KEY-----
    \\b3BlbnNzaC1rZXktdjEAAAAACmFlczI1Ni1jdHIAAAAGYmNyeXB0AAAAGAAAABBwFP6/R9
    \\cqloLEmOIPPeQiAAAACAAAAAEAAAAzAAAAC3NzaC1lZDI1NTE5AAAAIHbuZNB5gAbZ90ws
    \\1/VdVjtePxEfB6kZ1pRByE31gRN8AAAAoMjxL6CCX2RPyJ1qqK65h4oQysmNstdMLEpuxx
    \\XQ1w5g0F4e24UZXeY8dBXOgE6ALyYVZ4md9OKXMKTeFcZwngRM8QN/RSGQHrEmvH9rbSsN
    \\b575J9ioTWEaekVF6sBlHOTxTeEkoW4Nq7aGUjpcHC1XKXZB+Fc2X26Jcu0eFeKHecOgY4
    \\4M7TxFiMJ+HXuGiBeftIb5Pi25g2rGino9YJY=
    \\-----END OPENSSH PRIVATE KEY-----
    \\
;

/// An RSA key `ssh-keygen -t rsa -b 2048 -N ""` wrote. See
/// `privatekey_fixtures.rsa_2048`.
pub const test_rsa_key = @import("privatekey_fixtures.zig").rsa_2048;

/// The public blob of `test_rsa_key`, in base64.
pub const test_rsa_public_base64 = @import("privatekey_fixtures.zig").rsa_2048_public_base64;

/// A P-256 key `ssh-keygen` wrote, with no passphrase.
pub const test_ecdsa_key = ecdsa_fixtures.plain_256;

/// A key of a type this build cannot sign with, so the refusal of a key
/// by name has a file to run on.
pub const test_unsupported_key = ecdsa_fixtures.dss;

/// The public key blob `test_plain_public_base64` holds, as bytes.
fn decodePublicBlob(out: []u8, text: []const u8) ![]u8 {
    const decoder = std.base64.standard.Decoder;
    const len = try decoder.calcSizeForSlice(text);
    try decoder.decode(out[0..len], text);
    return out[0..len];
}

test "a key ssh-keygen wrote with no passphrase reads, and its public half matches" {
    var key: PrivateKey = undefined;
    try parse(&key, testing.allocator, test_plain_key, null);
    defer key.deinit();

    try testing.expectEqual(hostkey.KeyType.ed25519, key.keyType());
    try testing.expectEqualStrings("plain@zurl.test", key.comment());
    try testing.expect(!key.comment_truncated);

    // **The blob must be the one the `.pub` file holds.** That file came
    // from `ssh-keygen`, so this checks the container against OpenSSH and
    // not against this build.
    var expected_storage: [128]u8 = undefined;
    const expected = try decodePublicBlob(&expected_storage, test_plain_public_base64);
    try testing.expectEqualSlices(u8, expected, key.publicBlob());

    // And the private half must produce the same public key.
    var blob_reader: wire.Reader = .init(key.publicBlob());
    try testing.expectEqualStrings("ssh-ed25519", try blob_reader.string());
    try testing.expectEqualSlices(u8, &key.secret.ed25519.public_key.toBytes(), try blob_reader.string());
}

test "an encrypted key reads with the right passphrase and refuses every other" {
    var key: PrivateKey = undefined;
    try parse(&key, testing.allocator, test_encrypted_key, test_encrypted_passphrase);
    defer key.deinit();
    try testing.expectEqualStrings("enc@zurl.test", key.comment());

    var expected_storage: [128]u8 = undefined;
    const expected = try decodePublicBlob(&expected_storage, test_encrypted_public_base64);
    try testing.expectEqualSlices(u8, expected, key.publicBlob());

    // **The two check integers are what catch a wrong passphrase.** One
    // character off is a different key, and the section decrypts to
    // nothing that matches.
    var wrong: PrivateKey = undefined;
    try testing.expectError(
        error.PrivateKeyPassphraseWrong,
        parse(&wrong, testing.allocator, test_encrypted_key, "correct horse battery stapl"),
    );
    try testing.expectError(
        error.PrivateKeyPassphraseWrong,
        parse(&wrong, testing.allocator, test_encrypted_key, "x"),
    );
    try testing.expectError(
        error.PrivateKeyPassphraseRequired,
        parse(&wrong, testing.allocator, test_encrypted_key, null),
    );
    try testing.expectError(
        error.PrivateKeyPassphraseRequired,
        parse(&wrong, testing.allocator, test_encrypted_key, ""),
    );
}

test "the round count comes out of the file and is never assumed" {
    // A second key with 8 rounds instead of the 16 `ssh-keygen` writes by
    // default. A reader with the count hard-coded opens one of these two
    // and not the other.
    var key: PrivateKey = undefined;
    try parse(&key, testing.allocator, test_encrypted_key_8, "pw");
    defer key.deinit();
    try testing.expectEqualStrings("rounds8@zurl.test", key.comment());
}

test "a key of a type this build cannot sign with is refused by name before any other work" {
    var key: PrivateKey = undefined;
    try testing.expectError(
        error.PrivateKeyAlgorithmUnsupported,
        parse(&key, testing.allocator, test_unsupported_key, null),
    );
}

test "every key type, cipher, and derivation this build refuses names a reason" {
    const key_types = [_][]const u8{
        "ssh-dss",
        "sk-ssh-ed25519@openssh.com",
        "sk-ecdsa-sha2-nistp256@openssh.com",
        "ssh-ed25519-cert-v01@openssh.com",
    };
    for (key_types) |key_type| {
        const reason = refusalFor(key_type) orelse return error.TestExpectedReason;
        try testing.expect(reason.len != 0);
        try testing.expectEqual(@as(?hostkey.KeyType, null), hostkey.keyTypeFromName(key_type));
    }
    try testing.expectEqual(@as(?[]const u8, null), refusalFor("ssh-ed25519"));
    try testing.expectEqual(@as(?[]const u8, null), refusalFor("made-up"));

    const ciphers = [_][]const u8{
        "aes128-ctr",
        "aes192-ctr",
        "aes128-cbc",
        "aes192-cbc",
        "aes256-cbc",
        "3des-cbc",
        "aes128-gcm@openssh.com",
        "aes256-gcm@openssh.com",
        "chacha20-poly1305@openssh.com",
    };
    for (ciphers) |name| {
        const reason = cipherRefusalFor(name) orelse return error.TestExpectedReason;
        try testing.expect(reason.len != 0);
    }
    try testing.expectEqual(@as(?[]const u8, null), cipherRefusalFor("aes256-ctr"));
    try testing.expectEqual(@as(?[]const u8, null), cipherRefusalFor("none"));

    const derivation = kdfRefusalFor("sha256") orelse return error.TestExpectedReason;
    try testing.expect(derivation.len != 0);
    try testing.expectEqual(@as(?[]const u8, null), kdfRefusalFor("bcrypt"));
}

test "a file that is not an openssh key is refused and never guessed at" {
    var key: PrivateKey = undefined;
    const gpa = testing.allocator;
    try testing.expectError(
        error.PrivateKeyNotOpenSsh,
        parse(&key, gpa, "", null),
    );
    try testing.expectError(
        error.PrivateKeyNotOpenSsh,
        parse(&key, gpa, "ssh-ed25519 AAAAC3Nz user@host\n", null),
    );
    // A PEM key of another kind.
    try testing.expectError(
        error.PrivateKeyNotOpenSsh,
        parse(&key, gpa, "-----BEGIN PRIVATE KEY-----\nMII=\n-----END PRIVATE KEY-----\n", null),
    );
    // The right first line and no last line.
    try testing.expectError(
        error.PrivateKeyNotOpenSsh,
        parse(&key, gpa, pem_begin ++ "\nAAAA\n", null),
    );
    // A body that is not base64.
    try testing.expectError(
        error.PrivateKeyBase64Invalid,
        parse(&key, gpa, pem_begin ++ "\n!!!!\n" ++ pem_end ++ "\n", null),
    );
    // Base64 that decodes to something with the wrong magic.
    try testing.expectError(
        error.PrivateKeyMagicWrong,
        parse(&key, gpa, pem_begin ++ "\nAAAAAAAAAAAAAAAAAAAAAAAA\n" ++ pem_end ++ "\n", null),
    );

    const long: [max_text_bytes + 1]u8 = @splat('a');
    try testing.expectError(error.PrivateKeyTooLong, parse(&key, gpa, &long, null));
}

test "a container that lies about a length is refused and never read past" {
    var key: PrivateKey = undefined;

    // The magic, then a string that claims more bytes than the container
    // holds.
    var storage: [64]u8 = undefined;
    @memcpy(storage[0..magic.len], magic);
    var w: wire.Writer = .init(storage[magic.len..]);
    try w.uint32(0xffff);
    const container = storage[0 .. magic.len + w.at];
    try testing.expectError(
        error.PrivateKeyMalformed,
        parseContainer(&key, container, null),
    );

    // A well formed container that names two keys.
    var two_storage: [128]u8 = undefined;
    @memcpy(two_storage[0..magic.len], magic);
    var two: wire.Writer = .init(two_storage[magic.len..]);
    try two.string("none");
    try two.string("none");
    try two.string("");
    try two.uint32(2);
    try testing.expectError(
        error.PrivateKeyCountUnsupported,
        parseContainer(&key, two_storage[0 .. magic.len + two.at], null),
    );
}

test "a damaged plain key is corrupt and never a wrong passphrase" {
    // **The two answers must not be confused.** A user with a plain key
    // that got damaged is told the file is broken, and a user with the
    // wrong passphrase is told the passphrase is wrong. Only an encrypted
    // key can give the second answer.
    var container_storage: [512]u8 = undefined;
    const container = try buildPlainContainer(&container_storage, .{ .break_check = true });
    var key: PrivateKey = undefined;
    try testing.expectError(
        error.PrivateKeyCorrupt,
        parseContainer(&key, container, null),
    );
}

test "the padding run at the end of a section is checked" {
    var container_storage: [512]u8 = undefined;
    var key: PrivateKey = undefined;

    const good = try buildPlainContainer(&container_storage, .{});
    try parseContainer(&key, good, null);
    key.deinit();

    const bad = try buildPlainContainer(&container_storage, .{ .break_padding = true });
    try testing.expectError(
        error.PrivateKeyCorrupt,
        parseContainer(&key, bad, null),
    );
}

test "a public blob that does not match the private half is refused" {
    // **A file that sends one key and signs with another would prove
    // nothing to a server.** The two halves are compared, both inside the
    // section and against the blob outside it.
    var container_storage: [512]u8 = undefined;
    var key: PrivateKey = undefined;

    const outer = try buildPlainContainer(&container_storage, .{ .break_outer_public = true });
    try testing.expectError(
        error.PrivateKeyCorrupt,
        parseContainer(&key, outer, null),
    );

    const inner = try buildPlainContainer(&container_storage, .{ .break_inner_public = true });
    try testing.expectError(
        error.PrivateKeyCorrupt,
        parseContainer(&key, inner, null),
    );

    const mismatch = try buildPlainContainer(&container_storage, .{ .break_type = true });
    try testing.expectError(
        error.PrivateKeyCorrupt,
        parseContainer(&key, mismatch, null),
    );
}

/// What one hand-built container gets wrong, for the tests above.
const Damage = struct {
    break_check: bool = false,
    break_padding: bool = false,
    break_outer_public: bool = false,
    break_inner_public: bool = false,
    break_type: bool = false,
};

/// Builds a plain `openssh-key-v1` container, with one field wrong.
fn buildPlainContainer(storage: []u8, damage: Damage) ![]u8 {
    const seed: [Ed25519.KeyPair.seed_length]u8 = @splat(0x77);
    const pair = try Ed25519.KeyPair.generateDeterministic(seed);

    var blob_storage: [64]u8 = undefined;
    var blob: wire.Writer = .init(&blob_storage);
    try blob.string("ssh-ed25519");
    var public = pair.public_key.toBytes();
    if (damage.break_outer_public) public[0] ^= 0x01;
    try blob.string(&public);

    var section_storage: [256]u8 = undefined;
    var section: wire.Writer = .init(&section_storage);
    try section.uint32(0x11223344);
    try section.uint32(if (damage.break_check) 0x11223345 else 0x11223344);
    try section.string(if (damage.break_type) "ssh-rsa" else "ssh-ed25519");
    var inner_public = pair.public_key.toBytes();
    if (damage.break_inner_public) inner_public[0] ^= 0x02;
    try section.string(&inner_public);
    try section.string(&pair.secret_key.toBytes());
    try section.string("built@zurl.test");
    const pad_len = (8 - section.at % 8) % 8;
    for (0..pad_len) |i| {
        try section.byte(if (damage.break_padding) 0xee else @intCast(i + 1));
    }

    @memcpy(storage[0..magic.len], magic);
    var w: wire.Writer = .init(storage[magic.len..]);
    try w.string("none");
    try w.string("none");
    try w.string("");
    try w.uint32(1);
    try w.string(blob.written());
    try w.string(section.written());
    return storage[0 .. magic.len + w.at];
}

test "a signature blob names the algorithm and carries the signature" {
    var key: PrivateKey = undefined;
    try parse(&key, testing.allocator, test_plain_key, null);
    defer key.deinit();

    var storage: [signer_seam.max_signature_bytes]u8 = undefined;
    const blob = try key.sign(.ssh_ed25519, "a message", &storage);

    var r: wire.Reader = .init(blob);
    try testing.expectEqualStrings("ssh-ed25519", try r.string());
    const signature_bytes = try r.string();
    try testing.expectEqual(Ed25519.Signature.encoded_length, signature_bytes.len);
    try testing.expect(r.atEnd());

    // The signature verifies under the public key the file carries, which
    // is the same check a server makes.
    const signature: Ed25519.Signature = .fromBytes(signature_bytes[0..64].*);
    try signature.verify("a message", key.secret.ed25519.public_key);
    try testing.expectError(
        error.SignatureVerificationFailed,
        signature.verify("another message", key.secret.ed25519.public_key),
    );

    // Ed25519 signatures are deterministic, so the same message signs to
    // the same bytes. A build that added noise would break a test that
    // compares two runs, and OpenSSH signs deterministically too.
    var second_storage: [signer_seam.max_signature_bytes]u8 = undefined;
    try testing.expectEqualSlices(u8, blob, try key.sign(.ssh_ed25519, "a message", &second_storage));

    var tiny: [8]u8 = undefined;
    try testing.expectError(error.NoSpaceLeft, key.sign(.ssh_ed25519, "a message", &tiny));
}

test "deinit leaves no key material behind" {
    // **A private key is a secret at rest and a secret in memory.** This
    // reads the bytes back after the wipe, which is the only way to show
    // the wipe happened.
    var key: PrivateKey = undefined;
    try parse(&key, testing.allocator, test_plain_key, null);
    const before = key.secret.ed25519.secret_key.bytes;
    try testing.expect(!std.mem.allEqual(u8, &before, 0));

    key.deinit();
    try testing.expect(std.mem.allEqual(u8, &key.secret.ed25519.secret_key.bytes, 0));
    try testing.expect(std.mem.allEqual(u8, &key.secret.ed25519.public_key.bytes, 0));
    try testing.expect(std.mem.allEqual(u8, &key.public_blob_storage, 0));
    try testing.expect(std.mem.allEqual(u8, &key.comment_storage, 0));
    try testing.expectEqual(@as(usize, 0), key.public_blob_len);
    try testing.expectEqual(@as(usize, 0), key.comment_len);
}

test "a derivation that asks for too many rounds is refused before it runs" {
    // **The file chooses the number of rounds and each one is real
    // work.** The bound is checked before the derivation starts.
    var storage: [256]u8 = undefined;
    @memcpy(storage[0..magic.len], magic);
    var w: wire.Writer = .init(storage[magic.len..]);
    try w.string("aes256-ctr");
    try w.string("bcrypt");
    var options_storage: [64]u8 = undefined;
    var options: wire.Writer = .init(&options_storage);
    try options.string("0123456789abcdef");
    try options.uint32(1_000_000);
    try w.string(options.written());
    try w.uint32(1);
    var blob_storage: [64]u8 = undefined;
    var blob: wire.Writer = .init(&blob_storage);
    try blob.string("ssh-ed25519");
    try blob.string(&@as([32]u8, @splat(0)));
    try w.string(blob.written());
    try w.string(&@as([16]u8, @splat(0)));

    var key: PrivateKey = undefined;
    try testing.expectError(
        error.PrivateKeyKdfRoundsOutOfRange,
        parseContainer(&key, storage[0 .. magic.len + w.at], "pw"),
    );
}

test "an encrypted key with a cipher or a derivation this build refuses says which" {
    var storage: [256]u8 = undefined;
    var key: PrivateKey = undefined;

    @memcpy(storage[0..magic.len], magic);
    var w: wire.Writer = .init(storage[magic.len..]);
    try w.string("aes256-cbc");
    try w.string("bcrypt");
    try w.string("");
    try w.uint32(1);
    var blob_storage: [64]u8 = undefined;
    var blob: wire.Writer = .init(&blob_storage);
    try blob.string("ssh-ed25519");
    try blob.string(&@as([32]u8, @splat(0)));
    try w.string(blob.written());
    try w.string(&@as([16]u8, @splat(0)));
    try testing.expectError(
        error.PrivateKeyCipherUnsupported,
        parseContainer(&key, storage[0 .. magic.len + w.at], "pw"),
    );

    var second: wire.Writer = .init(storage[magic.len..]);
    try second.string("aes256-ctr");
    try second.string("sha256");
    try second.string("");
    try second.uint32(1);
    try second.string(blob.written());
    try second.string(&@as([16]u8, @splat(0)));
    try testing.expectError(
        error.PrivateKeyKdfUnsupported,
        parseContainer(&key, storage[0 .. magic.len + second.at], "pw"),
    );
}

const fixtures = @import("privatekey_fixtures.zig");

/// Signs with `key` and checks the signature the way a server does.
fn expectRsaSignature(key: *const PrivateKey, algorithm: hostkey.Algorithm) !void {
    const message = "a message";
    var storage: [signer_seam.max_signature_bytes]u8 = undefined;
    const signer = key.signer();
    try testing.expectEqual(hostkey.KeyType.rsa, signer.key_type);
    const blob = try signer.sign(signer.ctx, algorithm, message, &storage);

    const public = try hostkey.parse(key.publicBlob(), algorithm);
    try hostkey.verify(public, algorithm, blob, message);
    var r: wire.Reader = .init(blob);
    try testing.expectEqualStrings(hostkey.name(algorithm), try r.string());
}

test "an rsa 2048 key reads and signs with both rsa-sha2 algorithms" {
    var key: PrivateKey = undefined;
    try parse(&key, testing.allocator, fixtures.rsa_2048, null);
    defer key.deinit();
    try testing.expectEqualStrings("rsa2048@zurl.test", key.comment());

    var expected_storage: [512]u8 = undefined;
    const expected = try decodePublicBlob(&expected_storage, fixtures.rsa_2048_public_base64);
    try testing.expectEqualSlices(u8, expected, key.publicBlob());

    try expectRsaSignature(&key, .rsa_sha2_512);
    try expectRsaSignature(&key, .rsa_sha2_256);
}

test "an rsa 4096 key reads and signs" {
    var key: PrivateKey = undefined;
    try parse(&key, testing.allocator, fixtures.rsa_4096, null);
    defer key.deinit();

    var expected_storage: [1024]u8 = undefined;
    const expected = try decodePublicBlob(&expected_storage, fixtures.rsa_4096_public_base64);
    try testing.expectEqualSlices(u8, expected, key.publicBlob());
    try expectRsaSignature(&key, .rsa_sha2_512);
}

test "an encrypted rsa key reads with the passphrase and refuses a wrong one" {
    var key: PrivateKey = undefined;
    try parse(&key, testing.allocator, fixtures.rsa_encrypted, fixtures.rsa_encrypted_passphrase);
    defer key.deinit();
    try testing.expectEqualStrings("enc@zurl.test", key.comment());

    var expected_storage: [512]u8 = undefined;
    const expected = try decodePublicBlob(&expected_storage, fixtures.rsa_encrypted_public_base64);
    try testing.expectEqualSlices(u8, expected, key.publicBlob());
    try expectRsaSignature(&key, .rsa_sha2_256);

    var wrong: PrivateKey = undefined;
    try testing.expectError(
        error.PrivateKeyPassphraseWrong,
        parse(&wrong, testing.allocator, fixtures.rsa_encrypted, "fixtur"),
    );
    try testing.expectError(
        error.PrivateKeyPassphraseRequired,
        parse(&wrong, testing.allocator, fixtures.rsa_encrypted, null),
    );
}

test "a pkcs1 pem key gives the public blob of the same key in the openssh form" {
    var pem: PrivateKey = undefined;
    try parse(&pem, testing.allocator, fixtures.rsa_pem, null);
    defer pem.deinit();
    var openssh: PrivateKey = undefined;
    try parse(&openssh, testing.allocator, fixtures.rsa_pem_openssh, null);
    defer openssh.deinit();

    try testing.expectEqualSlices(u8, openssh.publicBlob(), pem.publicBlob());
    var expected_storage: [512]u8 = undefined;
    const expected = try decodePublicBlob(&expected_storage, fixtures.rsa_pem_public_base64);
    try testing.expectEqualSlices(u8, expected, pem.publicBlob());
    try testing.expectEqual(@as(usize, 0), pem.comment().len);
    try expectRsaSignature(&pem, .rsa_sha2_512);
}

test "an encrypted pem key is refused by name and the reason says what to run" {
    var key: PrivateKey = undefined;
    try testing.expectError(
        error.PrivateKeyPemEncrypted,
        parse(&key, testing.allocator, fixtures.rsa_pem_encrypted, "fixture"),
    );
    try testing.expect(std.mem.indexOf(u8, pem_encrypted_reason, "ssh-keygen -p -f") != null);
}

/// What one hand-built RSA container gets wrong, for the tests below.
const RsaDamage = struct {
    flip_d: bool = false,
    flip_outer_n: bool = false,
    small_modulus: bool = false,
};

/// Builds a plain `openssh-key-v1` container for the RSA key `source`
/// holds, with one field wrong.
fn buildRsaContainer(storage: []u8, source: *const PrivateKey, damage: RsaDamage) ![]u8 {
    const s = &source.secret.rsa;
    var n_storage: [rsa.max_modulus_bytes]u8 = undefined;
    var n: []const u8 = s.n[0..s.n_len];
    if (damage.small_modulus) {
        // 512 bits, odd, and top bit set.
        @memset(n_storage[0..64], 0xff);
        n = n_storage[0..64];
    }
    var d_storage: [rsa.max_modulus_bytes]u8 = undefined;
    @memcpy(d_storage[0..s.d_len], s.d[0..s.d_len]);
    if (damage.flip_d) d_storage[s.d_len - 1] ^= 0x02;
    const d = d_storage[0..s.d_len];
    const e = s.e[0..s.e_len];

    var blob_storage: [max_public_blob_bytes]u8 = undefined;
    var blob: wire.Writer = .init(&blob_storage);
    try blob.string("ssh-rsa");
    try blob.mpint(e);
    if (damage.flip_outer_n) {
        var bent: [rsa.max_modulus_bytes]u8 = undefined;
        @memcpy(bent[0..n.len], n);
        bent[n.len - 1] ^= 0x02;
        try blob.mpint(bent[0..n.len]);
    } else {
        try blob.mpint(n);
    }

    var section_storage: [4 * rsa.max_modulus_bytes]u8 = undefined;
    var section: wire.Writer = .init(&section_storage);
    try section.uint32(0x11223344);
    try section.uint32(0x11223344);
    try section.string("ssh-rsa");
    try section.mpint(n);
    try section.mpint(e);
    try section.mpint(d);
    // iqmp, p and q are read and never used.
    for (0..3) |_| try section.mpint("\x07");
    try section.string("built@zurl.test");
    const pad_len = (8 - section.at % 8) % 8;
    for (0..pad_len) |i| try section.byte(@intCast(i + 1));

    @memcpy(storage[0..magic.len], magic);
    var w: wire.Writer = .init(storage[magic.len..]);
    try w.string("none");
    try w.string("none");
    try w.string("");
    try w.uint32(1);
    try w.string(blob.written());
    try w.string(section.written());
    std.crypto.secureZero(u8, &d_storage);
    std.crypto.secureZero(u8, &section_storage);
    return storage[0 .. magic.len + w.at];
}

test "a hand built rsa container reads, and one wrong field is refused by name" {
    var source: PrivateKey = undefined;
    try parse(&source, testing.allocator, fixtures.rsa_2048, null);
    defer source.deinit();
    var storage: [8192]u8 = undefined;
    defer std.crypto.secureZero(u8, &storage);

    var key: PrivateKey = undefined;
    try parseContainer(&key, try buildRsaContainer(&storage, &source, .{}), null);
    try testing.expectEqualSlices(u8, source.publicBlob(), key.publicBlob());
    try testing.expectEqualStrings("built@zurl.test", key.comment());
    key.deinit();

    // The outer blob and the private section name two different moduli.
    try testing.expectError(
        error.PrivateKeyCorrupt,
        parseContainer(&key, try buildRsaContainer(&storage, &source, .{ .flip_outer_n = true }), null),
    );
    try testing.expectError(
        error.PrivateKeyRsaSizeUnsupported,
        parseContainer(&key, try buildRsaContainer(&storage, &source, .{ .small_modulus = true }), null),
    );
}

test "an rsa container whose d changed by one bit fails the self check and leaves nothing behind" {
    var source: PrivateKey = undefined;
    try parse(&source, testing.allocator, fixtures.rsa_2048, null);
    defer source.deinit();
    var storage: [8192]u8 = undefined;
    defer std.crypto.secureZero(u8, &storage);

    var key: PrivateKey = undefined;
    try testing.expectError(
        error.PrivateKeyInconsistent,
        parseContainer(&key, try buildRsaContainer(&storage, &source, .{ .flip_d = true }), null),
    );
    // **A key that failed its check is wiped before the error leaves.**
    try testing.expect(std.mem.allEqual(u8, std.mem.asBytes(&key.secret.rsa), 0));
    try testing.expect(std.mem.allEqual(u8, &key.public_blob_storage, 0));
}

test "deinit leaves no rsa key material behind" {
    var key: PrivateKey = undefined;
    try parse(&key, testing.allocator, fixtures.rsa_2048, null);
    try testing.expect(!std.mem.allEqual(u8, key.secret.rsa.d[0..key.secret.rsa.d_len], 0));

    key.deinit();
    try testing.expect(std.mem.allEqual(u8, std.mem.asBytes(&key.secret.rsa), 0));
    try testing.expect(std.mem.allEqual(u8, &key.public_blob_storage, 0));
    try testing.expect(std.mem.allEqual(u8, &key.comment_storage, 0));
    try testing.expectEqual(@as(usize, 0), key.public_blob_len);
}

test "a key signs only with the algorithms of its own type" {
    var rsa_key: PrivateKey = undefined;
    try parse(&rsa_key, testing.allocator, fixtures.rsa_2048, null);
    defer rsa_key.deinit();
    var ed_key: PrivateKey = undefined;
    try parse(&ed_key, testing.allocator, test_plain_key, null);
    defer ed_key.deinit();

    var storage: [signer_seam.max_signature_bytes]u8 = undefined;
    const rsa_signer = rsa_key.signer();
    try testing.expectError(
        error.SignatureFailed,
        rsa_signer.sign(rsa_signer.ctx, .ssh_ed25519, "a message", &storage),
    );
    const ed_signer = ed_key.signer();
    try testing.expectEqual(hostkey.KeyType.ed25519, ed_signer.key_type);
    try testing.expectError(
        error.SignatureFailed,
        ed_signer.sign(ed_signer.ctx, .rsa_sha2_512, "a message", &storage),
    );
    try testing.expectError(
        error.SignatureFailed,
        ed_signer.sign(ed_signer.ctx, .rsa_sha2_256, "a message", &storage),
    );
}

/// The DER of `fixtures.rsa_pem`, into `storage`.
fn pemDer(storage: []u8) ![]u8 {
    return pemBytes(storage, fixtures.rsa_pem, pem_rsa_begin, pem_rsa_end);
}

/// The bytes under the base64 of a PEM file, into `storage`.
fn pemBytes(storage: []u8, file: []const u8, begin: []const u8, end: []const u8) ![]u8 {
    const body = try findBody(file, begin, end);
    var text: [4096]u8 = undefined;
    var at: usize = 0;
    for (body) |byte| {
        if (isSpace(byte)) continue;
        text[at] = byte;
        at += 1;
    }
    const decoder = std.base64.standard.Decoder;
    const len = try decoder.calcSizeForSlice(text[0..at]);
    try decoder.decode(storage[0..len], text[0..at]);
    return storage[0..len];
}

test "a pkcs1 structure that is not definite length der is refused" {
    var storage: [2048]u8 = undefined;
    defer std.crypto.secureZero(u8, &storage);
    const bytes = try pemDer(&storage);
    var key: PrivateKey = undefined;

    // The control: the file as it is.
    try parsePkcs1(&key, bytes);
    key.deinit();

    // The layout this test edits: SEQUENCE with a two byte length,
    // INTEGER 0, and then the INTEGER of n, whose content starts with the
    // sign byte.
    try testing.expectEqualSlices(u8, &.{ 0x30, 0x82 }, bytes[0..2]);
    try testing.expectEqualSlices(u8, &.{ 0x02, 0x01, 0x00, 0x02, 0x82 }, bytes[4..9]);
    try testing.expectEqual(@as(u8, 0), bytes[11]);
    try testing.expect(bytes[12] >= 0x80);

    var edit: [2048]u8 = undefined;
    defer std.crypto.secureZero(u8, &edit);

    @memcpy(edit[0..bytes.len], bytes);
    edit[1] = 0x80;
    try testing.expectError(error.PrivateKeyMalformed, parsePkcs1(&key, edit[0..bytes.len]));

    @memcpy(edit[0..bytes.len], bytes);
    edit[6] = 1;
    try testing.expectError(error.PrivateKeyMalformed, parsePkcs1(&key, edit[0..bytes.len]));

    @memcpy(edit[0..bytes.len], bytes);
    edit[bytes.len] = 0;
    try testing.expectError(error.PrivateKeyMalformed, parsePkcs1(&key, edit[0 .. bytes.len + 1]));

    try testing.expectError(error.PrivateKeyMalformed, parsePkcs1(&key, bytes[0 .. bytes.len - 1]));

    // A leading zero byte that the number does not need.
    @memcpy(edit[0..bytes.len], bytes);
    edit[12] = 0x01;
    try testing.expectError(error.PrivateKeyMalformed, parsePkcs1(&key, edit[0..bytes.len]));

    // A negative n.
    @memcpy(edit[0..bytes.len], bytes);
    edit[11] = 0x80;
    try testing.expectError(error.PrivateKeyMalformed, parsePkcs1(&key, edit[0..bytes.len]));
}

test "a pkcs1 key whose d changed by one bit fails the self check" {
    var storage: [2048]u8 = undefined;
    defer std.crypto.secureZero(u8, &storage);
    const bytes = try pemDer(&storage);

    // d follows n and e. n is 0x0101 bytes after a four byte header at
    // offset 7, and e is a three byte number.
    const d_header = 7 + 4 + 0x101 + (2 + 3);
    try testing.expectEqualSlices(u8, &.{ 0x02, 0x82 }, bytes[d_header..][0..2]);
    const d_end = d_header + 4 + (@as(usize, bytes[d_header + 2]) << 8 | bytes[d_header + 3]);
    storage[d_end - 1] ^= 0x02;

    var key: PrivateKey = undefined;
    try testing.expectError(error.PrivateKeyInconsistent, parsePkcs1(&key, bytes));
}

const CurveCase = struct {
    key_type: hostkey.KeyType,
    algorithm: hostkey.Algorithm,
    plain: []const u8,
    plain_public: []const u8,
    encrypted: []const u8,
    encrypted_public: []const u8,
    pem: []const u8,
};

const curve_cases = [_]CurveCase{
    .{
        .key_type = .ecdsa_p256,
        .algorithm = .ecdsa_sha2_nistp256,
        .plain = ecdsa_fixtures.plain_256,
        .plain_public = ecdsa_fixtures.plain_256_public_base64,
        .encrypted = ecdsa_fixtures.enc_256,
        .encrypted_public = ecdsa_fixtures.enc_256_public_base64,
        .pem = ecdsa_fixtures.pem_256,
    },
    .{
        .key_type = .ecdsa_p384,
        .algorithm = .ecdsa_sha2_nistp384,
        .plain = ecdsa_fixtures.plain_384,
        .plain_public = ecdsa_fixtures.plain_384_public_base64,
        .encrypted = ecdsa_fixtures.enc_384,
        .encrypted_public = ecdsa_fixtures.enc_384_public_base64,
        .pem = ecdsa_fixtures.pem_384,
    },
    .{
        .key_type = .ecdsa_p521,
        .algorithm = .ecdsa_sha2_nistp521,
        .plain = ecdsa_fixtures.plain_521,
        .plain_public = ecdsa_fixtures.plain_521_public_base64,
        .encrypted = ecdsa_fixtures.enc_521,
        .encrypted_public = ecdsa_fixtures.enc_521_public_base64,
        .pem = ecdsa_fixtures.pem_521,
    },
};

/// Signs with `key` and checks the signature against the public blob the
/// key carries.
fn expectEcdsaSignature(key: *const PrivateKey, algorithm: hostkey.Algorithm) !void {
    var storage: [signer_seam.max_signature_bytes]u8 = undefined;
    const message = "a message to sign";
    const blob = try key.sign(algorithm, message, &storage);
    var r: wire.Reader = .init(blob);
    try testing.expectEqualStrings(hostkey.name(algorithm), try r.string());
    const body = try r.string();
    try testing.expect(r.atEnd());

    var blob_reader: wire.Reader = .init(key.publicBlob());
    const type_name = try blob_reader.string();
    const curve_name = try blob_reader.string();
    const q = try blob_reader.string();
    try testing.expect(blob_reader.atEnd());
    const curve = hostkey.curveOf(hostkey.keyTypeOf(algorithm)).?;
    try testing.expectEqualStrings(ecdsa.keyTypeName(curve), type_name);
    const public = try ecdsa.parsePublic(curve, curve_name, q);
    try ecdsa.verify(&public, message, body);
}

fn expectPublicBase64(key: *const PrivateKey, base64: []const u8) !void {
    var storage: [256]u8 = undefined;
    const decoder = std.base64.standard.Decoder;
    const blob = storage[0..try decoder.calcSizeForSlice(base64)];
    try decoder.decode(blob, base64);
    try testing.expectEqualSlices(u8, blob, key.publicBlob());
}

test "an openssh ecdsa key of each curve reads and signs" {
    for (curve_cases) |c| {
        var key: PrivateKey = undefined;
        try parse(&key, testing.allocator, c.plain, null);
        defer key.deinit();
        try testing.expectEqual(c.key_type, key.keyType());
        try expectPublicBase64(&key, c.plain_public);
        try expectEcdsaSignature(&key, c.algorithm);
    }
}

test "an encrypted openssh ecdsa key of each curve reads with the passphrase only" {
    for (curve_cases) |c| {
        var key: PrivateKey = undefined;
        try parse(&key, testing.allocator, c.encrypted, "pass");
        defer key.deinit();
        try expectPublicBase64(&key, c.encrypted_public);
        try expectEcdsaSignature(&key, c.algorithm);

        var other: PrivateKey = undefined;
        try testing.expectError(error.PrivateKeyPassphraseWrong, parse(&other, testing.allocator, c.encrypted, "wrong"));
        try testing.expectError(error.PrivateKeyPassphraseRequired, parse(&other, testing.allocator, c.encrypted, null));
    }
}

test "a sec1 pem key of each curve gives the public blob of the openssh form" {
    for (curve_cases) |c| {
        var key: PrivateKey = undefined;
        try parse(&key, testing.allocator, c.pem, null);
        defer key.deinit();
        try testing.expectEqual(c.key_type, key.keyType());
        try expectPublicBase64(&key, c.plain_public);
        try testing.expectEqual(@as(usize, 0), key.comment().len);
        try expectEcdsaSignature(&key, c.algorithm);
    }
}

test "an encrypted sec1 pem key is refused by name" {
    var key: PrivateKey = undefined;
    try testing.expectError(
        error.PrivateKeyPemEncrypted,
        parse(&key, testing.allocator, ecdsa_fixtures.pem_256_encrypted, null),
    );
    try testing.expectError(
        error.PrivateKeyPemEncrypted,
        parse(&key, testing.allocator, ecdsa_fixtures.pem_256_encrypted, "passw"),
    );
}

/// The SEC1 DER of the P-256 fixture. The layout is SEQUENCE, INTEGER 1,
/// OCTET STRING of 32 bytes, `[0]` with the OID, and `[1]` with the point.
fn sec1Der(storage: []u8) ![]u8 {
    const bytes = try pemBytes(storage, ecdsa_fixtures.pem_256, pem_ec_begin, pem_ec_end);
    try testing.expectEqual(@as(usize, 121), bytes.len);
    try testing.expectEqualSlices(u8, &.{ 0x30, 0x77, 0x02, 0x01, 0x01, 0x04, 0x20 }, bytes[0..7]);
    try testing.expectEqualSlices(u8, &.{ 0xa0, 0x0a, 0x06, 0x08 }, bytes[39..43]);
    try testing.expectEqualSlices(u8, &.{ 0xa1, 0x44, 0x03, 0x42, 0x00, 0x04 }, bytes[51..57]);
    return bytes;
}

test "a sec1 structure that is wrong in one field is refused by name" {
    var storage: [512]u8 = undefined;
    defer std.crypto.secureZero(u8, &storage);
    const bytes = try sec1Der(&storage);
    var key: PrivateKey = undefined;

    // The control: the file as it is.
    try parseSec1(&key, bytes);
    key.deinit();

    var edit: [512]u8 = undefined;
    defer std.crypto.secureZero(u8, &edit);

    // Version 2.
    @memcpy(edit[0..bytes.len], bytes);
    edit[4] = 2;
    try testing.expectError(error.PrivateKeyMalformed, parseSec1(&key, edit[0..bytes.len]));

    // A curve this build has no OID for. The last byte of the OID of
    // P-256 is 7, and 8 is not a curve.
    @memcpy(edit[0..bytes.len], bytes);
    edit[50] = 0x08;
    try testing.expectError(error.PrivateKeyAlgorithmUnsupported, parseSec1(&key, edit[0..bytes.len]));

    // No `[1]` and no point. The outer length goes down by 70.
    @memcpy(edit[0..bytes.len], bytes);
    edit[1] = 0x77 - 70;
    try testing.expectError(error.PrivateKeyMalformed, parseSec1(&key, edit[0..51]));

    // No `[0]` and no curve.
    @memcpy(edit[0..39], bytes[0..39]);
    @memcpy(edit[39 .. bytes.len - 12], bytes[51..]);
    edit[1] = 0x77 - 12;
    try testing.expectError(error.PrivateKeyMalformed, parseSec1(&key, edit[0 .. bytes.len - 12]));

    // A scalar of the wrong width.
    @memcpy(edit[0..bytes.len], bytes);
    edit[6] = 0x1f;
    try testing.expectError(error.PrivateKeyMalformed, parseSec1(&key, edit[0..bytes.len]));

    // Bytes behind the structure.
    @memcpy(edit[0..bytes.len], bytes);
    edit[bytes.len] = 0;
    try testing.expectError(error.PrivateKeyMalformed, parseSec1(&key, edit[0 .. bytes.len + 1]));

    // A point that is not on the curve.
    @memcpy(edit[0..bytes.len], bytes);
    edit[bytes.len - 1] ^= 1;
    try testing.expectError(error.PrivateKeyNotCanonical, parseSec1(&key, edit[0..bytes.len]));

    // A scalar that does not give the point.
    @memcpy(edit[0..bytes.len], bytes);
    edit[38] ^= 1;
    try testing.expectError(error.PrivateKeyInconsistent, parseSec1(&key, edit[0..bytes.len]));
}

test "an openssh ecdsa container whose curve name or point is wrong is refused" {
    var storage: [512]u8 = undefined;
    defer std.crypto.secureZero(u8, &storage);
    const container = try pemBytes(&storage, ecdsa_fixtures.plain_256, pem_begin, pem_end);
    var key: PrivateKey = undefined;
    var copy: [512]u8 = undefined;
    defer std.crypto.secureZero(u8, &copy);

    // The control.
    @memcpy(copy[0..container.len], container);
    try parseContainer(&key, copy[0..container.len], null);
    key.deinit();

    // The curve name in the private section, which is the last one.
    @memcpy(copy[0..container.len], container);
    const curve_at = std.mem.lastIndexOf(u8, container, "nistp256").?;
    @memcpy(copy[curve_at..][0..8], "nistp384");
    try testing.expectError(error.PrivateKeyCorrupt, parseContainer(&key, copy[0..container.len], null));

    // The curve name in the public blob, which the section must match.
    @memcpy(copy[0..container.len], container);
    const blob_curve_at = std.mem.indexOf(u8, container, "\x00\x00\x00\x08nistp256").? + 4;
    @memcpy(copy[blob_curve_at..][0..8], "nistp384");
    try testing.expectError(error.PrivateKeyCorrupt, parseContainer(&key, copy[0..container.len], null));

    // A point in the section that is not the one in the public blob.
    @memcpy(copy[0..container.len], container);
    const q_at = std.mem.lastIndexOf(u8, container, "\x00\x00\x00\x41\x04").? + 4;
    copy[q_at + 64] ^= 1;
    try testing.expectError(error.PrivateKeyCorrupt, parseContainer(&key, copy[0..container.len], null));

    // A private scalar that does not give the point.
    @memcpy(copy[0..container.len], container);
    const d_len = std.mem.readInt(u32, container[q_at + 65 ..][0..4], .big);
    copy[q_at + 65 + 4 + d_len - 1] ^= 1;
    try testing.expectError(error.PrivateKeyInconsistent, parseContainer(&key, copy[0..container.len], null));
}

test "deinit leaves no ecdsa key material behind" {
    var key: PrivateKey = undefined;
    try parse(&key, testing.allocator, ecdsa_fixtures.plain_521, null);
    key.deinit();
    for (key.secret.ecdsa_p521.d) |byte| try testing.expectEqual(@as(u8, 0), byte);
    try testing.expectEqual(@as(usize, 0), key.public_blob_len);
}

test "an ecdsa key signs only with the algorithm of its own curve" {
    var key: PrivateKey = undefined;
    try parse(&key, testing.allocator, ecdsa_fixtures.plain_384, null);
    defer key.deinit();
    var storage: [signer_seam.max_signature_bytes]u8 = undefined;
    const s = key.signer();
    try testing.expectEqual(hostkey.KeyType.ecdsa_p384, s.key_type);
    for ([_]hostkey.Algorithm{ .ecdsa_sha2_nistp256, .ecdsa_sha2_nistp521, .ssh_ed25519, .rsa_sha2_512 }) |wrong| {
        try testing.expectError(error.SignatureFailed, s.sign(s.ctx, wrong, "a message", &storage));
    }
    _ = try s.sign(s.ctx, .ecdsa_sha2_nistp384, "a message", &storage);
}

test "a sec1 scalar with its leading zero byte dropped reads and signs" {
    var storage: [512]u8 = undefined;
    defer std.crypto.secureZero(u8, &storage);
    const bytes = try pemBytes(&storage, ecdsa_fixtures.pem_521_leading_zero, pem_ec_begin, pem_ec_end);
    try testing.expectEqualSlices(u8, &.{ 0x30, 0x81, 0xdc, 0x02, 0x01, 0x01, 0x04, 0x42, 0x00 }, bytes[0..9]);

    var full: PrivateKey = undefined;
    try parseSec1(&full, bytes);
    defer full.deinit();

    // The same key with the scalar one byte shorter.
    var short: [512]u8 = undefined;
    defer std.crypto.secureZero(u8, &short);
    @memcpy(short[0..8], bytes[0..8]);
    @memcpy(short[8 .. bytes.len - 1], bytes[9..]);
    short[2] = 0xdb;
    short[7] = 0x41;
    var key: PrivateKey = undefined;
    try parseSec1(&key, short[0 .. bytes.len - 1]);
    defer key.deinit();
    try testing.expectEqualSlices(u8, full.publicBlob(), key.publicBlob());
    try expectEcdsaSignature(&key, .ecdsa_sha2_nistp521);

    // An empty scalar and one longer than the curve are refused.
    short[7] = 0x00;
    var tight: [512]u8 = undefined;
    @memcpy(tight[0..8], short[0..8]);
    @memcpy(tight[8..][0 .. bytes.len - 1 - 8 - 0x41], short[8 + 0x41 .. bytes.len - 1]);
    tight[2] = 0xdb - 0x41;
    try testing.expectError(error.PrivateKeyMalformed, parseSec1(&key, tight[0 .. bytes.len - 1 - 0x41]));
}
