//! One connection to an SSH agent, over a unix domain socket.
//!
//! **This is what lets a program authenticate without ever reading a key
//! file.** The agent holds the private keys. This process asks it what keys
//! it has, keeps the ones it can use, and asks for a signature over the
//! bytes RFC 4252 section 7 covers. No secret crosses the socket in either
//! direction, and nothing here can wipe a key because nothing here holds
//! one.
//!
//! `zurl_ssh.agent` owns the bytes, `zurl_net.unix` owns the dial, and
//! this file is the two together plus the state one exchange needs. The
//! signature it gets back reaches `zurl_ssh.Authenticator` through
//! `zurl_ssh.signer.Signer`, so the authenticator runs the same code for
//! an agent key and for a key on disk.
//!
//! **An `AgentClient` must not move once `connect` has run**, the rule
//! `zurl_ssh.Authenticator` and `zurl_ssh.Transport` each keep. Every
//! `Signer` this hands out points into this value, and so does every key
//! `listIdentities` kept, so a copy taken after the dial reads the wrong
//! memory.
//!
//! **Allocate it, and do not put it on the stack.** It carries
//! `max_answer_bytes` and `max_request_bytes` inline, which is tens of
//! kilobytes, and a frame that cannot hold it is a stack overflow and not
//! a fault a caller can read. The two rules above are rules and not
//! advice: breaking either is memory corruption rather than an error, so
//! nothing at run time will tell you that you did.
//!
//! A caller wires one up like this:
//!
//!     var client: zurl_ssh.AgentClient = undefined;
//!     try client.connect(io, socket_path, .{});
//!     defer client.close();
//!     _ = try client.listIdentities();
//!     authenticator.init(transport, .{
//!         .user = "git",
//!         .signers = client.signers(),
//!     });
//!
//! **The caller passes the socket path, and this file reads no environment
//! variable.** `SSH_AUTH_SOCK` is the convention and
//! `zurl_ssh.agent.auth_socket_variable` names it, but the read belongs to
//! the program. `zurl_core.proxy.Env` and `zurl.proxyFromEnv` divide the
//! proxy variables the same way and for the same reason: a library that
//! read the environment itself would reach past a development shell that
//! curated it.
//!
//! **An RSA key signs with `rsa-sha2-512` or `rsa-sha2-256`.** The agent
//! signs, so this build needs no RSA signer for an agent key. It sends the
//! flag that agrees with the algorithm, and it never asks for `ssh-rsa`
//! with SHA-1.

const AgentClient = @This();

const std = @import("std");
const zurl_net = @import("zurl-net");

const Authenticator = @import("Authenticator.zig");
const agent = @import("agent.zig");
const hostkey = @import("hostkey.zig");
const signer_seam = @import("signer.zig");
const wire = @import("wire.zig");

const Signer = signer_seam.Signer;

/// How many keys this client keeps from one answer.
///
/// Usable keys after these are counted in `Counters.identities_over_limit`.
/// One slot of `zurl_ssh.Authenticator.max_signers` stays free for a key
/// file, so every kept key and a named file key can be offered.
pub const max_identities_held = Authenticator.max_signers - 1;

/// How many bytes of one answer this client will hold.
///
/// **This is smaller than `zurl_ssh.agent.max_message_bytes`**, which is
/// what the protocol and OpenSSH's own agent allow. The larger bound is
/// what an answer may claim; this is what this client keeps a buffer for,
/// and an answer over it is `error.AgentAnswerTooLong` rather than a read
/// that goes somewhere it should not. It holds several hundred
/// `ssh-ed25519` identities, and any signature this build accepts.
pub const max_answer_bytes = @max(32 * 1024, 1 + 4 + agent.max_signature_bytes);

/// How many bytes of data one signature request may carry.
///
/// The data is the blob of RFC 4252 section 7, which
/// `zurl_ssh.Authenticator` builds inside its own
/// `max_request_bytes`, so no caller in this package can reach this.
pub const max_sign_data_bytes = 4096;

/// How many bytes of key blob this client keeps for each key.
///
/// This is the size of an `ssh-rsa` blob at `rsa.max_modulus_bytes`. A
/// longer blob names a key this build cannot use, so the filter walks past
/// it inside the answer buffer.
pub const max_key_blob_bytes = hostkey.max_blob_bytes;

/// How many bytes one request may be, the length field counted.
const max_request_bytes = 4 + 1 + 4 + max_key_blob_bytes + 4 + max_sign_data_bytes + 4;

/// How many bytes the socket reader and the socket writer each buffer.
const stream_buffer_bytes = 4096;

/// How long one read waits with no byte arriving, unless the caller says
/// otherwise.
///
/// **A minute is long because an agent may be waiting for a person.**
/// OpenSSH adds a key with `ssh-add -c`, and every signature with that key
/// puts a confirmation prompt in front of the user. The agent writes
/// nothing until the user answers, and a bound of a few seconds would turn
/// a slow answer into a failed login.
pub const default_stall: std.Io.Timeout = .{
    .duration = .{ .raw = .fromSeconds(60), .clock = .awake },
};

/// What one agent connection needs.
pub const Options = struct {
    /// How long one read waits with no byte arriving. See
    /// `default_stall`.
    stall: std.Io.Timeout = default_stall,
};

/// What the exchange did that no caller asked for.
///
/// **Recovery is never silent.** The filter walks past keys, and this is
/// where a caller sees how many and why.
pub const Counters = struct {
    /// How many times the list of identities was asked for.
    identity_requests: u64 = 0,
    /// How many identities the agent listed, over every request.
    identities_seen: u64 = 0,
    /// How many of those this build cannot sign with, so the filter
    /// walked past them.
    ///
    /// **A key of another type is not a fault**, and this counter is what
    /// keeps that from being silent. A login that failed with an agent
    /// full of security keys reads here.
    identities_skipped: u64 = 0,
    /// How many usable keys came after the first `max_identities_held`
    /// and were dropped.
    identities_over_limit: u64 = 0,
    /// How many signatures were asked for.
    sign_requests: u64 = 0,
    /// How many of those the agent refused.
    sign_refusals: u64 = 0,
};

/// Why an exchange with the agent stopped.
pub const Error =
    std.Io.Writer.Error ||
    zurl_net.bounded.ExactError ||
    agent.BuildError ||
    agent.ParseError ||
    error{
        /// A request was made before `connect`, or after `close`.
        AgentNotConnected,
        /// The agent's answer is longer than `max_answer_bytes`. **No
        /// byte of it is read**: the length field says so before the
        /// body arrives.
        AgentAnswerTooLong,
        /// The agent wrote a length of zero, so the answer names no
        /// message at all.
        EmptyAgentAnswer,
        /// The agent signed with another algorithm than the one asked
        /// for.
        AgentWrongAlgorithm,
    };

/// One key the agent holds, kept for the signer that names it.
const Held = struct {
    client: *AgentClient,
    key_type: hostkey.KeyType,
    blob_storage: [max_key_blob_bytes]u8,
    blob_len: usize,

    fn blob(h: *const Held) []const u8 {
        return h.blob_storage[0..h.blob_len];
    }
};

io: std.Io,
stream: std.Io.net.Stream,
connected: bool,
stall: std.Io.Timeout,

reader: std.Io.net.Stream.Reader,
writer: std.Io.net.Stream.Writer,
read_storage: [stream_buffer_bytes]u8,
write_storage: [stream_buffer_bytes]u8,

request_storage: [max_request_bytes]u8,
answer_storage: [max_answer_bytes]u8,

/// The keys `listIdentities` kept, in the order the agent listed them.
held: [max_identities_held]Held,
signer_storage: [max_identities_held]Signer,
held_len: usize,

/// The last fault an exchange hit, by its own name, or null.
///
/// **This is where the detail goes that `zurl_ssh.signer.Error` has no
/// room for.** That set has four names, because an authenticator has
/// few things to do about a signature that did not happen. A caller that
/// reports a fault to a person reads this instead, the way a caller reads
/// `zurl_net.tcp.DialOptions.no_delay_error`.
///
/// Nothing clears it but `connect`, so a fault of one exchange stays
/// readable through the next.
fault: ?Error,

counters: Counters,

/// Opens a connection to the agent listening at `path`.
///
/// Initializes `c` in place, and not as a returned value, because the
/// reader and the writer hold pointers into it and because the struct is
/// tens of kilobytes.
///
/// `path` is the caller's to find. `zurl_ssh.agent.auth_socket_variable`
/// names the variable that holds it by convention, and this function reads
/// no environment.
pub fn connect(
    c: *AgentClient,
    io: std.Io,
    path: []const u8,
    options: Options,
) zurl_net.unix.DialError!void {
    c.stream = try zurl_net.unix.dial(io, path);
    c.io = io;
    c.connected = true;
    c.stall = options.stall;
    c.reader = .init(c.stream, io, &c.read_storage);
    c.writer = .init(c.stream, io, &c.write_storage);
    c.held_len = 0;
    c.fault = null;
    c.counters = .{};
}

/// Closes the connection.
///
/// **Safe to call twice**, so a caller may `defer` it beside a path that
/// closes early. Nothing here is wiped, because nothing here is a secret:
/// the buffers held public keys, a signature, and the blob of RFC 4252
/// section 7, all of which go on the wire in the clear inside the SSH
/// packet stream.
pub fn close(c: *AgentClient) void {
    if (!c.connected) return;
    c.stream.close(c.io);
    c.connected = false;
}

/// One signer for each key `listIdentities` kept, in the order the agent
/// listed them. Empty before it runs.
///
/// A caller puts the slice in `Authenticator.Options.signers`. The slice
/// and every signer in it point into this value, and the next
/// `listIdentities` writes over them.
pub fn signers(c: *AgentClient) []const Signer {
    return c.signer_storage[0..c.held_len];
}

/// Asks the agent for its keys and keeps up to `max_identities_held`
/// that this build can sign with.
///
/// **A key of another type is walked past and never refused.** An agent
/// commonly holds a DSA key beside an `ssh-ed25519` one, and a client
/// that stopped at the first name it did not know would fail for a user
/// whose agent is set up correctly. `Counters.identities_skipped` counts
/// what was walked past, so the recovery is not silent.
///
/// Returns how many keys were kept. An agent holding no key this build
/// can use is `error.NoUsableIdentity`, which is its own name and never an
/// empty success.
pub fn listIdentities(c: *AgentClient) Error!usize {
    return c.listIdentitiesFallible() catch |err| {
        c.fault = err;
        return err;
    };
}

fn listIdentitiesFallible(c: *AgentClient) Error!usize {
    if (!c.connected) return error.AgentNotConnected;
    c.held_len = 0;

    const request = try agent.writeRequestIdentities(&c.request_storage);
    c.counters.identity_requests += 1;
    try c.send(request);

    const answer = try c.receive();
    var it = try agent.parseIdentitiesAnswer(answer);
    // `held_len` is set after the walk, so a fault in the middle leaves
    // no partial list in `signers`.
    var kept: usize = 0;
    while (try it.next()) |candidate| {
        c.counters.identities_seen += 1;
        const key_type = candidate.keyType();
        if (key_type == null or candidate.key_blob.len > max_key_blob_bytes) {
            c.counters.identities_skipped += 1;
            continue;
        }
        if (kept == max_identities_held) {
            c.counters.identities_over_limit += 1;
            continue;
        }
        // The blob is copied out of the answer buffer, because the next
        // exchange writes over that buffer and the signer hands this
        // slice to a `publickey` request long after.
        const held = &c.held[kept];
        held.client = c;
        held.key_type = key_type.?;
        @memcpy(held.blob_storage[0..candidate.key_blob.len], candidate.key_blob);
        held.blob_len = candidate.key_blob.len;
        c.signer_storage[kept] = .{
            .ctx = held,
            .key_type = held.key_type,
            .public_blob = held.blob(),
            .sign = signForSigner,
        };
        kept += 1;
    }
    if (kept == 0) return error.NoUsableIdentity;
    c.held_len = kept;
    return kept;
}

/// Asks the agent to sign `message` with `held` and writes the signature
/// blob into `out`.
///
/// The blob is the wire form of RFC 4253 section 6.6, which is what
/// `zurl_ssh.userauth.finishPublicKeyRequest` puts on the wire. The answer
/// points into `out`.
///
/// **`message` is every byte RFC 4252 section 7 covers**, the session
/// identifier at the front included.
///
/// An `ssh-ed25519` key takes `zurl_ssh.agent.Flags.none`. An RSA key
/// takes the flag of draft-miller-ssh-agent-04 section 4.5.1 that agrees
/// with `algorithm`, and the blob that comes back must name `algorithm`.
/// An ECDSA key takes `zurl_ssh.agent.Flags.none`, and its answer must name
/// `algorithm`.
fn sign(
    c: *AgentClient,
    held: *const Held,
    algorithm: hostkey.Algorithm,
    message: []const u8,
    out: []u8,
) Error![]u8 {
    return c.signFallible(held, algorithm, message, out) catch |err| {
        c.fault = err;
        return err;
    };
}

fn signFallible(
    c: *AgentClient,
    held: *const Held,
    algorithm: hostkey.Algorithm,
    message: []const u8,
    out: []u8,
) Error![]u8 {
    if (!c.connected) return error.AgentNotConnected;
    if (message.len > max_sign_data_bytes) return error.SignDataTooLong;

    const flags: u32 = switch (algorithm) {
        .ssh_ed25519 => agent.Flags.none,
        .rsa_sha2_512 => agent.Flags.rsa_sha2_512,
        .rsa_sha2_256 => agent.Flags.rsa_sha2_256,
        .ecdsa_sha2_nistp256, .ecdsa_sha2_nistp384, .ecdsa_sha2_nistp521 => agent.Flags.none,
    };
    const request = try agent.writeSignRequest(&c.request_storage, held.blob(), message, flags);
    c.counters.sign_requests += 1;
    try c.send(request);

    const answer = try c.receive();
    const signature = agent.parseSignResponse(answer) catch |err| {
        if (err == error.AgentRefused) c.counters.sign_refusals += 1;
        return err;
    };
    // The server checks the signature against the name in the request, so
    // a blob that names another algorithm fails there with no reason.
    var r: wire.Reader = .init(signature);
    const named = r.string() catch return error.AgentWrongAlgorithm;
    if (!std.mem.eql(u8, named, hostkey.name(algorithm))) return error.AgentWrongAlgorithm;
    if (signature.len > out.len) return error.NoSpaceLeft;
    @memcpy(out[0..signature.len], signature);
    return out[0..signature.len];
}

/// Writes one whole message and pushes it out of this process.
fn send(c: *AgentClient, message: []const u8) std.Io.Writer.Error!void {
    try c.writer.interface.writeAll(message);
    return c.writer.interface.flush();
}

/// Reads one whole message and returns its body: the type byte and
/// everything after it, with the length field of
/// draft-miller-ssh-agent-04 section 3 taken off.
///
/// **The length is checked against `max_answer_bytes` before one byte of
/// the body is read.** An agent that claims four thousand million bytes
/// costs this process one comparison and no memory at all. Every length
/// inside the body is the business of `zurl_ssh.agent`, which checks each
/// one against what is left.
///
/// The answer points into this value and the next call writes over it.
fn receive(c: *AgentClient) Error![]const u8 {
    var header: [4]u8 = undefined;
    try zurl_net.bounded.readExact(&c.reader.interface, c.io, &header, c.stall);
    const declared = std.mem.readInt(u32, &header, .big);
    if (declared == 0) return error.EmptyAgentAnswer;
    if (declared > max_answer_bytes) return error.AgentAnswerTooLong;

    const body = c.answer_storage[0..declared];
    try zurl_net.bounded.readExact(&c.reader.interface, c.io, body, c.stall);
    return body;
}

/// `sign` behind the function pointer a `Signer` carries.
///
/// **The detail is kept and not thrown away.** `zurl_ssh.signer.Error` has
/// four names because an authenticator has few things to do, and the
/// name of what actually happened goes in `fault` on the way past.
fn signForSigner(
    ctx: ?*anyopaque,
    algorithm: hostkey.Algorithm,
    message: []const u8,
    out: []u8,
) signer_seam.Error![]u8 {
    const held: *const Held = @ptrCast(@alignCast(ctx.?));
    const c = held.client;
    // An algorithm of another key type is a request this key cannot
    // answer. The agent refused nothing, so nothing is sent.
    if (hostkey.keyTypeOf(algorithm) != held.key_type) {
        c.fault = error.AgentWrongAlgorithm;
        return error.SignatureFailed;
    }
    return c.sign(held, algorithm, message, out) catch |err| switch (err) {
        // The agent has the key and said no. Section 4.5 gives this for
        // a key it does not hold, for flags it does not support, and for
        // a user who would not confirm.
        error.AgentRefused => error.SignerRefused,
        // The caller's buffer is too small for the blob that came back.
        error.NoSpaceLeft => error.NoSpaceLeft,
        // The agent signed, and the signature names another algorithm.
        error.AgentWrongAlgorithm => error.SignatureFailed,
        // Everything else is the agent not answering in a way this build
        // can use: a socket that closed, a read that stalled, an answer
        // that did not parse.
        else => error.SignerUnavailable,
    };
}
