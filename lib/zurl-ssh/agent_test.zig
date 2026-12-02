//! End to end tests of `zurl_ssh.AgentClient` against a loopback agent,
//! and of a `publickey` login that the agent signs.
//!
//! These live in their own file for the reason `channel_test.zig` gives:
//! the client and the fixtures would otherwise import each other's module.
//! The login test needs both fixtures at once, the SSH server and the
//! agent, and this is the one file that holds them together.
//!
//! **No test in this file reaches the real network, and none of them
//! reaches a real agent.** The agent fixture listens on a unix domain
//! socket inside the test's own temporary directory, and the SSH fixture
//! listens on 127.0.0.1 with a port the operating system assigns.
//!
//! **The login test is the one that matters.** The SSH fixture accepts one
//! public key blob and checks the signature against it, and the key the
//! agent signs with never reaches the client: the client learns the blob
//! from the agent's identities answer and gets the signature from the
//! agent's sign response. A build where the agent path is wired to a key
//! this process holds would still pass every other test in this file and
//! would fail this one.

const std = @import("std");

const AgentClient = @import("AgentClient.zig");
const Authenticator = @import("Authenticator.zig");
const Client = @import("Client.zig");
const Transport = @import("Transport.zig");
const agent = @import("agent.zig");
const ecdsa_key_fixtures = @import("ecdsa_key_fixtures.zig");
const hostkey = @import("hostkey.zig");
const privatekey = @import("privatekey.zig");
const signer_seam = @import("signer.zig");
const test_server = @import("test_server.zig");
const wire = @import("wire.zig");

const Ed25519 = std.crypto.sign.Ed25519;
const testing = std.testing;
const Signer = signer_seam.Signer;

/// How many ed25519 keys the agent fixture can hold.
const max_ed_keys = 20;

/// The seed of the first ed25519 key the agent fixture signs with. A
/// constant, so every run offers the same public key and a test can pin its
/// blob. Key `i` adds `i` to every byte.
const agent_key_seed_byte = 0x71;

/// How long a test waits for the agent fixture to answer.
const test_stall: std.Io.Timeout = .{
    .duration = .{ .raw = .fromSeconds(10), .clock = .awake },
};

/// What one run of the agent fixture answers with.
const Script = struct {
    /// Whether to list an RSA key in front of the `ssh-ed25519` ones.
    ///
    /// **True is the case that matters.** A person whose agent holds an
    /// RSA key beside an `ssh-ed25519` one must still log in.
    list_rsa_first: bool = true,
    /// Whether to list the `ssh-ed25519` keys at all.
    list_ed25519: bool = true,
    /// How many `ssh-ed25519` keys to list.
    ed25519_count: usize = 1,
    /// Whether to list a key of a type this build cannot use, in front of
    /// everything else.
    list_unusable: bool = false,
    /// Whether to list a P-384 key after the `ssh-ed25519` ones.
    list_p384: bool = false,
    /// Answer `SSH_AGENT_FAILURE` to the identities request.
    refuse_identities: bool = false,
    /// Answer `SSH_AGENT_FAILURE` to the sign request.
    refuse_sign: bool = false,
    /// Name this algorithm in every signature blob, whatever was asked.
    answer_name: ?[]const u8 = null,
    /// Write a length field that claims more than the body holds, then
    /// close. A client that trusted the length would read past its own
    /// buffer or hang.
    lie_about_length: bool = false,
    /// List an `ssh-rsa` blob over `AgentClient.max_key_blob_bytes` in front
    /// of everything else.
    list_oversize: bool = false,
    /// Claim one more key than the answer holds.
    claim_extra_key: bool = false,
    /// Close the socket without answering anything at all.
    close_at_once: bool = false,
};

/// A loopback SSH agent, for the tests of this package.
///
/// **This is a test fixture and not a product.** It answers
/// `SSH_AGENTC_REQUEST_IDENTITIES` and `SSH_AGENTC_SIGN_REQUEST` and
/// nothing else, and it holds keys with no passphrase and no constraint.
///
/// **Must not move once `start` has run.** The task holds a pointer to it.
const FakeAgent = struct {
    server: std.Io.net.Server,
    task: std.Io.Future(void),
    script: Script,
    rsa_key: privatekey.PrivateKey,
    p384_key: privatekey.PrivateKey,
    ed_keys: [max_ed_keys]Ed25519.KeyPair,
    ed_blob_storage: [max_ed_keys][64]u8,
    ed_blob_len: usize,
    path_storage: [128]u8,
    path_len: usize,
    signed_storage: [4096]u8,
    signed_len: usize,
    last_flags: ?u32,
    failure: ?[]const u8,
    finished: std.atomic.Value(bool),

    /// Listens on a socket inside `dir_sub_path` and answers one
    /// connection.
    ///
    /// Returns `error.SkipZigTest` in a build with no concurrency. The
    /// agent and its client cannot both make progress on one task.
    fn start(a: *FakeAgent, dir_sub_path: []const u8, script: Script) !void {
        const socket_path = try std.fmt.bufPrint(
            &a.path_storage,
            ".zig-cache/tmp/{s}/agent.sock",
            .{dir_sub_path},
        );
        a.path_len = socket_path.len;

        const address = try std.Io.net.UnixAddress.init(socket_path);
        a.server = try address.listen(testing.io, .{});
        errdefer a.server.deinit(testing.io);

        a.script = script;
        try privatekey.parse(&a.rsa_key, testing.allocator, privatekey.test_rsa_key, null);
        errdefer a.rsa_key.deinit();
        try privatekey.parse(&a.p384_key, testing.allocator, ecdsa_key_fixtures.plain_384, null);
        errdefer a.p384_key.deinit();
        for (&a.ed_keys, &a.ed_blob_storage, 0..) |*key, *storage, i| {
            const seed: [Ed25519.KeyPair.seed_length]u8 = @splat(agent_key_seed_byte + @as(u8, @intCast(i)));
            key.* = try Ed25519.KeyPair.generateDeterministic(seed);
            var blob: wire.Writer = .init(storage);
            try blob.string("ssh-ed25519");
            try blob.string(&key.public_key.toBytes());
            a.ed_blob_len = blob.written().len;
        }
        a.signed_len = 0;
        a.last_flags = null;
        a.failure = null;
        a.finished = .init(false);

        a.task = testing.io.concurrent(run, .{a}) catch |err| switch (err) {
            error.ConcurrencyUnavailable => {
                if (@import("builtin").single_threaded) return error.SkipZigTest;
                return err;
            },
        };
    }

    fn stop(a: *FakeAgent) void {
        a.task.cancel(testing.io);
        a.server.deinit(testing.io);
        a.p384_key.deinit();
        a.rsa_key.deinit();
    }

    fn path(a: *const FakeAgent) []const u8 {
        return a.path_storage[0..a.path_len];
    }

    /// The blob of the first `ssh-ed25519` key.
    fn keyBlob(a: *const FakeAgent) []const u8 {
        return a.edBlob(0);
    }

    fn edBlob(a: *const FakeAgent, index: usize) []const u8 {
        return a.ed_blob_storage[index][0..a.ed_blob_len];
    }

    fn rsaBlob(a: *const FakeAgent) []const u8 {
        return a.rsa_key.publicBlob();
    }

    fn p384Blob(a: *const FakeAgent) []const u8 {
        return a.p384_key.publicBlob();
    }

    /// The bytes the client asked to have signed, byte for byte.
    ///
    /// **Not thread safe while the task runs.** A test reads it after the
    /// exchange is over, the way `test_server.failure` is read.
    fn signedData(a: *const FakeAgent) []const u8 {
        return a.signed_storage[0..a.signed_len];
    }

    fn run(a: *FakeAgent) void {
        a.runFallible() catch |err| {
            a.failure = @errorName(err);
        };
        a.finished.store(true, .release);
    }

    fn runFallible(a: *FakeAgent) !void {
        const stream = try a.server.accept(testing.io);
        defer stream.close(testing.io);

        if (a.script.close_at_once) return;

        var read_storage: [8192]u8 = undefined;
        var write_storage: [8192]u8 = undefined;
        var reader: std.Io.net.Stream.Reader = .init(stream, testing.io, &read_storage);
        var writer: std.Io.net.Stream.Writer = .init(stream, testing.io, &write_storage);

        var body_storage: [8192]u8 = undefined;
        // The agent answers until the client closes, the way a real one
        // does. A test that ran a fixed number of rounds would have the
        // fixture close first, and a client that then read nothing would
        // look broken when it is not.
        while (true) {
            var header: [4]u8 = undefined;
            reader.interface.readSliceAll(&header) catch return;
            const declared = std.mem.readInt(u32, &header, .big);
            if (declared == 0 or declared > body_storage.len) return error.BadRequestLength;
            const body = body_storage[0..declared];
            try reader.interface.readSliceAll(body);

            var r: wire.Reader = .init(body);
            switch (@as(agent.Id, @fromBackingInt(@intCast(try r.byte())))) {
                .request_identities => try a.answerIdentities(&writer),
                .sign_request => {
                    const asked_blob = try r.string();
                    const data = try r.string();
                    const flags = try r.uint32();
                    if (data.len > a.signed_storage.len) return error.SignDataTooLong;
                    @memcpy(a.signed_storage[0..data.len], data);
                    a.signed_len = data.len;
                    a.last_flags = flags;
                    try a.answerSignature(&writer, asked_blob, data, flags);
                },
                else => return error.UnknownRequest,
            }
            // A lying length is followed by a close, so the client waits
            // for bytes that will never come and must say so. Leaving the
            // socket open would test the stall bound instead.
            if (a.script.lie_about_length) return;
        }
    }

    fn answerIdentities(a: *FakeAgent, writer: *std.Io.net.Stream.Writer) !void {
        if (a.script.refuse_identities) return a.sendFailure(writer);

        var storage: [8192]u8 = undefined;
        var w: wire.Writer = .init(&storage);
        try w.uint32(0);
        const body_at = w.at;
        try w.byte(@backingInt(agent.Id.identities_answer));

        const ed_count: usize = if (a.script.list_ed25519) a.script.ed25519_count else 0;
        var count: usize = ed_count;
        if (a.script.list_rsa_first) count += 1;
        if (a.script.list_unusable) count += 1;
        if (a.script.list_p384) count += 1;
        if (a.script.list_oversize) count += 1;
        if (a.script.claim_extra_key) count += 1;
        try w.uint32(@intCast(count));

        if (a.script.list_oversize) {
            const filler: [AgentClient.max_key_blob_bytes]u8 = @splat(0);
            var big_storage: [AgentClient.max_key_blob_bytes + 512]u8 = undefined;
            var big: wire.Writer = .init(&big_storage);
            try big.string("ssh-rsa");
            try big.string(&filler);
            try w.string(big.written());
            try w.string("a blob too long to keep");
        }

        if (a.script.list_unusable) {
            var other_storage: [128]u8 = undefined;
            var other: wire.Writer = .init(&other_storage);
            try other.string("sk-ecdsa-sha2-nistp256@openssh.com");
            try other.string("nistp256");
            try other.string("point");
            try other.string("ssh:");
            try w.string(other.written());
            try w.string("a key type the client must walk past");
        }
        if (a.script.list_rsa_first) {
            try w.string(a.rsaBlob());
            try w.string("an RSA key");
        }
        for (0..ed_count) |i| {
            try w.string(a.edBlob(i));
            try w.string("the key the agent signs with");
        }
        if (a.script.list_p384) {
            try w.string(a.p384Blob());
            try w.string("a P-384 key");
        }

        return a.frameAndSend(writer, w.written(), body_at);
    }

    fn answerSignature(
        a: *FakeAgent,
        writer: *std.Io.net.Stream.Writer,
        asked_blob: []const u8,
        data: []const u8,
        flags: u32,
    ) !void {
        if (a.script.refuse_sign) return a.sendFailure(writer);

        var blob_storage: [signer_seam.max_signature_bytes]u8 = undefined;
        var blob: wire.Writer = .init(&blob_storage);

        if (std.mem.eql(u8, asked_blob, a.rsaBlob())) {
            const algorithm: hostkey.Algorithm = switch (flags) {
                agent.Flags.rsa_sha2_512 => .rsa_sha2_512,
                agent.Flags.rsa_sha2_256 => .rsa_sha2_256,
                else => return a.sendFailure(writer),
            };
            var signed_storage: [signer_seam.max_signature_bytes]u8 = undefined;
            const signer = a.rsa_key.signer();
            const signed = try signer.sign(signer.ctx, algorithm, data, &signed_storage);
            var sr: wire.Reader = .init(signed);
            _ = try sr.string();
            try blob.string(a.script.answer_name orelse hostkey.name(algorithm));
            try blob.string(try sr.string());
        } else if (std.mem.eql(u8, asked_blob, a.p384Blob())) {
            if (flags != agent.Flags.none) return a.sendFailure(writer);
            var signed_storage: [signer_seam.max_signature_bytes]u8 = undefined;
            const signer = a.p384_key.signer();
            const signed = try signer.sign(signer.ctx, .ecdsa_sha2_nistp384, data, &signed_storage);
            var sr: wire.Reader = .init(signed);
            _ = try sr.string();
            try blob.string(a.script.answer_name orelse "ecdsa-sha2-nistp384");
            try blob.string(try sr.string());
        } else {
            const key = for (&a.ed_keys, 0..) |*key, i| {
                if (std.mem.eql(u8, asked_blob, a.edBlob(i))) break key;
            } else return error.WrongKeyAsked;
            if (flags != agent.Flags.none) return a.sendFailure(writer);
            try blob.string(a.script.answer_name orelse "ssh-ed25519");
            try blob.string(&(try key.sign(data, null)).toBytes());
        }

        var storage: [signer_seam.max_signature_bytes + 64]u8 = undefined;
        var w: wire.Writer = .init(&storage);
        try w.uint32(0);
        const body_at = w.at;
        try w.byte(@backingInt(agent.Id.sign_response));
        try w.string(blob.written());

        return a.frameAndSend(writer, w.written(), body_at);
    }

    fn sendFailure(a: *FakeAgent, writer: *std.Io.net.Stream.Writer) !void {
        var storage: [8]u8 = undefined;
        var w: wire.Writer = .init(&storage);
        try w.uint32(0);
        const body_at = w.at;
        try w.byte(@backingInt(agent.Id.failure));
        return a.frameAndSend(writer, w.written(), body_at);
    }

    /// Writes the length of the body over the four bytes left for it, then
    /// pushes the message out.
    ///
    /// With `lie_about_length` set, the length claims one more byte than
    /// the body holds and the socket then closes. That is the answer a
    /// client must refuse rather than wait on or read past.
    fn frameAndSend(
        a: *FakeAgent,
        writer: *std.Io.net.Stream.Writer,
        message: []u8,
        body_at: usize,
    ) !void {
        const body_len = message.len - body_at;
        const declared: u32 = @intCast(if (a.script.lie_about_length) body_len + 64 else body_len);
        std.mem.writeInt(u32, message[0..4], declared, .big);
        try writer.interface.writeAll(message);
        try writer.interface.flush();
    }
};

/// A temporary directory, its agent, and the client connected to it.
const Fixture = struct {
    tmp: testing.TmpDir,
    fake: *FakeAgent,
    client: *AgentClient,

    fn start(script: Script) !Fixture {
        var tmp = testing.tmpDir(.{});
        errdefer tmp.cleanup();

        const fake = try testing.allocator.create(FakeAgent);
        errdefer testing.allocator.destroy(fake);
        try fake.start(&tmp.sub_path, script);
        errdefer fake.stop();

        const client = try testing.allocator.create(AgentClient);
        errdefer testing.allocator.destroy(client);
        try client.connect(testing.io, fake.path(), .{ .stall = test_stall });

        return .{ .tmp = tmp, .fake = fake, .client = client };
    }

    fn stop(f: *Fixture) void {
        f.client.close();
        testing.allocator.destroy(f.client);
        f.fake.stop();
        testing.allocator.destroy(f.fake);
        f.tmp.cleanup();
    }
};

test "an agent holding an RSA key and an ed25519 key keeps both in agent order" {
    var f = try Fixture.start(.{});
    defer f.stop();

    try testing.expectEqual(@as(usize, 2), try f.client.listIdentities());
    const signers = f.client.signers();
    try testing.expectEqual(@as(usize, 2), signers.len);
    try testing.expectEqual(hostkey.KeyType.rsa, signers[0].key_type);
    try testing.expectEqualSlices(u8, f.fake.rsaBlob(), signers[0].public_blob);
    try testing.expectEqual(hostkey.KeyType.ed25519, signers[1].key_type);
    try testing.expectEqualSlices(u8, f.fake.keyBlob(), signers[1].public_blob);

    try testing.expectEqual(@as(u64, 2), f.client.counters.identities_seen);
    try testing.expectEqual(@as(u64, 0), f.client.counters.identities_skipped);
}

test "a key type this build cannot sign with is walked past and counted" {
    var f = try Fixture.start(.{ .list_unusable = true });
    defer f.stop();

    // **The recovery is counted and not silent.** One key was walked past,
    // and a caller that wonders why a login failed can read that.
    try testing.expectEqual(@as(usize, 2), try f.client.listIdentities());
    try testing.expectEqual(@as(u64, 3), f.client.counters.identities_seen);
    try testing.expectEqual(@as(u64, 1), f.client.counters.identities_skipped);
}

test "an agent holding no key this build can use is a named refusal" {
    var f = try Fixture.start(.{
        .list_rsa_first = false,
        .list_ed25519 = false,
        .list_unusable = true,
    });
    defer f.stop();

    try testing.expectError(error.NoUsableIdentity, f.client.listIdentities());
    // No signer at all, so no `publickey` attempt is ever offered.
    try testing.expectEqual(@as(usize, 0), f.client.signers().len);
    try testing.expectEqual(@as(?AgentClient.Error, error.NoUsableIdentity), f.client.fault);
}

test "an agent that refuses the identities request is a named refusal" {
    var f = try Fixture.start(.{ .refuse_identities = true });
    defer f.stop();

    try testing.expectError(error.AgentRefused, f.client.listIdentities());
}

test "more usable keys than the limit keep the limit and count the rest" {
    var f = try Fixture.start(.{
        .list_rsa_first = false,
        .ed25519_count = 20,
    });
    defer f.stop();

    try testing.expectEqual(@as(usize, AgentClient.max_identities_held), try f.client.listIdentities());
    const held = AgentClient.max_identities_held;
    try testing.expectEqual(@as(u64, 20 - held), f.client.counters.identities_over_limit);
    const signers = f.client.signers();
    try testing.expectEqualSlices(u8, f.fake.edBlob(0), signers[0].public_blob);
    try testing.expectEqualSlices(u8, f.fake.edBlob(held - 1), signers[held - 1].public_blob);
}

test "a signature the agent refuses reaches the caller by name" {
    var f = try Fixture.start(.{ .list_rsa_first = false, .refuse_sign = true });
    defer f.stop();

    _ = try f.client.listIdentities();
    var out: [signer_seam.max_signature_bytes]u8 = undefined;
    const signer = f.client.signers()[0];
    // Through the signer seam the refusal is `SignerRefused`, and the name
    // of what happened stays readable in `fault`.
    try testing.expectError(
        error.SignerRefused,
        signer.sign(signer.ctx, .ssh_ed25519, "a message", &out),
    );
    try testing.expectEqual(@as(u64, 1), f.client.counters.sign_refusals);
    try testing.expectEqual(@as(?AgentClient.Error, error.AgentRefused), f.client.fault);
}

test "an RSA sign request carries the flag that agrees with the algorithm" {
    var f = try Fixture.start(.{});
    defer f.stop();

    _ = try f.client.listIdentities();
    var out: [signer_seam.max_signature_bytes]u8 = undefined;

    const rsa_signer = f.client.signers()[0];
    var blob = try rsa_signer.sign(rsa_signer.ctx, .rsa_sha2_512, "a message", &out);
    try testing.expectEqual(@as(?u32, agent.Flags.rsa_sha2_512), f.fake.last_flags);
    var r: wire.Reader = .init(blob);
    try testing.expectEqualStrings("rsa-sha2-512", try r.string());

    blob = try rsa_signer.sign(rsa_signer.ctx, .rsa_sha2_256, "a message", &out);
    try testing.expectEqual(@as(?u32, agent.Flags.rsa_sha2_256), f.fake.last_flags);
    r = .init(blob);
    try testing.expectEqualStrings("rsa-sha2-256", try r.string());

    const ed_signer = f.client.signers()[1];
    _ = try ed_signer.sign(ed_signer.ctx, .ssh_ed25519, "a message", &out);
    try testing.expectEqual(@as(?u32, agent.Flags.none), f.fake.last_flags);
}

test "an algorithm of another key type is a failed signature and sends nothing" {
    var f = try Fixture.start(.{});
    defer f.stop();

    _ = try f.client.listIdentities();
    var out: [signer_seam.max_signature_bytes]u8 = undefined;
    const rsa_signer = f.client.signers()[0];
    const ed_signer = f.client.signers()[1];
    try testing.expectError(
        error.SignatureFailed,
        rsa_signer.sign(rsa_signer.ctx, .ssh_ed25519, "a message", &out),
    );
    try testing.expectError(
        error.SignatureFailed,
        ed_signer.sign(ed_signer.ctx, .rsa_sha2_512, "a message", &out),
    );
    try testing.expectEqual(@as(u64, 0), f.client.counters.sign_requests);
}

test "a signature that names another algorithm than the one asked for is refused" {
    var f = try Fixture.start(.{ .answer_name = "rsa-sha2-256" });
    defer f.stop();

    _ = try f.client.listIdentities();
    var out: [signer_seam.max_signature_bytes]u8 = undefined;
    const rsa_signer = f.client.signers()[0];
    try testing.expectError(
        error.SignatureFailed,
        rsa_signer.sign(rsa_signer.ctx, .rsa_sha2_512, "a message", &out),
    );
    try testing.expectEqual(@as(?AgentClient.Error, error.AgentWrongAlgorithm), f.client.fault);
}

test "an answer whose length runs past what arrives is refused and never read past" {
    // The agent claims 64 bytes more than it wrote and then closes.
    // **A client that trusted the length would read past its buffer or
    // wait for bytes that are never coming.**
    var f = try Fixture.start(.{ .lie_about_length = true });
    defer f.stop();

    try testing.expectError(error.EndOfStream, f.client.listIdentities());
}

test "an agent that closes without answering is refused and does not hang" {
    var f = try Fixture.start(.{ .close_at_once = true });
    defer f.stop();

    // **The name depends on the race and the refusal does not.** A peer
    // that closes while a request is still in flight gives a reset on one
    // run and a clean end on another, so the test names the set and not
    // one member of it. What it proves is that the client stops with an
    // error rather than waiting out its stall bound.
    if (f.client.listIdentities()) |_| {
        return error.TestExpectedRefusal;
    } else |err| switch (err) {
        error.EndOfStream, error.ReadFailed, error.WriteFailed => {},
        else => {
            std.debug.print("\nexpected a closed socket, got {s}\n", .{@errorName(err)});
            return error.TestUnexpectedError;
        },
    }
}

test "a request before connect, and one after close, are refused by name" {
    var client: AgentClient = undefined;
    // `connect` is what sets this, so a value that never connected is
    // set by hand here and nowhere else.
    client.connected = false;
    client.held_len = 0;
    client.fault = null;
    client.counters = .{};
    try testing.expectError(error.AgentNotConnected, client.listIdentities());

    var f = try Fixture.start(.{});
    defer f.stop();
    _ = try f.client.listIdentities();
    f.client.close();
    var out: [signer_seam.max_signature_bytes]u8 = undefined;
    const signer = f.client.signers()[1];
    try testing.expectError(
        error.SignerUnavailable,
        signer.sign(signer.ctx, .ssh_ed25519, "a message", &out),
    );
    try testing.expectEqual(@as(?AgentClient.Error, error.AgentNotConnected), f.client.fault);
}

/// An SSH fixture server with its transport and authenticator, for the
/// tests that go through `Authenticator` and not `Client`.
const Login = struct {
    server: *test_server,
    endpoint: *test_server.Endpoint,
    transport: *Transport,
    authenticator: *Authenticator,

    fn start(auth: test_server.AuthScript, signers: []const Signer) !Login {
        const server = try testing.allocator.create(test_server);
        errdefer testing.allocator.destroy(server);
        try server.start(.{ .auth = auth });
        errdefer server.stop();

        const endpoint = try testing.allocator.create(test_server.Endpoint);
        errdefer testing.allocator.destroy(endpoint);
        try endpoint.connect(server.port());
        errdefer endpoint.close();

        const transport = try testing.allocator.create(Transport);
        errdefer testing.allocator.destroy(transport);
        try transport.init(testing.allocator, testing.io, endpoint.channel(), .{
            .peer = .{ .host = "fixture.test", .port = 22 },
            .verifier = server.verifier(),
        });
        errdefer transport.deinit();

        const authenticator = try testing.allocator.create(Authenticator);
        errdefer testing.allocator.destroy(authenticator);
        authenticator.init(transport, .{ .user = "alice", .signers = signers });

        return .{
            .server = server,
            .endpoint = endpoint,
            .transport = transport,
            .authenticator = authenticator,
        };
    }

    fn stop(l: Login) void {
        l.authenticator.deinit();
        testing.allocator.destroy(l.authenticator);
        l.transport.deinit();
        testing.allocator.destroy(l.transport);
        l.endpoint.close();
        testing.allocator.destroy(l.endpoint);
        l.server.stop();
        testing.allocator.destroy(l.server);
    }

    fn run(l: Login) !void {
        try l.transport.handshake();
        errdefer if (l.server.failure) |name| {
            std.debug.print("\nthe fixture failed first: {s}\n", .{name});
        };
        try l.authenticator.authenticate();
    }
};

test "a publickey login completes with the signature the agent returned" {
    // **The test the whole file is for.** The client holds no private
    // key. It learns the public key from the agent's identities answer,
    // asks the agent for a signature over the blob of RFC 4252 section 7,
    // and the SSH fixture checks that signature against the blob the
    // request offered.
    var f = try Fixture.start(.{ .list_rsa_first = false });
    defer f.stop();

    _ = try f.client.listIdentities();

    const login = try Login.start(
        .{ .user = "alice", .public_key = f.fake.keyBlob(), .methods = "publickey" },
        f.client.signers(),
    );
    defer login.stop();

    try login.run();
    try testing.expect(login.authenticator.authenticated());

    // One signature, and it covered the session identifier. RFC 4252
    // section 7 puts that first, and without it a signature from one
    // session would prove the same thing in every other one.
    try testing.expectEqual(@as(u64, 1), f.client.counters.sign_requests);
    var r: wire.Reader = .init(f.fake.signedData());
    const session_id = try r.string();
    try testing.expectEqualSlices(u8, login.transport.sessionId().?, session_id);
}

test "a publickey login with an RSA key the agent holds asks for rsa-sha2-512" {
    var f = try Fixture.start(.{ .ed25519_count = 0 });
    defer f.stop();

    _ = try f.client.listIdentities();

    const login = try Login.start(
        .{ .user = "alice", .public_key = f.fake.rsaBlob(), .methods = "publickey" },
        f.client.signers(),
    );
    defer login.stop();

    try login.run();
    try testing.expect(login.authenticator.authenticated());
    try testing.expectEqual(@as(?u32, agent.Flags.rsa_sha2_512), f.fake.last_flags);
}

test "a server that lists only rsa-sha2-256 gets flag 2 for the agent's RSA key" {
    var f = try Fixture.start(.{ .ed25519_count = 0 });
    defer f.stop();

    _ = try f.client.listIdentities();

    var server: test_server = undefined;
    try server.start(.{
        .auth = .{ .user = "alice", .public_key = f.fake.rsaBlob(), .methods = "publickey" },
        .server_sig_algs = "ssh-ed25519,rsa-sha2-256",
        .connection = .{ .service = .idle, .accept_request = "subsystem" },
    });
    defer server.stop();

    var client: Client = undefined;
    try client.open(testing.allocator, testing.io, .{
        .peer = .{ .host = "127.0.0.1", .port = server.port() },
        .verifier = server.verifier(),
        .user = "alice",
        .signers = f.client.signers(),
    });
    defer client.close();

    try testing.expectEqual(@as(?u32, agent.Flags.rsa_sha2_256), f.fake.last_flags);
}

test "an ed25519 key and a P-384 key come in agent order and the P-384 signature verifies" {
    var f = try Fixture.start(.{ .list_rsa_first = false, .list_p384 = true });
    defer f.stop();

    try testing.expectEqual(@as(usize, 2), try f.client.listIdentities());
    const signers = f.client.signers();
    try testing.expectEqual(hostkey.KeyType.ed25519, signers[0].key_type);
    try testing.expectEqual(hostkey.KeyType.ecdsa_p384, signers[1].key_type);
    try testing.expectEqualSlices(u8, f.fake.p384Blob(), signers[1].public_blob);

    var out: [signer_seam.max_signature_bytes]u8 = undefined;
    const signature = try signers[1].sign(signers[1].ctx, .ecdsa_sha2_nistp384, "a message", &out);
    try testing.expectEqual(@as(?u32, agent.Flags.none), f.fake.last_flags);
    const key = try hostkey.parse(f.fake.p384Blob(), .ecdsa_sha2_nistp384);
    try hostkey.verify(key, .ecdsa_sha2_nistp384, signature, "a message");
}

test "a signature that names another curve than the key's is refused" {
    var f = try Fixture.start(.{
        .list_rsa_first = false,
        .list_ed25519 = false,
        .list_p384 = true,
        .answer_name = "ecdsa-sha2-nistp256",
    });
    defer f.stop();

    _ = try f.client.listIdentities();
    var out: [signer_seam.max_signature_bytes]u8 = undefined;
    const signer = f.client.signers()[0];
    try testing.expectError(
        error.SignatureFailed,
        signer.sign(signer.ctx, .ecdsa_sha2_nistp384, "a message", &out),
    );
    try testing.expectEqual(@as(?AgentClient.Error, error.AgentWrongAlgorithm), f.client.fault);
}

test "a security key is skipped and a P-384 key after it is kept" {
    var f = try Fixture.start(.{
        .list_rsa_first = false,
        .list_ed25519 = false,
        .list_unusable = true,
        .list_p384 = true,
    });
    defer f.stop();

    try testing.expectEqual(@as(usize, 1), try f.client.listIdentities());
    try testing.expectEqual(@as(u64, 1), f.client.counters.identities_skipped);
    try testing.expectEqual(hostkey.KeyType.ecdsa_p384, f.client.signers()[0].key_type);
}

test "a publickey login with a P-384 key the agent holds completes" {
    var f = try Fixture.start(.{ .list_rsa_first = false, .list_ed25519 = false, .list_p384 = true });
    defer f.stop();

    _ = try f.client.listIdentities();

    const login = try Login.start(
        .{ .user = "alice", .public_key = f.fake.p384Blob(), .methods = "publickey" },
        f.client.signers(),
    );
    defer login.stop();

    try login.run();
    try testing.expect(login.authenticator.authenticated());
    try testing.expectEqual(@as(?u32, agent.Flags.none), f.fake.last_flags);
}

test "signers reach the authenticator through Client, and no key file is read" {
    // **`Client` is the door a caller comes through, so signers that only
    // `Authenticator` took were a seam nobody could reach.** A consumer
    // driving `Client` would have to rebuild the dial, the key exchange
    // and the login to use an agent, and a second copy of that sequence is
    // a second copy of the host key check, which is the last thing that
    // may have two.
    //
    // This opens a whole connection with signers and no key at all.
    var f = try Fixture.start(.{ .list_rsa_first = false });
    defer f.stop();

    _ = try f.client.listIdentities();

    var server: test_server = undefined;
    try server.start(.{
        .auth = .{
            .user = "alice",
            .public_key = f.fake.keyBlob(),
            .methods = "publickey",
        },
        .connection = .{ .service = .idle, .accept_request = "subsystem" },
    });
    defer server.stop();

    var client: Client = undefined;
    try client.open(testing.allocator, testing.io, .{
        .peer = .{ .host = "127.0.0.1", .port = server.port() },
        .verifier = server.verifier(),
        .user = "alice",
        .signers = f.client.signers(),
    });
    defer client.close();

    // The agent signed once, and nothing came off the disk.
    try testing.expectEqual(@as(u64, 1), f.client.counters.sign_requests);
    try testing.expectEqualStrings("", client.keyPath());

    // And the signature covered the session identifier, so it proves this
    // session and not another. RFC 4252 section 7.
    var r: wire.Reader = .init(f.fake.signedData());
    const session_id = try r.string();
    try testing.expect(session_id.len != 0);
}

test "the second agent key logs in when the server takes only the second" {
    var f = try Fixture.start(.{});
    defer f.stop();

    _ = try f.client.listIdentities();

    var server: test_server = undefined;
    try server.start(.{
        .auth = .{
            .user = "alice",
            .public_key = f.fake.keyBlob(),
            .methods = "publickey",
        },
        .connection = .{ .service = .idle, .accept_request = "subsystem" },
    });
    defer server.stop();

    var client: Client = undefined;
    try client.open(testing.allocator, testing.io, .{
        .peer = .{ .host = "127.0.0.1", .port = server.port() },
        .verifier = server.verifier(),
        .user = "alice",
        .signers = f.client.signers(),
    });
    defer client.close();

    // The RSA key signed and was refused, and then the ed25519 key
    // signed and was taken.
    try testing.expectEqual(@as(u64, 2), client.authenticator.counters.public_key_keys_tried);
    try testing.expectEqual(@as(u64, 2), f.client.counters.sign_requests);
    try testing.expectEqualStrings("", client.keyPath());
}

test "agent keys come first and a key file the caller named comes after" {
    var f = try Fixture.start(.{ .list_rsa_first = false });
    defer f.stop();

    _ = try f.client.listIdentities();

    var file_key: privatekey.PrivateKey = undefined;
    try privatekey.parse(&file_key, testing.allocator, privatekey.test_plain_key, null);
    defer file_key.deinit();

    var key_path_storage: [128]u8 = undefined;
    const key_path = try std.fmt.bufPrint(
        &key_path_storage,
        ".zig-cache/tmp/{s}/id_ed25519",
        .{&f.tmp.sub_path},
    );
    try f.tmp.dir.writeFile(testing.io, .{
        .sub_path = "id_ed25519",
        .data = privatekey.test_plain_key,
    });

    // The server takes the file key and not the agent key, so the login
    // can only come from the file, and only after the agent key lost.
    var server: test_server = undefined;
    try server.start(.{
        .auth = .{
            .user = "alice",
            .public_key = file_key.publicBlob(),
            .methods = "publickey",
        },
        .connection = .{ .service = .idle, .accept_request = "subsystem" },
    });
    defer server.stop();

    var client: Client = undefined;
    try client.open(testing.allocator, testing.io, .{
        .peer = .{ .host = "127.0.0.1", .port = server.port() },
        .verifier = server.verifier(),
        .user = "alice",
        .signers = f.client.signers(),
        .key_location = .{ .path = key_path },
    });
    defer client.close();

    try testing.expectEqual(@as(u64, 2), client.authenticator.counters.public_key_keys_tried);
    try testing.expectEqual(@as(u64, 1), f.client.counters.sign_requests);
    try testing.expectEqualStrings(key_path, client.keyPath());
}

test "an answer that stops after one key fails and leaves no signers" {
    var f = try Fixture.start(.{ .list_rsa_first = false, .claim_extra_key = true });
    defer f.stop();

    try testing.expectError(error.Truncated, f.client.listIdentities());
    try testing.expectEqual(@as(usize, 0), f.client.signers().len);
}

test "a key blob over the keep limit is skipped and counted and later keys stay" {
    var f = try Fixture.start(.{ .list_oversize = true });
    defer f.stop();

    try testing.expectEqual(@as(usize, 2), try f.client.listIdentities());
    try testing.expectEqual(@as(u64, 3), f.client.counters.identities_seen);
    try testing.expectEqual(@as(u64, 1), f.client.counters.identities_skipped);
    try testing.expectEqualSlices(u8, f.fake.rsaBlob(), f.client.signers()[0].public_blob);
}

test "a full agent list and a named key file still fit and the file is tried" {
    var f = try Fixture.start(.{ .list_rsa_first = false, .ed25519_count = 20 });
    defer f.stop();

    try testing.expectEqual(@as(usize, AgentClient.max_identities_held), try f.client.listIdentities());

    var file_key: privatekey.PrivateKey = undefined;
    try privatekey.parse(&file_key, testing.allocator, privatekey.test_plain_key, null);
    defer file_key.deinit();

    var key_path_storage: [128]u8 = undefined;
    const key_path = try std.fmt.bufPrint(
        &key_path_storage,
        ".zig-cache/tmp/{s}/id_ed25519",
        .{&f.tmp.sub_path},
    );
    try f.tmp.dir.writeFile(testing.io, .{
        .sub_path = "id_ed25519",
        .data = privatekey.test_plain_key,
    });

    var server: test_server = undefined;
    try server.start(.{
        .auth = .{
            .user = "alice",
            .public_key = file_key.publicBlob(),
            .methods = "publickey",
            .max_requests = 2 * Authenticator.max_signers + 2,
        },
        .connection = .{ .service = .idle, .accept_request = "subsystem" },
    });
    defer server.stop();

    var client: Client = undefined;
    try client.open(testing.allocator, testing.io, .{
        .peer = .{ .host = "127.0.0.1", .port = server.port() },
        .verifier = server.verifier(),
        .user = "alice",
        .signers = f.client.signers(),
        .key_location = .{ .path = key_path },
    });
    defer client.close();

    try testing.expectEqual(
        @as(u64, AgentClient.max_identities_held + 1),
        client.authenticator.counters.public_key_keys_tried,
    );
    try testing.expectEqualStrings(key_path, client.keyPath());
}

fn tmpHome(buf: []u8, f: *const Fixture) ![]const u8 {
    return std.fmt.bufPrint(buf, ".zig-cache/tmp/{s}", .{&f.tmp.sub_path});
}

test "a default key file is tried after an agent key the server refuses" {
    var f = try Fixture.start(.{ .list_rsa_first = false });
    defer f.stop();
    _ = try f.client.listIdentities();

    var file_key: privatekey.PrivateKey = undefined;
    try privatekey.parse(&file_key, testing.allocator, privatekey.test_plain_key, null);
    defer file_key.deinit();

    try f.tmp.dir.createDirPath(testing.io, ".ssh");
    try f.tmp.dir.writeFile(testing.io, .{
        .sub_path = ".ssh/id_ed25519",
        .data = privatekey.test_plain_key,
    });

    var server: test_server = undefined;
    try server.start(.{
        .auth = .{ .user = "alice", .public_key = file_key.publicBlob(), .methods = "publickey" },
        .connection = .{ .service = .idle, .accept_request = "subsystem" },
    });
    defer server.stop();

    var home_storage: [128]u8 = undefined;
    var client: Client = undefined;
    try client.open(testing.allocator, testing.io, .{
        .peer = .{ .host = "127.0.0.1", .port = server.port() },
        .verifier = server.verifier(),
        .user = "alice",
        .signers = f.client.signers(),
        .key_location = .{ .home = try tmpHome(&home_storage, &f) },
    });
    defer client.close();

    try testing.expectEqual(@as(u64, 2), client.authenticator.counters.public_key_keys_tried);
    try testing.expectEqual(@as(u64, 1), f.client.counters.sign_requests);
    try testing.expect(client.keyPath().len != 0);
}

test "a home with no key files leaves the agent to sign" {
    var f = try Fixture.start(.{ .list_rsa_first = false });
    defer f.stop();
    _ = try f.client.listIdentities();

    var server: test_server = undefined;
    try server.start(.{
        .auth = .{ .user = "alice", .public_key = f.fake.keyBlob(), .methods = "publickey" },
        .connection = .{ .service = .idle, .accept_request = "subsystem" },
    });
    defer server.stop();

    var home_storage: [128]u8 = undefined;
    var client: Client = undefined;
    try client.open(testing.allocator, testing.io, .{
        .peer = .{ .host = "127.0.0.1", .port = server.port() },
        .verifier = server.verifier(),
        .user = "alice",
        .signers = f.client.signers(),
        .key_location = .{ .home = try tmpHome(&home_storage, &f) },
        .key_required = true,
    });
    defer client.close();

    try testing.expectEqualStrings("", client.keyPath());
    try testing.expectEqual(@as(?@import("keyfile.zig").LoadError, null), client.key_skipped);
    try testing.expectEqual(@as(u64, 1), client.authenticator.counters.public_key_keys_tried);
}

test "an encrypted default key file with no passphrase is passed over and the agent signs" {
    var f = try Fixture.start(.{ .list_rsa_first = false });
    defer f.stop();
    _ = try f.client.listIdentities();

    try f.tmp.dir.createDirPath(testing.io, ".ssh");
    try f.tmp.dir.writeFile(testing.io, .{
        .sub_path = ".ssh/id_ed25519",
        .data = privatekey.test_encrypted_key,
    });

    var server: test_server = undefined;
    try server.start(.{
        .auth = .{ .user = "alice", .public_key = f.fake.keyBlob(), .methods = "publickey" },
        .connection = .{ .service = .idle, .accept_request = "subsystem" },
    });
    defer server.stop();

    var home_storage: [128]u8 = undefined;
    var client: Client = undefined;
    try client.open(testing.allocator, testing.io, .{
        .peer = .{ .host = "127.0.0.1", .port = server.port() },
        .verifier = server.verifier(),
        .user = "alice",
        .signers = f.client.signers(),
        .key_location = .{ .home = try tmpHome(&home_storage, &f) },
    });
    defer client.close();

    try testing.expectEqualStrings("", client.keyPath());
    try testing.expect(client.key_skipped != null);
}

test "signers that fill the limit leave the default key file unread" {
    var f = try Fixture.start(.{ .list_rsa_first = false });
    defer f.stop();
    _ = try f.client.listIdentities();

    try f.tmp.dir.createDirPath(testing.io, ".ssh");
    try f.tmp.dir.writeFile(testing.io, .{
        .sub_path = ".ssh/id_ed25519",
        .data = privatekey.test_plain_key,
    });

    var server: test_server = undefined;
    try server.start(.{
        .auth = .{ .user = "alice", .public_key = f.fake.keyBlob(), .methods = "publickey" },
        .connection = .{ .service = .idle, .accept_request = "subsystem" },
    });
    defer server.stop();

    const full: [Authenticator.max_signers]Signer = @splat(f.client.signers()[0]);
    var home_storage: [128]u8 = undefined;
    var client: Client = undefined;
    try client.open(testing.allocator, testing.io, .{
        .peer = .{ .host = "127.0.0.1", .port = server.port() },
        .verifier = server.verifier(),
        .user = "alice",
        .signers = &full,
        .key_location = .{ .home = try tmpHome(&home_storage, &f) },
    });
    defer client.close();

    try testing.expectEqualStrings("", client.keyPath());
}

/// Puts `text` in the default key file of the fixture's home and starts a
/// server that takes the agent key.
fn startWithDefaultFile(f: *Fixture, text: []const u8, server: *test_server) !void {
    try f.tmp.dir.createDirPath(testing.io, ".ssh");
    try f.tmp.dir.writeFile(testing.io, .{ .sub_path = ".ssh/id_ed25519", .data = text });
    try server.start(.{
        .auth = .{ .user = "alice", .public_key = f.fake.keyBlob(), .methods = "publickey" },
        .connection = .{ .service = .idle, .accept_request = "subsystem" },
    });
}

fn openAgentWithHome(
    f: *Fixture,
    server: *test_server,
    passphrase: ?[]const u8,
    client: *Client,
) Client.Error!void {
    var home_storage: [128]u8 = undefined;
    return client.open(testing.allocator, testing.io, .{
        .peer = .{ .host = "127.0.0.1", .port = server.port() },
        .verifier = server.verifier(),
        .user = "alice",
        .signers = f.client.signers(),
        .key_location = .{ .home = try tmpHome(&home_storage, f) },
        .key_passphrase = passphrase,
    });
}

test "an oversized default key file is passed over and the agent signs" {
    var f = try Fixture.start(.{ .list_rsa_first = false });
    defer f.stop();
    _ = try f.client.listIdentities();

    const big = try testing.allocator.alloc(u8, privatekey.max_text_bytes + 2);
    defer testing.allocator.free(big);
    @memset(big, 'a');

    var server: test_server = undefined;
    try startWithDefaultFile(&f, big, &server);
    defer server.stop();
    var client: Client = undefined;
    try openAgentWithHome(&f, &server, null, &client);
    defer client.close();
    try testing.expectEqual(
        @as(?@import("keyfile.zig").LoadError, error.KeyFileTooLong),
        client.key_skipped,
    );
    try testing.expectEqualStrings("", client.keyPath());
}

test "a corrupt default key file is passed over and the agent signs" {
    var f = try Fixture.start(.{ .list_rsa_first = false });
    defer f.stop();
    _ = try f.client.listIdentities();

    var server: test_server = undefined;
    try startWithDefaultFile(&f, "not a private key\n", &server);
    defer server.stop();
    var client: Client = undefined;
    try openAgentWithHome(&f, &server, null, &client);
    defer client.close();
    try testing.expect(client.key_skipped != null);
    try testing.expectEqualStrings("", client.keyPath());
}

test "a supplied passphrase makes a bad default key file a fault" {
    var f = try Fixture.start(.{ .list_rsa_first = false });
    defer f.stop();
    _ = try f.client.listIdentities();

    var server: test_server = undefined;
    try startWithDefaultFile(&f, "not a private key\n", &server);
    defer server.stop();
    var client: Client = undefined;
    const result = openAgentWithHome(&f, &server, "pw", &client);
    client.close();
    try testing.expectError(error.PrivateKeyNotOpenSsh, result);
}
