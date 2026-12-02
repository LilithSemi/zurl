//! Known-answer vectors for `ecdsa.zig`. Every value is big-endian hex.

const ecdsa = @import("ecdsa.zig");

pub const Vector = struct {
    msg: []const u8,
    d: []const u8,
    q: []const u8,
    r: []const u8,
    s: []const u8,
};

// For each curve, with {curve} as prime256v1, secp384r1 and secp521r1, and
// {hash} as sha256, sha384 and sha512:
//   openssl ecparam -name {curve} -genkey -noout -out k.pem
//   printf 'zurl ecdsa {p256,p384,p521} fixture' > msg.bin
//   openssl dgst -{hash} -sign k.pem -out sig.der msg.bin
//   openssl ec -in k.pem -text -noout
//   openssl asn1parse -inform DER -in sig.der
pub const p256: Vector = .{
    .msg = "zurl ecdsa p256 fixture",
    .d = "d9045cbda07b4eb29eb2e933ee487232666fb1c607843272c24b079740a216d0",
    .q = "048b8147b90fb3cb8506ca5d754b59d3a44b8ac5b49473f2a9f43f5033bc6c20824c1810ed6ddd7d85395933d9d031674b5279494aa6a26bd3ac997ad6dbb16eb8",
    .r = "6fcc23c762135424a671c89df2524bb3c7a8d92ec8645e7b156a5f733d7f0d31",
    .s = "d417226b4c73efa7fbe310058ae0f927701a1ff5bb2e232ccc6819828a4aa26d",
};

pub const p384: Vector = .{
    .msg = "zurl ecdsa p384 fixture",
    .d = "98f9d38d43be41a08e009cd2f2fc46c3559b90a8595aff7685e3e53d78c613c2f141c88b63fea30b65d5ffe0d7aa9f03",
    .q = "041dc4b4bb35824a221317dbb632a0e9e5e57b997353bf57187275330844de233a032c573b49917cd2c785b517056e0601bcb99e17c99fca94552edb4bce5fe81a90fdf9419a880cd216f6ec3df4e768010f724598dd06a55fb5f8eac344d5444a",
    .r = "a7614016003b00871a7555d2b914ac5faa4c1429ae631b2f856f3567f1b77b37516e9349fb19babb09ca8f30e0a10ecd",
    .s = "78b2eb47cc19e0b74389d7a99473d585a3ad886917a7c5c31ae3ab7090f50dbfb8570d21f768fbdc26c5b968e23ab8bb",
};

pub const p521: Vector = .{
    .msg = "zurl ecdsa p521 fixture",
    .d = "016c42e7bf53ce03d10f0fd0a551442ece95bf763b979a6c6b88a1eb3f52d07d8e4e47377514d7bf1990324ac16c719b6d6bcaede3a33cd39c7d889a099d9a7781ee",
    .q = "04002c092e783f1e19d68c542e98fa66d9708ef7a46e32eb87f6d6a867611f667024ac8a30b5294dfbe345929fbef9c77ad8b63c8595cd1eb5d5dd8b70f36e0c395d67000c6af2f34368fabe4df925cd2b799b50351a2797d3acc9d014de5bdc5de413adc024f80cf0015da498a121397bf1cc9da5e9fd863337e1172c85a84d6e4a223dfd",
    .r = "01b73111e4c881810604cfd16e2c3752e9d3c043ecfe7edddd9eaed90961c50f8d6f1d80790ddc054c7413ba303be8f54ed480fce9c9e7b53f7fcbf34932c7b8c6a2",
    .s = "012f11f36a165b3f3e212cb8c04fa814bbcee7ffed2fb9353634c3ad9f7eda69085d716b70df81cb00ca6a1bb9cb230b8e33cf450cea64d56f04cfd991e2173fef0d",
};

/// The order n of P-256.
pub const p256_n = "ffffffff00000000ffffffffffffffffbce6faada7179e84f3b9cac2fc632551";

/// A key pair for each curve, big-endian hex.
pub const Pair = struct {
    d: []const u8,
    q: []const u8,
};

// For each {bits} in 256, 384 and 521:
//   ssh-keygen -q -t ecdsa -b {bits} -N '' -f k
//   cp k k.pem && ssh-keygen -q -p -m PEM -N '' -f k.pem
//   openssl ec -in k.pem -text -noout
// The `priv` and `pub` fields of the openssl output, joined. The public
// blob of `k.pub` holds the same point.
pub const host_p256: Pair = .{
    .d = "f85aabee70a0bb6287bd203041cf9c14c1eb73ed5166524c6105a307b35fcebf",
    .q = "0471bd02eb44af9fdfbbb85b899dd7061a68c36ee633b9fabced9a5dd8b9baa09468692672deb9d30ed6b6a0d232b0a8812b315001e4245cdd554522f28e09c3b5",
};

pub const host_p384: Pair = .{
    .d = "4cb28bad7f4715e4d2c7919fc798dbac25fab9d2fbd980e9bf61d2866825a42c0391dcd9cafb87e4895d67ceec46a5bc",
    .q = "04c1e7de0273cc0731f3150047109b166fdefc703b88b2927bf0faf4eb884380d8900925ed008f53ccd6c2dd40de7081c8d852ab1c08f24bc6f66ce51018ff1fbb43084052f94e4f41ea807c6bd0ede9821734b837b6ca92b6d19246593f833e69",
};

pub const host_p521: Pair = .{
    .d = "003927d56a15b2ad36007c8d4115d7016a2941dca8226933dd4931f4238845ef0c2f8c5646eaeb574098bc063d1df1440dee1d5816ba1f162944f259752f220ffc5d",
    .q = "040128240de3449e44e60f9d9c3516a954e1a8019a14378358a5ba5a7fbd0d73655dc2878896c7bf09b347df9f584ca870422010eb8b6ea8bb9aefca53432b469de9fc0151bb1c529981e3d3374cd71defa554c8e69ca9701864a8658723b0f1c857f931a5701f787d37301f1b578dcfe95220d8c1bfbd09c88a37e7c8857454a514ba4e2a",
};

pub fn hostPair(curve: ecdsa.Curve) Pair {
    return switch (curve) {
        .p256 => host_p256,
        .p384 => host_p384,
        .p521 => host_p521,
    };
}
