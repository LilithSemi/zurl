//! Known-answer vectors for `ecdsa.zig`. Every value is big-endian hex.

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
