//! A strict reader of DER, for the key files of PKCS#1 and SEC1.
//!
//! Only definite lengths in the shortest form are read. A length field
//! holds at most two bytes, and every element is bounds checked.

const std = @import("std");

pub const Error = error{DerMalformed};

pub const tag_integer = 0x02;
pub const tag_bit_string = 0x03;
pub const tag_octet_string = 0x04;
pub const tag_oid = 0x06;
pub const tag_sequence = 0x30;
pub const tag_context_0 = 0xa0;
pub const tag_context_1 = 0xa1;

pub const Reader = struct {
    bytes: []const u8,
    at: usize = 0,

    pub fn atEnd(d: *const Reader) bool {
        return d.at == d.bytes.len;
    }

    /// The content of the next element, which must have `tag`.
    pub fn element(d: *Reader, tag: u8) Error![]const u8 {
        if (d.bytes.len - d.at < 2) return error.DerMalformed;
        if (d.bytes[d.at] != tag) return error.DerMalformed;
        const first = d.bytes[d.at + 1];
        d.at += 2;
        var len: usize = first;
        if (first >= 0x80) {
            // 0x80 is the indefinite form, which DER does not have.
            const count: usize = first & 0x7f;
            if (count == 0 or count > 2) return error.DerMalformed;
            if (d.bytes.len - d.at < count) return error.DerMalformed;
            len = 0;
            for (d.bytes[d.at..][0..count]) |byte| len = (len << 8) | byte;
            d.at += count;
            // The shortest form: a long form for a number under 128, or
            // with a leading zero byte, is not DER.
            if (len < 0x80 or (count == 2 and len < 0x100)) return error.DerMalformed;
        }
        if (d.bytes.len - d.at < len) return error.DerMalformed;
        const content = d.bytes[d.at..][0..len];
        d.at += len;
        return content;
    }

    /// The bytes of the next `BIT STRING`, which must be a whole number
    /// of bytes.
    pub fn bitString(d: *Reader) Error![]const u8 {
        const content = try d.element(tag_bit_string);
        if (content.len == 0 or content[0] != 0) return error.DerMalformed;
        return content[1..];
    }
};

const testing = std.testing;

test "a der length that is not definite and shortest is refused by name" {
    var d: Reader = .{ .bytes = &.{ 0x30, 0x81, 0x05, 1, 2, 3, 4, 5 } };
    try testing.expectError(error.DerMalformed, d.element(tag_sequence));

    d = .{ .bytes = &.{ 0x30, 0x82, 0x00, 0x05, 1, 2, 3, 4, 5 } };
    try testing.expectError(error.DerMalformed, d.element(tag_sequence));

    d = .{ .bytes = &.{ 0x30, 0x83, 0x00, 0x01, 0x00, 0x00 } };
    try testing.expectError(error.DerMalformed, d.element(tag_sequence));

    d = .{ .bytes = &.{ 0x30, 0x80, 0x00, 0x00 } };
    try testing.expectError(error.DerMalformed, d.element(tag_sequence));

    // The control: the same lengths in the shortest form.
    d = .{ .bytes = &.{ 0x30, 0x03, 1, 2, 3 } };
    try testing.expectEqualSlices(u8, &.{ 1, 2, 3 }, try d.element(tag_sequence));
    var long: [3 + 0x80]u8 = undefined;
    long[0..3].* = .{ 0x30, 0x81, 0x80 };
    @memset(long[3..], 7);
    d = .{ .bytes = &long };
    try testing.expectEqual(@as(usize, 0x80), (try d.element(tag_sequence)).len);
}

test "an element is read by tag and a wrong tag or a short body is refused" {
    var d: Reader = .{ .bytes = &.{ 0x04, 0x02, 0xaa, 0xbb, 0x06, 0x01, 0x2a } };
    try testing.expectError(error.DerMalformed, d.element(tag_integer));
    d.at = 0;
    try testing.expectEqualSlices(u8, &.{ 0xaa, 0xbb }, try d.element(tag_octet_string));
    try testing.expectEqualSlices(u8, &.{0x2a}, try d.element(tag_oid));
    try testing.expect(d.atEnd());

    d = .{ .bytes = &.{ 0x04, 0x03, 0xaa, 0xbb } };
    try testing.expectError(error.DerMalformed, d.element(tag_octet_string));
    d = .{ .bytes = &.{0x04} };
    try testing.expectError(error.DerMalformed, d.element(tag_octet_string));
}

test "the context tags wrap one element each" {
    var d: Reader = .{ .bytes = &.{ 0xa0, 0x03, 0x06, 0x01, 0x2a, 0xa1, 0x04, 0x03, 0x02, 0x00, 0x04 } };
    var zero: Reader = .{ .bytes = try d.element(tag_context_0) };
    try testing.expectEqualSlices(u8, &.{0x2a}, try zero.element(tag_oid));
    try testing.expect(zero.atEnd());
    var one: Reader = .{ .bytes = try d.element(tag_context_1) };
    try testing.expectEqualSlices(u8, &.{0x04}, try one.bitString());
    try testing.expect(d.atEnd());
}

test "a bit string must hold whole bytes" {
    var d: Reader = .{ .bytes = &.{ 0x03, 0x03, 0x00, 0x04, 0x05 } };
    try testing.expectEqualSlices(u8, &.{ 0x04, 0x05 }, try d.bitString());
    d = .{ .bytes = &.{ 0x03, 0x03, 0x01, 0x04, 0x05 } };
    try testing.expectError(error.DerMalformed, d.bitString());
    d = .{ .bytes = &.{ 0x03, 0x00 } };
    try testing.expectError(error.DerMalformed, d.bitString());
    d = .{ .bytes = &.{ 0x04, 0x01, 0x00 } };
    try testing.expectError(error.DerMalformed, d.bitString());
}

test "a context tag is told from another" {
    var d: Reader = .{ .bytes = &.{ 0xa1, 0x00 } };
    try testing.expectError(error.DerMalformed, d.element(tag_context_0));
}
