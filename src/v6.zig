const std = @import("std");
const fmt = std.fmt;
const crypto = std.crypto;
const testing = std.testing;
const Blake3 = std.crypto.hash.Blake3;
const Allocator = std.mem.Allocator;

const utils = @import("utils.zig");

// KeyLength is the requested encryption key size.
pub const key_length = 32;
pub const nonce_length = 32;
pub const mac_length = 32;
pub const encryption_kdf_length = 64;
pub const authentication_key_length = 32;

const KDFData = struct {
    ek: [32]u8 = undefined,
    n2: [32]u8 = undefined,
    ak: [32]u8 = undefined,
};

pub fn kdf(key: []const u8, n: []const u8) !KDFData {
    if (key.len != 32) {
        return error.KeySizeError;
    }

    var new_key: [key_length]u8 = undefined;
    @memcpy(new_key[0..], key);

    // Derive encryption key
    var enc_kdf = Blake3.init(.{
        .key = new_key,
    });

    var tmp: [encryption_kdf_length]u8 = undefined;

    // Domain separation (we use the same seed for 2 different purposes)
    enc_kdf.update("paseto-encryption-key");
    enc_kdf.update(n[0..]);
    enc_kdf.final(tmp[0..]);

    // Derive authentication key
    var auth_kdf = Blake3.init(.{
        .key = new_key,
    });

    var ak: [authentication_key_length]u8 = undefined;

    // Domain separation (we use the same seed for 2 different purposes)
    auth_kdf.update("paseto-auth-key-for-aead");
    auth_kdf.update(n[0..]);
    auth_kdf.final(ak[0..]);

    var res: KDFData = .{};
    @memcpy(res.ek[0..], tmp[0..key_length]);
    @memcpy(res.n2[0..], tmp[key_length..]);
    @memcpy(res.ak[0..], ak[0..]);

    return res;
}

pub fn mac(alloc: Allocator, ak: [key_length]u8, h: []const u8, n: []const u8, c: []const u8, f: []const u8, i: []const u8) ![mac_length]u8 {
    // Compute pre-authentication message
    const pre_auth = try utils.preAuthEncoding(alloc, &[_][]const u8{ h, n, c, f, i });
    defer alloc.free(pre_auth);

    // Compute MAC
    var mac_hash = Blake3.init(.{
        .key = ak,
    });

    var out: [mac_length]u8 = undefined;

    // Hash pre-authentication content
    mac_hash.update(pre_auth);
    mac_hash.final(out[0..]);

    return out;
}

test "kdf" {
    var key: [32]u8 = undefined;
    @memcpy(key[0..4], "test");
    @memset(key[4..], 0);
    try testing.expectFmt("7465737400000000000000000000000000000000000000000000000000000000", "{x}", .{key});

    const n = "test-n";
    const res = try kdf(key[0..], n);
    try testing.expectFmt("2c42be42a79e7ebe63d42fe9d19599e7ed62f4d28147424d61a912227a372dbc", "{x}", .{res.ek});
    try testing.expectFmt("f45788efe64d0dd911528c6d4a4e200c97369aee1e59bad85f23f57f40e2fdc5", "{x}", .{res.n2});
    try testing.expectFmt("65e745bda491a9ae83d976fc5fbe2c605c3041f93a1d846fccd33c684981523a", "{x}", .{res.ak});
}

test "mac" {
    const ak = "test-aktest-aktest-aktest-aktest";
    const h = "test-h";
    const n = "test-n";
    const c = "test-c";
    const f = "test-f";
    const i = "test-i";

    var new_ak: [32]u8 = undefined;
    @memcpy(new_ak[0..], ak);

    const res = try mac(testing.allocator, new_ak, h, n, c, f, i);
    try testing.expectFmt("db528fe96ced3723037a130e1569e694202ba079515c5dd0cf1735d9ac139481", "{x}", .{res});
}
