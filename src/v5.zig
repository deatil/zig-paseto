const std = @import("std");
const fmt = std.fmt;
const crypto = std.crypto;
const testing = std.testing;
const hkdf = std.crypto.kdf.hkdf;
const Allocator = std.mem.Allocator;
const HmacSha512 = std.crypto.auth.hmac.sha2.HmacSha512;

const utils = @import("utils.zig");

// KeyLength is the requested encryption key size.
pub const key_length = 32;
pub const nonce_length = 12;
pub const mac_length = 64;
pub const encryption_kdf_length = 44;
pub const authentication_key_length = 32;

const KDFData = struct {
    ek: [32]u8 = undefined,
    n2: [12]u8 = undefined,
    ak: [32]u8 = undefined,
};

pub fn kdf(alloc: Allocator, key: []const u8, n: []const u8) !KDFData {
    if (key.len != 32) {
        return error.KeySizeError;
    }

    const encryption_key = "paseto-encryption-key";

    var context = try alloc.alloc(u8, encryption_key.len + n.len);
    defer alloc.free(context);

    @memcpy(context[0..encryption_key.len], encryption_key[0..]);
    @memcpy(context[encryption_key.len..], n[0..]);

    const enc_kdf = hkdf.HkdfSha512;

    // Derive encryption key
    const salt = [_]u8{};
    const prk = enc_kdf.extract(&salt, key);

    var tmp: [encryption_kdf_length]u8 = undefined;
    enc_kdf.expand(&tmp, context, prk);

    // =======================

    const auth_key = "paseto-auth-key-for-aead";

    var context2 = try alloc.alloc(u8, auth_key.len + n.len);
    defer alloc.free(context2);

    @memcpy(context2[0..auth_key.len], auth_key[0..]);
    @memcpy(context2[auth_key.len..], n[0..]);

    const auth_kdf = hkdf.HkdfSha512;

    // Derive authentication key
    const salt2 = [_]u8{};
    const prk2 = auth_kdf.extract(&salt2, key);

    var ak: [authentication_key_length]u8 = undefined;
    auth_kdf.expand(&ak, context2, prk2);

    var res: KDFData = .{};
    @memcpy(res.ek[0..], tmp[0..key_length]);
    @memcpy(res.n2[0..], tmp[key_length..]);
    @memcpy(res.ak[0..], ak[0..]);

    return res;
}

pub fn mac(alloc: Allocator, ak: []const u8, h: []const u8, n: []const u8, c: []const u8, f: []const u8, i: []const u8) ![mac_length]u8 {
    // Compute pre-authentication message
    const pre_auth = try utils.preAuthEncoding(alloc, &[_][]const u8{ h, n, c, f, i });
    defer alloc.free(pre_auth);

    // Compute MAC
    var mac_hash = HmacSha512.init(ak[0..]);

    var out: [mac_length]u8 = undefined;

    // Hash pre-authentication content
    mac_hash.update(pre_auth);
    mac_hash.final(out[0..]);

    return out;
}

test "kdf" {
    const alloc = testing.allocator;

    var key: [32]u8 = undefined;
    @memcpy(key[0..4], "test");
    @memset(key[4..], 0);
    try testing.expectFmt("7465737400000000000000000000000000000000000000000000000000000000", "{x}", .{key});

    const n = "test-n";
    const res = try kdf(alloc, key[0..], n);
    try testing.expectFmt("e4a149f63c41f1caa4651c98776292a4c38caa6bc38850e750a1e93465529295", "{x}", .{res.ek});
    try testing.expectFmt("51be718bf2caad8879f026f5", "{x}", .{res.n2});
    try testing.expectFmt("703afddd092337692f16d68421db37a415990a0e015959f3fb8015a3d94573b7", "{x}", .{res.ak});
}

test "mac" {
    const ak = "test-aktest-aktest-aktest-aktest";
    const h = "test-h";
    const n = "test-n";
    const c = "test-c";
    const f = "test-f";
    const i = "test-i";

    const res = try mac(testing.allocator, ak, h, n, c, f, i);
    try testing.expectFmt("4af02b3079aa90799890aff97cbc534ac2ec7439e901c482f816228a3a4563d4ff23147b6629682b5be6e13c589e8ee2b0d9b113a34a1979af7c2eee10f6a3ab", "{x}", .{res});
}
