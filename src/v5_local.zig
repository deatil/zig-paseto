const std = @import("std");
const crypto = std.crypto;
const testing = std.testing;
const Allocator = std.mem.Allocator;

const Aes256Gcm = crypto.aead.aes_gcm.Aes256Gcm;

const v5 = @import("v5.zig");
const utils = @import("utils.zig");

pub const V5Local = EncodeV5Local("v5.local");

pub fn EncodeV5Local(comptime name: []const u8) type {
    return struct {
        alloc: Allocator,

        const Self = @This();

        const local_prefix = name ++ ".";

        pub fn init(alloc: Allocator) Self {
            return .{
                .alloc = alloc,
            };
        }

        pub fn alg(self: Self) []const u8 {
            _ = self;
            return name;
        }

        // PASETO v5 key encrypt primitive.
        pub fn encode(self: Self, r: std.Random, msg: []const u8, key: []const u8, f: []const u8, i: []const u8) ![]u8 {
            if (key.len != 32) {
                return error.PasetoInvalidKeySize;
            }

            // Generate random 12-byte nonce for Aes256Gcm
            var nonce: [12]u8 = undefined;
            r.bytes(&nonce);

            var ciphertext = try self.alloc.alloc(u8, msg.len);
            defer self.alloc.free(ciphertext);

            const kdf_res = try v5.kdf(key[0..], nonce[0..]);

            var tag: [16]u8 = undefined;

            // Encrypt the payload
            Aes256Gcm.encrypt(
                ciphertext[0..],
                &tag,
                msg,
                "",
                kdf_res.n2,
                kdf_res.ek,
            );

            const t = try v5.mac(self.alloc, kdf_res.ak, local_prefix, nonce[0..], ciphertext, f, i);

            // Combine nonce + ciphertext + t for base64 encoding
            var out = try self.alloc.alloc(u8, nonce.len + tag.len + msg.len + t.len);
            @memcpy(out[0..nonce.len], nonce[0..]);
            @memcpy(out[nonce.len..][0..tag.len], tag[0..]);
            @memcpy(out[nonce.len + tag.len ..][0..msg.len], ciphertext);
            @memcpy(out[out.len - t.len ..], t[0..]);

            return out;
        }

        // PASETO v5 key decrypt primitive.
        pub fn decode(self: Self, encoded: []const u8, key: []const u8, f: []const u8, i: []const u8) ![]u8 {
            if (key.len != 32) {
                return error.PasetoInvalidKeySize;
            }

            if (encoded.len < 64) {
                return error.PasetoIncorrectTokenFormat;
            }

            // Extract components
            const n = encoded[0..12];
            const tag = encoded[12 .. 12 + 16];
            const c = encoded[12 + 16 .. encoded.len - 32];
            const t = encoded[encoded.len - 32 ..];

            const kdf_res = try v5.kdf(key[0..], n);

            const t2 = try v5.mac(self.alloc, kdf_res.ak, local_prefix, n, c, f, i);
            if (!utils.eq(t2[0..], t)) {
                return error.PasetoInvalidPreAuthenticationHeader;
            }

            var out = try self.alloc.alloc(u8, c.len);
            errdefer self.alloc.free(out);

            var new_tag: [16]u8 = undefined;
            @memcpy(new_tag[0..], tag);

            // Decrypt the payload
            try Aes256Gcm.decrypt(
                out[0..],
                c,
                new_tag,
                "",
                kdf_res.n2,
                kdf_res.ek,
            );

            return out;
        }
    };
}

test "V5Local EncryptDecrypt" {
    const alloc = testing.allocator;
    const e = V5Local.init(alloc);

    const alg = e.alg();
    try testing.expectEqualStrings("v5.local", alg);

    const msg = "test-data";
    const key = "test-keytest-keytest-keytest-key";
    const f = "test-f";
    const i = "test-i";

    var prng = std.Random.DefaultPrng.init(1234);

    const encoded = try e.encode(prng.random(), msg, key, f, i);
    defer alloc.free(encoded);

    // try testing.expectFmt(encoded_str, "{x}", .{encoded});
    try testing.expectEqual(true, encoded.len > 0);

    const res = try e.decode(encoded[0..], key, f, i);
    defer alloc.free(res);

    try testing.expectFmt(msg, "{s}", .{res});
}

