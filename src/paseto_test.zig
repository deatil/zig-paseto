const std = @import("std");
const testing = std.testing;
const crypto = std.crypto;
const Random = std.Random;
const Ed25519 = std.crypto.sign.Ed25519;

const rsa = @import("zig-rsa");
const paseto = @import("paseto.zig");
const utils = @import("utils.zig");

const TestRNG = utils.TestRNG;

const random = (Random.IoSource{
    .io = testing.io,
}).interface();

test "V4Local EncryptDecrypt" {
    const key = "707172737475767778797a7b7c7d7e7f808182838485868788898a8b8c8d8e8f";

    var buf: [32]u8 = undefined;
    const k = try std.fmt.hexToBytes(&buf, key);

    const m = "{\"data\":\"this is a signed message\",\"exp\":\"2022-01-01T00:00:00+00:00\"}";
    const f = "{\"kid\":\"zVhMiPBP9fRf2snEcT7gFTioeA9COcNy9DfgL1W60haN\"}";
    const i = "{\"test-vector\":\"4-S-3\"}";

    const alloc = testing.allocator;

    var e = paseto.V4Local.init(alloc);
    defer e.deinit();

    try e.withMessage(m);
    try e.withFooter(f);
    try e.withImplicit(i);

    e.withRandom(random);

    const token = try e.encode(k);
    defer alloc.free(token);

    // ==================

    var p = paseto.V4Local.init(alloc);
    defer p.deinit();

    try p.withImplicit(i);

    try p.decode(token, k);

    try testing.expectFmt(m, "{s}", .{p.message});
    try testing.expectFmt(f, "{s}", .{p.footer});
    try testing.expectFmt(i, "{s}", .{p.implicit});

    const m2 = try p.getMessageRaw();
    defer alloc.free(m2);
    const f2 = try p.getFooterRaw();
    defer alloc.free(f2);
    const ii2 = try p.getImplicitRaw();
    defer alloc.free(ii2);
    try testing.expectFmt(m, "{s}", .{m2});
    try testing.expectFmt(f, "{s}", .{f2});
    try testing.expectFmt(i, "{s}", .{ii2});

    const g_m = try p.getMessage();
    defer g_m.deinit();
    try testing.expectEqualStrings("this is a signed message", g_m.value.object.get("data").?.string);

    const MessageT = struct {
        data: []const u8,
        exp: []const u8,
    };

    const g_m2 = try p.getMessageT(MessageT);
    defer g_m2.deinit();
    try testing.expectEqualStrings("this is a signed message", g_m2.value.data);
    try testing.expectEqualStrings("2022-01-01T00:00:00+00:00", g_m2.value.exp);

    const g_f = try p.getFooter();
    defer g_f.deinit();
    try testing.expectEqualStrings("zVhMiPBP9fRf2snEcT7gFTioeA9COcNy9DfgL1W60haN", g_f.value.object.get("kid").?.string);

    const FooterT = struct {
        kid: []const u8,
    };

    const g_f2 = try p.getFooterT(FooterT);
    defer g_f2.deinit();
    try testing.expectEqualStrings("zVhMiPBP9fRf2snEcT7gFTioeA9COcNy9DfgL1W60haN", g_f2.value.kid);

    const g_i = try p.getImplicit();
    defer g_i.deinit();
    try testing.expectEqualStrings("4-S-3", g_i.value.object.get("test-vector").?.string);

    const ImplicitT = struct {
        @"test-vector": []const u8,
    };

    const g_i2 = try p.getImplicitT(ImplicitT);
    defer g_i2.deinit();
    try testing.expectEqualStrings("4-S-3", g_i2.value.@"test-vector");
}

test "V4Local EncryptDecrypt Use Set" {
    const key = "707172737475767778797a7b7c7d7e7f808182838485868788898a8b8c8d8e8f";

    var buf: [32]u8 = undefined;
    const k = try std.fmt.hexToBytes(&buf, key);

    const m = .{
        .data = "this is a signed message",
        .exp = "2022-01-01T00:00:00+00:00",
    };
    const f = .{
        .kid = "zVhMiPBP9fRf2snEcT7gFTioeA9COcNy9DfgL1W60haN",
    };
    const i = .{
        .@"test-vector" = "4-S-3",
    };

    const alloc = testing.allocator;

    var e = paseto.V4Local.init(alloc);
    defer e.deinit();

    try e.setMessage(m);
    try e.setFooter(f);
    try e.setImplicit(i);

    e.withRandom(random);

    const token = try e.encode(k);
    defer alloc.free(token);

    // ==================

    var p = paseto.V4Local.init(alloc);
    defer p.deinit();

    try p.setImplicit(i);

    try p.decode(token, k);

    const g_m = try p.getMessage();
    defer g_m.deinit();
    try testing.expectEqualStrings("this is a signed message", g_m.value.object.get("data").?.string);

    const MessageT = struct {
        data: []const u8,
        exp: []const u8,
    };

    const g_m2 = try p.getMessageT(MessageT);
    defer g_m2.deinit();
    try testing.expectEqualStrings("this is a signed message", g_m2.value.data);
    try testing.expectEqualStrings("2022-01-01T00:00:00+00:00", g_m2.value.exp);

    const g_f = try p.getFooter();
    defer g_f.deinit();
    try testing.expectEqualStrings("zVhMiPBP9fRf2snEcT7gFTioeA9COcNy9DfgL1W60haN", g_f.value.object.get("kid").?.string);

    const FooterT = struct {
        kid: []const u8,
    };

    const g_f2 = try p.getFooterT(FooterT);
    defer g_f2.deinit();
    try testing.expectEqualStrings("zVhMiPBP9fRf2snEcT7gFTioeA9COcNy9DfgL1W60haN", g_f2.value.kid);

    const g_i = try p.getImplicit();
    defer g_i.deinit();
    try testing.expectEqualStrings("4-S-3", g_i.value.object.get("test-vector").?.string);

    const ImplicitT = struct {
        @"test-vector": []const u8,
    };

    const g_i2 = try p.getImplicitT(ImplicitT);
    defer g_i2.deinit();
    try testing.expectEqualStrings("4-S-3", g_i2.value.@"test-vector");
}

test "V4Local EncryptDecrypt Check" {
    const key = "707172737475767778797a7b7c7d7e7f808182838485868788898a8b8c8d8e8f";

    var buf: [32]u8 = undefined;
    const k = try std.fmt.hexToBytes(&buf, key);

    const m = "{\"data\":\"this is a signed message\",\"exp\":\"2022-01-01T00:00:00+00:00\"}";
    const f = "{\"kid\":\"zVhMiPBP9fRf2snEcT7gFTioeA9COcNy9DfgL1W60haN\"}";
    const i = "{\"test-vector\":\"4-S-3\"}";

    const token = "v4.local.RZpgECsCzueeeBF35DpkPVN2DZcsU6F99HEdSZ28lHUhVAGXTc06kBjI6Pw8qW4Y_acjVhO21dgWsCgynQ52_rxjm1lNg4vNn9XQOmdZ9esR3IJ7KauqLc83vAzyXBb8xkIRHgVq8s5SqhDiWmzdIBPtKt2Zuok7Asy9TtrzuPm-od4sEw.eyJraWQiOiJ6VmhNaVBCUDlmUmYyc25FY1Q3Z0ZUaW9lQTlDT2NOeTlEZmdMMVc2MGhhTiJ9";

    const alloc = testing.allocator;

    var p = paseto.V4Local.init(alloc);
    defer p.deinit();

    try p.withImplicit(i);

    try p.decode(token, k);

    try testing.expectFmt(m, "{s}", .{p.message});
    try testing.expectFmt(f, "{s}", .{p.footer});
    try testing.expectFmt(i, "{s}", .{p.implicit});
}

test "V4Local Decrypt fail" {
    {
        const key = "707172737475767778797a7b7c7d7e7f808182838485868788898a8b8c8d8e8f";

        var buf: [32]u8 = undefined;
        const k = try std.fmt.hexToBytes(&buf, key);

        const i = "{\"test-vector\":\"4-S-3\"}";

        const token = "v4.local2.RZpgECsCzueeeBF35DpkPVN2DZcsU6F99HEdSZ28lHUhVAGXTc06kBjI6Pw8qW4Y_acjVhO21dgWsCgynQ52_rxjm1lNg4vNn9XQOmdZ9esR3IJ7KauqLc83vAzyXBb8xkIRHgVq8s5SqhDiWmzdIBPtKt2Zuok7Asy9TtrzuPm-od4sEw.eyJraWQiOiJ6VmhNaVBCUDlmUmYyc25FY1Q3Z0ZUaW9lQTlDT2NOeTlEZmdMMVc2MGhhTiJ9";

        const alloc = testing.allocator;

        var p = paseto.V4Local.init(alloc);
        defer p.deinit();

        try p.withImplicit(i);

        const res = p.decode(token, k);
        try testing.expectError(paseto.Error.PasetoTokenAlgoInvalid, res);
    }

    {
        const key = "707172737475767778797a7b7c7d7e7f808182838485868788898a8b8c8d8e8f";

        var buf: [32]u8 = undefined;
        const k = try std.fmt.hexToBytes(&buf, key);

        const i = "{\"test-vector\":\"4-S-3\"}";

        const token = "v4-local.RZpgECsCzueeeBF35DpkPVN2DZcsU6F99HEdSZ28lHUhVAGXTc06kBjI6Pw8qW4Y_acjVhO21dgWsCgynQ52_rxjm1lNg4vNn9XQOmdZ9esR3IJ7KauqLc83vAzyXBb8xkIRHgVq8s5SqhDiWmzdIBPtKt2Zuok7Asy9TtrzuPm-od4sEw";

        const alloc = testing.allocator;

        var p = paseto.V4Local.init(alloc);
        defer p.deinit();

        try p.withImplicit(i);

        const res = p.decode(token, k);
        try testing.expectError(paseto.Error.PasetoTokenInvalid, res);
    }
}

fn testV4LocalVectorT(comptime nonce: []const u8) type {
    return struct {
        fn testLocalVector(
            key: []const u8,
            token: []const u8,
            payload: []const u8,
            footer: []const u8,
            implicit_assertion: []const u8,
        ) !void {
            var buf: [32]u8 = undefined;
            const k = try std.fmt.hexToBytes(&buf, key);

            const test_rng: std.Random = .{
                .ptr = undefined,
                .fillFn = TestRNG(nonce).fill,
            };

            const alloc = testing.allocator;

            var e = paseto.V4Local.init(alloc);
            defer e.deinit();

            try e.withMessage(payload);
            try e.withFooter(footer);
            try e.withImplicit(implicit_assertion);
            
            e.withRandom(test_rng);

            const encoded = try e.encode(k);
            defer alloc.free(encoded);

            try testing.expectFmt(token, "{s}", .{encoded});

            // ==================

            var p = paseto.V4Local.init(alloc);
            defer p.deinit();

            try p.withImplicit(implicit_assertion);

            try p.decode(token, k);

            try testing.expectFmt(payload, "{s}", .{p.message});
        }
    };
}

test "v4 LocalVector" {
    // https://github.com/paseto-standard/test-vectors/blob/master/v4.json

    // 4-E-1
    try testV4LocalVectorT("0000000000000000000000000000000000000000000000000000000000000000").testLocalVector(
        "707172737475767778797a7b7c7d7e7f808182838485868788898a8b8c8d8e8f",
        "v4.local.AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAQAr68PS4AXe7If_ZgesdkUMvSwscFlAl1pk5HC0e8kApeaqMfGo_7OpBnwJOAbY9V7WU6abu74MmcUE8YWAiaArVI8XJ5hOb_4v9RmDkneN0S92dx0OW4pgy7omxgf3S8c3LlQg",
        "{\"data\":\"this is a secret message\",\"exp\":\"2022-01-01T00:00:00+00:00\"}",
        "",
        "",
    );
    // 4-E-2
    try testV4LocalVectorT("0000000000000000000000000000000000000000000000000000000000000000").testLocalVector(
        "707172737475767778797a7b7c7d7e7f808182838485868788898a8b8c8d8e8f",
        "v4.local.AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAQAr68PS4AXe7If_ZgesdkUMvS2csCgglvpk5HC0e8kApeaqMfGo_7OpBnwJOAbY9V7WU6abu74MmcUE8YWAiaArVI8XIemu9chy3WVKvRBfg6t8wwYHK0ArLxxfZP73W_vfwt5A",
        "{\"data\":\"this is a hidden message\",\"exp\":\"2022-01-01T00:00:00+00:00\"}",
        "",
        "",
    );
    // 4-E-3
    try testV4LocalVectorT("df654812bac492663825520ba2f6e67cf5ca5bdc13d4e7507a98cc4c2fcc3ad8").testLocalVector(
        "707172737475767778797a7b7c7d7e7f808182838485868788898a8b8c8d8e8f",
        "v4.local.32VIErrEkmY4JVILovbmfPXKW9wT1OdQepjMTC_MOtjA4kiqw7_tcaOM5GNEcnTxl60WkwMsYXw6FSNb_UdJPXjpzm0KW9ojM5f4O2mRvE2IcweP-PRdoHjd5-RHCiExR1IK6t6-tyebyWG6Ov7kKvBdkrrAJ837lKP3iDag2hzUPHuMKA",
        "{\"data\":\"this is a secret message\",\"exp\":\"2022-01-01T00:00:00+00:00\"}",
        "",
        "",
    );
    // 4-E-4
    try testV4LocalVectorT("df654812bac492663825520ba2f6e67cf5ca5bdc13d4e7507a98cc4c2fcc3ad8").testLocalVector(
        "707172737475767778797a7b7c7d7e7f808182838485868788898a8b8c8d8e8f",
        "v4.local.32VIErrEkmY4JVILovbmfPXKW9wT1OdQepjMTC_MOtjA4kiqw7_tcaOM5GNEcnTxl60WiA8rd3wgFSNb_UdJPXjpzm0KW9ojM5f4O2mRvE2IcweP-PRdoHjd5-RHCiExR1IK6t4gt6TiLm55vIH8c_lGxxZpE3AWlH4WTR0v45nsWoU3gQ",
        "{\"data\":\"this is a hidden message\",\"exp\":\"2022-01-01T00:00:00+00:00\"}",
        "",
        "",
    );
    // 4-E-5
    try testV4LocalVectorT("df654812bac492663825520ba2f6e67cf5ca5bdc13d4e7507a98cc4c2fcc3ad8").testLocalVector(
        "707172737475767778797a7b7c7d7e7f808182838485868788898a8b8c8d8e8f",
        "v4.local.32VIErrEkmY4JVILovbmfPXKW9wT1OdQepjMTC_MOtjA4kiqw7_tcaOM5GNEcnTxl60WkwMsYXw6FSNb_UdJPXjpzm0KW9ojM5f4O2mRvE2IcweP-PRdoHjd5-RHCiExR1IK6t4x-RMNXtQNbz7FvFZ_G-lFpk5RG3EOrwDL6CgDqcerSQ.eyJraWQiOiJ6VmhNaVBCUDlmUmYyc25FY1Q3Z0ZUaW9lQTlDT2NOeTlEZmdMMVc2MGhhTiJ9",
        "{\"data\":\"this is a secret message\",\"exp\":\"2022-01-01T00:00:00+00:00\"}",
        "{\"kid\":\"zVhMiPBP9fRf2snEcT7gFTioeA9COcNy9DfgL1W60haN\"}",
        "",
    );
    // 4-E-6
    try testV4LocalVectorT("df654812bac492663825520ba2f6e67cf5ca5bdc13d4e7507a98cc4c2fcc3ad8").testLocalVector(
        "707172737475767778797a7b7c7d7e7f808182838485868788898a8b8c8d8e8f",
        "v4.local.32VIErrEkmY4JVILovbmfPXKW9wT1OdQepjMTC_MOtjA4kiqw7_tcaOM5GNEcnTxl60WiA8rd3wgFSNb_UdJPXjpzm0KW9ojM5f4O2mRvE2IcweP-PRdoHjd5-RHCiExR1IK6t6pWSA5HX2wjb3P-xLQg5K5feUCX4P2fpVK3ZLWFbMSxQ.eyJraWQiOiJ6VmhNaVBCUDlmUmYyc25FY1Q3Z0ZUaW9lQTlDT2NOeTlEZmdMMVc2MGhhTiJ9",
        "{\"data\":\"this is a hidden message\",\"exp\":\"2022-01-01T00:00:00+00:00\"}",
        "{\"kid\":\"zVhMiPBP9fRf2snEcT7gFTioeA9COcNy9DfgL1W60haN\"}",
        "",
    );
    // 4-E-7
    try testV4LocalVectorT("df654812bac492663825520ba2f6e67cf5ca5bdc13d4e7507a98cc4c2fcc3ad8").testLocalVector(
        "707172737475767778797a7b7c7d7e7f808182838485868788898a8b8c8d8e8f",
        "v4.local.32VIErrEkmY4JVILovbmfPXKW9wT1OdQepjMTC_MOtjA4kiqw7_tcaOM5GNEcnTxl60WkwMsYXw6FSNb_UdJPXjpzm0KW9ojM5f4O2mRvE2IcweP-PRdoHjd5-RHCiExR1IK6t40KCCWLA7GYL9KFHzKlwY9_RnIfRrMQpueydLEAZGGcA.eyJraWQiOiJ6VmhNaVBCUDlmUmYyc25FY1Q3Z0ZUaW9lQTlDT2NOeTlEZmdMMVc2MGhhTiJ9",
        "{\"data\":\"this is a secret message\",\"exp\":\"2022-01-01T00:00:00+00:00\"}",
        "{\"kid\":\"zVhMiPBP9fRf2snEcT7gFTioeA9COcNy9DfgL1W60haN\"}",
        "{\"test-vector\":\"4-E-7\"}",
    );
    // 4-E-8
    try testV4LocalVectorT("df654812bac492663825520ba2f6e67cf5ca5bdc13d4e7507a98cc4c2fcc3ad8").testLocalVector(
        "707172737475767778797a7b7c7d7e7f808182838485868788898a8b8c8d8e8f",
        "v4.local.32VIErrEkmY4JVILovbmfPXKW9wT1OdQepjMTC_MOtjA4kiqw7_tcaOM5GNEcnTxl60WiA8rd3wgFSNb_UdJPXjpzm0KW9ojM5f4O2mRvE2IcweP-PRdoHjd5-RHCiExR1IK6t5uvqQbMGlLLNYBc7A6_x7oqnpUK5WLvj24eE4DVPDZjw.eyJraWQiOiJ6VmhNaVBCUDlmUmYyc25FY1Q3Z0ZUaW9lQTlDT2NOeTlEZmdMMVc2MGhhTiJ9",
        "{\"data\":\"this is a hidden message\",\"exp\":\"2022-01-01T00:00:00+00:00\"}",
        "{\"kid\":\"zVhMiPBP9fRf2snEcT7gFTioeA9COcNy9DfgL1W60haN\"}",
        "{\"test-vector\":\"4-E-8\"}",
    );
    // 4-E-9
    try testV4LocalVectorT("df654812bac492663825520ba2f6e67cf5ca5bdc13d4e7507a98cc4c2fcc3ad8").testLocalVector(
        "707172737475767778797a7b7c7d7e7f808182838485868788898a8b8c8d8e8f",
        "v4.local.32VIErrEkmY4JVILovbmfPXKW9wT1OdQepjMTC_MOtjA4kiqw7_tcaOM5GNEcnTxl60WiA8rd3wgFSNb_UdJPXjpzm0KW9ojM5f4O2mRvE2IcweP-PRdoHjd5-RHCiExR1IK6t6tybdlmnMwcDMw0YxA_gFSE_IUWl78aMtOepFYSWYfQA.YXJiaXRyYXJ5LXN0cmluZy10aGF0LWlzbid0LWpzb24",
        "{\"data\":\"this is a hidden message\",\"exp\":\"2022-01-01T00:00:00+00:00\"}",
        "arbitrary-string-that-isn't-json",
        "{\"test-vector\":\"4-E-9\"}",
    );
}

// ======================================

test "V4Public EncryptDecrypt" {
    const kp = paseto.Ed25519.KeyPair.generate(testing.io);

    const m = "{\"data\":\"this is a signed message\",\"exp\":\"2022-01-01T00:00:00+00:00\"}";
    const f = "{\"kid\":\"zVhMiPBP9fRf2snEcT7gFTioeA9COcNy9DfgL1W60haN\"}";
    const i = "{\"test-vector\":\"4-S-3\"}";

    const alloc = testing.allocator;

    var e = paseto.V4Public.init(alloc);
    defer e.deinit();

    try e.withMessage(m);
    try e.withFooter(f);
    try e.withImplicit(i);

    const token = try e.encode(kp.secret_key);
    defer alloc.free(token);

    // ==================

    var p = paseto.V4Public.init(alloc);
    defer p.deinit();

    try p.withImplicit(i);

    try p.decode(token, kp.public_key);

    try testing.expectFmt(m, "{s}", .{p.message});
    try testing.expectFmt(f, "{s}", .{p.footer});
    try testing.expectFmt(i, "{s}", .{p.implicit});
}

fn testV4PublicVector(
    public_key: []const u8,
    secret_key: []const u8,
    secret_key_seed: []const u8,
    token: []const u8,
    payload: []const u8,
    footer: []const u8,
    implicit_assertion: []const u8,
) !void {
    var buf3: [32]u8 = undefined;
    const pri_key_seed = try std.fmt.hexToBytes(&buf3, secret_key_seed);

    var seed: [paseto.Ed25519.KeyPair.seed_length]u8 = undefined;
    @memcpy(seed[0..], pri_key_seed);

    const kp = try paseto.Ed25519.KeyPair.generateDeterministic(seed);

    const sk = kp.secret_key;
    const pk = kp.public_key;

    try testing.expectFmt(secret_key, "{x}", .{sk.bytes});
    try testing.expectFmt(public_key, "{x}", .{pk.bytes});

    // =====================

    const alloc = testing.allocator;

    var e = paseto.V4Public.init(alloc);
    defer e.deinit();

    try e.withMessage(payload);
    try e.withFooter(footer);
    try e.withImplicit(implicit_assertion);

    const encoded = try e.encode(sk);
    defer alloc.free(encoded);

    try testing.expectFmt(token, "{s}", .{encoded});

    // ==================

    var p = paseto.V4Public.init(alloc);
    defer p.deinit();

    try p.withImplicit(implicit_assertion);

    try p.decode(token, pk);

    try testing.expectFmt(payload, "{s}", .{p.message});
}

test "v4 PublicVector" {
    // https://github.com/paseto-standard/test-vectors/blob/master/v4.json

    // 4-S-1
    try testV4PublicVector(
        "1eb9dbbbbc047c03fd70604e0071f0987e16b28b757225c11f00415d0e20b1a2",
        "b4cbfb43df4ce210727d953e4a713307fa19bb7d9f85041438d9e11b942a37741eb9dbbbbc047c03fd70604e0071f0987e16b28b757225c11f00415d0e20b1a2",
        "b4cbfb43df4ce210727d953e4a713307fa19bb7d9f85041438d9e11b942a3774",
        "v4.public.eyJkYXRhIjoidGhpcyBpcyBhIHNpZ25lZCBtZXNzYWdlIiwiZXhwIjoiMjAyMi0wMS0wMVQwMDowMDowMCswMDowMCJ9bg_XBBzds8lTZShVlwwKSgeKpLT3yukTw6JUz3W4h_ExsQV-P0V54zemZDcAxFaSeef1QlXEFtkqxT1ciiQEDA",
        "{\"data\":\"this is a signed message\",\"exp\":\"2022-01-01T00:00:00+00:00\"}",
        "",
        "",
    );
    // 4-S-2
    try testV4PublicVector(
        "1eb9dbbbbc047c03fd70604e0071f0987e16b28b757225c11f00415d0e20b1a2",
        "b4cbfb43df4ce210727d953e4a713307fa19bb7d9f85041438d9e11b942a37741eb9dbbbbc047c03fd70604e0071f0987e16b28b757225c11f00415d0e20b1a2",
        "b4cbfb43df4ce210727d953e4a713307fa19bb7d9f85041438d9e11b942a3774",
        "v4.public.eyJkYXRhIjoidGhpcyBpcyBhIHNpZ25lZCBtZXNzYWdlIiwiZXhwIjoiMjAyMi0wMS0wMVQwMDowMDowMCswMDowMCJ9v3Jt8mx_TdM2ceTGoqwrh4yDFn0XsHvvV_D0DtwQxVrJEBMl0F2caAdgnpKlt4p7xBnx1HcO-SPo8FPp214HDw.eyJraWQiOiJ6VmhNaVBCUDlmUmYyc25FY1Q3Z0ZUaW9lQTlDT2NOeTlEZmdMMVc2MGhhTiJ9",
        "{\"data\":\"this is a signed message\",\"exp\":\"2022-01-01T00:00:00+00:00\"}",
        "{\"kid\":\"zVhMiPBP9fRf2snEcT7gFTioeA9COcNy9DfgL1W60haN\"}",
        "",
    );
    // 4-S-3
    try testV4PublicVector(
        "1eb9dbbbbc047c03fd70604e0071f0987e16b28b757225c11f00415d0e20b1a2",
        "b4cbfb43df4ce210727d953e4a713307fa19bb7d9f85041438d9e11b942a37741eb9dbbbbc047c03fd70604e0071f0987e16b28b757225c11f00415d0e20b1a2",
        "b4cbfb43df4ce210727d953e4a713307fa19bb7d9f85041438d9e11b942a3774",
        "v4.public.eyJkYXRhIjoidGhpcyBpcyBhIHNpZ25lZCBtZXNzYWdlIiwiZXhwIjoiMjAyMi0wMS0wMVQwMDowMDowMCswMDowMCJ9NPWciuD3d0o5eXJXG5pJy-DiVEoyPYWs1YSTwWHNJq6DZD3je5gf-0M4JR9ipdUSJbIovzmBECeaWmaqcaP0DQ.eyJraWQiOiJ6VmhNaVBCUDlmUmYyc25FY1Q3Z0ZUaW9lQTlDT2NOeTlEZmdMMVc2MGhhTiJ9",
        "{\"data\":\"this is a signed message\",\"exp\":\"2022-01-01T00:00:00+00:00\"}",
        "{\"kid\":\"zVhMiPBP9fRf2snEcT7gFTioeA9COcNy9DfgL1W60haN\"}",
        "{\"test-vector\":\"4-S-3\"}",
    );
}

// ======================================

test "V3Local EncryptDecrypt" {
    const key = "707172737475767778797a7b7c7d7e7f808182838485868788898a8b8c8d8e8f";

    var buf: [32]u8 = undefined;
    const k = try std.fmt.hexToBytes(&buf, key);

    const m = "{\"data\":\"this is a signed message\",\"exp\":\"2022-01-01T00:00:00+00:00\"}";
    const f = "{\"kid\":\"zVhMiPBP9fRf2snEcT7gFTioeA9COcNy9DfgL1W60haN\"}";
    const i = "{\"test-vector\":\"4-S-3\"}";

    const alloc = testing.allocator;

    var e = paseto.V3Local.init(alloc);
    defer e.deinit();

    try e.withMessage(m);
    try e.withFooter(f);
    try e.withImplicit(i);

    e.withRandom(random);

    const token = try e.encode(k);
    defer alloc.free(token);

    // ==================

    var p = paseto.V3Local.init(alloc);
    defer p.deinit();

    try p.withImplicit(i);

    try p.decode(token, k);

    try testing.expectFmt(m, "{s}", .{p.message});
    try testing.expectFmt(f, "{s}", .{p.footer});
    try testing.expectFmt(i, "{s}", .{p.implicit});
}

fn testV3LocalVectorT(comptime nonce: []const u8) type {
    return struct {
        fn testLocalVector(
            key: []const u8,
            token: []const u8,
            payload: []const u8,
            footer: []const u8,
            implicit_assertion: []const u8,
        ) !void {
            var buf: [32]u8 = undefined;
            const k = try std.fmt.hexToBytes(&buf, key);

            const test_rng: std.Random = .{
                .ptr = undefined,
                .fillFn = TestRNG(nonce).fill,
            };

            const alloc = testing.allocator;

            var e = paseto.V3Local.init(alloc);
            defer e.deinit();

            try e.withMessage(payload);
            try e.withFooter(footer);
            try e.withImplicit(implicit_assertion);

            e.withRandom(test_rng);

            const encoded = try e.encode(k);
            defer alloc.free(encoded);

            try testing.expectFmt(token, "{s}", .{encoded});

            // ==================

            var p = paseto.V3Local.init(alloc);
            defer p.deinit();

            try p.withImplicit(implicit_assertion);

            try p.decode(token, k);

            try testing.expectFmt(payload, "{s}", .{p.message});
        }
    };
}

test "v3 LocalVector" {
    // https://github.com/paseto-standard/test-vectors/blob/master/v3.json

    // 4-E-1
    try testV3LocalVectorT("0000000000000000000000000000000000000000000000000000000000000000").testLocalVector(
        "707172737475767778797a7b7c7d7e7f808182838485868788898a8b8c8d8e8f",
        "v3.local.AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAADbfcIURX_0pVZVU1mAESUzrKZAsRm2EsD6yBoZYn6cpVZNzSJOhSDN-sRaWjfLU-yn9OJH1J_B8GKtOQ9gSQlb8yk9Iza7teRdkiR89ZFyvPPsVjjFiepFUVcMa-LP18zV77f_crJrVXWa5PDNRkCSeHfBBeg",
        "{\"data\":\"this is a secret message\",\"exp\":\"2022-01-01T00:00:00+00:00\"}",
        "",
        "",
    );
    // 4-E-2
    try testV3LocalVectorT("0000000000000000000000000000000000000000000000000000000000000000").testLocalVector(
        "707172737475767778797a7b7c7d7e7f808182838485868788898a8b8c8d8e8f",
        "v3.local.AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAADbfcIURX_0pVZVU1mAESUzrKZAqhWxBMDgyBoZYn6cpVZNzSJOhSDN-sRaWjfLU-yn9OJH1J_B8GKtOQ9gSQlb8yk9IzZfaZpReVpHlDSwfuygx1riVXYVs-UjcrG_apl9oz3jCVmmJbRuKn5ZfD8mHz2db0A",
        "{\"data\":\"this is a hidden message\",\"exp\":\"2022-01-01T00:00:00+00:00\"}",
        "",
        "",
    );
    // 4-E-3
    try testV3LocalVectorT("26f7553354482a1d91d4784627854b8da6b8042a7966523c2b404e8dbbe7f7f2").testLocalVector(
        "707172737475767778797a7b7c7d7e7f808182838485868788898a8b8c8d8e8f",
        "v3.local.JvdVM1RIKh2R1HhGJ4VLjaa4BCp5ZlI8K0BOjbvn9_LwY78vQnDait-Q-sjhF88dG2B0ROIIykcrGHn8wzPbTrqObHhyoKpjy3cwZQzLdiwRsdEK5SDvl02_HjWKJW2oqGMOQJlxnt5xyhQjFJomwnt7WW_7r2VT0G704ifult011-TgLCyQ2X8imQhniG_hAQ4BydM",
        "{\"data\":\"this is a secret message\",\"exp\":\"2022-01-01T00:00:00+00:00\"}",
        "",
        "",
    );
    // 4-E-4
    try testV3LocalVectorT("26f7553354482a1d91d4784627854b8da6b8042a7966523c2b404e8dbbe7f7f2").testLocalVector(
        "707172737475767778797a7b7c7d7e7f808182838485868788898a8b8c8d8e8f",
        "v3.local.JvdVM1RIKh2R1HhGJ4VLjaa4BCp5ZlI8K0BOjbvn9_LwY78vQnDait-Q-sjhF88dG2B0X-4P3EcxGHn8wzPbTrqObHhyoKpjy3cwZQzLdiwRsdEK5SDvl02_HjWKJW2oqGMOQJlBZa_gOpVj4gv0M9lV6Pwjp8JS_MmaZaTA1LLTULXybOBZ2S4xMbYqYmDRhh3IgEk",
        "{\"data\":\"this is a hidden message\",\"exp\":\"2022-01-01T00:00:00+00:00\"}",
        "",
        "",
    );
    // 4-E-5
    try testV3LocalVectorT("26f7553354482a1d91d4784627854b8da6b8042a7966523c2b404e8dbbe7f7f2").testLocalVector(
        "707172737475767778797a7b7c7d7e7f808182838485868788898a8b8c8d8e8f",
        "v3.local.JvdVM1RIKh2R1HhGJ4VLjaa4BCp5ZlI8K0BOjbvn9_LwY78vQnDait-Q-sjhF88dG2B0ROIIykcrGHn8wzPbTrqObHhyoKpjy3cwZQzLdiwRsdEK5SDvl02_HjWKJW2oqGMOQJlkYSIbXOgVuIQL65UMdW9WcjOpmqvjqD40NNzed-XPqn1T3w-bJvitYpUJL_rmihc.eyJraWQiOiJVYmtLOFk2aXY0R1poRnA2VHgzSVdMV0xmTlhTRXZKY2RUM3pkUjY1WVp4byJ9",
        "{\"data\":\"this is a secret message\",\"exp\":\"2022-01-01T00:00:00+00:00\"}",
        "{\"kid\":\"UbkK8Y6iv4GZhFp6Tx3IWLWLfNXSEvJcdT3zdR65YZxo\"}",
        "",
    );
    // 4-E-6
    try testV3LocalVectorT("26f7553354482a1d91d4784627854b8da6b8042a7966523c2b404e8dbbe7f7f2").testLocalVector(
        "707172737475767778797a7b7c7d7e7f808182838485868788898a8b8c8d8e8f",
        "v3.local.JvdVM1RIKh2R1HhGJ4VLjaa4BCp5ZlI8K0BOjbvn9_LwY78vQnDait-Q-sjhF88dG2B0X-4P3EcxGHn8wzPbTrqObHhyoKpjy3cwZQzLdiwRsdEK5SDvl02_HjWKJW2oqGMOQJmSeEMphEWHiwtDKJftg41O1F8Hat-8kQ82ZIAMFqkx9q5VkWlxZke9ZzMBbb3Znfo.eyJraWQiOiJVYmtLOFk2aXY0R1poRnA2VHgzSVdMV0xmTlhTRXZKY2RUM3pkUjY1WVp4byJ9",
        "{\"data\":\"this is a hidden message\",\"exp\":\"2022-01-01T00:00:00+00:00\"}",
        "{\"kid\":\"UbkK8Y6iv4GZhFp6Tx3IWLWLfNXSEvJcdT3zdR65YZxo\"}",
        "",
    );
    // 4-E-7
    try testV3LocalVectorT("26f7553354482a1d91d4784627854b8da6b8042a7966523c2b404e8dbbe7f7f2").testLocalVector(
        "707172737475767778797a7b7c7d7e7f808182838485868788898a8b8c8d8e8f",
        "v3.local.JvdVM1RIKh2R1HhGJ4VLjaa4BCp5ZlI8K0BOjbvn9_LwY78vQnDait-Q-sjhF88dG2B0ROIIykcrGHn8wzPbTrqObHhyoKpjy3cwZQzLdiwRsdEK5SDvl02_HjWKJW2oqGMOQJkzWACWAIoVa0bz7EWSBoTEnS8MvGBYHHo6t6mJunPrFR9JKXFCc0obwz5N-pxFLOc.eyJraWQiOiJVYmtLOFk2aXY0R1poRnA2VHgzSVdMV0xmTlhTRXZKY2RUM3pkUjY1WVp4byJ9",
        "{\"data\":\"this is a secret message\",\"exp\":\"2022-01-01T00:00:00+00:00\"}",
        "{\"kid\":\"UbkK8Y6iv4GZhFp6Tx3IWLWLfNXSEvJcdT3zdR65YZxo\"}",
        "{\"test-vector\":\"3-E-7\"}",
    );
    // 4-E-8
    try testV3LocalVectorT("26f7553354482a1d91d4784627854b8da6b8042a7966523c2b404e8dbbe7f7f2").testLocalVector(
        "707172737475767778797a7b7c7d7e7f808182838485868788898a8b8c8d8e8f",
        "v3.local.JvdVM1RIKh2R1HhGJ4VLjaa4BCp5ZlI8K0BOjbvn9_LwY78vQnDait-Q-sjhF88dG2B0X-4P3EcxGHn8wzPbTrqObHhyoKpjy3cwZQzLdiwRsdEK5SDvl02_HjWKJW2oqGMOQJmZHSSKYR6AnPYJV6gpHtx6dLakIG_AOPhu8vKexNyrv5_1qoom6_NaPGecoiz6fR8.eyJraWQiOiJVYmtLOFk2aXY0R1poRnA2VHgzSVdMV0xmTlhTRXZKY2RUM3pkUjY1WVp4byJ9",
        "{\"data\":\"this is a hidden message\",\"exp\":\"2022-01-01T00:00:00+00:00\"}",
        "{\"kid\":\"UbkK8Y6iv4GZhFp6Tx3IWLWLfNXSEvJcdT3zdR65YZxo\"}",
        "{\"test-vector\":\"3-E-8\"}",
    );
    // 4-E-9
    try testV3LocalVectorT("26f7553354482a1d91d4784627854b8da6b8042a7966523c2b404e8dbbe7f7f2").testLocalVector(
        "707172737475767778797a7b7c7d7e7f808182838485868788898a8b8c8d8e8f",
        "v3.local.JvdVM1RIKh2R1HhGJ4VLjaa4BCp5ZlI8K0BOjbvn9_LwY78vQnDait-Q-sjhF88dG2B0X-4P3EcxGHn8wzPbTrqObHhyoKpjy3cwZQzLdiwRsdEK5SDvl02_HjWKJW2oqGMOQJlk1nli0_wijTH_vCuRwckEDc82QWK8-lG2fT9wQF271sgbVRVPjm0LwMQZkvvamqU.YXJiaXRyYXJ5LXN0cmluZy10aGF0LWlzbid0LWpzb24",
        "{\"data\":\"this is a hidden message\",\"exp\":\"2022-01-01T00:00:00+00:00\"}",
        "arbitrary-string-that-isn't-json",
        "{\"test-vector\":\"3-E-9\"}",
    );
}

// ======================================

test "V3Public EncryptDecrypt" {
    const m = "{\"data\":\"this is a signed message\",\"exp\":\"2022-01-01T00:00:00+00:00\"}";
    const f = "{\"kid\":\"dYkISylxQeecEcHELfzF88UZrwbLolNiCdpzUHGw9Uqn\"}";
    const i = "{\"test-vector\":\"3-S-3\"}";

    const alloc = testing.allocator;

    const kp = paseto.EcdsaP384Sha384.KeyPair.generate(testing.io);

    var e = paseto.V3Public.init(alloc);
    defer e.deinit();

    try e.withMessage(m);
    try e.withFooter(f);
    try e.withImplicit(i);

    const token = try e.encode(kp.secret_key);
    defer alloc.free(token);

    // ==================

    var p = paseto.V3Public.init(alloc);
    defer p.deinit();

    try p.withImplicit(i);

    try p.decode(token, kp.public_key);

    try testing.expectFmt(m, "{s}", .{p.message});
    try testing.expectFmt(f, "{s}", .{p.footer});
    try testing.expectFmt(i, "{s}", .{p.implicit});
}

fn testV3PublicVector(
    public_key: []const u8,
    secret_key: []const u8,
    token: []const u8,
    payload: []const u8,
    footer: []const u8,
    implicit_assertion: []const u8,
) !void {
    var buf3: [48]u8 = undefined;
    const pri_key_seed = try std.fmt.hexToBytes(&buf3, secret_key);

    var pri_bytes: [paseto.EcdsaP384Sha384.SecretKey.encoded_length]u8 = undefined;
    @memcpy(pri_bytes[0..], pri_key_seed);

    const pri = try paseto.EcdsaP384Sha384.SecretKey.fromBytes(pri_bytes);
    const kp = try paseto.EcdsaP384Sha384.KeyPair.fromSecretKey(pri);

    const sk = kp.secret_key;
    const pk = kp.public_key;

    try testing.expectFmt(secret_key, "{x}", .{sk.toBytes()});
    try testing.expectFmt(public_key, "{x}", .{pk.toCompressedSec1()});

    // =====================

    const alloc = testing.allocator;

    var e = paseto.V3Public.init(alloc);
    defer e.deinit();

    try e.withMessage(payload);
    try e.withFooter(footer);
    try e.withImplicit(implicit_assertion);

    const encoded = try e.encode(sk);
    defer alloc.free(encoded);

    try testing.expectEqual(true, encoded.len > 0);

    // ==================

    var p = paseto.V3Public.init(alloc);
    defer p.deinit();

    try p.withImplicit(implicit_assertion);

    try p.decode(token, pk);

    try testing.expectFmt(payload, "{s}", .{p.message});
}

test "v3 PublicVector" {
    // https://github.com/paseto-standard/test-vectors/blob/master/v3.json

    // 3-S-1
    try testV3PublicVector(
        "02fbcb7c69ee1c60579be7a334134878d9c5c5bf35d552dab63c0140397ed14cef637d7720925c44699ea30e72874c72fb",
        "20347609607477aca8fbfbc5e6218455f3199669792ef8b466faa87bdc67798144c848dd03661eed5ac62461340cea96",
        "v3.public.eyJkYXRhIjoidGhpcyBpcyBhIHNpZ25lZCBtZXNzYWdlIiwiZXhwIjoiMjAyMi0wMS0wMVQwMDowMDowMCswMDowMCJ9qqEwwrKHKi5lJ7b9MBKc0G4MGZy0ptUiMv3lAUAaz-JY_zjoqBSIxMxhfAoeNYiSyvfUErj76KOPWm1OeNnBPkTSespeSXDGaDfxeIrl3bRrPEIy7tLwLAIsRzsXkfph",
        "{\"data\":\"this is a signed message\",\"exp\":\"2022-01-01T00:00:00+00:00\"}",
        "",
        "",
    );
    // 3-S-2
    try testV3PublicVector(
        "02fbcb7c69ee1c60579be7a334134878d9c5c5bf35d552dab63c0140397ed14cef637d7720925c44699ea30e72874c72fb",
        "20347609607477aca8fbfbc5e6218455f3199669792ef8b466faa87bdc67798144c848dd03661eed5ac62461340cea96",
        "v3.public.eyJkYXRhIjoidGhpcyBpcyBhIHNpZ25lZCBtZXNzYWdlIiwiZXhwIjoiMjAyMi0wMS0wMVQwMDowMDowMCswMDowMCJ9ZWrbGZ6L0MDK72skosUaS0Dz7wJ_2bMcM6tOxFuCasO9GhwHrvvchqgXQNLQQyWzGC2wkr-VKII71AvkLpC8tJOrzJV1cap9NRwoFzbcXjzMZyxQ0wkshxZxx8ImmNWP.eyJraWQiOiJkWWtJU3lseFFlZWNFY0hFTGZ6Rjg4VVpyd2JMb2xOaUNkcHpVSEd3OVVxbiJ9",
        "{\"data\":\"this is a signed message\",\"exp\":\"2022-01-01T00:00:00+00:00\"}",
        "{\"kid\":\"dYkISylxQeecEcHELfzF88UZrwbLolNiCdpzUHGw9Uqn\"}",
        "",
    );
    // 3-S-3
    try testV3PublicVector(
        "02fbcb7c69ee1c60579be7a334134878d9c5c5bf35d552dab63c0140397ed14cef637d7720925c44699ea30e72874c72fb",
        "20347609607477aca8fbfbc5e6218455f3199669792ef8b466faa87bdc67798144c848dd03661eed5ac62461340cea96",
        "v3.public.eyJkYXRhIjoidGhpcyBpcyBhIHNpZ25lZCBtZXNzYWdlIiwiZXhwIjoiMjAyMi0wMS0wMVQwMDowMDowMCswMDowMCJ94SjWIbjmS7715GjLSnHnpJrC9Z-cnwK45dmvnVvCRQDCCKAXaKEopTajX0DKYx1Xqr6gcTdfqscLCAbiB4eOW9jlt-oNqdG8TjsYEi6aloBfTzF1DXff_45tFlnBukEX.eyJraWQiOiJkWWtJU3lseFFlZWNFY0hFTGZ6Rjg4VVpyd2JMb2xOaUNkcHpVSEd3OVVxbiJ9",
        "{\"data\":\"this is a signed message\",\"exp\":\"2022-01-01T00:00:00+00:00\"}",
        "{\"kid\":\"dYkISylxQeecEcHELfzF88UZrwbLolNiCdpzUHGw9Uqn\"}",
        "{\"test-vector\":\"3-S-3\"}",
    );
}

test "V3Public EncryptDecrypt with der key" {
    const m = "{\"data\":\"this is a signed message\",\"exp\":\"2022-01-01T00:00:00+00:00\"}";
    const f = "{\"kid\":\"dYkISylxQeecEcHELfzF88UZrwbLolNiCdpzUHGw9Uqn\"}";
    const i = "{\"test-vector\":\"3-S-3\"}";

    const alloc = testing.allocator;

    const prikey = "MIGkAgEBBDDqWgdCzllebram3uEH+cbKAjsu5xHwL/kZa97cfTJVdZ4j+IMj99PHZkdfxli2vo2gBwYFK4EEACKhZANiAAS5Zzmt6BAsk5mfpCqYBXK3PVy8Vgvkof3+8XLoRpq04PjnwLtdtY/M5pnMxsyWbIRbZHtB8Qkeb71EF+jg7WAtb9B013H1rvlbtVXu0uCmUE3J8hQ3EqY6ugmwqUUhi0M=";
    const pubkey = "MHYwEAYHKoZIzj0CAQYFK4EEACIDYgAEuWc5regQLJOZn6QqmAVytz1cvFYL5KH9/vFy6EaatOD458C7XbWPzOaZzMbMlmyEW2R7QfEJHm+9RBfo4O1gLW/QdNdx9a75W7VV7tLgplBNyfIUNxKmOroJsKlFIYtD";

    const prikey_bytes = try utils.base64Decode(alloc, prikey);
    const pubkey_bytes = try utils.base64Decode(alloc, pubkey);

    defer alloc.free(prikey_bytes);
    defer alloc.free(pubkey_bytes);

    const secret_key = try paseto.parser.ParseEcdsaP384Sha384Key.parseSecretKeyDer(prikey_bytes);
    const public_key = try paseto.parser.ParseEcdsaP384Sha384Key.parsePublicKeyDer(pubkey_bytes);

    var e = paseto.V3Public.init(alloc);
    defer e.deinit();

    try e.withMessage(m);
    try e.withFooter(f);
    try e.withImplicit(i);

    const token = try e.encode(secret_key);
    defer alloc.free(token);

    // ==================

    var p = paseto.V3Public.init(alloc);
    defer p.deinit();

    try p.withImplicit(i);

    try p.decode(token, public_key);

    try testing.expectFmt(m, "{s}", .{p.message});
    try testing.expectFmt(f, "{s}", .{p.footer});
    try testing.expectFmt(i, "{s}", .{p.implicit});
}
    
test "V3Public EncryptDecrypt with pem key" {
    const m = "{\"data\":\"this is a signed message\",\"exp\":\"2022-01-01T00:00:00+00:00\"}";
    const f = "{\"kid\":\"dYkISylxQeecEcHELfzF88UZrwbLolNiCdpzUHGw9Uqn\"}";
    const i = "{\"test-vector\":\"3-S-3\"}";

    const alloc = testing.allocator;

    const prikey = 
        \\-----BEGIN EC PRIVATE KEY-----
        \\MIGkAgEBBDCKkU3/bJJS2nV+u4FSgCLgcaNaDnyB7sEEhXvCLf4DJiLWplxb/lNd
        \\HKtEVbx828OgBwYFK4EEACKhZANiAATOXjuGfhl/4JylsxuaEw4fxIOXle0hJD1A
        \\JODcC8e3KJSMG5MGhKLQPvo2IZAd9IK7byRArzegzwtMjAnGzE9oIXnCm7JczuyX
        \\4sRPoL8d+RNtc7ZVjEL/srgTWohWA3s=
        \\-----END EC PRIVATE KEY-----
        ;
    const pubkey = 
        \\-----BEGIN PUBLIC KEY-----
        \\MHYwEAYHKoZIzj0CAQYFK4EEACIDYgAEzl47hn4Zf+CcpbMbmhMOH8SDl5XtISQ9
        \\QCTg3AvHtyiUjBuTBoSi0D76NiGQHfSCu28kQK83oM8LTIwJxsxPaCF5wpuyXM7s
        \\l+LET6C/HfkTbXO2VYxC/7K4E1qIVgN7
        \\-----END PUBLIC KEY-----
        ;

    const secret_key = try paseto.parser.ParseEcdsaP384Sha384Key.parseSecretKeyPEM(alloc, prikey);
    const public_key = try paseto.parser.ParseEcdsaP384Sha384Key.parsePublicKeyPEM(alloc, pubkey);

    var e = paseto.V3Public.init(alloc);
    defer e.deinit();

    try e.withMessage(m);
    try e.withFooter(f);
    try e.withImplicit(i);

    const token = try e.encode(secret_key);
    defer alloc.free(token);

    // ==================

    var p = paseto.V3Public.init(alloc);
    defer p.deinit();

    try p.withImplicit(i);

    try p.decode(token, public_key);

    try testing.expectFmt(m, "{s}", .{p.message});
    try testing.expectFmt(f, "{s}", .{p.footer});
    try testing.expectFmt(i, "{s}", .{p.implicit});
}

test "V3Public EncryptDecrypt with PKCS8 pem key" {
    const m = "{\"data\":\"this is a signed message\",\"exp\":\"2022-01-01T00:00:00+00:00\"}";
    const f = "{\"kid\":\"dYkISylxQeecEcHELfzF88UZrwbLolNiCdpzUHGw9Uqn\"}";
    const i = "{\"test-vector\":\"3-S-3\"}";

    const alloc = testing.allocator;

    const prikey = 
        \\-----BEGIN PRIVATE KEY-----
        \\MIG/AgEAMBAGByqGSM49AgEGBSuBBAAiBIGnMIGkAgEBBDCKkU3/bJJS2nV+u4FS
        \\gCLgcaNaDnyB7sEEhXvCLf4DJiLWplxb/lNdHKtEVbx828OgBwYFK4EEACKhZANi
        \\AATOXjuGfhl/4JylsxuaEw4fxIOXle0hJD1AJODcC8e3KJSMG5MGhKLQPvo2IZAd
        \\9IK7byRArzegzwtMjAnGzE9oIXnCm7JczuyX4sRPoL8d+RNtc7ZVjEL/srgTWohW
        \\A3s=
        \\-----END PRIVATE KEY-----
        ;
    const pubkey = 
        \\-----BEGIN PUBLIC KEY-----
        \\MHYwEAYHKoZIzj0CAQYFK4EEACIDYgAEzl47hn4Zf+CcpbMbmhMOH8SDl5XtISQ9
        \\QCTg3AvHtyiUjBuTBoSi0D76NiGQHfSCu28kQK83oM8LTIwJxsxPaCF5wpuyXM7s
        \\l+LET6C/HfkTbXO2VYxC/7K4E1qIVgN7
        \\-----END PUBLIC KEY-----
        ;

    const secret_key = try paseto.parser.ParseEcdsaP384Sha384Key.parseSecretKeyPKCS8PEM(alloc, prikey);
    const public_key = try paseto.parser.ParseEcdsaP384Sha384Key.parsePublicKeyPEM(alloc, pubkey);

    var e = paseto.V3Public.init(alloc);
    defer e.deinit();

    try e.withMessage(m);
    try e.withFooter(f);
    try e.withImplicit(i);

    const token = try e.encode(secret_key);
    defer alloc.free(token);

    // ==================

    var p = paseto.V3Public.init(alloc);
    defer p.deinit();

    try p.withImplicit(i);

    try p.decode(token, public_key);

    try testing.expectFmt(m, "{s}", .{p.message});
    try testing.expectFmt(f, "{s}", .{p.footer});
    try testing.expectFmt(i, "{s}", .{p.implicit});
}

// ======================================

test "V2Local EncryptDecrypt" {
    const key = "707172737475767778797a7b7c7d7e7f808182838485868788898a8b8c8d8e8f";

    var buf: [32]u8 = undefined;
    const k = try std.fmt.hexToBytes(&buf, key);

    const m = "{\"data\":\"this is a signed message\",\"exp\":\"2022-01-01T00:00:00+00:00\"}";
    const f = "{\"kid\":\"zVhMiPBP9fRf2snEcT7gFTioeA9COcNy9DfgL1W60haN\"}";
    const i = "{\"test-vector\":\"2-E-3\"}";

    const alloc = testing.allocator;

    var e = paseto.V2Local.init(alloc);
    defer e.deinit();

    try e.withMessage(m);
    try e.withFooter(f);
    try e.withImplicit(i);

    e.withRandom(random);

    const token = try e.encode(k);
    defer alloc.free(token);

    // ==================

    var p = paseto.V2Local.init(alloc);
    defer p.deinit();

    try p.withImplicit(i);

    try p.decode(token, k);

    try testing.expectFmt(m, "{s}", .{p.message});
    try testing.expectFmt(f, "{s}", .{p.footer});
    try testing.expectFmt(i, "{s}", .{p.implicit});
}

fn testV2LocalVectorT(comptime nonce: []const u8) type {
    return struct {
        fn testLocalVector(
            key: []const u8,
            token: []const u8,
            payload: []const u8,
            footer: []const u8,
        ) !void {
            var buf: [32]u8 = undefined;
            const k = try std.fmt.hexToBytes(&buf, key);

            const test_rng: std.Random = .{
                .ptr = undefined,
                .fillFn = TestRNG(nonce).fill,
            };

            const alloc = testing.allocator;

            var e = paseto.V2Local.init(alloc);
            defer e.deinit();

            try e.withMessage(payload);
            try e.withFooter(footer);

            e.withRandom(test_rng);

            const encoded = try e.encode(k);
            defer alloc.free(encoded);

            try testing.expectFmt(token, "{s}", .{encoded});

            // ==================

            var p = paseto.V2Local.init(alloc);
            defer p.deinit();

            try p.decode(token, k);

            try testing.expectFmt(payload, "{s}", .{p.message});
        }
    };
}

test "v2 LocalVector" {
    const nullKey = "0000000000000000000000000000000000000000000000000000000000000000";
    const fullKey = "ffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff";
    const symmetricKey = "707172737475767778797a7b7c7d7e7f808182838485868788898a8b8c8d8e8f";

    const nonce = "000000000000000000000000000000000000000000000000";
    const nonce2 = "45742c976d684ff84ebdc0de59809a97cda2f64c84fda19b";

    const footer = "Cuon Alpinus";
    const payload = "Love is stronger than hate or fear";

    try testV2LocalVectorT(nonce).testLocalVector(
        nullKey,
        "v2.local.driRNhM20GQPvlWfJCepzh6HdijAq-yNUtKpdy5KXjKfpSKrOlqQvQ",
        "",
        "",
    );
    try testV2LocalVectorT(nonce).testLocalVector(
        fullKey,
        "v2.local.driRNhM20GQPvlWfJCepzh6HdijAq-yNSOvpveyCsjPYfe9mtiJDVg",
        "",
        "",
    );
    try testV2LocalVectorT(nonce).testLocalVector(
        symmetricKey,
        "v2.local.driRNhM20GQPvlWfJCepzh6HdijAq-yNkIWACdHuLiJiW16f2GuGYA",
        "",
        "",
    );

    try testV2LocalVectorT(nonce).testLocalVector(
        nullKey,
        "v2.local.driRNhM20GQPvlWfJCepzh6HdijAq-yNfzz6yGkE4ZxojJAJwKLfvg.Q3VvbiBBbHBpbnVz",
        "",
        footer,
    );
    try testV2LocalVectorT(nonce).testLocalVector(
        fullKey,
        "v2.local.driRNhM20GQPvlWfJCepzh6HdijAq-yNJbTJxAGtEg4ZMXY9g2LSoQ.Q3VvbiBBbHBpbnVz",
        "",
        footer,
    );
    try testV2LocalVectorT(nonce).testLocalVector(
        symmetricKey,
        "v2.local.driRNhM20GQPvlWfJCepzh6HdijAq-yNreCcZAS0iGVlzdHjTf2ilg.Q3VvbiBBbHBpbnVz",
        "",
        footer,
    );

    try testV2LocalVectorT(nonce).testLocalVector(
        nullKey,
        "v2.local.BEsKs5AolRYDb_O-bO-lwHWUextpShFSvu6cB-KuR4wR9uDMjd45cPiOF0zxb7rrtOB5tRcS7dWsFwY4ONEuL5sWeunqHC9jxU0",
        payload,
        "",
    );
    try testV2LocalVectorT(nonce).testLocalVector(
        fullKey,
        "v2.local.BEsKs5AolRYDb_O-bO-lwHWUextpShFSjvSia2-chHyMi4LtHA8yFr1V7iZmKBWqzg5geEyNAAaD6xSEfxoET1xXqahe1jqmmPw",
        payload,
        "",
    );
    try testV2LocalVectorT(nonce).testLocalVector(
        symmetricKey,
        "v2.local.BEsKs5AolRYDb_O-bO-lwHWUextpShFSXlvv8MsrNZs3vTSnGQG4qRM9ezDl880jFwknSA6JARj2qKhDHnlSHx1GSCizfcF019U",
        payload,
        "",
    );

    try testV2LocalVectorT(nonce2).testLocalVector(
        nullKey,
        "v2.local.FGVEQLywggpvH0AzKtLXz0QRmGYuC6yvbcqXgWxM3vJGrJ9kWqquP61Xl7bz4ZEqN5XwH7xyzV0QqPIo0k52q5sWxUQ4LMBFFso.Q3VvbiBBbHBpbnVz",
        payload,
        footer,
    );
    try testV2LocalVectorT(nonce2).testLocalVector(
        fullKey,
        "v2.local.FGVEQLywggpvH0AzKtLXz0QRmGYuC6yvZMW3MgUMFplQXsxcNlg2RX8LzFxAqj4qa2FwgrUdH4vYAXtCFrlGiLnk-cHHOWSUSaw.Q3VvbiBBbHBpbnVz",
        payload,
        footer,
    );
    try testV2LocalVectorT(nonce2).testLocalVector(
        symmetricKey,
        "v2.local.FGVEQLywggpvH0AzKtLXz0QRmGYuC6yvl05z9GIX0cnol6UK94cfV77AXnShlUcNgpDR12FrQiurS8jxBRmvoIKmeMWC5wY9Y6w.Q3VvbiBBbHBpbnVz",
        payload,
        footer,
    );
}

// ======================================

test "V2Public EncryptDecrypt" {
    const m = "{\"data\":\"this is a signed message\",\"exp\":\"2022-01-01T00:00:00+00:00\"}";
    const f = "{\"kid\":\"dYkISylxQeecEcHELfzF88UZrwbLolNiCdpzUHGw9Uqn\"}";
    const i = "{\"test-vector\":\"2-S-3\"}";

    const alloc = testing.allocator;

    const kp = paseto.Ed25519.KeyPair.generate(testing.io);

    var e = paseto.V2Public.init(alloc);
    defer e.deinit();

    try e.withMessage(m);
    try e.withFooter(f);
    try e.withImplicit(i);

    const token = try e.encode(kp.secret_key);
    defer alloc.free(token);

    // ==================

    var p = paseto.V2Public.init(alloc);
    defer p.deinit();

    try p.withImplicit(i);

    try p.decode(token, kp.public_key);

    try testing.expectFmt(m, "{s}", .{p.message});
    try testing.expectFmt(f, "{s}", .{p.footer});
    try testing.expectFmt(i, "{s}", .{p.implicit});
}

fn testV2PublicVector(
    secret_key: []const u8,
    token: []const u8,
    payload: []const u8,
    footer: []const u8,
) !void {
    var buf: [64]u8 = undefined;
    const k_bytes = try std.fmt.hexToBytes(&buf, secret_key);

    var prikey_bytes: [Ed25519.SecretKey.encoded_length]u8 = undefined;
    @memcpy(prikey_bytes[0..], k_bytes);

    const prikey = try Ed25519.SecretKey.fromBytes(prikey_bytes);
    const kp = try Ed25519.KeyPair.fromSecretKey(prikey);
    const pubkey = kp.public_key;

    // =====================

    const alloc = testing.allocator;

    var e = paseto.V2Public.init(alloc);
    defer e.deinit();

    try e.withMessage(payload);
    try e.withFooter(footer);

    const encoded = try e.encode(prikey);
    defer alloc.free(encoded);

    try testing.expectFmt(token, "{s}", .{encoded});

    // ==================

    var p = paseto.V2Public.init(alloc);
    defer p.deinit();

    try p.decode(token, pubkey);

    try testing.expectFmt(payload, "{s}", .{p.message});
}

test "v2 PublicVector" {
    try testV2PublicVector(
        "b4cbfb43df4ce210727d953e4a713307fa19bb7d9f85041438d9e11b942a37741eb9dbbbbc047c03fd70604e0071f0987e16b28b757225c11f00415d0e20b1a2",
        "v2.public.xnHHprS7sEyjP5vWpOvHjAP2f0HER7SWfPuehZ8QIctJRPTrlZLtRCk9_iNdugsrqJoGaO4k9cDBq3TOXu24AA",
        "",
        "",
    );
    try testV2PublicVector(
        "b4cbfb43df4ce210727d953e4a713307fa19bb7d9f85041438d9e11b942a37741eb9dbbbbc047c03fd70604e0071f0987e16b28b757225c11f00415d0e20b1a2",
        "v2.public.Qf-w0RdU2SDGW_awMwbfC0Alf_nd3ibUdY3HigzU7tn_4MPMYIKAJk_J_yKYltxrGlxEdrWIqyfjW81njtRyDw.Q3VvbiBBbHBpbnVz",
        "",
        "Cuon Alpinus",
    );
    try testV2PublicVector(
        "b4cbfb43df4ce210727d953e4a713307fa19bb7d9f85041438d9e11b942a37741eb9dbbbbc047c03fd70604e0071f0987e16b28b757225c11f00415d0e20b1a2",
        "v2.public.RnJhbmsgRGVuaXMgcm9ja3NBeHgns4TLYAoyD1OPHww0qfxHdTdzkKcyaE4_fBF2WuY1JNRW_yI8qRhZmNTaO19zRhki6YWRaKKlCZNCNrQM",
        "Frank Denis rocks",
        "",
    );

    try testV2PublicVector(
        "b4cbfb43df4ce210727d953e4a713307fa19bb7d9f85041438d9e11b942a37741eb9dbbbbc047c03fd70604e0071f0987e16b28b757225c11f00415d0e20b1a2",
        "v2.public.RnJhbmsgRGVuaXMgcm9ja3qIOKf8zCok6-B5cmV3NmGJCD6y3J8fmbFY9KHau6-e9qUICrGlWX8zLo-EqzBFIT36WovQvbQZq4j6DcVfKCML",
        "Frank Denis rockz",
        "",
    );
    try testV2PublicVector(
        "b4cbfb43df4ce210727d953e4a713307fa19bb7d9f85041438d9e11b942a37741eb9dbbbbc047c03fd70604e0071f0987e16b28b757225c11f00415d0e20b1a2",
        "v2.public.RnJhbmsgRGVuaXMgcm9ja3O7MPuu90WKNyvBUUhAGFmi4PiPOr2bN2ytUSU-QWlj8eNefki2MubssfN1b8figynnY0WusRPwIQ-o0HSZOS0F.Q3VvbiBBbHBpbnVz",
        "Frank Denis rocks",
        "Cuon Alpinus",
    );

    try testV2PublicVector(
        "b4cbfb43df4ce210727d953e4a713307fa19bb7d9f85041438d9e11b942a37741eb9dbbbbc047c03fd70604e0071f0987e16b28b757225c11f00415d0e20b1a2",
        "v2.public.eyJkYXRhIjoidGhpcyBpcyBhIHNpZ25lZCBtZXNzYWdlIiwiZXhwaXJlcyI6IjIwMTktMDEtMDFUMDA6MDA6MDArMDA6MDAifSUGY_L1YtOvo1JeNVAWQkOBILGSjtkX_9-g2pVPad7_SAyejb6Q2TDOvfCOpWYH5DaFeLOwwpTnaTXeg8YbUwI",
        "{\"data\":\"this is a signed message\",\"expires\":\"2019-01-01T00:00:00+00:00\"}",
        "",
    );
    try testV2PublicVector(
        "b4cbfb43df4ce210727d953e4a713307fa19bb7d9f85041438d9e11b942a37741eb9dbbbbc047c03fd70604e0071f0987e16b28b757225c11f00415d0e20b1a2",
        "v2.public.eyJkYXRhIjoidGhpcyBpcyBhIHNpZ25lZCBtZXNzYWdlIiwiZXhwaXJlcyI6IjIwMTktMDEtMDFUMDA6MDA6MDArMDA6MDAifcMYjoUaEYXAtzTDwlcOlxdcZWIZp8qZga3jFS8JwdEjEvurZhs6AmTU3bRW5pB9fOQwm43rzmibZXcAkQ4AzQs.UGFyYWdvbiBJbml0aWF0aXZlIEVudGVycHJpc2Vz",
        "{\"data\":\"this is a signed message\",\"expires\":\"2019-01-01T00:00:00+00:00\"}",
        "Paragon Initiative Enterprises",
    );
}

test "V2Public EncryptDecrypt with der key" {
    const m = "{\"data\":\"this is a signed message\",\"exp\":\"2022-01-01T00:00:00+00:00\"}";
    const f = "{\"kid\":\"dYkISylxQeecEcHELfzF88UZrwbLolNiCdpzUHGw9Uqn\"}";
    const i = "{\"test-vector\":\"2-S-3\"}";

    const alloc = testing.allocator;

    const prikey = "MC4CAQAwBQYDK2VwBCIEIE7YvvGJzvKQ3uZOQ6qAPkRsK7nkpmjPOaqsZKqrFQMw";
    const pubkey = "MCowBQYDK2VwAyEAgbbl7UO5W8ZMmOm+Kw9X2y9PyblBTDcZIRaR/kDFoA0=";

    const prikey_bytes = try utils.base64Decode(alloc, prikey);
    const pubkey_bytes = try utils.base64Decode(alloc, pubkey);

    defer alloc.free(prikey_bytes);
    defer alloc.free(pubkey_bytes);

    const secret_key = try paseto.parser.ParseEddsaKey.parseSecretKeyDer(prikey_bytes);
    const public_key = try paseto.parser.ParseEddsaKey.parsePublicKeyDer(pubkey_bytes);

    var e = paseto.V2Public.init(alloc);
    defer e.deinit();

    try e.withMessage(m);
    try e.withFooter(f);
    try e.withImplicit(i);

    const token = try e.encode(secret_key);
    defer alloc.free(token);

    // ==================

    var p = paseto.V2Public.init(alloc);
    defer p.deinit();

    try p.withImplicit(i);

    try p.decode(token, public_key);

    try testing.expectFmt(m, "{s}", .{p.message});
    try testing.expectFmt(f, "{s}", .{p.footer});
    try testing.expectFmt(i, "{s}", .{p.implicit});
}

test "V2Public EncryptDecrypt with pem key" {
    const m = "{\"data\":\"this is a signed message\",\"exp\":\"2022-01-01T00:00:00+00:00\"}";
    const f = "{\"kid\":\"dYkISylxQeecEcHELfzF88UZrwbLolNiCdpzUHGw9Uqn\"}";
    const i = "{\"test-vector\":\"2-S-3\"}";

    const alloc = testing.allocator;

    const prikey = 
        \\-----BEGIN PRIVATE KEY-----
        \\MC4CAQAwBQYDK2VwBCIEIK3jWwBPmk1J4dynA3CjSfOLP9seazHZYZ6MCqCU+n0f
        \\-----END PRIVATE KEY-----
        ;
    const pubkey = 
        \\-----BEGIN PUBLIC KEY-----
        \\MCowBQYDK2VwAyEAj/CWF9RnNKe/L0jHWHpUICXDowaNYLbj7Ck/wdzTvE4=
        \\-----END PUBLIC KEY-----
        ;

    const secret_key = try paseto.parser.ParseEddsaKey.parseSecretKeyPEM(alloc, prikey);
    const public_key = try paseto.parser.ParseEddsaKey.parsePublicKeyPEM(alloc, pubkey);

    var e = paseto.V2Public.init(alloc);
    defer e.deinit();

    try e.withMessage(m);
    try e.withFooter(f);
    try e.withImplicit(i);

    const token = try e.encode(secret_key);
    defer alloc.free(token);

    // ==================

    var p = paseto.V2Public.init(alloc);
    defer p.deinit();

    try p.withImplicit(i);

    try p.decode(token, public_key);

    try testing.expectFmt(m, "{s}", .{p.message});
    try testing.expectFmt(f, "{s}", .{p.footer});
    try testing.expectFmt(i, "{s}", .{p.implicit});
}

// ======================================

test "V1Local EncryptDecrypt" {
    const key = "707172737475767778797a7b7c7d7e7f808182838485868788898a8b8c8d8e8f";

    var buf: [32]u8 = undefined;
    const k = try std.fmt.hexToBytes(&buf, key);

    const m = "{\"data\":\"this is a signed message\",\"exp\":\"2022-01-01T00:00:00+00:00\"}";
    const f = "{\"kid\":\"zVhMiPBP9fRf2snEcT7gFTioeA9COcNy9DfgL1W60haN\"}";
    const i = "{\"test-vector\":\"2-E-3\"}";

    const alloc = testing.allocator;

    var e = paseto.V1Local.init(alloc);
    defer e.deinit();

    try e.withMessage(m);
    try e.withFooter(f);
    try e.withImplicit(i);

    e.withRandom(random);

    const token = try e.encode(k);
    defer alloc.free(token);

    // ==================

    var p = paseto.V1Local.init(alloc);
    defer p.deinit();

    try p.withImplicit(i);

    try p.decode(token, k);

    try testing.expectFmt(m, "{s}", .{p.message});
    try testing.expectFmt(f, "{s}", .{p.footer});
    try testing.expectFmt(i, "{s}", .{p.implicit});
}

fn testV1LocalVectorT(comptime nonce: []const u8) type {
    return struct {
        fn testLocalVector(
            key: []const u8,
            token: []const u8,
            payload: []const u8,
            footer: []const u8,
        ) !void {
            var buf: [32]u8 = undefined;
            const k = try std.fmt.hexToBytes(&buf, key);

            const test_rng: std.Random = .{
                .ptr = undefined,
                .fillFn = TestRNG(nonce).fill,
            };

            const alloc = testing.allocator;

            var e = paseto.V1Local.init(alloc);
            defer e.deinit();

            try e.withMessage(payload);
            try e.withFooter(footer);

            e.withRandom(test_rng);

            const encoded = try e.encode(k);
            defer alloc.free(encoded);

            try testing.expectFmt(token, "{s}", .{encoded});

            // ==================

            var p = paseto.V1Local.init(alloc);
            defer p.deinit();

            try p.decode(token, k);

            try testing.expectFmt(payload, "{s}", .{p.message});
        }
    };
}

test "v1 LocalVector" {
    const nullKey = "0000000000000000000000000000000000000000000000000000000000000000";
    const fullKey = "ffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff";
    const symmetricKey = "707172737475767778797a7b7c7d7e7f808182838485868788898a8b8c8d8e8f";

    const nonce = "0000000000000000000000000000000000000000000000000000000000000000";
    const nonce2 = "26f7553354482a1d91d4784627854b8da6b8042a7966523c2b404e8dbbe7f7f2";

    const footer = "Cuon Alpinus";
    const payload = "Love is stronger than hate or fear";

    try testV1LocalVectorT(nonce).testLocalVector(
        nullKey,
        "v1.local.bB8u6Tj60uJL2RKYR0OCyiGMdds9g-EUs9Q2d3bRTTXyNMehtdOLJS_vq4YzYdaZ6vwItmpjx-Lt3AtVanBmiMyzFyqJMHCaWVMpEMUyxUg",
        "",
        "",
    );
    try testV1LocalVectorT(nonce).testLocalVector(
        fullKey,
        "v1.local.bB8u6Tj60uJL2RKYR0OCyiGMdds9g-EUs9Q2d3bRTTWgetvu2STfe7gxkDpAOk_IXGmBeea4tGW6HsoH12oKElAWap57-PQMopNurtEoEdk",
        "",
        "",
    );
    try testV1LocalVectorT(nonce).testLocalVector(
        symmetricKey,
        "v1.local.bB8u6Tj60uJL2RKYR0OCyiGMdds9g-EUs9Q2d3bRTTV8OmiMvoZgzer20TE8kb3R0QN9Ay-ICSkDD1-UDznTCdBiHX1fbb53wdB5ng9nCDY",
        "",
        "",
    );

    try testV1LocalVectorT(nonce).testLocalVector(
        nullKey,
        "v1.local.bB8u6Tj60uJL2RKYR0OCyiGMdds9g-EUs9Q2d3bRTTVhyXOB4vmrFm9GvbJdMZGArV5_10Kxwlv4qSb-MjRGgFzPg00-T2TCFdmc9BMvJAA.Q3VvbiBBbHBpbnVz",
        "",
        footer,
    );
    try testV1LocalVectorT(nonce).testLocalVector(
        fullKey,
        "v1.local.bB8u6Tj60uJL2RKYR0OCyiGMdds9g-EUs9Q2d3bRTTVna3s7WqUwfQaVM8ddnvjPkrWkYRquX58-_RgRQTnHn7hwGJwKT3H23ZDlioSiJeo.Q3VvbiBBbHBpbnVz",
        "",
        footer,
    );
    try testV1LocalVectorT(nonce).testLocalVector(
        symmetricKey,
        "v1.local.bB8u6Tj60uJL2RKYR0OCyiGMdds9g-EUs9Q2d3bRTTW9MRfGNyfC8vRpl8xsgnsWt-zHinI9bxLIVF0c6INWOv0_KYIYEaZjrtumY8cyo7M.Q3VvbiBBbHBpbnVz",
        "",
        footer,
    );

    try testV1LocalVectorT(nonce).testLocalVector(
        nullKey,
        "v1.local.N9n3wL3RJUckyWdg4kABZeMwaAfzNT3B64lhyx7QA45LtwQCqG8LYmNfBHIX-4Uxfm8KzaYAUUHqkxxv17MFxsEvk-Ex67g9P-z7EBFW09xxSt21Xm1ELB6pxErl4RE1gGtgvAm9tl3rW2-oy6qHlYx2",
        payload,
        "",
    );
    try testV1LocalVectorT(nonce).testLocalVector(
        fullKey,
        "v1.local.N9n3wL3RJUckyWdg4kABZeMwaAfzNT3B64lhyx7QA47lQ79wMmeM7sC4c0-BnsXzIteEQQBQpu_FyMznRnzYg4gN-6Kt50rXUxgPPfwDpOr3lUb5U16RzIGrMNemKy0gRhfKvAh1b8N57NKk93pZLpEz",
        payload,
        "",
    );
    try testV1LocalVectorT(nonce).testLocalVector(
        symmetricKey,
        "v1.local.N9n3wL3RJUckyWdg4kABZeMwaAfzNT3B64lhyx7QA47hvAicYf1zfZrxPrLeBFdbEKO3JRQdn3gjqVEkR1aXXttscmmZ6t48tfuuudETldFD_xbqID74_TIDO1JxDy7OFgYI_PehxzcapQ8t040Fgj9k",
        payload,
        "",
    );

    try testV1LocalVectorT(nonce2).testLocalVector(
        nullKey,
        "v1.local.rElw-WywOuwAqKC9Yao3YokSp7vx0YiUB9hLTnsVOYbivwqsESBnr82_ZoMFFGzolJ6kpkOihkulB4K_JhfMHoFw4E9yCR6ltWX3e9MTNSud8mpBzZiwNXNbgXBLxF_Igb5Ixo_feIonmCucOXDlLVUT.Q3VvbiBBbHBpbnVz",
        payload,
        footer,
    );
    try testV1LocalVectorT(nonce2).testLocalVector(
        fullKey,
        "v1.local.rElw-WywOuwAqKC9Yao3YokSp7vx0YiUB9hLTnsVOYZ8rQTA12SNb9cY8jVtVyikY2jj_tEBzY5O7GJsxb5MdQ6cMSnDz2uJGV20vhzVDgvkjdEcN9D44VaHid26qy1_1YlHjU6pmyTmJt8WT21LqzDl.Q3VvbiBBbHBpbnVz",
        payload,
        footer,
    );
    try testV1LocalVectorT(nonce2).testLocalVector(
        symmetricKey,
        "v1.local.rElw-WywOuwAqKC9Yao3YokSp7vx0YiUB9hLTnsVOYYTojmVaYumJSQt8aggtCaFKWyaodw5k-CUWhYKATopiabAl4OAmTxHCfm2E4NSPvrmMcmi8n-JcZ93HpcxC6rx_ps22vutv7iP7wf8QcSD1Mwx.Q3VvbiBBbHBpbnVz",
        payload,
        footer,
    );

    // https://github.com/paseto-standard/test-vectors/blob/master/v1.json

    // 1-E-1
    try testV1LocalVectorT("0000000000000000000000000000000000000000000000000000000000000000").testLocalVector(
        "707172737475767778797a7b7c7d7e7f808182838485868788898a8b8c8d8e8f",
        "v1.local.WzhIh1MpbqVNXNt7-HbWvL-JwAym3Tomad9Pc2nl7wK87vGraUVvn2bs8BBNo7jbukCNrkVID0jCK2vr5bP18G78j1bOTbBcP9HZzqnraEdspcjd_PvrxDEhj9cS2MG5fmxtvuoHRp3M24HvxTtql9z26KTfPWxJN5bAJaAM6gos8fnfjJO8oKiqQMaiBP_Cqncmqw8",
        "{\"data\":\"this is a signed message\",\"exp\":\"2019-01-01T00:00:00+00:00\"}",
        "",
    );
    // 1-E-2
    try testV1LocalVectorT("0000000000000000000000000000000000000000000000000000000000000000").testLocalVector(
        "707172737475767778797a7b7c7d7e7f808182838485868788898a8b8c8d8e8f",
        "v1.local.w_NOpjgte4bX-2i1JAiTQzHoGUVOgc2yqKqsnYGmaPaCu_KWUkRGlCRnOvZZxeH4HTykY7AE_jkzSXAYBkQ1QnwvKS16uTXNfnmp8IRknY76I2m3S5qsM8klxWQQKFDuQHl8xXV0MwAoeFh9X6vbwIqrLlof3s4PMjRDwKsxYzkMr1RvfDI8emoPoW83q4Q60_xpHaw",
        "{\"data\":\"this is a secret message\",\"exp\":\"2019-01-01T00:00:00+00:00\"}",
        "",
    );
    // 1-E-3
    try testV1LocalVectorT("26f7553354482a1d91d4784627854b8da6b8042a7966523c2b404e8dbbe7f7f2").testLocalVector(
        "707172737475767778797a7b7c7d7e7f808182838485868788898a8b8c8d8e8f",
        "v1.local.4VyfcVcFAOAbB8yEM1j1Ob7Iez5VZJy5kHNsQxmlrAwKUbOtq9cv39T2fC0MDWafX0nQJ4grFZzTdroMvU772RW-X1oTtoFBjsl_3YYHWnwgqzs0aFc3ejjORmKP4KUM339W3syBYyjKIOeWnsFQB6Yef-1ov9rvqt7TmwONUHeJUYk4IK_JEdUeo_uFRqAIgHsiGCg",
        "{\"data\":\"this is a signed message\",\"exp\":\"2019-01-01T00:00:00+00:00\"}",
        "",
    );
    // 1-E-4
    try testV1LocalVectorT("26f7553354482a1d91d4784627854b8da6b8042a7966523c2b404e8dbbe7f7f2").testLocalVector(
        "707172737475767778797a7b7c7d7e7f808182838485868788898a8b8c8d8e8f",
        "v1.local.IddlRQmpk6ojcD10z1EYdLexXvYiadtY0MrYQaRnq3dnqKIWcbbpOcgXdMIkm3_3gksirTj81bvWrWkQwcUHilt-tQo7LZK8I6HCK1V78B9YeEqGNeeWXOyWWHoJQIe0d5nTdvejdt2Srz_5Q0QG4oiz1gB_wmv4U5pifedaZbHXUTWXchFEi0etJ4u6tqgxZSklcec",
        "{\"data\":\"this is a secret message\",\"exp\":\"2019-01-01T00:00:00+00:00\"}",
        "",
    );
    // 1-E-5
    try testV1LocalVectorT("26f7553354482a1d91d4784627854b8da6b8042a7966523c2b404e8dbbe7f7f2").testLocalVector(
        "707172737475767778797a7b7c7d7e7f808182838485868788898a8b8c8d8e8f",
        "v1.local.4VyfcVcFAOAbB8yEM1j1Ob7Iez5VZJy5kHNsQxmlrAwKUbOtq9cv39T2fC0MDWafX0nQJ4grFZzTdroMvU772RW-X1oTtoFBjsl_3YYHWnwgqzs0aFc3ejjORmKP4KUM339W3szA28OabR192eRqiyspQ6xPM35NMR-04-FhRJZEWiF0W5oWjPVtGPjeVjm2DI4YtJg.eyJraWQiOiJVYmtLOFk2aXY0R1poRnA2VHgzSVdMV0xmTlhTRXZKY2RUM3pkUjY1WVp4byJ9",
        "{\"data\":\"this is a signed message\",\"exp\":\"2019-01-01T00:00:00+00:00\"}",
        "{\"kid\":\"UbkK8Y6iv4GZhFp6Tx3IWLWLfNXSEvJcdT3zdR65YZxo\"}",
    );
    // 1-E-6
    try testV1LocalVectorT("26f7553354482a1d91d4784627854b8da6b8042a7966523c2b404e8dbbe7f7f2").testLocalVector(
        "707172737475767778797a7b7c7d7e7f808182838485868788898a8b8c8d8e8f",
        "v1.local.IddlRQmpk6ojcD10z1EYdLexXvYiadtY0MrYQaRnq3dnqKIWcbbpOcgXdMIkm3_3gksirTj81bvWrWkQwcUHilt-tQo7LZK8I6HCK1V78B9YeEqGNeeWXOyWWHoJQIe0d5nTdvcT2vnER6NrJ7xIowvFba6J4qMlFhBnYSxHEq9v9NlzcKsz1zscdjcAiXnEuCHyRSc.eyJraWQiOiJVYmtLOFk2aXY0R1poRnA2VHgzSVdMV0xmTlhTRXZKY2RUM3pkUjY1WVp4byJ9",
        "{\"data\":\"this is a secret message\",\"exp\":\"2019-01-01T00:00:00+00:00\"}",
        "{\"kid\":\"UbkK8Y6iv4GZhFp6Tx3IWLWLfNXSEvJcdT3zdR65YZxo\"}",
    );
    // 1-E-9
    try testV1LocalVectorT("26f7553354482a1d91d4784627854b8da6b8042a7966523c2b404e8dbbe7f7f2").testLocalVector(
        "707172737475767778797a7b7c7d7e7f808182838485868788898a8b8c8d8e8f",
        "v1.local.IddlRQmpk6ojcD10z1EYdLexXvYiadtY0MrYQaRnq3dnqKIWcbbpOcgXdMIkm3_3gksirTj81bvWrWkQwcUHilt-tQo7LZK8I6HCK1V78B9YeEqGNeeWXOyWWHoJQIe0d5nTdvdgNpe3vI21jV2YL7WVG5p63_JxxzLckBu9azQ0GlDMdPxNAxoyvmU1wbpSbRB9Iw4.YXJiaXRyYXJ5LXN0cmluZy10aGF0LWlzbid0LWpzb24",
        "{\"data\":\"this is a secret message\",\"exp\":\"2019-01-01T00:00:00+00:00\"}",
        "arbitrary-string-that-isn't-json",
    );
}

// ======================================

test "V1Public EncryptDecrypt" {
    const m = "{\"data\":\"this is a signed message\",\"exp\":\"2022-01-01T00:00:00+00:00\"}";
    const f = "{\"kid\":\"dYkISylxQeecEcHELfzF88UZrwbLolNiCdpzUHGw9Uqn\"}";
    const i = "{\"test-vector\":\"2-S-3\"}";

    const alloc = testing.allocator;

    const prikey = "MIIEowIBAAKCAQEA4f5wg5l2hKsTeNem/V41fGnJm6gOdrj8ym3rFkEU/wT8RDtnSgFEZOQpHEgQ7JL38xUfU0Y3g6aYw9QT0hJ7mCpz9Er5qLaMXJwZxzHzAahlfA0icqabvJOMvQtzD6uQv6wPEyZtDTWiQi9AXwBpHssPnpYGIn20ZZuNlX2BrClciHhCPUIIZOQn/MmqTD31jSyjoQoV7MhhMTATKJx2XrHhR+1DcKJzQBSTAGnpYVaqpsARap+nwRipr3nUTuxyGohBTSmjJ2usSeQXHI3bODIRe1AuTyHceAbewn8b462yEWKARdpd9AjQW5SIVPfdsz5B6GlYQ5LdYKtznTuy7wIDAQABAoIBAQCwia1k7+2oZ2d3n6agCAbqIE1QXfCmh41ZqJHbOY3oRQG3X1wpcGH4Gk+O+zDVTV2JszdcOt7E5dAyMaomETAhRxB7hlIOnEN7WKm+dGNrKRvV0wDU5ReFMRHg31/Lnu8c+5BvGjZX+ky9POIhFFYJqwCRlopGSUIxmVj5rSgtzk3iWOQXr+ah1bjEXvlxDOWkHN6YfpV5ThdEKdBIPGEVqa63r9n2h+qazKrtiRqJqGnOrHzOECYbRFYhexsNFz7YT02xdfSHn7gMIvabDDP/Qp0PjE1jdouiMaFHYnLBbgvlnZW9yuVf/rpXTUq/njxIXMmvmEyyvSDnFcFikB8pAoGBAPF77hK4m3/rdGT7X8a/gwvZ2R121aBcdPwEaUhvj/36dx596zvYmEOjrWfZhF083/nYWE2kVquj2wjs+otCLfifEEgXcVPTnEOPO9Zg3uNSL0nNQghjFuD3iGLTUBCtM66oTe0jLSslHe8gLGEQqyMzHOzYxNqibxcOZIe8Qt0NAoGBAO+UI5+XWjWEgDmvyC3TrOSf/KCGjtu0TSv30ipv27bDLMrpvPmD/5lpptTFwcxvVhCs2b+chCjlghFSWFbBULBrfci2FtliClOVMYrlNBdUSJhf3aYSG2Doe6Bgt1n2CpNn/iu37Y3NfemZBJA7hNl4dYe+f+uzM87cdQ214+jrAoGAXA0XxX8ll2+ToOLJsaNTOvNB9h9Uc5qK5X5w+7G7O998BN2PC/MWp8H+2fVqpXgNENpNXttkRm1hk1dych86EunfdPuqsX+as44oCyJGFHVBnWpm33eWQw9YqANRI+pCJzP08I5WK3osnPiwshd+hR54yjgfYhBFNI7B95PmEQkCgYBzFSz7h1+s34Ycr8SvxsOBWxymG5zaCsUbPsL04aCgLScCHb9J+E86aVbbVFdglYa5Id7DPTL61ixhl7WZjujspeXZGSbmq0KcnckbmDgqkLECiOJW2NHP/j0McAkDLL4tysF8TLDO8gvuvzNC+WQ6drO2ThrypLVZQ+ryeBIPmwKBgEZxhqa0gVvHQG/7Od69KWj4eJP28kq13RhKay8JOoN0vPmspXJo1HY3CKuHRG+AP579dncdUnOMvfXOtkdM4vk0+hWASBQzM9xzVcztCa+koAugjVaLS9A+9uQoqEeVNTckxx0S2bYevRy7hGQmUJTyQm3j1zEUR5jpdbL83Fbq";
    const pubkey = "MIIBCgKCAQEA4f5wg5l2hKsTeNem/V41fGnJm6gOdrj8ym3rFkEU/wT8RDtnSgFEZOQpHEgQ7JL38xUfU0Y3g6aYw9QT0hJ7mCpz9Er5qLaMXJwZxzHzAahlfA0icqabvJOMvQtzD6uQv6wPEyZtDTWiQi9AXwBpHssPnpYGIn20ZZuNlX2BrClciHhCPUIIZOQn/MmqTD31jSyjoQoV7MhhMTATKJx2XrHhR+1DcKJzQBSTAGnpYVaqpsARap+nwRipr3nUTuxyGohBTSmjJ2usSeQXHI3bODIRe1AuTyHceAbewn8b462yEWKARdpd9AjQW5SIVPfdsz5B6GlYQ5LdYKtznTuy7wIDAQAB";

    const prikey_bytes = try utils.base64Decode(alloc, prikey);
    const pubkey_bytes = try utils.base64Decode(alloc, pubkey);

    defer alloc.free(prikey_bytes);
    defer alloc.free(pubkey_bytes);

    var secret_key = try rsa.SecretKey.fromDer(alloc, prikey_bytes);
    const public_key = try rsa.PublicKey.fromDer(pubkey_bytes);

    defer secret_key.deinit(alloc);

    var e = paseto.V1Public.init(alloc);
    defer e.deinit();

    try e.withMessage(m);
    try e.withFooter(f);
    try e.withImplicit(i);

    e.withRandom(random);

    const token = try e.encode(secret_key);
    defer alloc.free(token);

    // ==================

    var p = paseto.V1Public.init(alloc);
    defer p.deinit();

    try p.withImplicit(i);

    try p.decode(token, public_key);

    try testing.expectFmt(m, "{s}", .{p.message});
    try testing.expectFmt(f, "{s}", .{p.footer});
    try testing.expectFmt(i, "{s}", .{p.implicit});
}

test "V1Public EncryptDecrypt with pem key" {
    const m = "{\"data\":\"this is a signed message\",\"exp\":\"2022-01-01T00:00:00+00:00\"}";
    const f = "{\"kid\":\"dYkISylxQeecEcHELfzF88UZrwbLolNiCdpzUHGw9Uqn\"}";
    const i = "{\"test-vector\":\"2-S-3\"}";

    const alloc = testing.allocator;

    const prikey = 
        \\-----BEGIN PRIVATE KEY-----
        \\MIIEowIBAAKCAQEA4f5wg5l2hKsTeNem/V41fGnJm6gOdrj8ym3rFkEU/wT8R
        \\DtnSgFEZOQpHEgQ7JL38xUfU0Y3g6aYw9QT0hJ7mCpz9Er5qLaMXJwZxzHzAa
        \\hlfA0icqabvJOMvQtzD6uQv6wPEyZtDTWiQi9AXwBpHssPnpYGIn20ZZuNlX2
        \\BrClciHhCPUIIZOQn/MmqTD31jSyjoQoV7MhhMTATKJx2XrHhR+1DcKJzQBST
        \\AGnpYVaqpsARap+nwRipr3nUTuxyGohBTSmjJ2usSeQXHI3bODIRe1AuTyHce
        \\Abewn8b462yEWKARdpd9AjQW5SIVPfdsz5B6GlYQ5LdYKtznTuy7wIDAQABAo
        \\IBAQCwia1k7+2oZ2d3n6agCAbqIE1QXfCmh41ZqJHbOY3oRQG3X1wpcGH4Gk+
        \\O+zDVTV2JszdcOt7E5dAyMaomETAhRxB7hlIOnEN7WKm+dGNrKRvV0wDU5ReF
        \\MRHg31/Lnu8c+5BvGjZX+ky9POIhFFYJqwCRlopGSUIxmVj5rSgtzk3iWOQXr
        \\+ah1bjEXvlxDOWkHN6YfpV5ThdEKdBIPGEVqa63r9n2h+qazKrtiRqJqGnOrH
        \\zOECYbRFYhexsNFz7YT02xdfSHn7gMIvabDDP/Qp0PjE1jdouiMaFHYnLBbgv
        \\lnZW9yuVf/rpXTUq/njxIXMmvmEyyvSDnFcFikB8pAoGBAPF77hK4m3/rdGT7
        \\X8a/gwvZ2R121aBcdPwEaUhvj/36dx596zvYmEOjrWfZhF083/nYWE2kVquj2
        \\wjs+otCLfifEEgXcVPTnEOPO9Zg3uNSL0nNQghjFuD3iGLTUBCtM66oTe0jLS
        \\slHe8gLGEQqyMzHOzYxNqibxcOZIe8Qt0NAoGBAO+UI5+XWjWEgDmvyC3TrOS
        \\f/KCGjtu0TSv30ipv27bDLMrpvPmD/5lpptTFwcxvVhCs2b+chCjlghFSWFbB
        \\ULBrfci2FtliClOVMYrlNBdUSJhf3aYSG2Doe6Bgt1n2CpNn/iu37Y3NfemZBJ
        \\A7hNl4dYe+f+uzM87cdQ214+jrAoGAXA0XxX8ll2+ToOLJsaNTOvNB9h9Uc5qK5X5w+7G7O998BN2PC/MWp8H+2fVqpXgNENpNXttkRm1hk1dych86EunfdPuqsX+as44oCyJGFHVBnWpm33eWQw9YqANRI+pCJzP08I5WK3osnPiwshd+hR54yjgfYhBFNI7B95PmEQkCgYBzFSz7h1+s34Ycr8SvxsOBWxymG5zaCsUbPsL04aCgLScCHb9J+E86aVbbVFdglYa5Id7DPTL61ixhl7WZjujspeXZGSbmq0KcnckbmDgqkLECiOJW2NHP/j0McAkDLL4tysF8TLDO8gvuvzNC+WQ6drO2ThrypLVZQ+ryeBIPmwKBgEZxhqa0gVvHQG/7Od69KWj4eJP28kq13RhKay8JOoN0vPmspXJo1HY3CKuHRG+AP579dncdUnOMvfXOtkdM4vk0+hWASBQzM9xzVcztCa+koAugjVaLS9A+9uQoqEeVNTckxx0S2bYevRy7hGQmUJTyQm3j1zEUR5jpdbL83Fbq
        \\-----END PRIVATE KEY-----
        ;
    const pubkey = 
        \\-----BEGIN PUBLIC KEY-----
        \\MIIBCgKCAQEA4f5wg5l2hKsTeNem/V41fGnJm6gOdrj8ym3rFkEU/wT8RDtnSgFEZOQpHEgQ7JL38xUfU0Y3g6aYw9QT0hJ7mCpz9Er5q
        \\LaMXJwZxzHzAahlfA0icqabvJOMvQtzD6uQv6wPEyZtDTWiQi9AXwBpHssPnpYGIn20ZZuNlX2BrClciHhCPUIIZOQn/MmqTD31jSyjoQoV7MhhMTATKJx2XrHhR+1DcKJzQBSTAGnpYVaqpsARap+nwRipr3nUTuxyGohBTSmjJ2usSeQXHI3bODIRe1AuTyHceAbewn8b462yEWKARdpd9AjQW5SIVPfdsz5B6GlYQ5LdYKtznTuy7wIDAQAB
        \\-----END PUBLIC KEY-----
        ;

    var secret_key = try paseto.parser.ParseRSAKey.parseSecretKeyPEM(alloc, prikey);
    const public_key = try paseto.parser.ParseRSAKey.parsePublicKeyPEM(alloc, pubkey);

    defer secret_key.deinit(alloc);

    var e = paseto.V1Public.init(alloc);
    defer e.deinit();

    try e.withMessage(m);
    try e.withFooter(f);
    try e.withImplicit(i);

    e.withRandom(random);

    const token = try e.encode(secret_key);
    defer alloc.free(token);

    // ==================

    var p = paseto.V1Public.init(alloc);
    defer p.deinit();

    try p.withImplicit(i);

    try p.decode(token, public_key);

    try testing.expectFmt(m, "{s}", .{p.message});
    try testing.expectFmt(f, "{s}", .{p.footer});
    try testing.expectFmt(i, "{s}", .{p.implicit});
}

test "V1Public EncryptDecrypt with pkcs8 pem key" {
    const m = "{\"data\":\"this is a signed message\",\"exp\":\"2022-01-01T00:00:00+00:00\"}";
    const f = "{\"kid\":\"dYkISylxQeecEcHELfzF88UZrwbLolNiCdpzUHGw9Uqn\"}";
    const i = "{\"test-vector\":\"2-S-3\"}";

    const alloc = testing.allocator;

    const prikey = 
        \\-----BEGIN PRIVATE KEY-----
        \\MIIEvQIBADANBgkqhkiG9w0BAQEFAASCBKcwggSjAgEAAoIBAQDh/nCDmXaEqxN416b9XjV8acmbqA52uPzKbesWQRT/BPxEO2dKAURk5CkcSBDskvfzFR9TRjeDppjD1BPSEnuYKnP0SvmotoxcnBnHMfMBqGV8DSJyppu8k4y9C3MPq5C/rA8TJm0NNaJCL0BfAGkeyw+elgYifbRlm42VfYGsKVyIeEI9Qghk5Cf8yapMPfWNLKOhChXsyGExMBMonHZeseFH7UNwonNAFJMAaelhVqqmwBFqn6fBGKmvedRO7HIaiEFNKaMna6xJ5Bccjds4MhF7UC5PIdx4Bt7CfxvjrbIRYoBF2l30CNBblIhU992zPkHoaVhDkt1gq3OdO7LvAgMBAAECggEBALCJrWTv7ahnZ3efpqAIBuogTVBd8KaHjVmokds5jehFAbdfXClwYfgaT477MNVNXYmzN1w63sTl0DIxqiYRMCFHEHuGUg6cQ3tYqb50Y2spG9XTANTlF4UxEeDfX8ue7xz7kG8aNlf6TL084iEUVgmrAJGWikZJQjGZWPmtKC3OTeJY5Bev5qHVuMRe+XEM5aQc3ph+lXlOF0Qp0Eg8YRWprrev2faH6prMqu2JGomoac6sfM4QJhtEViF7Gw0XPthPTbF19IefuAwi9psMM/9CnQ+MTWN2i6IxoUdicsFuC+Wdlb3K5V/+uldNSr+ePEhcya+YTLK9IOcVwWKQHykCgYEA8XvuEribf+t0ZPtfxr+DC9nZHXbVoFx0/ARpSG+P/fp3Hn3rO9iYQ6OtZ9mEXTzf+dhYTaRWq6PbCOz6i0It+J8QSBdxU9OcQ4871mDe41IvSc1CCGMW4PeIYtNQEK0zrqhN7SMtKyUd7yAsYRCrIzMc7NjE2qJvFw5kh7xC3Q0CgYEA75Qjn5daNYSAOa/ILdOs5J/8oIaO27RNK/fSKm/btsMsyum8+YP/mWmm1MXBzG9WEKzZv5yEKOWCEVJYVsFQsGt9yLYW2WIKU5UxiuU0F1RImF/dphIbYOh7oGC3WfYKk2f+K7ftjc196ZkEkDuE2Xh1h75/67Mzztx1DbXj6OsCgYBcDRfFfyWXb5Og4smxo1M680H2H1RzmorlfnD7sbs733wE3Y8L8xanwf7Z9WqleA0Q2k1e22RGbWGTV3JyHzoS6d90+6qxf5qzjigLIkYUdUGdambfd5ZDD1ioA1Ej6kInM/TwjlYreiyc+LCyF36FHnjKOB9iEEU0jsH3k+YRCQKBgHMVLPuHX6zfhhyvxK/Gw4FbHKYbnNoKxRs+wvThoKAtJwIdv0n4TzppVttUV2CVhrkh3sM9MvrWLGGXtZmO6Oyl5dkZJuarQpydyRuYOCqQsQKI4lbY0c/+PQxwCQMsvi3KwXxMsM7yC+6/M0L5ZDp2s7ZOGvKktVlD6vJ4Eg+bAoGARnGGprSBW8dAb/s53r0paPh4k/bySrXdGEprLwk6g3S8+aylcmjUdjcIq4dEb4A/nv12dx1Sc4y99c62R0zi+TT6FYBIFDMz3HNVzO0Jr6SgC6CNVotL0D725CioR5U1NyTHHRLZth69HLuEZCZQlPJCbePXMRRHmOl1svzcVuo=
        \\-----END PRIVATE KEY-----
        ;
    const pubkey = 
        \\-----BEGIN PUBLIC KEY-----
        \\MIIBIjANBgkqhkiG9w0BAQEFAAOCAQ8AMIIBCgKCAQEA4f5wg5l2hKsTeNem/V41fGnJm6gOdrj8ym3rFkEU/wT8RDtnSgFEZOQpHEgQ7JL38xUfU0Y3g6aYw9QT0hJ7mCpz9Er5qLaMXJwZxzHzAahlfA0icqabvJOMvQtzD6uQv6wPEyZtDTWiQi9AXwBpHssPnpYGIn20ZZuNlX2BrClciHhCPUIIZOQn/MmqTD31jSyjoQoV7MhhMTATKJx2XrHhR+1DcKJzQBSTAGnpYVaqpsARap+nwRipr3nUTuxyGohBTSmjJ2usSeQXHI3bODIRe1AuTyHceAbewn8b462yEWKARdpd9AjQW5SIVPfdsz5B6GlYQ5LdYKtznTuy7wIDAQAB
        \\-----END PUBLIC KEY-----
        ;

    var secret_key = try paseto.parser.ParseRSAKey.parseSecretKeyPKCS8PEM(alloc, prikey);
    const public_key = try paseto.parser.ParseRSAKey.parsePublicKeyPKCS8PEM(alloc, pubkey);

    defer secret_key.deinit(alloc);

    var e = paseto.V1Public.init(alloc);
    defer e.deinit();

    try e.withMessage(m);
    try e.withFooter(f);
    try e.withImplicit(i);

    e.withRandom(random);

    const token = try e.encode(secret_key);
    defer alloc.free(token);

    // ==================

    var p = paseto.V1Public.init(alloc);
    defer p.deinit();

    try p.withImplicit(i);

    try p.decode(token, public_key);

    try testing.expectFmt(m, "{s}", .{p.message});
    try testing.expectFmt(f, "{s}", .{p.footer});
    try testing.expectFmt(i, "{s}", .{p.implicit});
}

test "V1Public EncryptDecrypt with pem key auto" {
    {
        const prikey = 
            \\-----BEGIN PRIVATE KEY-----
            \\MIIEowIBAAKCAQEA4f5wg5l2hKsTeNem/V41fGnJm6gOdrj8ym3rFkEU/wT8R
            \\DtnSgFEZOQpHEgQ7JL38xUfU0Y3g6aYw9QT0hJ7mCpz9Er5qLaMXJwZxzHzAa
            \\hlfA0icqabvJOMvQtzD6uQv6wPEyZtDTWiQi9AXwBpHssPnpYGIn20ZZuNlX2
            \\BrClciHhCPUIIZOQn/MmqTD31jSyjoQoV7MhhMTATKJx2XrHhR+1DcKJzQBST
            \\AGnpYVaqpsARap+nwRipr3nUTuxyGohBTSmjJ2usSeQXHI3bODIRe1AuTyHce
            \\Abewn8b462yEWKARdpd9AjQW5SIVPfdsz5B6GlYQ5LdYKtznTuy7wIDAQABAo
            \\IBAQCwia1k7+2oZ2d3n6agCAbqIE1QXfCmh41ZqJHbOY3oRQG3X1wpcGH4Gk+
            \\O+zDVTV2JszdcOt7E5dAyMaomETAhRxB7hlIOnEN7WKm+dGNrKRvV0wDU5ReF
            \\MRHg31/Lnu8c+5BvGjZX+ky9POIhFFYJqwCRlopGSUIxmVj5rSgtzk3iWOQXr
            \\+ah1bjEXvlxDOWkHN6YfpV5ThdEKdBIPGEVqa63r9n2h+qazKrtiRqJqGnOrH
            \\zOECYbRFYhexsNFz7YT02xdfSHn7gMIvabDDP/Qp0PjE1jdouiMaFHYnLBbgv
            \\lnZW9yuVf/rpXTUq/njxIXMmvmEyyvSDnFcFikB8pAoGBAPF77hK4m3/rdGT7
            \\X8a/gwvZ2R121aBcdPwEaUhvj/36dx596zvYmEOjrWfZhF083/nYWE2kVquj2
            \\wjs+otCLfifEEgXcVPTnEOPO9Zg3uNSL0nNQghjFuD3iGLTUBCtM66oTe0jLS
            \\slHe8gLGEQqyMzHOzYxNqibxcOZIe8Qt0NAoGBAO+UI5+XWjWEgDmvyC3TrOS
            \\f/KCGjtu0TSv30ipv27bDLMrpvPmD/5lpptTFwcxvVhCs2b+chCjlghFSWFbB
            \\ULBrfci2FtliClOVMYrlNBdUSJhf3aYSG2Doe6Bgt1n2CpNn/iu37Y3NfemZBJ
            \\A7hNl4dYe+f+uzM87cdQ214+jrAoGAXA0XxX8ll2+ToOLJsaNTOvNB9h9Uc5qK5X5w+7G7O998BN2PC/MWp8H+2fVqpXgNENpNXttkRm1hk1dych86EunfdPuqsX+as44oCyJGFHVBnWpm33eWQw9YqANRI+pCJzP08I5WK3osnPiwshd+hR54yjgfYhBFNI7B95PmEQkCgYBzFSz7h1+s34Ycr8SvxsOBWxymG5zaCsUbPsL04aCgLScCHb9J+E86aVbbVFdglYa5Id7DPTL61ixhl7WZjujspeXZGSbmq0KcnckbmDgqkLECiOJW2NHP/j0McAkDLL4tysF8TLDO8gvuvzNC+WQ6drO2ThrypLVZQ+ryeBIPmwKBgEZxhqa0gVvHQG/7Od69KWj4eJP28kq13RhKay8JOoN0vPmspXJo1HY3CKuHRG+AP579dncdUnOMvfXOtkdM4vk0+hWASBQzM9xzVcztCa+koAugjVaLS9A+9uQoqEeVNTckxx0S2bYevRy7hGQmUJTyQm3j1zEUR5jpdbL83Fbq
            \\-----END PRIVATE KEY-----
            ;
        const pubkey = 
            \\-----BEGIN PUBLIC KEY-----
            \\MIIBCgKCAQEA4f5wg5l2hKsTeNem/V41fGnJm6gOdrj8ym3rFkEU/wT8RDtnSgFEZOQpHEgQ7JL38xUfU0Y3g6aYw9QT0hJ7mCpz9Er5q
            \\LaMXJwZxzHzAahlfA0icqabvJOMvQtzD6uQv6wPEyZtDTWiQi9AXwBpHssPnpYGIn20ZZuNlX2BrClciHhCPUIIZOQn/MmqTD31jSyjoQoV7MhhMTATKJx2XrHhR+1DcKJzQBSTAGnpYVaqpsARap+nwRipr3nUTuxyGohBTSmjJ2usSeQXHI3bODIRe1AuTyHceAbewn8b462yEWKARdpd9AjQW5SIVPfdsz5B6GlYQ5LdYKtznTuy7wIDAQAB
            \\-----END PUBLIC KEY-----
            ;

        try test_V1Public_EncryptDecrypt_with_pem_key_auto(prikey, pubkey);
    }

    {
        const prikey = 
            \\-----BEGIN PRIVATE KEY-----
            \\MIIEvQIBADANBgkqhkiG9w0BAQEFAASCBKcwggSjAgEAAoIBAQDh/nCDmXaEqxN416b9XjV8acmbqA52uPzKbesWQRT/BPxEO2dKAURk5CkcSBDskvfzFR9TRjeDppjD1BPSEnuYKnP0SvmotoxcnBnHMfMBqGV8DSJyppu8k4y9C3MPq5C/rA8TJm0NNaJCL0BfAGkeyw+elgYifbRlm42VfYGsKVyIeEI9Qghk5Cf8yapMPfWNLKOhChXsyGExMBMonHZeseFH7UNwonNAFJMAaelhVqqmwBFqn6fBGKmvedRO7HIaiEFNKaMna6xJ5Bccjds4MhF7UC5PIdx4Bt7CfxvjrbIRYoBF2l30CNBblIhU992zPkHoaVhDkt1gq3OdO7LvAgMBAAECggEBALCJrWTv7ahnZ3efpqAIBuogTVBd8KaHjVmokds5jehFAbdfXClwYfgaT477MNVNXYmzN1w63sTl0DIxqiYRMCFHEHuGUg6cQ3tYqb50Y2spG9XTANTlF4UxEeDfX8ue7xz7kG8aNlf6TL084iEUVgmrAJGWikZJQjGZWPmtKC3OTeJY5Bev5qHVuMRe+XEM5aQc3ph+lXlOF0Qp0Eg8YRWprrev2faH6prMqu2JGomoac6sfM4QJhtEViF7Gw0XPthPTbF19IefuAwi9psMM/9CnQ+MTWN2i6IxoUdicsFuC+Wdlb3K5V/+uldNSr+ePEhcya+YTLK9IOcVwWKQHykCgYEA8XvuEribf+t0ZPtfxr+DC9nZHXbVoFx0/ARpSG+P/fp3Hn3rO9iYQ6OtZ9mEXTzf+dhYTaRWq6PbCOz6i0It+J8QSBdxU9OcQ4871mDe41IvSc1CCGMW4PeIYtNQEK0zrqhN7SMtKyUd7yAsYRCrIzMc7NjE2qJvFw5kh7xC3Q0CgYEA75Qjn5daNYSAOa/ILdOs5J/8oIaO27RNK/fSKm/btsMsyum8+YP/mWmm1MXBzG9WEKzZv5yEKOWCEVJYVsFQsGt9yLYW2WIKU5UxiuU0F1RImF/dphIbYOh7oGC3WfYKk2f+K7ftjc196ZkEkDuE2Xh1h75/67Mzztx1DbXj6OsCgYBcDRfFfyWXb5Og4smxo1M680H2H1RzmorlfnD7sbs733wE3Y8L8xanwf7Z9WqleA0Q2k1e22RGbWGTV3JyHzoS6d90+6qxf5qzjigLIkYUdUGdambfd5ZDD1ioA1Ej6kInM/TwjlYreiyc+LCyF36FHnjKOB9iEEU0jsH3k+YRCQKBgHMVLPuHX6zfhhyvxK/Gw4FbHKYbnNoKxRs+wvThoKAtJwIdv0n4TzppVttUV2CVhrkh3sM9MvrWLGGXtZmO6Oyl5dkZJuarQpydyRuYOCqQsQKI4lbY0c/+PQxwCQMsvi3KwXxMsM7yC+6/M0L5ZDp2s7ZOGvKktVlD6vJ4Eg+bAoGARnGGprSBW8dAb/s53r0paPh4k/bySrXdGEprLwk6g3S8+aylcmjUdjcIq4dEb4A/nv12dx1Sc4y99c62R0zi+TT6FYBIFDMz3HNVzO0Jr6SgC6CNVotL0D725CioR5U1NyTHHRLZth69HLuEZCZQlPJCbePXMRRHmOl1svzcVuo=
            \\-----END PRIVATE KEY-----
            ;
        const pubkey = 
            \\-----BEGIN PUBLIC KEY-----
            \\MIIBIjANBgkqhkiG9w0BAQEFAAOCAQ8AMIIBCgKCAQEA4f5wg5l2hKsTeNem/V41fGnJm6gOdrj8ym3rFkEU/wT8RDtnSgFEZOQpHEgQ7JL38xUfU0Y3g6aYw9QT0hJ7mCpz9Er5qLaMXJwZxzHzAahlfA0icqabvJOMvQtzD6uQv6wPEyZtDTWiQi9AXwBpHssPnpYGIn20ZZuNlX2BrClciHhCPUIIZOQn/MmqTD31jSyjoQoV7MhhMTATKJx2XrHhR+1DcKJzQBSTAGnpYVaqpsARap+nwRipr3nUTuxyGohBTSmjJ2usSeQXHI3bODIRe1AuTyHceAbewn8b462yEWKARdpd9AjQW5SIVPfdsz5B6GlYQ5LdYKtznTuy7wIDAQAB
            \\-----END PUBLIC KEY-----
            ;

        try test_V1Public_EncryptDecrypt_with_pem_key_auto(prikey, pubkey);
    }
}

fn test_V1Public_EncryptDecrypt_with_pem_key_auto(prikey: []const u8, pubkey: []const u8) !void {
    const m = "{\"data\":\"this is a signed message\",\"exp\":\"2022-01-01T00:00:00+00:00\"}";
    const f = "{\"kid\":\"dYkISylxQeecEcHELfzF88UZrwbLolNiCdpzUHGw9Uqn\"}";
    const i = "{\"test-vector\":\"2-S-3\"}";

    const alloc = testing.allocator;

    var secret_key = try paseto.parser.ParseRSAKey.parseSecretKeyPEMAuto(alloc, prikey);
    const public_key = try paseto.parser.ParseRSAKey.parsePublicKeyPEMAuto(alloc, pubkey);

    defer secret_key.deinit(alloc);

    var e = paseto.V1Public.init(alloc);
    defer e.deinit();

    try e.withMessage(m);
    try e.withFooter(f);
    try e.withImplicit(i);

    e.withRandom(random);

    const token = try e.encode(secret_key);
    defer alloc.free(token);

    // ==================

    var p = paseto.V1Public.init(alloc);
    defer p.deinit();

    try p.withImplicit(i);

    try p.decode(token, public_key);

    try testing.expectFmt(m, "{s}", .{p.message});
    try testing.expectFmt(f, "{s}", .{p.footer});
    try testing.expectFmt(i, "{s}", .{p.implicit});
}

fn testV1PublicVector(
    secret_key: []const u8,
    public_key: []const u8,
    token: []const u8,
    payload: []const u8,
    footer: []const u8,
) !void {
    const alloc = testing.allocator;

    const prikey_bytes = try utils.base64Decode(alloc, secret_key);
    const pubkey_bytes = try utils.base64Decode(alloc, public_key);

    defer alloc.free(prikey_bytes);
    defer alloc.free(pubkey_bytes);

    var prikey = try rsa.SecretKey.fromDer(alloc, prikey_bytes);
    const pubkey = try rsa.PublicKey.fromDer(pubkey_bytes);

    defer prikey.deinit(alloc);

    // =====================

    var e = paseto.V1Public.init(alloc);
    defer e.deinit();

    try e.withMessage(payload);
    try e.withFooter(footer);

    e.withRandom(random);

    const encoded = try e.encode(prikey);
    defer alloc.free(encoded);

    try testing.expectEqual(true, encoded.len > 0);

    // ==================

    var p = paseto.V1Public.init(alloc);
    defer p.deinit();

    try p.decode(token, pubkey);

    try testing.expectFmt(payload, "{s}", .{p.message});
}

test "v1 PublicVector" {
    try testV1PublicVector(
        "MIIEowIBAAKCAQEA4f5wg5l2hKsTeNem/V41fGnJm6gOdrj8ym3rFkEU/wT8RDtnSgFEZOQpHEgQ7JL38xUfU0Y3g6aYw9QT0hJ7mCpz9Er5qLaMXJwZxzHzAahlfA0icqabvJOMvQtzD6uQv6wPEyZtDTWiQi9AXwBpHssPnpYGIn20ZZuNlX2BrClciHhCPUIIZOQn/MmqTD31jSyjoQoV7MhhMTATKJx2XrHhR+1DcKJzQBSTAGnpYVaqpsARap+nwRipr3nUTuxyGohBTSmjJ2usSeQXHI3bODIRe1AuTyHceAbewn8b462yEWKARdpd9AjQW5SIVPfdsz5B6GlYQ5LdYKtznTuy7wIDAQABAoIBAQCwia1k7+2oZ2d3n6agCAbqIE1QXfCmh41ZqJHbOY3oRQG3X1wpcGH4Gk+O+zDVTV2JszdcOt7E5dAyMaomETAhRxB7hlIOnEN7WKm+dGNrKRvV0wDU5ReFMRHg31/Lnu8c+5BvGjZX+ky9POIhFFYJqwCRlopGSUIxmVj5rSgtzk3iWOQXr+ah1bjEXvlxDOWkHN6YfpV5ThdEKdBIPGEVqa63r9n2h+qazKrtiRqJqGnOrHzOECYbRFYhexsNFz7YT02xdfSHn7gMIvabDDP/Qp0PjE1jdouiMaFHYnLBbgvlnZW9yuVf/rpXTUq/njxIXMmvmEyyvSDnFcFikB8pAoGBAPF77hK4m3/rdGT7X8a/gwvZ2R121aBcdPwEaUhvj/36dx596zvYmEOjrWfZhF083/nYWE2kVquj2wjs+otCLfifEEgXcVPTnEOPO9Zg3uNSL0nNQghjFuD3iGLTUBCtM66oTe0jLSslHe8gLGEQqyMzHOzYxNqibxcOZIe8Qt0NAoGBAO+UI5+XWjWEgDmvyC3TrOSf/KCGjtu0TSv30ipv27bDLMrpvPmD/5lpptTFwcxvVhCs2b+chCjlghFSWFbBULBrfci2FtliClOVMYrlNBdUSJhf3aYSG2Doe6Bgt1n2CpNn/iu37Y3NfemZBJA7hNl4dYe+f+uzM87cdQ214+jrAoGAXA0XxX8ll2+ToOLJsaNTOvNB9h9Uc5qK5X5w+7G7O998BN2PC/MWp8H+2fVqpXgNENpNXttkRm1hk1dych86EunfdPuqsX+as44oCyJGFHVBnWpm33eWQw9YqANRI+pCJzP08I5WK3osnPiwshd+hR54yjgfYhBFNI7B95PmEQkCgYBzFSz7h1+s34Ycr8SvxsOBWxymG5zaCsUbPsL04aCgLScCHb9J+E86aVbbVFdglYa5Id7DPTL61ixhl7WZjujspeXZGSbmq0KcnckbmDgqkLECiOJW2NHP/j0McAkDLL4tysF8TLDO8gvuvzNC+WQ6drO2ThrypLVZQ+ryeBIPmwKBgEZxhqa0gVvHQG/7Od69KWj4eJP28kq13RhKay8JOoN0vPmspXJo1HY3CKuHRG+AP579dncdUnOMvfXOtkdM4vk0+hWASBQzM9xzVcztCa+koAugjVaLS9A+9uQoqEeVNTckxx0S2bYevRy7hGQmUJTyQm3j1zEUR5jpdbL83Fbq",
        "MIIBCgKCAQEA4f5wg5l2hKsTeNem/V41fGnJm6gOdrj8ym3rFkEU/wT8RDtnSgFEZOQpHEgQ7JL38xUfU0Y3g6aYw9QT0hJ7mCpz9Er5qLaMXJwZxzHzAahlfA0icqabvJOMvQtzD6uQv6wPEyZtDTWiQi9AXwBpHssPnpYGIn20ZZuNlX2BrClciHhCPUIIZOQn/MmqTD31jSyjoQoV7MhhMTATKJx2XrHhR+1DcKJzQBSTAGnpYVaqpsARap+nwRipr3nUTuxyGohBTSmjJ2usSeQXHI3bODIRe1AuTyHceAbewn8b462yEWKARdpd9AjQW5SIVPfdsz5B6GlYQ5LdYKtznTuy7wIDAQAB",
        "v1.public.UviYCKjE-iZqO16AMiXpH2JBmGqLZHco7ynTzr2magU5krprDDGa5Vy09_qrAnnQFSf5Qnwuos5W5e_fuLvVDxMO0WS0fQP_PfLrDBYf65FqGjBZ9SUdlHhEj5dqe1GNjDyawxqhRnGUb1WRBIfz8VhMEaPhW5NEayQ4sG0fO6pnTvOzSPnpCNGDGDvVE-Wmmv-_iyMHJCARZfW3TEYjasebte-AUXIYriREkJo9JjAELrKSUSIv5trGpRM0aI5h_WmYVYrg2SXmw61OKLxIU3un8dQNDFHCttBQ4Ak85RWTVhE6renMB7S5ONuTIRi7WNbloAGp9LimB0hCSvWx2g",
        "",
        "",
    );
    try testV1PublicVector(
        "MIIEowIBAAKCAQEA4f5wg5l2hKsTeNem/V41fGnJm6gOdrj8ym3rFkEU/wT8RDtnSgFEZOQpHEgQ7JL38xUfU0Y3g6aYw9QT0hJ7mCpz9Er5qLaMXJwZxzHzAahlfA0icqabvJOMvQtzD6uQv6wPEyZtDTWiQi9AXwBpHssPnpYGIn20ZZuNlX2BrClciHhCPUIIZOQn/MmqTD31jSyjoQoV7MhhMTATKJx2XrHhR+1DcKJzQBSTAGnpYVaqpsARap+nwRipr3nUTuxyGohBTSmjJ2usSeQXHI3bODIRe1AuTyHceAbewn8b462yEWKARdpd9AjQW5SIVPfdsz5B6GlYQ5LdYKtznTuy7wIDAQABAoIBAQCwia1k7+2oZ2d3n6agCAbqIE1QXfCmh41ZqJHbOY3oRQG3X1wpcGH4Gk+O+zDVTV2JszdcOt7E5dAyMaomETAhRxB7hlIOnEN7WKm+dGNrKRvV0wDU5ReFMRHg31/Lnu8c+5BvGjZX+ky9POIhFFYJqwCRlopGSUIxmVj5rSgtzk3iWOQXr+ah1bjEXvlxDOWkHN6YfpV5ThdEKdBIPGEVqa63r9n2h+qazKrtiRqJqGnOrHzOECYbRFYhexsNFz7YT02xdfSHn7gMIvabDDP/Qp0PjE1jdouiMaFHYnLBbgvlnZW9yuVf/rpXTUq/njxIXMmvmEyyvSDnFcFikB8pAoGBAPF77hK4m3/rdGT7X8a/gwvZ2R121aBcdPwEaUhvj/36dx596zvYmEOjrWfZhF083/nYWE2kVquj2wjs+otCLfifEEgXcVPTnEOPO9Zg3uNSL0nNQghjFuD3iGLTUBCtM66oTe0jLSslHe8gLGEQqyMzHOzYxNqibxcOZIe8Qt0NAoGBAO+UI5+XWjWEgDmvyC3TrOSf/KCGjtu0TSv30ipv27bDLMrpvPmD/5lpptTFwcxvVhCs2b+chCjlghFSWFbBULBrfci2FtliClOVMYrlNBdUSJhf3aYSG2Doe6Bgt1n2CpNn/iu37Y3NfemZBJA7hNl4dYe+f+uzM87cdQ214+jrAoGAXA0XxX8ll2+ToOLJsaNTOvNB9h9Uc5qK5X5w+7G7O998BN2PC/MWp8H+2fVqpXgNENpNXttkRm1hk1dych86EunfdPuqsX+as44oCyJGFHVBnWpm33eWQw9YqANRI+pCJzP08I5WK3osnPiwshd+hR54yjgfYhBFNI7B95PmEQkCgYBzFSz7h1+s34Ycr8SvxsOBWxymG5zaCsUbPsL04aCgLScCHb9J+E86aVbbVFdglYa5Id7DPTL61ixhl7WZjujspeXZGSbmq0KcnckbmDgqkLECiOJW2NHP/j0McAkDLL4tysF8TLDO8gvuvzNC+WQ6drO2ThrypLVZQ+ryeBIPmwKBgEZxhqa0gVvHQG/7Od69KWj4eJP28kq13RhKay8JOoN0vPmspXJo1HY3CKuHRG+AP579dncdUnOMvfXOtkdM4vk0+hWASBQzM9xzVcztCa+koAugjVaLS9A+9uQoqEeVNTckxx0S2bYevRy7hGQmUJTyQm3j1zEUR5jpdbL83Fbq",
        "MIIBCgKCAQEA4f5wg5l2hKsTeNem/V41fGnJm6gOdrj8ym3rFkEU/wT8RDtnSgFEZOQpHEgQ7JL38xUfU0Y3g6aYw9QT0hJ7mCpz9Er5qLaMXJwZxzHzAahlfA0icqabvJOMvQtzD6uQv6wPEyZtDTWiQi9AXwBpHssPnpYGIn20ZZuNlX2BrClciHhCPUIIZOQn/MmqTD31jSyjoQoV7MhhMTATKJx2XrHhR+1DcKJzQBSTAGnpYVaqpsARap+nwRipr3nUTuxyGohBTSmjJ2usSeQXHI3bODIRe1AuTyHceAbewn8b462yEWKARdpd9AjQW5SIVPfdsz5B6GlYQ5LdYKtznTuy7wIDAQAB",
        "v1.public.LtgW3XEzPD8Td2T4zP-5yJGFEG0OwpOUMoLa6z33dsiqpYm5r2gls8K89sMOXhOq3rhLXwtDsMYLmmGIFrIb5s7hkkQhuRpwWf3jfq_KkGWVOpCGKNI833R2hQJAaVTAFHgkdGjvAAG86OeAPKzZ7Jp3R_dVCqKDEIO8Wgj-B3c14LSqOCE4YR9QgyhHo9r9DWfH1RnrxMrLikj7j9_fVF5YKpA4x2vI9dJlPsfGmq93qVEXhS1JEWM7Vp6iPP17yQJWbOxygwLgH8TTcyumvkFHiUWFyBn2lW1ZvhXimxvbTQo0iic2EWRc9eAqbND-jT2NvX0W0jnFjFW0-mgwbA.Q3VvbiBBbHBpbnVz",
        "",
        "Cuon Alpinus",
    );
    try testV1PublicVector(
        "MIIEowIBAAKCAQEA4f5wg5l2hKsTeNem/V41fGnJm6gOdrj8ym3rFkEU/wT8RDtnSgFEZOQpHEgQ7JL38xUfU0Y3g6aYw9QT0hJ7mCpz9Er5qLaMXJwZxzHzAahlfA0icqabvJOMvQtzD6uQv6wPEyZtDTWiQi9AXwBpHssPnpYGIn20ZZuNlX2BrClciHhCPUIIZOQn/MmqTD31jSyjoQoV7MhhMTATKJx2XrHhR+1DcKJzQBSTAGnpYVaqpsARap+nwRipr3nUTuxyGohBTSmjJ2usSeQXHI3bODIRe1AuTyHceAbewn8b462yEWKARdpd9AjQW5SIVPfdsz5B6GlYQ5LdYKtznTuy7wIDAQABAoIBAQCwia1k7+2oZ2d3n6agCAbqIE1QXfCmh41ZqJHbOY3oRQG3X1wpcGH4Gk+O+zDVTV2JszdcOt7E5dAyMaomETAhRxB7hlIOnEN7WKm+dGNrKRvV0wDU5ReFMRHg31/Lnu8c+5BvGjZX+ky9POIhFFYJqwCRlopGSUIxmVj5rSgtzk3iWOQXr+ah1bjEXvlxDOWkHN6YfpV5ThdEKdBIPGEVqa63r9n2h+qazKrtiRqJqGnOrHzOECYbRFYhexsNFz7YT02xdfSHn7gMIvabDDP/Qp0PjE1jdouiMaFHYnLBbgvlnZW9yuVf/rpXTUq/njxIXMmvmEyyvSDnFcFikB8pAoGBAPF77hK4m3/rdGT7X8a/gwvZ2R121aBcdPwEaUhvj/36dx596zvYmEOjrWfZhF083/nYWE2kVquj2wjs+otCLfifEEgXcVPTnEOPO9Zg3uNSL0nNQghjFuD3iGLTUBCtM66oTe0jLSslHe8gLGEQqyMzHOzYxNqibxcOZIe8Qt0NAoGBAO+UI5+XWjWEgDmvyC3TrOSf/KCGjtu0TSv30ipv27bDLMrpvPmD/5lpptTFwcxvVhCs2b+chCjlghFSWFbBULBrfci2FtliClOVMYrlNBdUSJhf3aYSG2Doe6Bgt1n2CpNn/iu37Y3NfemZBJA7hNl4dYe+f+uzM87cdQ214+jrAoGAXA0XxX8ll2+ToOLJsaNTOvNB9h9Uc5qK5X5w+7G7O998BN2PC/MWp8H+2fVqpXgNENpNXttkRm1hk1dych86EunfdPuqsX+as44oCyJGFHVBnWpm33eWQw9YqANRI+pCJzP08I5WK3osnPiwshd+hR54yjgfYhBFNI7B95PmEQkCgYBzFSz7h1+s34Ycr8SvxsOBWxymG5zaCsUbPsL04aCgLScCHb9J+E86aVbbVFdglYa5Id7DPTL61ixhl7WZjujspeXZGSbmq0KcnckbmDgqkLECiOJW2NHP/j0McAkDLL4tysF8TLDO8gvuvzNC+WQ6drO2ThrypLVZQ+ryeBIPmwKBgEZxhqa0gVvHQG/7Od69KWj4eJP28kq13RhKay8JOoN0vPmspXJo1HY3CKuHRG+AP579dncdUnOMvfXOtkdM4vk0+hWASBQzM9xzVcztCa+koAugjVaLS9A+9uQoqEeVNTckxx0S2bYevRy7hGQmUJTyQm3j1zEUR5jpdbL83Fbq",
        "MIIBCgKCAQEA4f5wg5l2hKsTeNem/V41fGnJm6gOdrj8ym3rFkEU/wT8RDtnSgFEZOQpHEgQ7JL38xUfU0Y3g6aYw9QT0hJ7mCpz9Er5qLaMXJwZxzHzAahlfA0icqabvJOMvQtzD6uQv6wPEyZtDTWiQi9AXwBpHssPnpYGIn20ZZuNlX2BrClciHhCPUIIZOQn/MmqTD31jSyjoQoV7MhhMTATKJx2XrHhR+1DcKJzQBSTAGnpYVaqpsARap+nwRipr3nUTuxyGohBTSmjJ2usSeQXHI3bODIRe1AuTyHceAbewn8b462yEWKARdpd9AjQW5SIVPfdsz5B6GlYQ5LdYKtznTuy7wIDAQAB",
        "v1.public.RnJhbmsgRGVuaXMgcm9ja3PX5Y2ivH2g_-cdPy3FKSItJDFTtQ7biFpW8WTxXSxCNlXXR0pZXrVYRKtbML9XPxXCoXla00wsjHu_jEuB0frLPzeI5QShBsItFJwNttBN_8gwTmP6x2cihHTNpUozLquP9x_oihYsWZ_FghR6DKIcFfC3iNGtDpREV7cZtO4Yjdxdu2HvYf3mwt1KMRcwxFglKkBTD7O1ZJmfywCDJl0E2pHKWhpCAXC00mbiawsuUhDHxjL80FkW4JAXUXrW8BD3mR1gbSgHKfxGbNr_b7KphkFWjhJPwTem_uzdLkjsApb36KYVhlpyqNtG4nisuEi9ezvNshqmOjGtmZCdwhlz",
        "Frank Denis rocks",
        "",
    );

    try testV1PublicVector(
        "MIIEowIBAAKCAQEA4f5wg5l2hKsTeNem/V41fGnJm6gOdrj8ym3rFkEU/wT8RDtnSgFEZOQpHEgQ7JL38xUfU0Y3g6aYw9QT0hJ7mCpz9Er5qLaMXJwZxzHzAahlfA0icqabvJOMvQtzD6uQv6wPEyZtDTWiQi9AXwBpHssPnpYGIn20ZZuNlX2BrClciHhCPUIIZOQn/MmqTD31jSyjoQoV7MhhMTATKJx2XrHhR+1DcKJzQBSTAGnpYVaqpsARap+nwRipr3nUTuxyGohBTSmjJ2usSeQXHI3bODIRe1AuTyHceAbewn8b462yEWKARdpd9AjQW5SIVPfdsz5B6GlYQ5LdYKtznTuy7wIDAQABAoIBAQCwia1k7+2oZ2d3n6agCAbqIE1QXfCmh41ZqJHbOY3oRQG3X1wpcGH4Gk+O+zDVTV2JszdcOt7E5dAyMaomETAhRxB7hlIOnEN7WKm+dGNrKRvV0wDU5ReFMRHg31/Lnu8c+5BvGjZX+ky9POIhFFYJqwCRlopGSUIxmVj5rSgtzk3iWOQXr+ah1bjEXvlxDOWkHN6YfpV5ThdEKdBIPGEVqa63r9n2h+qazKrtiRqJqGnOrHzOECYbRFYhexsNFz7YT02xdfSHn7gMIvabDDP/Qp0PjE1jdouiMaFHYnLBbgvlnZW9yuVf/rpXTUq/njxIXMmvmEyyvSDnFcFikB8pAoGBAPF77hK4m3/rdGT7X8a/gwvZ2R121aBcdPwEaUhvj/36dx596zvYmEOjrWfZhF083/nYWE2kVquj2wjs+otCLfifEEgXcVPTnEOPO9Zg3uNSL0nNQghjFuD3iGLTUBCtM66oTe0jLSslHe8gLGEQqyMzHOzYxNqibxcOZIe8Qt0NAoGBAO+UI5+XWjWEgDmvyC3TrOSf/KCGjtu0TSv30ipv27bDLMrpvPmD/5lpptTFwcxvVhCs2b+chCjlghFSWFbBULBrfci2FtliClOVMYrlNBdUSJhf3aYSG2Doe6Bgt1n2CpNn/iu37Y3NfemZBJA7hNl4dYe+f+uzM87cdQ214+jrAoGAXA0XxX8ll2+ToOLJsaNTOvNB9h9Uc5qK5X5w+7G7O998BN2PC/MWp8H+2fVqpXgNENpNXttkRm1hk1dych86EunfdPuqsX+as44oCyJGFHVBnWpm33eWQw9YqANRI+pCJzP08I5WK3osnPiwshd+hR54yjgfYhBFNI7B95PmEQkCgYBzFSz7h1+s34Ycr8SvxsOBWxymG5zaCsUbPsL04aCgLScCHb9J+E86aVbbVFdglYa5Id7DPTL61ixhl7WZjujspeXZGSbmq0KcnckbmDgqkLECiOJW2NHP/j0McAkDLL4tysF8TLDO8gvuvzNC+WQ6drO2ThrypLVZQ+ryeBIPmwKBgEZxhqa0gVvHQG/7Od69KWj4eJP28kq13RhKay8JOoN0vPmspXJo1HY3CKuHRG+AP579dncdUnOMvfXOtkdM4vk0+hWASBQzM9xzVcztCa+koAugjVaLS9A+9uQoqEeVNTckxx0S2bYevRy7hGQmUJTyQm3j1zEUR5jpdbL83Fbq",
        "MIIBCgKCAQEA4f5wg5l2hKsTeNem/V41fGnJm6gOdrj8ym3rFkEU/wT8RDtnSgFEZOQpHEgQ7JL38xUfU0Y3g6aYw9QT0hJ7mCpz9Er5qLaMXJwZxzHzAahlfA0icqabvJOMvQtzD6uQv6wPEyZtDTWiQi9AXwBpHssPnpYGIn20ZZuNlX2BrClciHhCPUIIZOQn/MmqTD31jSyjoQoV7MhhMTATKJx2XrHhR+1DcKJzQBSTAGnpYVaqpsARap+nwRipr3nUTuxyGohBTSmjJ2usSeQXHI3bODIRe1AuTyHceAbewn8b462yEWKARdpd9AjQW5SIVPfdsz5B6GlYQ5LdYKtznTuy7wIDAQAB",
        "v1.public.RnJhbmsgRGVuaXMgcm9ja3qbyJ_sqh6c-4Ha_tZQ876EeKl1Ux9YYVKytcqLzc9AB6sNWXsXSAm_B7eM2okyjJVR1pKmuEWP2Rt__bSY3ureWBOaNSJZoBzVH7qaq_SP7eAbh8exH2Bmaw2rhdjeXmwhPrXsfUQwV-UG2CMnjcLPwTW6OtRU9Zr3Md0jyZRK8YCsIyu4sAmB5befIetswFNJVuQ5GW69dLa_R-hCmVH510tpK8O-42hKp_smBWZlyX1w7Wcj5YeNzpj2kYQYeUbmSkhY0gwN5ckI5sK9gFAuH7kYajcbFMLf3tbJzNnemzgBZl43g9v3KFPwdq-pq3jhrj14bVqtydaO5jU0luvx",
        "Frank Denis rockz",
        "",
    );
    try testV1PublicVector(
        "MIIEowIBAAKCAQEA4f5wg5l2hKsTeNem/V41fGnJm6gOdrj8ym3rFkEU/wT8RDtnSgFEZOQpHEgQ7JL38xUfU0Y3g6aYw9QT0hJ7mCpz9Er5qLaMXJwZxzHzAahlfA0icqabvJOMvQtzD6uQv6wPEyZtDTWiQi9AXwBpHssPnpYGIn20ZZuNlX2BrClciHhCPUIIZOQn/MmqTD31jSyjoQoV7MhhMTATKJx2XrHhR+1DcKJzQBSTAGnpYVaqpsARap+nwRipr3nUTuxyGohBTSmjJ2usSeQXHI3bODIRe1AuTyHceAbewn8b462yEWKARdpd9AjQW5SIVPfdsz5B6GlYQ5LdYKtznTuy7wIDAQABAoIBAQCwia1k7+2oZ2d3n6agCAbqIE1QXfCmh41ZqJHbOY3oRQG3X1wpcGH4Gk+O+zDVTV2JszdcOt7E5dAyMaomETAhRxB7hlIOnEN7WKm+dGNrKRvV0wDU5ReFMRHg31/Lnu8c+5BvGjZX+ky9POIhFFYJqwCRlopGSUIxmVj5rSgtzk3iWOQXr+ah1bjEXvlxDOWkHN6YfpV5ThdEKdBIPGEVqa63r9n2h+qazKrtiRqJqGnOrHzOECYbRFYhexsNFz7YT02xdfSHn7gMIvabDDP/Qp0PjE1jdouiMaFHYnLBbgvlnZW9yuVf/rpXTUq/njxIXMmvmEyyvSDnFcFikB8pAoGBAPF77hK4m3/rdGT7X8a/gwvZ2R121aBcdPwEaUhvj/36dx596zvYmEOjrWfZhF083/nYWE2kVquj2wjs+otCLfifEEgXcVPTnEOPO9Zg3uNSL0nNQghjFuD3iGLTUBCtM66oTe0jLSslHe8gLGEQqyMzHOzYxNqibxcOZIe8Qt0NAoGBAO+UI5+XWjWEgDmvyC3TrOSf/KCGjtu0TSv30ipv27bDLMrpvPmD/5lpptTFwcxvVhCs2b+chCjlghFSWFbBULBrfci2FtliClOVMYrlNBdUSJhf3aYSG2Doe6Bgt1n2CpNn/iu37Y3NfemZBJA7hNl4dYe+f+uzM87cdQ214+jrAoGAXA0XxX8ll2+ToOLJsaNTOvNB9h9Uc5qK5X5w+7G7O998BN2PC/MWp8H+2fVqpXgNENpNXttkRm1hk1dych86EunfdPuqsX+as44oCyJGFHVBnWpm33eWQw9YqANRI+pCJzP08I5WK3osnPiwshd+hR54yjgfYhBFNI7B95PmEQkCgYBzFSz7h1+s34Ycr8SvxsOBWxymG5zaCsUbPsL04aCgLScCHb9J+E86aVbbVFdglYa5Id7DPTL61ixhl7WZjujspeXZGSbmq0KcnckbmDgqkLECiOJW2NHP/j0McAkDLL4tysF8TLDO8gvuvzNC+WQ6drO2ThrypLVZQ+ryeBIPmwKBgEZxhqa0gVvHQG/7Od69KWj4eJP28kq13RhKay8JOoN0vPmspXJo1HY3CKuHRG+AP579dncdUnOMvfXOtkdM4vk0+hWASBQzM9xzVcztCa+koAugjVaLS9A+9uQoqEeVNTckxx0S2bYevRy7hGQmUJTyQm3j1zEUR5jpdbL83Fbq",
        "MIIBCgKCAQEA4f5wg5l2hKsTeNem/V41fGnJm6gOdrj8ym3rFkEU/wT8RDtnSgFEZOQpHEgQ7JL38xUfU0Y3g6aYw9QT0hJ7mCpz9Er5qLaMXJwZxzHzAahlfA0icqabvJOMvQtzD6uQv6wPEyZtDTWiQi9AXwBpHssPnpYGIn20ZZuNlX2BrClciHhCPUIIZOQn/MmqTD31jSyjoQoV7MhhMTATKJx2XrHhR+1DcKJzQBSTAGnpYVaqpsARap+nwRipr3nUTuxyGohBTSmjJ2usSeQXHI3bODIRe1AuTyHceAbewn8b462yEWKARdpd9AjQW5SIVPfdsz5B6GlYQ5LdYKtznTuy7wIDAQAB",
        "v1.public.RnJhbmsgRGVuaXMgcm9ja3M_dM236YO68eRSQsiABNRZ9B5QD4UrNZo0iQDohVvN8eWV9ZZKQ7m9rHfoRPrVeanLsgiCuiUr1z_Qxoa8OGTFWm2hhG9SKX8Pnt8WTeciUJt0Yf-_0KqipfPjWe74ZQTsNjU9z1HXMbqckOkgRIRbeSnrr5QjfRNo7u52WsJfE_pugcTZD96Yuby9fP5IT3qSW3GvsAcR3IJ6PQCGV7YizVLFX8PoSGRr3BD-l7eF4XadUjKfygqjxY56F9WD5vs-SWzSAaeYnGlMhmZpL-2JKNi44V2xAo6xwCtxNGvsdzozk1F8e4ZQidqGnDu8TrFxpHIkOA15NGLT6Mw6IO_c.Q3VvbiBBbHBpbnVz",
        "Frank Denis rocks",
        "Cuon Alpinus",
    );

    try testV1PublicVector(
        "MIIEowIBAAKCAQEA4f5wg5l2hKsTeNem/V41fGnJm6gOdrj8ym3rFkEU/wT8RDtnSgFEZOQpHEgQ7JL38xUfU0Y3g6aYw9QT0hJ7mCpz9Er5qLaMXJwZxzHzAahlfA0icqabvJOMvQtzD6uQv6wPEyZtDTWiQi9AXwBpHssPnpYGIn20ZZuNlX2BrClciHhCPUIIZOQn/MmqTD31jSyjoQoV7MhhMTATKJx2XrHhR+1DcKJzQBSTAGnpYVaqpsARap+nwRipr3nUTuxyGohBTSmjJ2usSeQXHI3bODIRe1AuTyHceAbewn8b462yEWKARdpd9AjQW5SIVPfdsz5B6GlYQ5LdYKtznTuy7wIDAQABAoIBAQCwia1k7+2oZ2d3n6agCAbqIE1QXfCmh41ZqJHbOY3oRQG3X1wpcGH4Gk+O+zDVTV2JszdcOt7E5dAyMaomETAhRxB7hlIOnEN7WKm+dGNrKRvV0wDU5ReFMRHg31/Lnu8c+5BvGjZX+ky9POIhFFYJqwCRlopGSUIxmVj5rSgtzk3iWOQXr+ah1bjEXvlxDOWkHN6YfpV5ThdEKdBIPGEVqa63r9n2h+qazKrtiRqJqGnOrHzOECYbRFYhexsNFz7YT02xdfSHn7gMIvabDDP/Qp0PjE1jdouiMaFHYnLBbgvlnZW9yuVf/rpXTUq/njxIXMmvmEyyvSDnFcFikB8pAoGBAPF77hK4m3/rdGT7X8a/gwvZ2R121aBcdPwEaUhvj/36dx596zvYmEOjrWfZhF083/nYWE2kVquj2wjs+otCLfifEEgXcVPTnEOPO9Zg3uNSL0nNQghjFuD3iGLTUBCtM66oTe0jLSslHe8gLGEQqyMzHOzYxNqibxcOZIe8Qt0NAoGBAO+UI5+XWjWEgDmvyC3TrOSf/KCGjtu0TSv30ipv27bDLMrpvPmD/5lpptTFwcxvVhCs2b+chCjlghFSWFbBULBrfci2FtliClOVMYrlNBdUSJhf3aYSG2Doe6Bgt1n2CpNn/iu37Y3NfemZBJA7hNl4dYe+f+uzM87cdQ214+jrAoGAXA0XxX8ll2+ToOLJsaNTOvNB9h9Uc5qK5X5w+7G7O998BN2PC/MWp8H+2fVqpXgNENpNXttkRm1hk1dych86EunfdPuqsX+as44oCyJGFHVBnWpm33eWQw9YqANRI+pCJzP08I5WK3osnPiwshd+hR54yjgfYhBFNI7B95PmEQkCgYBzFSz7h1+s34Ycr8SvxsOBWxymG5zaCsUbPsL04aCgLScCHb9J+E86aVbbVFdglYa5Id7DPTL61ixhl7WZjujspeXZGSbmq0KcnckbmDgqkLECiOJW2NHP/j0McAkDLL4tysF8TLDO8gvuvzNC+WQ6drO2ThrypLVZQ+ryeBIPmwKBgEZxhqa0gVvHQG/7Od69KWj4eJP28kq13RhKay8JOoN0vPmspXJo1HY3CKuHRG+AP579dncdUnOMvfXOtkdM4vk0+hWASBQzM9xzVcztCa+koAugjVaLS9A+9uQoqEeVNTckxx0S2bYevRy7hGQmUJTyQm3j1zEUR5jpdbL83Fbq",
        "MIIBCgKCAQEA4f5wg5l2hKsTeNem/V41fGnJm6gOdrj8ym3rFkEU/wT8RDtnSgFEZOQpHEgQ7JL38xUfU0Y3g6aYw9QT0hJ7mCpz9Er5qLaMXJwZxzHzAahlfA0icqabvJOMvQtzD6uQv6wPEyZtDTWiQi9AXwBpHssPnpYGIn20ZZuNlX2BrClciHhCPUIIZOQn/MmqTD31jSyjoQoV7MhhMTATKJx2XrHhR+1DcKJzQBSTAGnpYVaqpsARap+nwRipr3nUTuxyGohBTSmjJ2usSeQXHI3bODIRe1AuTyHceAbewn8b462yEWKARdpd9AjQW5SIVPfdsz5B6GlYQ5LdYKtznTuy7wIDAQAB",
        "v1.public.eyJkYXRhIjoidGhpcyBpcyBhIHNpZ25lZCBtZXNzYWdlIiwiZXhwaXJlcyI6IjIwMTktMDEtMDFUMDA6MDA6MDArMDA6MDAifS6xZDRJfuOVZRc09QLd7sQ9h_I-pCvxLc6mBSwr2ZJHLhk8u8mhjrqAeUvYU0LaOthiXqfLurv-6-h4gap0VblMooVNBqNSHr8sKH6qAJupGYiRJFrrCsWBtDKhvwgj2s7CETGlm3Lm8DpbR--sYGYZNK8wkSCxFNz-lLVeUePwSO2JRXImtkZ4TcHedK6-BRgspEsThDkP0fqKfqfLfpShyS1VYVUqtyDxZd25YEBi0FLAPxeB1sSAYLtqkMLe2gWmmCbSdCS2t478imrJ_5RrZ3nv3Za145zFmFC0yuMrrYqvYGtWG1DhjCL8W9Z1pmgWKPwhrorc8cxIMzzsrHc",
        "{\"data\":\"this is a signed message\",\"expires\":\"2019-01-01T00:00:00+00:00\"}",
        "",
    );
    try testV1PublicVector(
        "MIIEowIBAAKCAQEA4f5wg5l2hKsTeNem/V41fGnJm6gOdrj8ym3rFkEU/wT8RDtnSgFEZOQpHEgQ7JL38xUfU0Y3g6aYw9QT0hJ7mCpz9Er5qLaMXJwZxzHzAahlfA0icqabvJOMvQtzD6uQv6wPEyZtDTWiQi9AXwBpHssPnpYGIn20ZZuNlX2BrClciHhCPUIIZOQn/MmqTD31jSyjoQoV7MhhMTATKJx2XrHhR+1DcKJzQBSTAGnpYVaqpsARap+nwRipr3nUTuxyGohBTSmjJ2usSeQXHI3bODIRe1AuTyHceAbewn8b462yEWKARdpd9AjQW5SIVPfdsz5B6GlYQ5LdYKtznTuy7wIDAQABAoIBAQCwia1k7+2oZ2d3n6agCAbqIE1QXfCmh41ZqJHbOY3oRQG3X1wpcGH4Gk+O+zDVTV2JszdcOt7E5dAyMaomETAhRxB7hlIOnEN7WKm+dGNrKRvV0wDU5ReFMRHg31/Lnu8c+5BvGjZX+ky9POIhFFYJqwCRlopGSUIxmVj5rSgtzk3iWOQXr+ah1bjEXvlxDOWkHN6YfpV5ThdEKdBIPGEVqa63r9n2h+qazKrtiRqJqGnOrHzOECYbRFYhexsNFz7YT02xdfSHn7gMIvabDDP/Qp0PjE1jdouiMaFHYnLBbgvlnZW9yuVf/rpXTUq/njxIXMmvmEyyvSDnFcFikB8pAoGBAPF77hK4m3/rdGT7X8a/gwvZ2R121aBcdPwEaUhvj/36dx596zvYmEOjrWfZhF083/nYWE2kVquj2wjs+otCLfifEEgXcVPTnEOPO9Zg3uNSL0nNQghjFuD3iGLTUBCtM66oTe0jLSslHe8gLGEQqyMzHOzYxNqibxcOZIe8Qt0NAoGBAO+UI5+XWjWEgDmvyC3TrOSf/KCGjtu0TSv30ipv27bDLMrpvPmD/5lpptTFwcxvVhCs2b+chCjlghFSWFbBULBrfci2FtliClOVMYrlNBdUSJhf3aYSG2Doe6Bgt1n2CpNn/iu37Y3NfemZBJA7hNl4dYe+f+uzM87cdQ214+jrAoGAXA0XxX8ll2+ToOLJsaNTOvNB9h9Uc5qK5X5w+7G7O998BN2PC/MWp8H+2fVqpXgNENpNXttkRm1hk1dych86EunfdPuqsX+as44oCyJGFHVBnWpm33eWQw9YqANRI+pCJzP08I5WK3osnPiwshd+hR54yjgfYhBFNI7B95PmEQkCgYBzFSz7h1+s34Ycr8SvxsOBWxymG5zaCsUbPsL04aCgLScCHb9J+E86aVbbVFdglYa5Id7DPTL61ixhl7WZjujspeXZGSbmq0KcnckbmDgqkLECiOJW2NHP/j0McAkDLL4tysF8TLDO8gvuvzNC+WQ6drO2ThrypLVZQ+ryeBIPmwKBgEZxhqa0gVvHQG/7Od69KWj4eJP28kq13RhKay8JOoN0vPmspXJo1HY3CKuHRG+AP579dncdUnOMvfXOtkdM4vk0+hWASBQzM9xzVcztCa+koAugjVaLS9A+9uQoqEeVNTckxx0S2bYevRy7hGQmUJTyQm3j1zEUR5jpdbL83Fbq",
        "MIIBCgKCAQEA4f5wg5l2hKsTeNem/V41fGnJm6gOdrj8ym3rFkEU/wT8RDtnSgFEZOQpHEgQ7JL38xUfU0Y3g6aYw9QT0hJ7mCpz9Er5qLaMXJwZxzHzAahlfA0icqabvJOMvQtzD6uQv6wPEyZtDTWiQi9AXwBpHssPnpYGIn20ZZuNlX2BrClciHhCPUIIZOQn/MmqTD31jSyjoQoV7MhhMTATKJx2XrHhR+1DcKJzQBSTAGnpYVaqpsARap+nwRipr3nUTuxyGohBTSmjJ2usSeQXHI3bODIRe1AuTyHceAbewn8b462yEWKARdpd9AjQW5SIVPfdsz5B6GlYQ5LdYKtznTuy7wIDAQAB",
        "v1.public.eyJkYXRhIjoidGhpcyBpcyBhIHNpZ25lZCBtZXNzYWdlIiwiZXhwaXJlcyI6IjIwMTktMDEtMDFUMDA6MDA6MDArMDA6MDAifbxBICrgInL7N0u-SoHZnWppFjDJFj7NHTxwiSAONyGXfqVsRMzKKvcjBnaC2j1hxNj7dY8nVIUvDa7QbHpeie8XRGEuNFola-DOBceFLuFlHHAM8MbSe1WyeEkUkSO5xFtj-B6U-APU3E7-GIuVsdJ3Pjv3nZTvvYdx-SQl91feh9g_mSYeEFb1aUPGmtMvPurggZsmKi-IeqnC8fDPtfnmf_x96mPShuLLxgRFEocQ1IZ-Qstsvz_KrRGlHFcIHXjsb50E_tU8Cuo4kp-PAukf2Q4tVokQMYL_eF4CfPCZt88lOV8dXc6cRpDhpPXQv8o2aWHv-Riw1Zncowcbii8.UGFyYWdvbiBJbml0aWF0aXZlIEVudGVycHJpc2Vz",
        "{\"data\":\"this is a signed message\",\"expires\":\"2019-01-01T00:00:00+00:00\"}",
        "Paragon Initiative Enterprises",
    );

    // https://github.com/paseto-standard/test-vectors/blob/master/v1.json

    // 1-S-1
    try testV1PublicVector(
        "MIIEowIBAAKCAQEAyaTgTt53ph3p5GHgwoGWwz5hRfWXSQA08NCOwe0FEgALWos9GCjNFCd723nCHxBtN1qd74MSh/uN88JPIbwxKheDp4kxo4YMN5trPaF0e9G6Bj1N02HnanxFLW+gmLbgYO/SZYfWF/M8yLBcu5Y1Ot0ZxDDDXS9wIQTtBE0ne3YbxgZJAZTU5XqyQ1DxdzYyC5lF6yBaR5UQtCYTnXAApVRuUI2Sd6L1E2vl9bSBumZ5IpNxkRnAwIMjeTJB/0AIELh0mE5vwdihOCbdV6alUyhKC1+1w/FW6HWcp/JG1kKC8DPIidZ78Bbqv9YFzkAbNni5eSBOsXVBKG78Zsc8owIDAQABAoIBAF22jLDa34yKdns3qfd7to+C3D5hRzAcMn6Azvf9qc+VybEI6RnjTHxDZWK5EajSP4/sQ15e8ivUk0JoWdJ53feL+hnQvwsab28gghSghrxM2kGwGA1XgO+SVawqJt8SjvE+Q+//01ZKK0OyA0cDJjX3L9RoPUN/moMeAPFw0hqkFEhm72GSVCEY1eY+cOXmL3icxnsnlUD//SS9q33RxF2y5oiW1edqcRqhW/7L1yYMbxHFUcxWh8WUwjn1AAhoCOUzF8ZB+0X/PPh+1nYoq6xwqL0ZKDwrQ8SDhW/rNDLeO9gic5rl7EetRQRbFvsZ40AdsX2wU+lWFUkB42AjuoECgYEA5z/CXqDFfZ8MXCPAOeui8y5HNDtu30aR+HOXsBDnRI8huXsGND04FfmXR7nkghr08fFVDmE4PeKUk810YJb+IAJo8wrOZ0682n6yEMO58omqKin+iIUVrPXLSLo5CChrqw2J4vgzolzPw3N5I8FJdLomb9FkrV84H+IviPIylyECgYEA3znwAG29QX6ATEfFpGVOcogorHCntd4niaWCq5ne5sFL+EwLeVc1zD9yj1axcDelICDZxCZynU7kDnrQcFkT0bjH/gC8Jk3v7XT9l1UDDqC1b7rm/X5wFIZ/rmNa1rVZhL1o/tKx5tvM2syJ1q95v7NdygFIEIW+qbIKbc6Wz0MCgYBsUZdQD+qx/xAhELX364I2epTryHMUrs+tGygQVrqdiJX5dcDgM1TUJkdQV6jLsKjPs4Vt6OgZRMrnuLMsk02R3M8gGQ25ok4f4nyyEZxGGWnVujn55KzUiYWhGWmhgp18UCkoYa59/Q9ss+gocV9hB9j9Q43vD80QUjiF4z0DQQKBgC7XQX1VibkMim93QAnXGDcAS0ij+w02qKVBjcHkb9mMBhz8GAxGOIu7ZJafYmxhwMyVGB0I1FQeEczYCJUKnBYN6Clsjg6bnBT/z5bJx/Jx1qCzX3Uh6vLjpjc5sf4L39Tyye1u2NXQmZPwB5x9BdcsFConSq/s4K1LJtUT3KFxAoGBANGcQ8nObi3m4wROyKrkCWcWxFFMnpwxv0pW727Hn9wuaOs4UbesCnwmpcMTfzGUDuzYXCtAq2pJl64HG6wsdkWmjBTJEpm6b9ibOBN3qFV2zQ0HyyKlMWxIuVSj9gOo61hF7UH9XB6R4HRdlpBOuIbgAWZ46dkj9/HM9ovdP0Iy",
        "MIIBCgKCAQEAyaTgTt53ph3p5GHgwoGWwz5hRfWXSQA08NCOwe0FEgALWos9GCjNFCd723nCHxBtN1qd74MSh/uN88JPIbwxKheDp4kxo4YMN5trPaF0e9G6Bj1N02HnanxFLW+gmLbgYO/SZYfWF/M8yLBcu5Y1Ot0ZxDDDXS9wIQTtBE0ne3YbxgZJAZTU5XqyQ1DxdzYyC5lF6yBaR5UQtCYTnXAApVRuUI2Sd6L1E2vl9bSBumZ5IpNxkRnAwIMjeTJB/0AIELh0mE5vwdihOCbdV6alUyhKC1+1w/FW6HWcp/JG1kKC8DPIidZ78Bbqv9YFzkAbNni5eSBOsXVBKG78Zsc8owIDAQAB",
        "v1.public.eyJkYXRhIjoidGhpcyBpcyBhIHNpZ25lZCBtZXNzYWdlIiwiZXhwIjoiMjAxOS0wMS0wMVQwMDowMDowMCswMDowMCJ9sBTIb0J_4misAuYc4-6P5iR1rQighzktpXhJ8gtrrp2MqSSDkbb8q5WZh3FhUYuW_rg2X8aflDlTWKAqJkM3otjYwtmfwfOhRyykxRL2AfmIika_A-_MaLp9F0iw4S1JetQQDV8GUHjosd87TZ20lT2JQLhxKjBNJSwWue8ucGhTgJcpOhXcthqaz7a2yudGyd0layzeWziBhdQpoBR6ryTdtIQX54hP59k3XCIxuYbB9qJMpixiPAEKBcjHT74sA-uukug9VgKO7heWHwJL4Rl9ad21xyNwaxAnwAJ7C0fN5oGv8Rl0dF11b3tRmsmbDoIokIM0Dba29x_T3YzOyg.eyJraWQiOiJkWWtJU3lseFFlZWNFY0hFTGZ6Rjg4VVpyd2JMb2xOaUNkcHpVSEd3OVVxbiJ9",
        "{\"data\":\"this is a signed message\",\"exp\":\"2019-01-01T00:00:00+00:00\"}",
        "",
    );
    // 1-S-2
    try testV1PublicVector(
        "MIIEowIBAAKCAQEAyaTgTt53ph3p5GHgwoGWwz5hRfWXSQA08NCOwe0FEgALWos9GCjNFCd723nCHxBtN1qd74MSh/uN88JPIbwxKheDp4kxo4YMN5trPaF0e9G6Bj1N02HnanxFLW+gmLbgYO/SZYfWF/M8yLBcu5Y1Ot0ZxDDDXS9wIQTtBE0ne3YbxgZJAZTU5XqyQ1DxdzYyC5lF6yBaR5UQtCYTnXAApVRuUI2Sd6L1E2vl9bSBumZ5IpNxkRnAwIMjeTJB/0AIELh0mE5vwdihOCbdV6alUyhKC1+1w/FW6HWcp/JG1kKC8DPIidZ78Bbqv9YFzkAbNni5eSBOsXVBKG78Zsc8owIDAQABAoIBAF22jLDa34yKdns3qfd7to+C3D5hRzAcMn6Azvf9qc+VybEI6RnjTHxDZWK5EajSP4/sQ15e8ivUk0JoWdJ53feL+hnQvwsab28gghSghrxM2kGwGA1XgO+SVawqJt8SjvE+Q+//01ZKK0OyA0cDJjX3L9RoPUN/moMeAPFw0hqkFEhm72GSVCEY1eY+cOXmL3icxnsnlUD//SS9q33RxF2y5oiW1edqcRqhW/7L1yYMbxHFUcxWh8WUwjn1AAhoCOUzF8ZB+0X/PPh+1nYoq6xwqL0ZKDwrQ8SDhW/rNDLeO9gic5rl7EetRQRbFvsZ40AdsX2wU+lWFUkB42AjuoECgYEA5z/CXqDFfZ8MXCPAOeui8y5HNDtu30aR+HOXsBDnRI8huXsGND04FfmXR7nkghr08fFVDmE4PeKUk810YJb+IAJo8wrOZ0682n6yEMO58omqKin+iIUVrPXLSLo5CChrqw2J4vgzolzPw3N5I8FJdLomb9FkrV84H+IviPIylyECgYEA3znwAG29QX6ATEfFpGVOcogorHCntd4niaWCq5ne5sFL+EwLeVc1zD9yj1axcDelICDZxCZynU7kDnrQcFkT0bjH/gC8Jk3v7XT9l1UDDqC1b7rm/X5wFIZ/rmNa1rVZhL1o/tKx5tvM2syJ1q95v7NdygFIEIW+qbIKbc6Wz0MCgYBsUZdQD+qx/xAhELX364I2epTryHMUrs+tGygQVrqdiJX5dcDgM1TUJkdQV6jLsKjPs4Vt6OgZRMrnuLMsk02R3M8gGQ25ok4f4nyyEZxGGWnVujn55KzUiYWhGWmhgp18UCkoYa59/Q9ss+gocV9hB9j9Q43vD80QUjiF4z0DQQKBgC7XQX1VibkMim93QAnXGDcAS0ij+w02qKVBjcHkb9mMBhz8GAxGOIu7ZJafYmxhwMyVGB0I1FQeEczYCJUKnBYN6Clsjg6bnBT/z5bJx/Jx1qCzX3Uh6vLjpjc5sf4L39Tyye1u2NXQmZPwB5x9BdcsFConSq/s4K1LJtUT3KFxAoGBANGcQ8nObi3m4wROyKrkCWcWxFFMnpwxv0pW727Hn9wuaOs4UbesCnwmpcMTfzGUDuzYXCtAq2pJl64HG6wsdkWmjBTJEpm6b9ibOBN3qFV2zQ0HyyKlMWxIuVSj9gOo61hF7UH9XB6R4HRdlpBOuIbgAWZ46dkj9/HM9ovdP0Iy",
        "MIIBCgKCAQEAyaTgTt53ph3p5GHgwoGWwz5hRfWXSQA08NCOwe0FEgALWos9GCjNFCd723nCHxBtN1qd74MSh/uN88JPIbwxKheDp4kxo4YMN5trPaF0e9G6Bj1N02HnanxFLW+gmLbgYO/SZYfWF/M8yLBcu5Y1Ot0ZxDDDXS9wIQTtBE0ne3YbxgZJAZTU5XqyQ1DxdzYyC5lF6yBaR5UQtCYTnXAApVRuUI2Sd6L1E2vl9bSBumZ5IpNxkRnAwIMjeTJB/0AIELh0mE5vwdihOCbdV6alUyhKC1+1w/FW6HWcp/JG1kKC8DPIidZ78Bbqv9YFzkAbNni5eSBOsXVBKG78Zsc8owIDAQAB",
        "v1.public.eyJkYXRhIjoidGhpcyBpcyBhIHNpZ25lZCBtZXNzYWdlIiwiZXhwIjoiMjAxOS0wMS0wMVQwMDowMDowMCswMDowMCJ9sBTIb0J_4misAuYc4-6P5iR1rQighzktpXhJ8gtrrp2MqSSDkbb8q5WZh3FhUYuW_rg2X8aflDlTWKAqJkM3otjYwtmfwfOhRyykxRL2AfmIika_A-_MaLp9F0iw4S1JetQQDV8GUHjosd87TZ20lT2JQLhxKjBNJSwWue8ucGhTgJcpOhXcthqaz7a2yudGyd0layzeWziBhdQpoBR6ryTdtIQX54hP59k3XCIxuYbB9qJMpixiPAEKBcjHT74sA-uukug9VgKO7heWHwJL4Rl9ad21xyNwaxAnwAJ7C0fN5oGv8Rl0dF11b3tRmsmbDoIokIM0Dba29x_T3YzOyg.eyJraWQiOiJkWWtJU3lseFFlZWNFY0hFTGZ6Rjg4VVpyd2JMb2xOaUNkcHpVSEd3OVVxbiJ9",
        "{\"data\":\"this is a signed message\",\"exp\":\"2019-01-01T00:00:00+00:00\"}",
        "{\"kid\":\"dYkISylxQeecEcHELfzF88UZrwbLolNiCdpzUHGw9Uqn\"}",
    );
    // 1-S-3
    try testV1PublicVector(
        "MIIEowIBAAKCAQEAyaTgTt53ph3p5GHgwoGWwz5hRfWXSQA08NCOwe0FEgALWos9GCjNFCd723nCHxBtN1qd74MSh/uN88JPIbwxKheDp4kxo4YMN5trPaF0e9G6Bj1N02HnanxFLW+gmLbgYO/SZYfWF/M8yLBcu5Y1Ot0ZxDDDXS9wIQTtBE0ne3YbxgZJAZTU5XqyQ1DxdzYyC5lF6yBaR5UQtCYTnXAApVRuUI2Sd6L1E2vl9bSBumZ5IpNxkRnAwIMjeTJB/0AIELh0mE5vwdihOCbdV6alUyhKC1+1w/FW6HWcp/JG1kKC8DPIidZ78Bbqv9YFzkAbNni5eSBOsXVBKG78Zsc8owIDAQABAoIBAF22jLDa34yKdns3qfd7to+C3D5hRzAcMn6Azvf9qc+VybEI6RnjTHxDZWK5EajSP4/sQ15e8ivUk0JoWdJ53feL+hnQvwsab28gghSghrxM2kGwGA1XgO+SVawqJt8SjvE+Q+//01ZKK0OyA0cDJjX3L9RoPUN/moMeAPFw0hqkFEhm72GSVCEY1eY+cOXmL3icxnsnlUD//SS9q33RxF2y5oiW1edqcRqhW/7L1yYMbxHFUcxWh8WUwjn1AAhoCOUzF8ZB+0X/PPh+1nYoq6xwqL0ZKDwrQ8SDhW/rNDLeO9gic5rl7EetRQRbFvsZ40AdsX2wU+lWFUkB42AjuoECgYEA5z/CXqDFfZ8MXCPAOeui8y5HNDtu30aR+HOXsBDnRI8huXsGND04FfmXR7nkghr08fFVDmE4PeKUk810YJb+IAJo8wrOZ0682n6yEMO58omqKin+iIUVrPXLSLo5CChrqw2J4vgzolzPw3N5I8FJdLomb9FkrV84H+IviPIylyECgYEA3znwAG29QX6ATEfFpGVOcogorHCntd4niaWCq5ne5sFL+EwLeVc1zD9yj1axcDelICDZxCZynU7kDnrQcFkT0bjH/gC8Jk3v7XT9l1UDDqC1b7rm/X5wFIZ/rmNa1rVZhL1o/tKx5tvM2syJ1q95v7NdygFIEIW+qbIKbc6Wz0MCgYBsUZdQD+qx/xAhELX364I2epTryHMUrs+tGygQVrqdiJX5dcDgM1TUJkdQV6jLsKjPs4Vt6OgZRMrnuLMsk02R3M8gGQ25ok4f4nyyEZxGGWnVujn55KzUiYWhGWmhgp18UCkoYa59/Q9ss+gocV9hB9j9Q43vD80QUjiF4z0DQQKBgC7XQX1VibkMim93QAnXGDcAS0ij+w02qKVBjcHkb9mMBhz8GAxGOIu7ZJafYmxhwMyVGB0I1FQeEczYCJUKnBYN6Clsjg6bnBT/z5bJx/Jx1qCzX3Uh6vLjpjc5sf4L39Tyye1u2NXQmZPwB5x9BdcsFConSq/s4K1LJtUT3KFxAoGBANGcQ8nObi3m4wROyKrkCWcWxFFMnpwxv0pW727Hn9wuaOs4UbesCnwmpcMTfzGUDuzYXCtAq2pJl64HG6wsdkWmjBTJEpm6b9ibOBN3qFV2zQ0HyyKlMWxIuVSj9gOo61hF7UH9XB6R4HRdlpBOuIbgAWZ46dkj9/HM9ovdP0Iy",
        "MIIBCgKCAQEAyaTgTt53ph3p5GHgwoGWwz5hRfWXSQA08NCOwe0FEgALWos9GCjNFCd723nCHxBtN1qd74MSh/uN88JPIbwxKheDp4kxo4YMN5trPaF0e9G6Bj1N02HnanxFLW+gmLbgYO/SZYfWF/M8yLBcu5Y1Ot0ZxDDDXS9wIQTtBE0ne3YbxgZJAZTU5XqyQ1DxdzYyC5lF6yBaR5UQtCYTnXAApVRuUI2Sd6L1E2vl9bSBumZ5IpNxkRnAwIMjeTJB/0AIELh0mE5vwdihOCbdV6alUyhKC1+1w/FW6HWcp/JG1kKC8DPIidZ78Bbqv9YFzkAbNni5eSBOsXVBKG78Zsc8owIDAQAB",
        "v1.public.eyJkYXRhIjoidGhpcyBpcyBhIHNpZ25lZCBtZXNzYWdlIiwiZXhwIjoiMjAxOS0wMS0wMVQwMDowMDowMCswMDowMCJ9sBTIb0J_4misAuYc4-6P5iR1rQighzktpXhJ8gtrrp2MqSSDkbb8q5WZh3FhUYuW_rg2X8aflDlTWKAqJkM3otjYwtmfwfOhRyykxRL2AfmIika_A-_MaLp9F0iw4S1JetQQDV8GUHjosd87TZ20lT2JQLhxKjBNJSwWue8ucGhTgJcpOhXcthqaz7a2yudGyd0layzeWziBhdQpoBR6ryTdtIQX54hP59k3XCIxuYbB9qJMpixiPAEKBcjHT74sA-uukug9VgKO7heWHwJL4Rl9ad21xyNwaxAnwAJ7C0fN5oGv8Rl0dF11b3tRmsmbDoIokIM0Dba29x_T3YzOyg.eyJraWQiOiJkWWtJU3lseFFlZWNFY0hFTGZ6Rjg4VVpyd2JMb2xOaUNkcHpVSEd3OVVxbiJ9",
        "{\"data\":\"this is a signed message\",\"exp\":\"2019-01-01T00:00:00+00:00\"}",
        "{\"kid\":\"dYkISylxQeecEcHELfzF88UZrwbLolNiCdpzUHGw9Uqn\"}",
        // "discarded-anyway",
    );
}

// ======================================

test "Validator" {
    const alloc = testing.allocator;

    const check1 = "eyJpc3MiOiJpc3MiLCJpYXQiOjE1Njc4NDIzODgsImV4cCI6MTc2Nzg0MjM4OCwiYXVkIjoiZXhhbXBsZS5jb20iLCJzdWIiOiJzdWIiLCJqdGkiOiJqdGkgcnJyIiwibmJmIjoxNTY3ODQyMzg4fQ";
    const now: i64 = 1767812389;

    const msg = try utils.base64UrlDecode(alloc, check1);
    defer alloc.free(msg);

    const msg_json = try utils.jsonDecode(alloc, msg);
    defer msg_json.deinit();

    var validator = paseto.Validator.init(msg_json, .{});
    // defer validator.deinit();

    try testing.expectEqual(true, validator.hasBeenIssuedBy("iss"));
    try testing.expectEqual(true, validator.isRelatedTo("sub"));
    try testing.expectEqual(true, validator.isIdentifiedBy("jti rrr"));
    try testing.expectEqual(true, validator.isPermittedFor("example.com"));
    try testing.expectEqual(true, validator.hasBeenIssuedBefore(now));
    try testing.expectEqual(false, validator.isExpired(now));

    try testing.expectEqual(true, msg_json.value.object.get("nbf").?.integer > 0);

    try testing.expectEqual(1567842388, msg_json.value.object.get("iat").?.integer);
    try testing.expectEqual(1767842388, msg_json.value.object.get("exp").?.integer);
    try testing.expectEqual(1567842388, msg_json.value.object.get("nbf").?.integer);

    try testing.expectEqual(true, validator.hasBeenIssuedBefore(1567842389));
    try testing.expectEqual(true, validator.isMinimumTimeBefore(1567842389));
    try testing.expectEqual(true, validator.isExpired(1767842389));

    // ======

    var validator2 = paseto.Validator.init(msg_json, .{});
    // defer validator2.deinit();

    validator2.withLeeway(3);

    try testing.expectEqual(true, validator2.hasBeenIssuedBefore(1567842391));
    try testing.expectEqual(false, validator2.hasBeenIssuedBefore(1567842384));
    try testing.expectEqual(true, validator2.isMinimumTimeBefore(1567842391));
    try testing.expectEqual(false, validator2.isMinimumTimeBefore(1567842384));
    try testing.expectEqual(true, validator2.isExpired(1767842392));
    try testing.expectEqual(false, validator2.isExpired(1767842389));
}

test "V2Local Validator" {
    const alloc = testing.allocator;

    const key = "707172737475767778797a7b7c7d7e7f808182838485868788898a8b8c8d8e8f";

    var buf: [32]u8 = undefined;
    const k = try std.fmt.hexToBytes(&buf, key);

    const check1 = "eyJpc3MiOiJpc3MiLCJpYXQiOjE1Njc4NDIzODgsImV4cCI6MTc2Nzg0MjM4OCwiYXVkIjoiZXhhbXBsZS5jb20iLCJzdWIiOiJzdWIiLCJqdGkiOiJqdGkgcnJyIiwibmJmIjoxNTY3ODQyMzg4fQ";
    // const ts = std.Io.Clock.real.now(testing.io).nanoseconds;
    // const now = @as(i64, @intCast(ts));
    const now: i64 = 1767812389;

    const m = try utils.base64UrlDecode(alloc, check1);
    defer alloc.free(m);

    const f = "{\"kid\":\"zVhMiPBP9fRf2snEcT7gFTioeA9COcNy9DfgL1W60haN\"}";
    const i = "{\"test-vector\":\"2-E-3\"}";

    var e = paseto.V2Local.init(alloc);
    defer e.deinit();

    try e.withMessage(m);
    try e.withFooter(f);
    try e.withImplicit(i);

    e.withRandom(random);

    const token = try e.encode(k);
    defer alloc.free(token);

    // ==================

    var p = paseto.V2Local.init(alloc);
    defer p.deinit();

    try p.withImplicit(i);

    try p.decode(token, k);

    try testing.expectFmt(m, "{s}", .{p.message});
    try testing.expectFmt(f, "{s}", .{p.footer});
    try testing.expectFmt(i, "{s}", .{p.implicit});

    var validator = try p.validator();
    defer validator.deinit();

    var msg_json = try p.getMessage();
    defer msg_json.deinit();

    try testing.expectEqual(true, validator.hasBeenIssuedBy("iss"));
    try testing.expectEqual(true, validator.isRelatedTo("sub"));
    try testing.expectEqual(true, validator.isIdentifiedBy("jti rrr"));
    try testing.expectEqual(true, validator.isPermittedFor("example.com"));
    try testing.expectEqual(true, validator.hasBeenIssuedBefore(now));
    try testing.expectEqual(false, validator.isExpired(now));

    try testing.expectEqual(true, msg_json.value.object.get("nbf").?.integer > 0);

    try testing.expectEqual(1567842388, msg_json.value.object.get("iat").?.integer);
    try testing.expectEqual(1767842388, msg_json.value.object.get("exp").?.integer);
    try testing.expectEqual(1567842388, msg_json.value.object.get("nbf").?.integer);

    try testing.expectEqual(true, validator.hasBeenIssuedBefore(1567842389));
    try testing.expectEqual(true, validator.isMinimumTimeBefore(1567842389));
    try testing.expectEqual(true, validator.isExpired(1767842389));
}

test "Paseto getEncoder" {
    const alloc = testing.allocator;

    var p = paseto.V2Local.init(alloc);
    defer p.deinit();
    try testing.expectFmt("v2.local", "{s}", .{p.getEncoder().alg()});

    var p1 = paseto.V3Public.init(alloc);
    defer p1.deinit();
    try testing.expectFmt("v3.public", "{s}", .{p1.getEncoder().alg()});
}

test "V5Local EncryptDecrypt" {
    const key = "707172737475767778797a7b7c7d7e7f808182838485868788898a8b8c8d8e8f";

    var buf: [32]u8 = undefined;
    const k = try std.fmt.hexToBytes(&buf, key);

    const m = "{\"data\":\"this is a local message\",\"exp\":\"2026-12-15T00:00:00+00:00\"}";
    const f = "{\"kid\":\"zVhMiPBP9fRf2snEcT7gFTioeA9COcNy9DfgL1W60haN\"}";
    const i = "{\"test-vector\":\"2-S-3\"}";

    const alloc = testing.allocator;

    var e = paseto.V5Local.init(alloc);
    defer e.deinit();

    try e.withMessage(m);
    try e.withFooter(f);
    try e.withImplicit(i);

    e.withRandom(random);

    const token = try e.encode(k);
    defer alloc.free(token);

    // try testing.expectFmt("000", "{s}", .{token});

    // ==================

    var p = paseto.V5Local.init(alloc);
    defer p.deinit();

    try p.withImplicit(i);

    try p.decode(token, k);

    try testing.expectFmt(m, "{s}", .{p.message});
    try testing.expectFmt(f, "{s}", .{p.footer});
    try testing.expectFmt(i, "{s}", .{p.implicit});
}

test "V5StdLocal EncryptDecrypt" {
    const key = "707172737475767778797a7b7c7d7e7f808182838485868788898a8b8c8d8e8f";

    var buf: [32]u8 = undefined;
    const k = try std.fmt.hexToBytes(&buf, key);

    const m = "{\"data\":\"this is a local message\",\"exp\":\"2026-12-15T00:00:00+00:00\"}";
    const f = "{\"kid\":\"zVhMiPBP9fRf2snEcT7gFTioeA9COcNy9DfgL1W60haN\"}";
    const i = "{\"test-vector\":\"2-S-3\"}";

    const alloc = testing.allocator;

    var e = paseto.V5StdLocal.init(alloc);
    defer e.deinit();

    try e.withMessage(m);
    try e.withFooter(f);
    try e.withImplicit(i);

    e.withRandom(random);

    const token = try e.encode(k);
    defer alloc.free(token);

    // try testing.expectFmt("000", "{s}", .{token});

    // ==================

    var p = paseto.V5StdLocal.init(alloc);
    defer p.deinit();

    try p.withImplicit(i);

    try p.decode(token, k);

    try testing.expectFmt(m, "{s}", .{p.message});
    try testing.expectFmt(f, "{s}", .{p.footer});
    try testing.expectFmt(i, "{s}", .{p.implicit});
}

test "V5Local EncryptDecrypt fail" {
    const key = "707172737475767778797a7b7c7d7e7f808182838485868788898a8b8c8d8e8f";

    var buf: [32]u8 = undefined;
    const k = try std.fmt.hexToBytes(&buf, key);

    const i = "{\"test-vector\":\"2-S-3\"}";

    const alloc = testing.allocator;

    var p = paseto.V5Local.init(alloc);
    defer p.deinit();

    try p.withImplicit(i);

    const token = 
        \\v5.local.qShVpt1Fq9VX4NdxQMIY1jdeEnuKKcM9LPfDsBwEFnUhRNqV8glvSc3cr01HKMMPNv_BI4ml_KA-dXuihz4g8oJQHmEw0ixduLmJj57vbSGsr52Ol5d8csCqI-_FBF6BbpToBamKlzd2Iv8VUwLfVYgeJBoC25_C9dNtEMWhCiY.eyJraWQiOiJ6VmhNaVBCUDlmUmYyc25FY1Q3Z0ZUaW9lQTlDT2NOeTlEZmdMMVc2MGhhTiJ6
        ;

    const res = p.decode(token, k);

    try testing.expectError(error.PasetoInvalidPreAuthenticationHeader, res);
}

test "V5Public EncryptDecrypt" {
    const m = "{\"data\":\"this is a signed message\",\"exp\":\"2026-12-15T00:00:00+00:00\"}";
    const f = "{\"kid\":\"dYkISylxQeecEcHELfzF88UZrwbLolNiCdpzUHGw9Uqn\"}";
    const i = "{\"test-vector\":\"2-S-5\"}";

    const alloc = testing.allocator;
    const io = testing.io;

    const kp = paseto.MLDSA87.KeyPair.generate(io);

    var e = paseto.V5Public.init(alloc);
    defer e.deinit();

    try e.withMessage(m);
    try e.withFooter(f);
    try e.withImplicit(i);

    e.withRandom(random);

    const token = try e.encode(kp.secret_key);
    defer alloc.free(token);

    // ==================

    var p = paseto.V5Public.init(alloc);
    defer p.deinit();

    try p.withImplicit(i);

    try p.decode(token, kp.public_key);

    try testing.expectFmt(m, "{s}", .{p.message});
    try testing.expectFmt(f, "{s}", .{p.footer});
    try testing.expectFmt(i, "{s}", .{p.implicit});
}

test "V5Public EncryptDecrypt with pem key" {
    const m = "{\"data\":\"this is a signed message\",\"exp\":\"2026-12-15T00:00:00+00:00\"}";
    const f = "{\"kid\":\"dYkISylxQeecEcHELfzF88UZrwbLolNiCdpzUHGw9Uqn\"}";
    const i = "{\"test-vector\":\"2-S-5\"}";

    const alloc = testing.allocator;

    const prikey = 
        \\-----BEGIN PRIVATE KEY-----
        \\MDQCAQAwCwYJYIZIAWUDBAMTBCKAIJyDndFRrRdpmTm4biGGzJGW6DGvhGkkDnGd
        \\Rnsu6kFm
        \\-----END PRIVATE KEY-----
        ;
    const pubkey = 
        \\-----BEGIN PUBLIC KEY-----
        \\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
        \\3NeJMfdkxY6CRHhgYoXaMa2SEpTzHA==
        \\-----END PUBLIC KEY-----
        ;

    const secret_key = try paseto.parser.ParseMLDSA87Key.parseSecretKeyPEM(alloc, prikey);
    const public_key = try paseto.parser.ParseMLDSA87Key.parsePublicKeyPEM(alloc, pubkey);

    var e = paseto.V5Public.init(alloc);
    defer e.deinit();

    try e.withMessage(m);
    try e.withFooter(f);
    try e.withImplicit(i);

    e.withRandom(random);

    const token = try e.encode(secret_key);
    defer alloc.free(token);

    // try testing.expectFmt("000", "{s}", .{token});

    // ==================

    var p = paseto.V5Public.init(alloc);
    defer p.deinit();

    try p.withImplicit(i);

    try p.decode(token, public_key);

    try testing.expectFmt(m, "{s}", .{p.message});
    try testing.expectFmt(f, "{s}", .{p.footer});
    try testing.expectFmt(i, "{s}", .{p.implicit});
}

test "V5Public EncryptDecrypt fail with pem key" {
    const i = "{\"test-vector\":\"2-S-5\"}";

    const alloc = testing.allocator;

    const pubkey = 
        \\-----BEGIN PUBLIC KEY-----
        \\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
        \\3NeJMfdkxY6CRHhgYoXaMa2SEpTzHA==
        \\-----END PUBLIC KEY-----
        ;

    const public_key = try paseto.parser.ParseMLDSA87Key.parsePublicKeyPEM(alloc, pubkey);

    var p = paseto.V5Public.init(alloc);
    defer p.deinit();

    try p.withImplicit(i);

    const token = 
        \\v5.public.eyJkYXRhIjoidGhpcyBpcyBhIHNpZ25lZCBtZXNzYWdlIiwiZXhwIjoiMjAyNi0xMi0xNVQwMDowMDowMCswMDowMCJ9FXEAO0WztRwQzF6EQQ3o1QLcrgi0trxfFc_c0VrUO3TGBKze6XkfwfbIdkB1QDwjlQzzygiVf0SmuxNnZcee5yzXwYdoS8I79AssZuEPccJuyEeIBfV04uxjMbyQxtsBL5SXgPtwwXl62hUfWHOdk0LchdLmZs4RGosPS4KRZZYABGhFEBLYh89LvKWq78ezH2Chqy79MYMRoB85paYwmvQ6ZFr3QpwE4H3jQVKHKml-3DrN6D4skmI2vpzGkhQxBU9jCvbLNNbsVO_7DQbmidFzodLGyeBUx4EkpGCPrAUuJl_w1IGlUIphxxuyZHrsyMbfSqV2ZhScGSt9ZSKgFTPbROLCpdjC2Ivz_WNgZKhfw6DVMDhJWi-24AFCZ7SOfIovmulkEWs108R7afBDI6HkBjTdYC20BrtZgw2xKEpneOB4fuU_Wm9qaYFfZPOfmEZUgWN-k6UeXnR1KLi1Ky2fxcj2yBcXobmUk8KXAbHaMcbTkoH9A_5YxEb7cjGhg7RQ1C5V5bFZAK8Bg0t99YO95SNrjqmjvtVdRI3zIaFW_XP_qfxU17NsXR1_rfem1GkEgdTAh7plKUMSHhR9PqFo70q1JjCJAdQUdtKBFsrELqzBaxMntKPnJTh3b5UklFVRQUCcriytDilh2K_1FbQb6EQ-n03fUYZOCWBd99bU4CncDaqz9z28QG1rOqtpDfCsjQL0sQariJMpWBba4E1npokAJtgUn-27BZ0_8pzwji5r__IVyZrnXCd4xy0UUStDCknDrJzBhQ-onzqePGoXTIa_ttCowg8KGVI4sS_mMpYT1HDmEG4c9z91sMyjZXn8K_OFO4vgurdV950FioxsZrLW_PK8jzRrqUarLxQQYEoeWKQh4K5l5SyZ1kwfIL1IxVb9jIcy7dneKA0eqIfDVb7jav6o4Th7a3LiHSPAu-KniplzmLGlo4gBiIuhMbJMkezsQX3quB8a3sCZG-SSn1nncNmsZQHCa6zVLeIZCwjU5EsKwjuUrPUD0nYSgtB0PPEjs2t25cun3T4xudahWCA4TA3yKSBqXzKYmWHw_ocudnabeOE9Y8Tdj9d39WID86RzPTd9XWbcWfKEwYLquB4kdn2euriJe_YPcyMfb2n7sIF-5UfhKYG77k2HHlsvSCPio671dtaVwW1qt3ybsl6J0pDL3qd4FNygak_sw-Xa1P6GrMllN5WkYdkDdsNhq1i1snf6o2shNANdg6sH14QKE8pHGVZSXl5_kx21hvgLbYlGp8W3bzI_kQxMNJaNiRtWBmFzp_-Apy_7f9UnnyD_QB3FImVgSAZ35Lbd0Una4fvYrBCepfWqKF2VxI5VZzPY2HyXxicgN3XBrvJx0nqAtUPpR0C8nFt3qYMTLqAiMOcE8nYblc7IHG_MN5ARK1kbdFdYmi51wtOLm0z6E1R-a6QyU8bBqmlK9k-52eEp0E3etTGwceiNgT-WVC1sWc-VQikk1Qh6yYtGjnoRn2M9sXIE6-DJZpateHuoc-yxaNqcyLGFKojwni6Gv9nHdGbml7Rmv_mutKuZ51iVaX4IDEkGW58CNf0_JKSqqv6sHJUgVuOF3t0ggJ6IInSyYiU0tGTDaXgblKaZNO-j8KJVZfwnF5zGeLFOcnwTGAtR72BoZ6HtU-ys7mnZ_z_veqRmORa1WRGPglNFHFtlhHd6nT6cHsiD7voslZmkgx-C3AzOt0lyMXYBkTu996i183PVVHRNY4roiIaIhlR4jRKfrNtawkf44ZV4uX8pYiFpz3qVA_W-u3TucDf76UqMsCYL2IsLnNqwXK_NFX30WB8qownACE5V9gpznObMe28u9roXo_EvlBZrYaRS5MMcBsvwDRetAyh5yiidt5AtZsQXKjMT51HPGEhxV7bzAqrj49E6WywT9VltWFCGUB8HYnFoEHoeqSMIMGMCrmAVJ6eWnOtKwFNhxJX78XEcVnAQMdfVtPUw_D-j1NgQOjD9YJkcIdO1hTinoQwmj9KnoG7GYvnHDsbVTPCS9b3wQMUWYO8b3sN4Yf58dH1b8k1FVeZZsja4bZoTGZOicl3-YVbvUzP4v7-B3r_T04AkVgZc3GPUJZm8GwaMMlYqj6xbILw2-myQcVrBDYWXQCAbxfll10sCsbDwT6fuWIipNHopg3A1repp8TXbtnIaTO3y-_WwSlkX0xcrc2QzXmOzuSoTbJwr9QdT-6epMUHl32KSO-P4MSAjhsDM6cV__xA__V0ZI7sxS81xTPSwAqSFiWzgrlR6ayEIG6jkM_Z8wWwNyu27cKotKpB4IM8CdQWKODOprwSLkKRzzYgt4iWRJ9dvy3eBeiJTVjqBgAtwSixQTdZm_DvGVXAUxsIGAX_aG9ceOYih9NQbjTZamb7TT_Ptv4P9z0QReQ0DhiMG6u2MB5IWnOAHstlP2Y6YATGBGp6XsMjw1muPTaSYdWuhe6yNUs3EZ9--uih0RBdzIcCHoHMQfMLnIAaRZmQ0XAm2lzEFtbk1OwRT0MX-5TahGoXvnIMGJv9unvxgBCemGLSbHG_lOZOcQ59mYVWJ48E8Jvoqt5CzRlaz6yXw1GiRp2Ks21HfU-H_M5Ex380DEm1CZOSFad786JLNcZ_P4agL5UIN67XJ7JqptJNEXg-IqRddqPjy5IXCg05TIO1kAjtmF3zhsFpHv1Zv_T9UWF6Odat96GNgYglnceYmOFJwp2fmxWbUe8xaFb8kUmNjrx8nerd081MimkM2mb0oqWTiKkv5t2Y6hEVZ_ruySbdUx8llI1oKGlHIEkmWJN9e2oEp1L39LH9rzolinbzmUbK2Jp5Pyh2tTtKT6sdYuv0erzaRK7JjzXo1B30k6VKB4ykPxLyt2iNR9duOkcxWoA_6UrS6T50FFnOa2kG7gp7cM9pFQCsKYmfcSZOpP_QfcHBtoUutikgcu5G3puSLg67XBDohva9ZKVFhI5u2hdo-LQfhoEhYPW-eTGYSYEyQw61D-HSeXeOSRPuziEg2V8QNxf16N1Rd1Gl_A3R0nl9NLwlWoP6NC9S0k9xDV3xlV-Tqfl1LBfEXvp4p-eL7qxsKVWkPbqC7mxoOHDKC_TVbu95C4fENsxDs1IkHf5MGo-jfKusmXOG9CDa3KmJ61Efd2xuBTiM0qb2ogfXEMpxRwxEeW3D5kR4loh7-bN4qyhZ20bqORMo3QEChi5BqWHDzzr7_nSp8dM2OB0LOYaG5FL-qa665fFybo7_HecS_igPGPEMiTsuu7ZkHr8ATA3MC91ksA2s7DmpFJ1GRTVluOd-PYFWNi-cgUhwqop4racY_Xn4h1csuBqNyAta-1-hDYL6Iv66iIl0TW-5EjiJYZAafm0WnPel08mEYn2BJ2tplB8c7hMqX6-0yWHkOnugg4mAhAOtdZV4h9pAjhA0cVHsoYSvbXQncf-BY_s0fVVilniOW8G4xiP5jmQe-mHYagka3jgn2OGnd7gs8Wn2E0aTHZ7xXwqzoGTXRnXf-T7J1wbyvkAzBZOCBgbxj_2Zp21zKUVxkQ2ux9lC8RZT93p-6DhSBSel3FYNtN17Sl2_v2h4eQFU_lL9c6AqwQ8A-uFzeeEpasxAx0yC7KbhC1BWwNB545nZLf5vSAu3GR3vPVn2MyAxHtEVzqepi5IMiC2cWLLdORJP82r_Af44vdsebxpkMmAcZWdl1zbff9Jj7XjH3OPZ7FqlMabWEDBQdzrEoIRHzv1xC0whDXMlDX9ijvR6SofDYPO_YGwWDkDPlK8TL8IbpLS_BdqZqN-oOiabvVFr2hf2coLjgBFBIALLGgqn1XwJKqqCUg2-koZKZjYxQaryY7TX86m5BtN5tNQwOf0JVIUhiQ0uzI36QdK_1xDc78yjolfFp3c1ubH1FZDXZ9upndVTmh7rGKlPPhNzulb6a1mp78IiNWjiTe5hGpXhwrVBmqRxKtNVvtxBjcUFkj1dcyrR_En08mJfglAfd6uOQzSa-uuQTl7-pgTD4XV6p_XoVbZrGs0c54-frubLJ1U0KtLOnG2o0ZryGNej8c6ZoAcCRWSUIw4gEIO_4hD5yiMaQcSg2sDdefcV1lN2Hv1bprMW5CcKM_GP3fVMM_lbsnD5NU4oSdjz_rruR7sR4Ue-AvVCINit5bfIPZt3Dz4N02pFj14cTYy5MW2eyw1ZaUGAPFTsSZQUQwZiWAuffus6OV2OspLt97sShIi11sXKusmWdcxIymeGe7_k9dAsLZspyjEEb96MT7caXC-2wGGVzH0Iy3LpGjl0I3_taclRhVuITtQS2ML6_IzAbtuXyENCcNZwBEaNA0tpuannlp7ca7DOk-SQX_SixPPnuS9QlpqPzwS1R6FG1FUMAcqrr_hWlpRAou3g1ZTNXRVWh6A3QPDlZQvemUEm2bsnjZUu9vQPmVkcw_1DevKHPfaDi2bxgAVaJE3jfv0zXnfWZ44vxoO7gu00EBfM3ur8tiVxOdJcOf_GJKOUFTRcQt1ziQEojoHBPld8Jecd5hHW42iO_e3Y_naFQjYZETN0bdbFiyC_jIWTpX7LfwK30JBTbs0pJmmf-Q3fsCXM099VhZ6_Z7oLXimJggDdsMX-Mj9pV9KTuvNlagVIxZ_0cBS6R6lNB_5100OtlbI6xEjnGXOQQgr7wqWnMFM7ALiePjYrdgBut6k6yc9OuFHJ1uTN1s25mHNdt0uGAtxzOYWf5l7zYRksX7BZrBk-mXAS8eNQpSi6HNm4s6JuCCLO9Pq8qTY3I-c3jdYNDOshcIOhSv8TIdr75bSaqRHpGNh_yjmcGb0T87eDQJ9siC733C98_BJSVgoU6aRz7xVPJmWFxOZG1EsQ-mkJXFOWHf5KzgxE9dVcY4m9w7DNDxfLvCvfmDucMw2anSqzld1owV1huqcQodY5UEQ2BTG0OmV-_HhYrVLFemAVEkupADIpMYbfsS0mKheefyeR1p6gFwMCzfIrfW04hL96Dz413bSxKQ10PKg7y0NRb4FN1Mw-BDDMq_fKi4Bik8X2UbNDYQCHfznMKAvWP_pn2e7PYAsa1vLJc9YeABcZADSGOwGdZZJuG9WQXl6IVIs_e48yQ69Vc2i8BAQtviNy9sjv2MDqF0FfPzxJojF56NbltJt840Hq1CSyUhthNMaChnITk69QsCebxp__ToG_n38mdjAQt-uDBCWS2RD2YeqlAyoVHohHdbO72nEZNgNxhVgFRs1K8GWjLDoHmZlxu-FDzuBLdL8BZ-SYvPCNCVGrX1FypxqBVTyPLfYtk07rgEcxUywJ0vVyqCsVBvx-Q2M92PPDs_MLSTDwf2BXkaeSMnTTeT6FDRuq9Z15RzSc1JRzLGjOuIO2KsxP3i48iv_CEm4GKQfDNOSVm0LdAmMhjYjDuL-kRbrWTBNAFgKPYMPbXjrmI_IOnlEKV35dcGo1zJ2dauY9QmyZjA46RkqSbyLNWQuvCy1_sWIue56F3StjndxcZBJioSFTWqZ5fRnFG93ESdYb3EobK8NRE4o0Itq3gCdvlzIHlc84KkpqYhtzwhXIOdzQeea_FEPSHUoQfQqPao0QeoQN1hRB9QFaGhN64dqWx5G-0eqdSu_xLUEiHrju9F9BuaOxjDSyKRV7SLmRKrDtjkGNAx_R9LeH2W05coONfRHLsP74lrscIMVM57IZSew95lo7HYTbGGEHMJfPfJdZlfTLubx7USca4N3jbdzgxmrPUDisgi6KzerCwwbnJzZIGvcflBvRqiBjSx53X1RLJJxuMJlHgo0WQBwv6iQKUvAsaoPi_S9yYF8q7UROdochYTqtokx4FhiMwWNZGCuoOo8rubGDvSEW_xhapKGxvG5dVuntqTNB5EyYS8MA0O4Q6Jz7R38aOUXuNY5ZoAJcBKaMT-AWBGMbFnaSkAGg2YkuCa1gR1h6NyKo0Bg4rXlCU7MebBfSQYzmlMC7JPeBg_mm0Kdkt8d9k9RBTNiJlMdAl7sZp6IofMVrPeGsUcUtCuEq7ETPu0zIOz7anhrIt3hiNwN8Z6-_P1cMTf0LWcECbhObb07V0L5QKDbquI1FVaT0xUn0bJz1RkaKttdk7UomUrcLu-hcxVFVohd4BDh4lMF5vvMcRTk9XZnWIie0DFjg_SFZXW5DP3u0BCREjU256nMDUBx8iT2WSrOUAAAAJERghKjZASA.eyJraWQiOiJkWWtJU3lseFFlZWNFY0hFTGZ6Rjg4VVpyd2JMb2xOaUNkcHpVSEd3OVVxbiJ0
        ;

    const res = p.decode(token, public_key);

    try testing.expectError(error.PasetoInvalidTokenSignature, res);
}

test "V6Local EncryptDecrypt" {
    const key = "707172737475767778797a7b7c7d7e7f808182838485868788898a8b8c8d8e8f";

    var buf: [32]u8 = undefined;
    const k = try std.fmt.hexToBytes(&buf, key);

    const m = "{\"data\":\"this is a local message\",\"exp\":\"2026-12-15T00:00:00+00:00\"}";
    const f = "{\"kid\":\"zVhMiPBP9fRf2snEcT7gFTioeA9COcNy9DfgL1W60haN\"}";
    const i = "{\"test-vector\":\"2-S-3\"}";

    const alloc = testing.allocator;

    var e = paseto.V6Local.init(alloc);
    defer e.deinit();

    try e.withMessage(m);
    try e.withFooter(f);
    try e.withImplicit(i);

    e.withRandom(random);

    const token = try e.encode(k);
    defer alloc.free(token);

    // try testing.expectFmt("000", "{s}", .{token});

    // ==================

    var p = paseto.V6Local.init(alloc);
    defer p.deinit();

    try p.withImplicit(i);

    try p.decode(token, k);

    try testing.expectFmt(m, "{s}", .{p.message});
    try testing.expectFmt(f, "{s}", .{p.footer});
    try testing.expectFmt(i, "{s}", .{p.implicit});
}

test "V6StdLocal EncryptDecrypt" {
    const key = "707172737475767778797a7b7c7d7e7f808182838485868788898a8b8c8d8e8f";

    var buf: [32]u8 = undefined;
    const k = try std.fmt.hexToBytes(&buf, key);

    const m = "{\"data\":\"this is a local message\",\"exp\":\"2026-12-15T00:00:00+00:00\"}";
    const f = "{\"kid\":\"zVhMiPBP9fRf2snEcT7gFTioeA9COcNy9DfgL1W60haN\"}";
    const i = "{\"test-vector\":\"2-S-3\"}";

    const alloc = testing.allocator;

    var e = paseto.V6StdLocal.init(alloc);
    defer e.deinit();

    try e.withMessage(m);
    try e.withFooter(f);
    try e.withImplicit(i);

    e.withRandom(random);

    const token = try e.encode(k);
    defer alloc.free(token);

    // try testing.expectFmt("000", "{s}", .{token});

    // ==================

    var p = paseto.V6StdLocal.init(alloc);
    defer p.deinit();

    try p.withImplicit(i);

    try p.decode(token, k);

    try testing.expectFmt(m, "{s}", .{p.message});
    try testing.expectFmt(f, "{s}", .{p.footer});
    try testing.expectFmt(i, "{s}", .{p.implicit});
}

test "V6Public EncryptDecrypt" {
    const m = "{\"data\":\"this is a signed message\",\"exp\":\"2026-12-15T00:00:00+00:00\"}";
    const f = "{\"kid\":\"dYkISylxQeecEcHELfzF88UZrwbLolNiCdpzUHGw9Uqn\"}";
    const i = "{\"test-vector\":\"2-S-5\"}";

    const alloc = testing.allocator;
    const io = testing.io;

    const kp = paseto.MLDSA44.KeyPair.generate(io);

    var e = paseto.V6Public.init(alloc);
    defer e.deinit();

    try e.withMessage(m);
    try e.withFooter(f);
    try e.withImplicit(i);

    e.withRandom(random);

    const token = try e.encode(kp.secret_key);
    defer alloc.free(token);

    // ==================

    var p = paseto.V6Public.init(alloc);
    defer p.deinit();

    try p.withImplicit(i);

    try p.decode(token, kp.public_key);

    try testing.expectFmt(m, "{s}", .{p.message});
    try testing.expectFmt(f, "{s}", .{p.footer});
    try testing.expectFmt(i, "{s}", .{p.implicit});
}

fn testV5LocalVectorT(comptime nonce: []const u8) type {
    return struct {
        fn testLocalVector(
            key: []const u8,
            token: []const u8,
            payload: []const u8,
            footer: []const u8,
            implicit: []const u8,
            expect_fail: bool,
        ) !void {
            const alloc = testing.allocator;
            
            var buf: [32]u8 = undefined;
            const k = try std.fmt.hexToBytes(&buf, key);

            if (expect_fail) {
                var p = paseto.V5StdLocal.init(alloc);
                defer p.deinit();

                try p.withImplicit(implicit);

                var res: bool = true;
                p.decode(token, k) catch {
                    res = false;
                };

                try testing.expectFmt("false", "{}", .{res});
                return;
            }

            const test_rng: std.Random = .{
                .ptr = undefined,
                .fillFn = TestRNG(nonce).fill,
            };

            var e = paseto.V5StdLocal.init(alloc);
            defer e.deinit();

            try e.withMessage(payload);
            try e.withFooter(footer);
            try e.withImplicit(implicit);

            e.withRandom(test_rng);

            const encoded = try e.encode(k);
            defer alloc.free(encoded);

            try testing.expectFmt(token, "{s}", .{encoded});

            // ==================

            var p = paseto.V5StdLocal.init(alloc);
            defer p.deinit();

            try p.withImplicit(implicit);

            try p.decode(token, k);

            try testing.expectFmt(payload, "{s}", .{p.message});
        }
    };
}

fn testV5PublicVector(
    secret_key: []const u8,
    public_key: []const u8,
    token: []const u8,
    payload: []const u8,
    footer: []const u8,
    implicit: []const u8,
    expect_fail: bool,
) !void {
    const alloc = testing.allocator;

    var prikey_bytes: [32]u8 = undefined;
    _ = try std.fmt.hexToBytes(&prikey_bytes, secret_key);

    var pubkey_bytes: [2592]u8 = undefined;
    _ = try std.fmt.hexToBytes(&pubkey_bytes, public_key);

    const kp = try paseto.MLDSA87.KeyPair.generateDeterministic(prikey_bytes);

    const prikey = kp.secret_key;
    const pubkey = try paseto.MLDSA87.PublicKey.fromBytes(pubkey_bytes);
            
    // =====================

    if (expect_fail) {
        var p = paseto.V5Public.init(alloc);
        defer p.deinit();

        try p.withImplicit(implicit);

        var res: bool = true;
        p.decode(token, pubkey) catch {
            res = false;
        };

        try testing.expectFmt("false", "{}", .{res});
        return;
    }

    // =====================

    var e = paseto.V5Public.init(alloc);
    defer e.deinit();

    try e.withMessage(payload);
    try e.withFooter(footer);
    try e.withImplicit(implicit);

    const encoded = try e.encode(prikey);
    defer alloc.free(encoded);

    try testing.expectEqual(true, encoded.len > 0);
    try testing.expectFmt(token, "{s}", .{encoded});

    // ==================

    var p = paseto.V5Public.init(alloc);
    defer p.deinit();

    try p.withImplicit(implicit);

    try p.decode(token, pubkey);

    try testing.expectFmt(payload, "{s}", .{p.message});
}

test "V5StdLocal check" {
    try testV5LocalVectorT("0000000000000000000000000000000000000000000000000000000000000000").testLocalVector(
        "707172737475767778797a7b7c7d7e7f808182838485868788898a8b8c8d8e8f",
        "v5.local.AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAADbItn-r46ZmhAEk8eqoQwT8sHjGbi178x-kvGgYY5MWqZccrLw8kw5fRSFd0ZX_92pyg",
        "{}",
        "",
        "",
        false,
    );
    try testV5LocalVectorT("000102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f").testLocalVector(
        "707172737475767778797a7b7c7d7e7f808182838485868788898a8b8c8d8e8f",
        "v5.local.AAECAwQFBgcICQoLDA0ODxAREhMUFRYXGBkaGxwdHh-wjdU5zeIxLUPOs-uBsk9VkTHCgRQYBEzijVhv9SMaKwyLbBGNj7GQibM_DICmD4w7TX-cL3t4LQluqKfC-HfJwfnPHOZTkh7sKiRSIEOgrfRojUb6CM3RF6QbuKsBlCR1jczg1QeCHEk186hKCbvXG5NtQdA",
        "{\"data\":\"this is a secret message\",\"exp\":\"2030-01-01T00:00:00+00:00\"}",
        "",
        "",
        false,
    );
}

test "V5Public check" {
    try testV5PublicVector(
        "5353535353535353535353535353535353535353535353535353535353535353",
        "8e6840c392678d70160a22eafba0c59fc9934a10bc1ebf2eeba06aa949a75324ef15d7afa6f5a294ed9c27454c96faa123cc5ee99dfd8ee0387fa0a676035dcfb186e7c9d166930738d3cd0a739bd6ca029efb2ae82fc9a29b4eeab235bab6975ddbbde9d8914897c85b8067c459dab404327dfbd3dd7f4f6802578d1f8fcd63c54733060284a7e1b653823d944f191669246a02211e74288b3f34a6527fe7139eede46e3b1e79a899862dad026d4549e3ff09ecef046506f00b1a94d0165c399bf8cc508564a0398abfee214407c28e5c3294643770212315ee16c1344c6b4a1f1043ea5cf1f1eb414f7ff4f9e5182966c82e6f78d64d016402ee707ddb9b824a4e2cb1dfa90a9a9cbafb4ff87db0d0c13bd577bfa959ff9711521f6aee502a0ba8d50261738cdffde366cbcf7600a70a59e17fea92f265752568b2341738fe4fc65560a291fecc6b1adf711bea53114b5e39d03ce25c774cafaec97cdd5e95e5a941db71a9fe7aee584411fc54cb6a39791b50a5c88293ceefccb55b1c61fa357a221e1d2433156c223bbc5531b6c6a26644d6b1c59b09c2020d5f192df017b997574e74cf22eacc7d1cb6a7dfb168b94a0661a948e923aa2889c89c938cd0eb56819ee680c4908eb1ecfb8b824687a050da3edeec86611466df5de75a5fcbf35c4020303140d64cd78ba5017d5ff11233d8fb1dc3f6ea9f3022f36f5ef32f6ebe669419559b8f64f8f33bf8f64e89771631682068ebcdc3baf645d12dcbee4f54e3430fc461f9365076f5d1bc0d703a008b43d9576feb7830eff022b45e65067ac12291d9f3c141477357b150688fa0f71cd11d99307281f83aaa07cdfe7daa4f4d4ed23115387e2e06d8eaa0352b4c0bebc4e1fd4bf664785b67ee6ba5293a740915f35957232d3c6f828f507ebb5ae1801ce2241a2c9e45b05b530f43b0a17923b25b48c7f3eb97f3c6d274242a5c0cc651431ba34c38ed789bf0c499ee4c8a798edc18dd4c3ce898418611fab63274f84b72745220cc5df717406ac4a41a0081ecd6d769a679c7d9cec1ad5ed3f9b6b44816712951a90cf7d4504f967b829926c9332ce8746c78fa4d55969852c37f1e5c76209824c3aeb2aababffc9a8cfccc2a35cbfe0a605e07f8b3593964847a0a75732f8a8b4f283a70daff841b32ff7856de9fda9d5b8c18a4fc34fa7fba163d86982782bdd984b41bf53c0546a8881ec60061e43f119b0ae6abb54813ff5cdc2e13d5d74db4c9a0acabac4b3b916981aaaf23571b3024b5614bd75f20a6ba978462e3190b1c81a6770926180f3a0568a259a6044f5db03582713a2e3ca7daf8ef921d56b8ef9e837a86f4d094c5f0b62312b9026b4ef5c514f552e334cfcc9f7fe8ef7e882c05506073af8270c1e1c67310ca127cdc6e4d621cfe8de56ee3e5de490edeaa8da37b3cc07d77ad881e961e96cf1e7131bd9b4a38e1d5d843ecfcdacaa298525ba09ea3691fa522112c0eeb083fd22346dae68c032465ab6da5cbe86d5c9413537ddddeb50130dea71a97e5e53cf661c805e2f03b9e33f16aa2dfc93e5f8b4c5643a20909692d256a0384d853e3065f239b3764abdc3b5cff0b4d8174a9e23d2a0f40b83fefc98d05d59836d89f08b7a0aab4176ea0c12e3331e3ce918eef44fdb60a5ccd3ead7cdbb1f5873ce6186c30e964ab8d81dc9fb258abb836a3c0ef044059d6516affa0ddc094538ba0dc6e3cd63a5dd77749c60f68d89ad1940059ecc7e8bc719ac6b07a0e49d8442eec65d8d7a2be08184844aa4ed98720a1591bfc2797457819c293c8df117f10dcc1ce9f210be55772a3ca99a0e28f0bd2cfade2e2514a97250ddb7f9b5bb0da6b74ccd15d0cd68bc088faca0fe6c570dc83f7df9a5ffef60eb6142cbad040e9e15f386a97144443eb49e49d02c484a0d83fd5f468871ba6a4b8e637f2edf5f82409f91565f8c8ba3cce44d388a30f40ab4a8e351ebd232b971edba915bb014fd0ac68351145922f19699c567329560c0be5ddf350628efdf9fd191b2491eae7badea8f5c5726f7e4e9c01b89bb337159235a1490dc0344cb7b156e186b76f8199ec813b01bdac9744247844c8bf417721e035e55e6061003d2ca15809262959388a6881f0fc2d283bfe434d359b15d706a9b7361da45f7cb3b2fa6bce45e17a36930dba46a918a524b97a9bf5854c2f69ba45ae1c55ef6896c7085a89ab4e8f28be5a65c509bda6ad565fbabd3e8f8a9ed73c1c27f76d43751e07baaab9a1cc5ea1d037b497978a6de40b8b88bb5a2b95a8cdf816fadd37d337f745b0657634db50adbcadbfa40e3b6fbf675c450ee6c76d9e9c07ca0ed6f3a681e2569269b87ae013972557c1d05f3668bef1f05c39fdcea722af745daae0965d418d786990b7fe74e9459b3453e158e08160e85dab55acec38563d89ceb7385d0addb75b3bfd450176d5880b88c979db73abaffbbd7d128f7c856b3fd641be09f4e1e63319ef6676b8d7b427b6f95e512dbccc8790cb96d62fc9e7f8dc8ccc71c07020480e06c5702175619e656a079e1042957173ff3331eea10c2598186e870d4e0ab6faa1900bb7e68cf786e1d02f5928d25e5643093b8b83676a765de9e101f039f03991f4b05799b8ca57e3897c6f360044b3ca0b0eaf8d78b7e03b642668473c3a8fb11428282a7f459cef968556dd81b627508151496522a6a2bd319773a3bbe806d72dd23a670e2201f56002ccc5638f1ba42fa38cae45b24ad891faa900ffc343157db5fdd52e3b4512efe3f13bf17ee78ef10500af3338f8b6c21792b470c8d434b7b10cd03b0947c2db8a38a941484778f666e01c8cbc74572a4792ff11a53919e7a101dcc57fef0e9ba6f797d9129c9cd4710f1d2e69d96f3434bfc18a5df22d01cfdd810c5cd05d0afa3ddc6bb819d9618e92d1c9217ff506ef548a7ae108622747f5882c1fbed5151197afb72ce4771285010c6191ac891b4380e6926a7f4fd0a57147ec0672ae5e4e063e34bf2f4c6d4c519fbb4be385d99fb310a3adab73b700aca5d5ac05a0530e69b8018ec196f8c8a0c08e093a4cd238bd2fe67811f3a2fdc99e7a8b6d354629794edbdac9ac39eb8bac68ab139db6eb8e2fee8f54ec08b6200e971b3603b0916ac64f1833582ccdea2f09eacd07d4f8470adfb7f2ab1d750507301fd47ca4b3d37d3672dc0560c0e6f7e8faebf30b1d4086a84348740cc327736b957275df51694150699f9cdc02b6554854fc8576518983c4c7abd401d78e6f9fa3c3313174d150badd91b868c40b2ee4e26388dfd1f5df7a5442ecb75f228156541370eba90e2c3718776c49513a7b2561b90ea0d458f654eeba120d8a648fd859bc23652b980b76804503b17b38d5a96b604a9515e101473a4e93fc30778bdaeaf7f803b05de43c6aa24a866a234a7ecb401151cbae0e2c5f649f349c4cb2c797565a19dfb1720891fb015b48d8b0e7fd24fb3a8ff4914aec1132d25af90c2f2be2656ae31073ecaa63aff27ba920784beae0ea85f620d8a54d7c21da920a97a2f5089656ecf64ecce822274209884baa3c55d864c1eaaf3bce3ff129771dff1469e232726e7c36fab3621e4330bd373f79983a5554d714b00efa9e8b0bdef7b6243d49a7e15bbb3f1b8a01dbb1dd7761e97f411c",
        "v5.public.e30IeqaxgETCH9G5pAONRV3ZoZj4bynomRlEEzcAQGqQtc4_NSA6BKr3aiHr1L9o2A2tpKGKmA2HczVlVwz4DDTOvL6cdywmUP5hBfZEkpECK38fVXuakvNNorVCXKoxwKwLzFWu7DlnAEUG10j1GJyO4z4eyxoMYnLhijGhI2Wi5fPLrVpNnTYLi5yrPUEIGyGMfN1hEflIkWAFnT5cg2dxauJ_P-JItbUfuA8Pjxf97yG-o3U6G_tI0HBCUPJKw8Lemzte6AIi1v6q_CAa7AsJmkrbT0DZ2rhGRNW6nDctzQIo0kCWHo63AOLO1aHPRF_Xv73vbThX19mkfLkicKXnj_F18IqEQZjY4jl5GsDSRHnJNsFQ7y_Xxcx7LUQIWHZGbR0RFgKQZlpGnuxkKR0Zh_OdWxNHi74V3rCyAaq9UQi1J7M01S3swUZUMtsFPIqqc6tFnYWNIxz_tsxvL2n-YTOBCs2_AIgLoTXRnFrnQdUyourQLgZMqZCZxZsnDYgkGUAha_IhKDU9dValojhqa_xCbMiMu-qu8bqgiHMp4xfN50jNbJYgLo7xMgiF54X2rXwI4q4ebxSHzmKkAZ4mNmjUAb4OdVfpxTAeASHkzMCiP9uekJH1cCGCxq_y70fJW7yU1yKxmC6oAX1_SKBw2O9ZtnU7AID3xrt6xFPYXSqoO19LVsQ2-lbjRjwkQR26VyHr2_k_knDB47T0tbqnh-VVaa8jfq8sVlaHN3F5VuELb1T4SCNdXlKD9Y0HutZ4p8bK-3aKTxjnxzcJk4z0-PAqgEnKAW9mUeoq6kK5oxSPZYZOhAD2r4p-LsQIbRfsrZVLfEFJ-O8hJTOBa4drfJQfxSQvjspsI4nK9tV742eP-xZVjHiCgZx_4KdeARBICX_sLU4VgD9-aDL4gatH1g9A9b1AtLnUJGRvarXMU3CeiPArUJSUOkCEr_bydZqgJRlhwW5UcwvSV1Y_11ygxbkf97Z37UEpt4uzPFxmsyz_M0VzOSuOIDRx4Q1Bdj_XK9mFKBN6xhM_fyoLz15KGDYl50khe1qA9fH8vXH5w3to6_5MHW0EKtUxatkd2Yma7KxLsQnaQ6V7GSsdgtHlV7Hx5IIyXE0vcvOtU-RnxcXBum8jamhI1MDIPZiQ3wLzymDJegHEbH0xm2BfsFdydvY_qsdah1nV2mshg1eZx95NVoWbWKNxiGZjqe3V6NQjh5z-f-MIMng-NMrn6nynF1eGJ1TuVe8u5QvBTlpj-6S-RxgFVLhLAjQkaHllCLcpGmtF-61VJMahlDIraiEv8EkxhtIjHQ0TRHselQ1Jxyyxe1rEK0S7Hl5FBohQTZ-22mDK9L93339abokuT5JbLGyw225tpksGv4m44DanNH1auikIL1MjD-xAG2ERuWr64xSh-5irwhukMUF-I4Os_ip0v7DeSHlrx3xj0-CdeUlKQUlof00jprFs2Lwu-DTzjAaI1Gy6NU2tM8pKsOK7ORmZVr_U-jiZJWZSiyrce-TS2ukzECf6mTvfwGEofZXj5etRn_nje70zooQeliQHjr9TFFa9wurc0Tjn3dBLGr5mlrwAfSmuho9fxWxXcbZrsz-Z8pFaEf1ZnE9qoSRzMg4lHixQPYPSCZuzL5EZshRzX8AmlrKFZLm9LNJK6tR4nZrRkkD56KjeGoOs07sqXIy5xdd9HfAD_csz5D5ElInC268LhFGMjqZUx122D3jRQMMReXghlQdHQOgiKml6Q9dRoE8GqrbMklynAhgt-xyzc2cAHc8_ejVpjDiV3xI62GpPDwY3P_eB4GRFbIO_9t1EJz9tzcY61va-Ho8enedAC_o28jgANdYJmtIX2OtrasU2I_PpYYA4w05nir0frp-43hTT6rq6rGB3_4SmdlnnoEhjYc9qbzIP6Zzsus2Mj4saFN8OdktFqURRwgEEUUTU6P65QLdTMTDfskyyr-B9ZXAA31KU_Oro7qjhOb4MUupNi1aX9m4mt9k1OrdqB8a7XAhC24fsQXOVptimbfpKMviZsYjHGQdvRPM7to3PCaoVEvfuVts6nDa0Hlx52fOV8RCUWwjbxY21exTNX1eNBt2ljuEG65I1Ejc-jXNLDGIefNyX29xs4gkjP8Dtm-fQPZ4xxaYuq_HVHQyv4VmWxxCWqzL6AnQACZmEt6tnSsDf2pHebK_C0TUq6tcDbAsc7mrzKRPZo-c3ln592JYg4VEZkEzEV7cJh4DnaEF_-vQpanwYsKUFuvI9AOB9gI3j85nLPjDBy9xY_M8BgDzrSOURM2cgPK2_jy7Rbo_L18Zc2yCKqSUV8pIn83V9dnZrdbzhBYyMh4jr7nVftgkkDCy6bpc47SkceuLcPkZjVuUN-LBoOZYX9yqwJ1nxikrw433fixrcq_KSXxedTVd1avanZvGMFgv1c3TKTYVEXwNSNQWUoUeNtZE8p6CEvrBlFB8gkMjQPEz0ozStgATmblx2B1NZ0o1jYgt4rHeC7kRXgwPeTZUOxlvM79L_hHxUogUaBXmKlW4ldFOYHw5Ptvu1AhxgMKY9UACD9B7YtnXQ-pRy5n6Twe3x2KL37Ew6kMq0OmEwFE26ZdinPhali-KAHXttvefZq3q2wk27ft_eLbzwVtmjSS6Qd7gxm4GNg54gUOzJrC_yFsHxW1tY6qKjeMYPbnZ7NcAJrlnc6NADoWz_cAUJVECREFN_j-ixjIQ16ve-oALlz0cySy_NLZKMIdXzlv5-D5B33PCB_RxfETBmf7zvIQJUtv0aR1avEnFdR42nOIBmVmQUimq7MuTZ5JvVEBXkDek58biuy8fsWjuTyPGOVozkwkVHIWcZZzsVFaqCvoFCPu8fGcu41RHa1Op-3_5ksqtg303VwMGMDD5XkLjBrUlkn4TLA-b0qRinT5E4fxlvGIlxYZy9UooGmrEYZOqQP9q77fHqhrNKNAWCU--qL8Gk7kgEdswUsQ2JwmlU0vIBv0b-pHexm85Wl2rRaFFFv_1Dlbe30iPoUj2N9Ki3K-ExvweVTKVQrmYt76Qr3IHPfcD5kJeyOZ-MjqyxBmB6A43Oidc2bCaQ9ty4tO_7rETRPsFIrvOOmZYHMPisDb2uYeUV5BAFH_NQRgP2eAtPGph-DcT1Aoazkn1SvHRQx8jPa4EAEiAtsJ8RPD7IfjfBFMB38TcJqUz7pwF4hoJj7melVPrkJdQCx9Z3BIju-tRg9s-PQGyLa-XqF7JmHtmhbrDJCQxu7FBGGgdxkSw18jTfF8d5Wo3PKi5khQ6jRY2598hUlmNQIshXM8v9ZnRU-AAtXAMxlng0_kBeGMhgrH7_JcchT9DVIBxnijuCEEb4o2TJQ0GU6mX9ix7GWmHFrn1hRBqAOVZpTKnXiMPfvMGurxZ1uZNuCZwFKxVQQOTYzfFjr4oGjrA9YSbUHwEMC7PVG0dxJSnQSnwqaFcKjoD6CsuAstgC6jm_xPocWTIwablBKK2sDyDNuW3xeshxPdpsTHDzMdU19YMt_LttHZIsjrFVnGkZuqhxV9lT5iyLj3YVMp7dBBJuFXaC78HnvHblLSsaRqAFq8WgFESl_byRWJn5M4AN4ZxazPFpX4EnFeuFmVpQlQTOkLXuWZgGhsYUNLpOTtKzMji7QtynhMY3Dbr-5GwytZR0WsspkJ-ytmS4g7phNzc7YA8w7Z5Kg0ewu91HSdoYD71nOcqpQHDYOfT66rLa1OvcBeyeI-k8-j2RKChvC6QRsHF15Hhkp3ghxCACOKLFWYRdzh3uxQrCjF8bOqEYHQHPkVxPI8VPdesA2CVNNCwZVndlgt5dfco2UkaMxBPnuwQVRK2p6vtP7SQ8-dbRm5cXCW1qg43rQD84ku4jy-kIq6qOkPz3EhiTj8V8pCD8ihT3c02yUHZ_y2QxcQGwHZO3XNYAWn_MpY_RHuVTamtF5b2wao0StEjmCwD0XWycwuReNe31V8NpavjanAWOd_PWc-P6Xsb0Bg1RRFzbQeAFR4lEBkwhkPYWlyznzbqj9DeM1R61nyfopzMKi3oeMUDQXo6Xp2FO4E-7CDERdnu3pr4l7uH3TpDANB-9SOHyHlBAonEkBSXSMaYvX6wFwl-TnCf7V8-ovTsdG7KL6CDnCj0bd34So0U24eYUg-MzycLxFUDWSRq3Qbjc1ZLZusmdzjfaXYqfgfQ0Jt2EI9Rd46TkerrpRLlFyzaaYOZ0i5NEUADFVg_z8WXKChe7bgSzSzfEAhTJqMSY1-ec66Ky7XG7otvJqXQZAUtZ8c1PoGBJg7s3VhvQq4PcfegjgmT_-Efdg2zzz2FUiazqv6wBw_cR6G5HDEc4rUSv4FqyiwEuFxK8ILpCnf8YnNU8P-pScv9iJ20fAhfO4WvuiUKsvhp5GyIOSZogG7XIIGcld9k2tyWW7N-QmeNNOJcwdxN-t21Xr2DgCG-2UdNJg5vehwvptBLN_niVmgF9qxb0gtmcnLKG_9GodK6YcUIbcSRcFVBy5MvDi8PIdohNJG7Q7MLsix9Eyc8klHuYigk81Q7I8sTVzoX5QohTzFx2hcmvohAv0pHj3XF37erLTxkzyqowHdj220YPCqmf6vnL4C3Wn_lwzMeRDOBJ0OKyjioKqQ_P016HpMyUBqS7e-gApLAXKaHjDmvitCnVInoe4yT8RSaptTszyjjfR7QYOepxYlPHPJMx38v1H1AQg48casSBHFEmDVsRR-kWupb9kj-91GxV_519aJdaukFHkXsruVEoeMtHb6n9w_YDmJ3nUDC-LgnIbGeTmDavaSej6mfqEhX0Tr95ue3FJZZBYxrJqKD-tuNuCTHVbDlwzoVhy9BuOG9sbiFEe_66RlVxqSjnBRDOdiSr0rp6IuHstWydVFdxw7imU-uTv3Jat7vwTzKB3qASTdyOSzHKhLqswcdGNz_G54DzQgp8HwzKlAzD7tCtBpL-N2_8Dbt5-Nm-6VG2ER5S_EDfSD24xgvY2YrZ7JS2Oy_LeTxx-Ino2qGvKhRUAvHxvZbZhfHCU-h-e6VpBp4VxL9BuZeORIk58xnqAlwbNzxtpf7HKXusK5Fw5u2cCJZzO1m_mcYAU_r6keuC1vKwoH7pre66tJF-CJpPn1yBSSwRjuTL7Iy2PszfjbIndZGDfh0AwhnKZXRpcYqy6PA0ZkA-WOsVQCmiWoNbukMDjfp9ur4Gjeyoa77G1UezD69wNhok6KXnotJD4AARrmvjOKvNerp2bHG_Y0LEOytTlpJVBwyFszvOp0hgLQVIHp87Pw8iVEFnwZa8qqAPHezw6Wev6KYd80dcNDEhITGunDpOHnTUnFB5AAZGXDuNduMuY4LRiqi9x0ieHk-BkanRKnCNo3GHnDgC51yo67XdfHcWXaobMmOQpgWQOivnEkKy-py-LGO-Qnl1JUQS9WKr5XrD8JRcuKrLRsqVbzxgqbzNkQxMap7ni6SlXSoNEV7wo_A6fYKIMi_xSCvnCWv5OJEVJy33efcAcSIWtrUMnjiKReWLbbVw-3wUgE3lajh9X-wlxuncyUkLVses5MeTqdJWTRUHzXuY3A8mp_sbHEl-sKZKdLrqoJmFrzgPztgepA7CeKSi6GtL8I6NIwXSftgCNfwMfMAtVK4le-S7cWXHhI2NSaBYCtZ_oJZvxGa-8h0yqYpaKd597O3m4H-IBJOYjy8Jmb93hWscg7P9mvGWF4ekbaUAuSpYneXQ42no0Gv_7pCnhdzfte910QMmdNRNfm7h7ADlPQB-Ho3dGHp3eGZ_KFWVplMrT9Mml_ODDuLyDlPXGLuf_FaRhvg8jyQ6gY_zOhvBBkvdQ9QL5G3qAGMpHEG7btY8qeNjUc5rXtWO3CE6jstp89vrVK1SniIdgqfNkpBrqpaXHCz_103XU9ZYHcu7fVY_B6ByNvYBoBOQQ6ifDdxLW5hp4dkYV7MC291eOXcBYVzsUt4zYnVX1uDudr-bj9aoWDwR1WjL5JaBTOiKMUJYHRu8FFznkkkc2JxVX9MqWs2PL-bGUykIeXsqSETEsBWRIOJlw6ci6HMtwlqWRbpWMp_Keirc0kVLsChaboGW3d8TamyCqcfI5AqgpKuwtLfN6AUSKkZSc5-y2cHT1uQ2obi9zQJPrbHT4Dc5lKAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAcPGCElKjA0",
        "{}",
        "",
        "",
        false,
    );

    // Modified authentication tag or signature.
    try testV5PublicVector(
        "5353535353535353535353535353535353535353535353535353535353535353",
        "8e6840c392678d70160a22eafba0c59fc9934a10bc1ebf2eeba06aa949a75324ef15d7afa6f5a294ed9c27454c96faa123cc5ee99dfd8ee0387fa0a676035dcfb186e7c9d166930738d3cd0a739bd6ca029efb2ae82fc9a29b4eeab235bab6975ddbbde9d8914897c85b8067c459dab404327dfbd3dd7f4f6802578d1f8fcd63c54733060284a7e1b653823d944f191669246a02211e74288b3f34a6527fe7139eede46e3b1e79a899862dad026d4549e3ff09ecef046506f00b1a94d0165c399bf8cc508564a0398abfee214407c28e5c3294643770212315ee16c1344c6b4a1f1043ea5cf1f1eb414f7ff4f9e5182966c82e6f78d64d016402ee707ddb9b824a4e2cb1dfa90a9a9cbafb4ff87db0d0c13bd577bfa959ff9711521f6aee502a0ba8d50261738cdffde366cbcf7600a70a59e17fea92f265752568b2341738fe4fc65560a291fecc6b1adf711bea53114b5e39d03ce25c774cafaec97cdd5e95e5a941db71a9fe7aee584411fc54cb6a39791b50a5c88293ceefccb55b1c61fa357a221e1d2433156c223bbc5531b6c6a26644d6b1c59b09c2020d5f192df017b997574e74cf22eacc7d1cb6a7dfb168b94a0661a948e923aa2889c89c938cd0eb56819ee680c4908eb1ecfb8b824687a050da3edeec86611466df5de75a5fcbf35c4020303140d64cd78ba5017d5ff11233d8fb1dc3f6ea9f3022f36f5ef32f6ebe669419559b8f64f8f33bf8f64e89771631682068ebcdc3baf645d12dcbee4f54e3430fc461f9365076f5d1bc0d703a008b43d9576feb7830eff022b45e65067ac12291d9f3c141477357b150688fa0f71cd11d99307281f83aaa07cdfe7daa4f4d4ed23115387e2e06d8eaa0352b4c0bebc4e1fd4bf664785b67ee6ba5293a740915f35957232d3c6f828f507ebb5ae1801ce2241a2c9e45b05b530f43b0a17923b25b48c7f3eb97f3c6d274242a5c0cc651431ba34c38ed789bf0c499ee4c8a798edc18dd4c3ce898418611fab63274f84b72745220cc5df717406ac4a41a0081ecd6d769a679c7d9cec1ad5ed3f9b6b44816712951a90cf7d4504f967b829926c9332ce8746c78fa4d55969852c37f1e5c76209824c3aeb2aababffc9a8cfccc2a35cbfe0a605e07f8b3593964847a0a75732f8a8b4f283a70daff841b32ff7856de9fda9d5b8c18a4fc34fa7fba163d86982782bdd984b41bf53c0546a8881ec60061e43f119b0ae6abb54813ff5cdc2e13d5d74db4c9a0acabac4b3b916981aaaf23571b3024b5614bd75f20a6ba978462e3190b1c81a6770926180f3a0568a259a6044f5db03582713a2e3ca7daf8ef921d56b8ef9e837a86f4d094c5f0b62312b9026b4ef5c514f552e334cfcc9f7fe8ef7e882c05506073af8270c1e1c67310ca127cdc6e4d621cfe8de56ee3e5de490edeaa8da37b3cc07d77ad881e961e96cf1e7131bd9b4a38e1d5d843ecfcdacaa298525ba09ea3691fa522112c0eeb083fd22346dae68c032465ab6da5cbe86d5c9413537ddddeb50130dea71a97e5e53cf661c805e2f03b9e33f16aa2dfc93e5f8b4c5643a20909692d256a0384d853e3065f239b3764abdc3b5cff0b4d8174a9e23d2a0f40b83fefc98d05d59836d89f08b7a0aab4176ea0c12e3331e3ce918eef44fdb60a5ccd3ead7cdbb1f5873ce6186c30e964ab8d81dc9fb258abb836a3c0ef044059d6516affa0ddc094538ba0dc6e3cd63a5dd77749c60f68d89ad1940059ecc7e8bc719ac6b07a0e49d8442eec65d8d7a2be08184844aa4ed98720a1591bfc2797457819c293c8df117f10dcc1ce9f210be55772a3ca99a0e28f0bd2cfade2e2514a97250ddb7f9b5bb0da6b74ccd15d0cd68bc088faca0fe6c570dc83f7df9a5ffef60eb6142cbad040e9e15f386a97144443eb49e49d02c484a0d83fd5f468871ba6a4b8e637f2edf5f82409f91565f8c8ba3cce44d388a30f40ab4a8e351ebd232b971edba915bb014fd0ac68351145922f19699c567329560c0be5ddf350628efdf9fd191b2491eae7badea8f5c5726f7e4e9c01b89bb337159235a1490dc0344cb7b156e186b76f8199ec813b01bdac9744247844c8bf417721e035e55e6061003d2ca15809262959388a6881f0fc2d283bfe434d359b15d706a9b7361da45f7cb3b2fa6bce45e17a36930dba46a918a524b97a9bf5854c2f69ba45ae1c55ef6896c7085a89ab4e8f28be5a65c509bda6ad565fbabd3e8f8a9ed73c1c27f76d43751e07baaab9a1cc5ea1d037b497978a6de40b8b88bb5a2b95a8cdf816fadd37d337f745b0657634db50adbcadbfa40e3b6fbf675c450ee6c76d9e9c07ca0ed6f3a681e2569269b87ae013972557c1d05f3668bef1f05c39fdcea722af745daae0965d418d786990b7fe74e9459b3453e158e08160e85dab55acec38563d89ceb7385d0addb75b3bfd450176d5880b88c979db73abaffbbd7d128f7c856b3fd641be09f4e1e63319ef6676b8d7b427b6f95e512dbccc8790cb96d62fc9e7f8dc8ccc71c07020480e06c5702175619e656a079e1042957173ff3331eea10c2598186e870d4e0ab6faa1900bb7e68cf786e1d02f5928d25e5643093b8b83676a765de9e101f039f03991f4b05799b8ca57e3897c6f360044b3ca0b0eaf8d78b7e03b642668473c3a8fb11428282a7f459cef968556dd81b627508151496522a6a2bd319773a3bbe806d72dd23a670e2201f56002ccc5638f1ba42fa38cae45b24ad891faa900ffc343157db5fdd52e3b4512efe3f13bf17ee78ef10500af3338f8b6c21792b470c8d434b7b10cd03b0947c2db8a38a941484778f666e01c8cbc74572a4792ff11a53919e7a101dcc57fef0e9ba6f797d9129c9cd4710f1d2e69d96f3434bfc18a5df22d01cfdd810c5cd05d0afa3ddc6bb819d9618e92d1c9217ff506ef548a7ae108622747f5882c1fbed5151197afb72ce4771285010c6191ac891b4380e6926a7f4fd0a57147ec0672ae5e4e063e34bf2f4c6d4c519fbb4be385d99fb310a3adab73b700aca5d5ac05a0530e69b8018ec196f8c8a0c08e093a4cd238bd2fe67811f3a2fdc99e7a8b6d354629794edbdac9ac39eb8bac68ab139db6eb8e2fee8f54ec08b6200e971b3603b0916ac64f1833582ccdea2f09eacd07d4f8470adfb7f2ab1d750507301fd47ca4b3d37d3672dc0560c0e6f7e8faebf30b1d4086a84348740cc327736b957275df51694150699f9cdc02b6554854fc8576518983c4c7abd401d78e6f9fa3c3313174d150badd91b868c40b2ee4e26388dfd1f5df7a5442ecb75f228156541370eba90e2c3718776c49513a7b2561b90ea0d458f654eeba120d8a648fd859bc23652b980b76804503b17b38d5a96b604a9515e101473a4e93fc30778bdaeaf7f803b05de43c6aa24a866a234a7ecb401151cbae0e2c5f649f349c4cb2c797565a19dfb1720891fb015b48d8b0e7fd24fb3a8ff4914aec1132d25af90c2f2be2656ae31073ecaa63aff27ba920784beae0ea85f620d8a54d7c21da920a97a2f5089656ecf64ecce822274209884baa3c55d864c1eaaf3bce3ff129771dff1469e232726e7c36fab3621e4330bd373f79983a5554d714b00efa9e8b0bdef7b6243d49a7e15bbb3f1b8a01dbb1dd7761e97f411c",
        "v5.public.eyJkYXRhIjoiUEFTRVRPIOKYg1x1MDAwMG1lc3NhZ2Uiffe6J9f3JB8nc2FwoE1zZWiN0iA_9myfpfc89oMTZ1Vz1enCvBx4BmFAaz0rEb0-pF2kTrQNQtBmvuMDHf4fLqOH2Zn4Zr1mOeO0E7wzkUqOUGOCdWnuVgZCy6LkzgxAwnrd3FxBGZkwRJFLo0go4NuMwzgqzK5PIc-ryXNqROtk3mklcLKuFfi0hAVD8ChtiD6hro2680roxfiLFfViR0GsZjpBmJFVXBZk2T9fz070WFxZgFNRcZhBEfwnQ7FRJ5nz-Wn8KvZhLZxCOitmg_u_IJlP34MgoOg0YIsokrf_ctG7FnEzWk9HBSFoyVtRLAjxyfHzUb7ou5cAJC5rV3LFwwrgsCpwrV3q_6QIHRI9gAlZ3QpqqtLt5D-aoSEFg6TaqDCbHyayP5IQqcw-ENnd2inHMzWfqIw689dgT_qxcZwiABd87czLmSnB2TeKTblNmYecN6YSwYLKscAsvLDuD5qNqNLQaFN9ILrCnTwfOf8tnnSIHmoybuyKZy5mPPUgF5BTrof-7s5pBpyRjE9kNkcupNarb-VyCMk5hUPExSjIKq4XkQPPxbFzAdl6ziFeQ_JUuyM7T9YvAIvMnry6viJn4KP4vdOgpkXDWC89nM7BPyFPJiyVxdXUZK5zQTaODfimxr3leYmbQGsB26arOG7nY7zjdWzSsmDEXbp4tM83AQ4jv4j3myiqA_8tdSWGJiBtVUF4W1xWYaJDGTmZsoAv6gDb7rFpINMPMInDv-PFmlSv-mMpC_klQN330StUlWUtmc2-fUNUaA_E2u_bQT56YBBKUZO4YgVVGRZoBkhr-WN90nu1Ov2arRPfs6RFy_rDGVt8Li4ykqGqToLMjHwK5qOFuPozoF6_l_FFEfE48yvEJzQbBXwdN-sqdk6WOujiQyw4o9GxtXeJivh2K5NmA8cM6_HqciruuOmXqxf9YTQhlF5ujRNYDN2Il8k6vtf-9V5DKZsl-P4fxfclavev8m6MW9urAGRkiSGO4-3O4jWEWMQIV9a_ULo-Cz5355O1KVEzAtDASNOnTj8dywEaDIp4UiP73CG62ahsgIq9dAcWEZJLv6iiEgde0eMM65IhyKfvuFeeLdNXZel1XS3JS7RrjIdC-t8UKx6c1A-kFg6MjeNv_aTBudVlbqako3u58VACC0BElX0PhvuGsog9OiUMIqePJIoifmtkmpM8JTHMsjXvBuxWglbzmLL4r6_G8V1a97FnIbxLlWVyWJxKnHRdEYh8p8i_MVEAetWiXpnaWY20MLTmsg4jXnulZbvUoPCw8oEDvWCFHc27x_QJEfVxcixPdjhfQLrKMb4YhVuRuq3m9Kq3c0ejjFHPcDT9WWxC0oexArpjqs0vP7r6lzykNHg6EYoQJpVlcvEYQ8eeNU6FuU1LADH6KbfGYdM7sdOgAQ6DOrcAyBMcVCbW9GAkH9mMk--S7C_Va_PsXrTsR62TN7Dhq17wnz5SIJNQjUjhktayVdzCC6zbSGpQCnzurj1tuJv7ltZKBYGkxn4EgXLh-HeZYJLXHpcjY5pmHWoD_TLmp2UvdY1vaEIRET838Bn2E0951RycAXxBlKMXm3XhUFrFwASklBtUcl4S7IecyvAGm0SVE14U_GoDSTk8WK8A0O-jUkaRBHQmMGmFRnWcpj8PezlIJ4XFz6cWlfHw0pVKouTYFLyUDkHPIM_id8ts1qdTX7hHkSasL4qIC7DliNFHPuApmag-YctULns2hqXavKjThggpuZCPXc_uLW5SYzLSMGloQf7yfwuang8SJJaDn6LIDfy4444bqERhpcEiD__NU-7bDNAo0jccJ0Ob7hcsilaeA1NyG46JwCSDhTewrDTQsfG2SWjkbN7DflXQocYW89YBraYAjAQq5eSyWyvoZxkG133Tx6etPTWhBBsCf_1BVBlo8DeElsvSphakKj6AetvfgOXvt9l3vElggVwP1rGpqiSrLxUi-eQ0U_RLN9V2VMrenUpwF2T_hxPisNo4UWdF51D-76WS1H_Dtff90fQ0M5-J1q_gQfNeVkSGfpk6ewtcpr2fs0nOiSWD8gSHNFi7JbESUQP6Cg8_j7PSRJeoIw4_DRSWznHSf88jMU2DHQWEYqdkCl_wOYN77ICugW8A9-HSAirCuNRe7WZ-o_xgluS9K4mmRGiIbpt1wUDDvbH3P3m9QOI1LMnbMBFG7n6K6v4piS5MLE6v95d9iH7eMZ9OoVgAyXNp5geJh1dAVhQjniyAHTPiEJuwswNGSJdXFdhl53efRRacp7c5P6i8h0B7As0CgpFtdwoDxrm7AFGdzVjdfZr9IcdrTGwLbwj5i6sW7CoHwpTLRYM4SfYNNTGptbd33bPJClR2kdK1dcJvGh_TshyeWO6ze0SIn1mossR7Y580mw6RYKCp4DJWSx3hHxpNvRwKUmQeVe6uSNi136OA3aQ-Utnl_gpVzJ1W38Ihm1_6pfuOpWFDYqi22ajuhv4lI5aMdZZClGVFIuqX8PrGbGAmeNH-wrpxfNt6-aGxTD9JvSs8JKUAq1F2NsL_8WB_0cnibYmDG-9IqzYflfZjUXf1-e5LcfVyY-2fnkUtenbanc0weTP3wl15rFEMyMrAI2C90gOMKM9vVx3ulKHyIbxScbSns7Wptz3Wv4D-1xixLuxU5Iu0xV2Ql8lPhjQ5WC7T0G5klKkEw3hT2Jnl8PY-lhnday_2XjVq8X1LPb8e-l5RlKN5XUZdnkzxlJ9ZLwj53o9PUmcaBAbQB9UiRHmXhfIUmNJoGk1u8u9dkNBq98Sbf03Lpg-V2PoQUnh6hF9Lzsuc8EP_uZI4MSSTPabplsdhLH0-H7AJMuycQ7c9VmXRsZNl3ZE-qEjN4kHF97pVPWmLUL4zM8WzVc5tL-hdd1sE2is2A5iF4pYDi0EKOO1KvY9FcNC2sax3tfcvSzGUjiJgIJ7OJtmrIUmyNug4UHH3fHXsMONtl0hDCUGm3YXTt-rLUN86sPjDEkJknI0As_06aQDvN_AvOPGCpdTkAJ6pgRbM9CDyCviKENfzBs7kd26qVZF0r8KVUpKWHOyoglWRroSQ8fa4qZzCbpgJBiDKIGkZReuY0zhiqQAJpV8WNBW1dK7c0FvXGsgeu-_tPwSKFn2i5s6jN76yqlxAR4YB40TfOYxvPOTUmVAWFb2NJrLTnpIF7XUYaVdm6UhDfYTCT-15Fp2gIfmpPYO_-rwarIY7AA7ArDVacvl9IALRYtoplD5WGzP59Htzp4b6VvDSf_jeyl8JYA9CXnVa_Tw5O1Y9slPyuB_J7LAjKl2s9RwJknkjQH82LxSFvgwio8ZOlTrYjOyQHwOWbfp4sLXWqA-0GLxKKTcHo_rBFNuiheQhyoXj2_1TQf7sx2OMdsqZRXOqr3WsQOgcaVjD2muOwL38mGjZDMkl8aToJJ9esBJ9TfgntiJSIX8t2PgZd5ovdd90y-xehGre8QjpEJ4Uu65a8viYxsYD3t7Uu-ZYSJNeKBr15Fb1skxN_283K-uN2Pk8TGKTM4SQ_B0ioN8U8hD8EuRd8mnnALkqjdE552LG5UpgTAIUAXQAK0Jd7lxy8BX1wgsYsKnq3X8PjMNCE1Ts1Lxt_JMgo0LSfpfHeDdcs0ai3TzHnOOPMIGCIyx_fyiCdl0Z0QouN2abQsPElzz41NsWcmBO35OvnOlucOhBoCItTk8-P5TuPS2EZFx6kmEh9_cXHWEFk17kcLMVmdteHUqI44e0bwQ0R_BLG3uTfmHZUa_rPLCQwXUbG_u07T9KbzjpyxdwPJWMYJpiCECo6D9qtLIGTyImAoK5DQofX6kDXdiOWQ56rx-e8wm_5mhi9Y_Bz6DY5AjKJEk5tRTnJRaQYVBFfpjbvkOQUR_PP9WQ2jzPuD4t7Y6zEUVRO8PQZpLTxDK1X_DemNGKoybFG5Gc_wGrNC-MVBUo-RiA0UrcG9ibbF5atjhfqVRZAs-cbP2K9_01GQ8Vk7UhUc-OceXE2Tm_2Okdi8shx87HKTulu6nI3MVB8scP1iRO2wmgo8DjGHr1Pj1TzmGMDKlhb9w9iwN9PYqqy4vFOcbVtzXUe3_7r2qqZFiHROoNDe7b-PkQK1SDZ-rkhX-4eCH8pEHofLuFkEz78wEekfw4F-fE7WggWkmEctEJ73TqYP0b1EqEVrSjiT7H7qkAfXuP2eSt90EWl7dysvDtjFDZdzIMBF2zgCZ2DX2TdahqXepkv1s7X-0hRzwZByi0nHKmFRCFCGwpTyCDPEPfnx78R4tprQ3NNkfK50Q9mbsfac9Hu2cRxHu9XC1urAGnreNJ2gI2ROa_4dlk3GT3fGZS6UjllC3JQKlbO9zrQNS-mWc0yNEn-wcdVmS-PRuefjmIWZf_EJQ_hLJIOm_fL5wC9BNcTvkoeFW6ONWkuXH6oI_5XoNbWvUZBpoTIP4hDET-kmZ-3mEBdSDbrscg5XGTs5a6S8pzQHJtYD9smpqo09W_hMrJmEH5w82A7F7jTN-e3mT3gbsdjwzHP3jt_gLO5WppPkWrY183BNaPfki1CUA_oCcP_UBQzpQLJ3wo-RfjTDwIVIigrqZwDEGsSBykmzKkNmT_s5mgNTVbpE1X6FKjJVOz4A8d3ilpbXl7LZA9bFNFf1A76_45uvGe--u5XgVRVMIgPDwa9j4K0_SV_xOugQMunTo4MfFLC6SOtAQeTBN8fX3oR1AiEOCt27MdrzeBDpEInn5Qpo7PmWkhBiJhaPS_03E-94-8CXD2BmbO4dMH6AOnYGYvg-OGQgEcpuh3fTL-XMYWG8mh02MlHeDXDaFySJ5ki05YK9akLvBJA8Pys1sntA7XV72GcHlzf9HYoSY2IlzlX_eyNnEBfAmoZWpfyTU2I9j-AOri4VdQw0Tn9T0FmPhc2OMmHkm2RPgNiSZR7n2QwrIZUVAjH8y5omAHTCK71YCHe3r00jRwnnWksXumS66nXbjPasqgBVRN2aRb6kXk1pNCvXtuexxw72BY-nv2wfs8b_t_zkvuqX9tDthe4-3skLQ-Pwt6UgdCfZ0GpMKpkn_n2c4nd75kBh6w34lnTZ4zsZpgwAqU12ruaDrF6qNQIwSl-aEr_36xyRU4uvFXUyDYRh8W5-nnDx1nyTuo-sspYEQrZlfouhj3uhEzibNbG26okqSawXNLBEg759BZcIqVn2dtMibjw3elpbAMu-LSc0TUDncf5sP6Qq90rqedeMlUj71l2uFbbAPmUq1WqbbwnUduzw0UEpTm9CnG_nj2d7iQMroDZ_d8xKQ7oEHl6ByaziLmk6AsUommiJ_MnR6UjwPeXpMyb9r816vcmC1TIDdsCWlNHIQdZS23RXA8ILj-rJbu_QwQ8kaUs2_d3rbOSzUuWKpWlLcDVPYrl1kSvIOmsZww3wul6vqNJhjMluPwxtziL1xT47pFR_u4zZ65CWPOBSVXAe5QT6qjCMrlvgSFR5ZZWPHH0YuY6wAKiyumAERGhZG62waaFKIfoyARJ-bAMusY1S7tQ8heCbmwWUdUDddkg-LXnRbcfDTmuO2XOB4J2gad8LP8ImUPt1iIttxstAi_ik15jkZDjv9DoZLqCmr_NP40jScKZYBE8Z-hPOMf5cCMFXQSB1EoVI3MDbjwoCP62182LjFEBuaO_IxBzaKeDWKfwzNlWMYHrLQdxnheUScR6D6X21DqtMXc_Jh5Wc8aOF8M_2F-4caZdKtx18k1EMn_OcBmF1drDIQfxJfduXJn2UxrI71ld-QvFi33-BVJ78q_lBIPE2xWx2uCH0Z34iUDnCYW0xnlUS18iVnhQK50NHn1Zh0s2xHN2eDgfkdsV8PCR5nceqCfWXfWPhk_x0FXliKTKI89SE24ZG8Qy1fakqp5jBqWgHXH9tE7Dak1HgPtFyFh9Oy1LJV5X8IHyAG1-rbdin6UVjtNN9Q4shUhRhrQIsBnW7qDWWS40Rh0Yh1Pf0rTYKGTgbk0FnD_cHzIPUqTy3U24QQP_-slAziNb6qlqafAXmjM_u9PWy8aTEVgJLFgP0fR3obvzLCNZfltNmmQWC-r3lz5CeiCEW_CQlCjxMz0A2tthJih-gZ9vM8eJnJ4rsnfBBpNVXiDv-obUGCorfT9IHWksPj8Cys0W58AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAABg0RGCAnLTM.eyAia2lkIjogInRlc3Qta2V5IiB9",
        "",
        "{ \"kid\": \"test-key\" }",
        "tenant:test",
        true,
    );
}

fn testV6LocalVectorT(comptime nonce: []const u8) type {
    return struct {
        fn testLocalVector(
            key: []const u8,
            token: []const u8,
            payload: []const u8,
            footer: []const u8,
            implicit: []const u8,
            expect_fail: bool,
        ) !void {
            const alloc = testing.allocator;

            var buf: [32]u8 = undefined;
            const k = try std.fmt.hexToBytes(&buf, key);

            if (expect_fail) {
                var p = paseto.V6StdLocal.init(alloc);
                defer p.deinit();

                try p.withImplicit(implicit);

                var res: bool = true;
                p.decode(token, k) catch {
                    res = false;
                };

                try testing.expectFmt("false", "{}", .{res});
                return;
            }

            const test_rng: std.Random = .{
                .ptr = undefined,
                .fillFn = TestRNG(nonce).fill,
            };

            var e = paseto.V6StdLocal.init(alloc);
            defer e.deinit();

            try e.withMessage(payload);
            try e.withFooter(footer);
            try e.withImplicit(implicit);

            e.withRandom(test_rng);

            const encoded = try e.encode(k);
            defer alloc.free(encoded);

            try testing.expectFmt(token, "{s}", .{encoded});

            // ==================

            var p = paseto.V6StdLocal.init(alloc);
            defer p.deinit();

            try p.withImplicit(implicit);

            try p.decode(token, k);

            try testing.expectFmt(payload, "{s}", .{p.message});
        }
    };
}

fn testV6PublicVector(
    secret_key: []const u8,
    public_key: []const u8,
    token: []const u8,
    payload: []const u8,
    footer: []const u8,
    implicit: []const u8,
    expect_fail: bool,
) !void {
    const alloc = testing.allocator;

    var prikey_bytes: [32]u8 = undefined;
    _ = try std.fmt.hexToBytes(&prikey_bytes, secret_key);

    var pubkey_bytes: [1312]u8 = undefined;
    _ = try std.fmt.hexToBytes(&pubkey_bytes, public_key);

    const kp = try paseto.MLDSA44.KeyPair.generateDeterministic(prikey_bytes);

    const prikey = kp.secret_key;
    const pubkey = try paseto.MLDSA44.PublicKey.fromBytes(pubkey_bytes);

    // =====================

    if (expect_fail) {
        var p = paseto.V6Public.init(alloc);
        defer p.deinit();

        try p.withImplicit(implicit);

        var res: bool = true;
        p.decode(token, pubkey) catch {
            res = false;
        };

        try testing.expectFmt("false", "{}", .{res});
        return;
    }

    // =====================

    var e = paseto.V6Public.init(alloc);
    defer e.deinit();

    try e.withMessage(payload);
    try e.withFooter(footer);
    try e.withImplicit(implicit);

    const encoded = try e.encode(prikey);
    defer alloc.free(encoded);

    try testing.expectEqual(true, encoded.len > 0);
    try testing.expectFmt(token, "{s}", .{encoded});

    // ==================

    var p = paseto.V6Public.init(alloc);
    defer p.deinit();

    try p.withImplicit(implicit);

    try p.decode(token, pubkey);

    try testing.expectFmt(payload, "{s}", .{p.message});
}

test "V6StdLocal check" {
    try testV6LocalVectorT("0000000000000000000000000000000000000000000000000000000000000000").testLocalVector(
        "707172737475767778797a7b7c7d7e7f808182838485868788898a8b8c8d8e8f",
        "v6.local.AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAQXVvYfa9COpRlYhquzGtTSCV9paHYijmL-3FACjA4V7O4",
        "{}",
        "",
        "",
        false,
    );
    try testV6LocalVectorT("000102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f").testLocalVector(
        "707172737475767778797a7b7c7d7e7f808182838485868788898a8b8c8d8e8f",
        "v6.local.AAECAwQFBgcICQoLDA0ODxAREhMUFRYXGBkaGxwdHh_SGDTXZedISBSPYmj5y6y2-w71UR-96tD6RzBfiy1KVaF_KLNV7Zr9TRpRprMBrEIcEIwoZvTafEjSES9nfrwGpNA_XX99_7hMU1kejN8lH-iMrnHCouXxl6vtMBJh7X4i08fdvg",
        "{\"data\":\"this is a secret message\",\"exp\":\"2030-01-01T00:00:00+00:00\"}",
        "",
        "",
        false,
    );
}

test "V6Public check" {
    try testV6PublicVector(
        "5353535353535353535353535353535353535353535353535353535353535353",
        "74961b2ac32774bfd6b53e5692a966ffa03eabcc52b12edb6d4366b92ca5621124775d067afd18429ed3f67cab3ba66c35add4760a749d38df661fb86495d98ecca19b2b8f6096b23b32193f037a7083a300e68c59f861615e64d854f5b6de803635716d9fd30a563e05dafdbe8fcc6281287a51849f4381f2da95e57b4f3ad0d1d2576f72b46bc0bdd2375366fa7c5ad47bf04e6de149f352c26f4d028bd4675cef2fec46d00f7fe35de27702640cf652565ca1ab8c9d702b83137a5b139c56ecd9c335df2380968d3743bc1a089b2649e1854f51ab71a3a9dae9411d11058ecc1776a8c6ea823039f3687a868c36596538b8e3f8f78fc81ca482ddafa7d03bceb0ca992e0e1dd3326c0e8daf036fc64abf9e0452b48e3e490a78b036c542af986af4752e455bb8da98a847295b2e6d7ac370d9b37dba8288e499cda2e8970ef5815189fe4e30d06de107564debe8cb65397746747df015302b3e4aa941b2b50e15887a91a68e19a7a35ec67095c13d43728578393670895a534fb95ad6168848b9847a4fafd19f86217a6eeda41802bb5f4adcd3526ed03e494e9801f4c12c69b9a9b118d34b41920c232d91207e020771eca6f73e2d40aa64d2e8fd34d88822c483000407bd2e13c7745f03c3c2cf46a8d162b606a252b1fc68d95b62ec5a67cde6244b89d990828770edf21df8e53740f057ec8af33e9f98ca3cb3c40a7c1763e2104accc908cfa045fa141df79bca22c1bb3339cae82f7486647c6db011911ef052e5542d86e7c1b7a53753025980d9535dafab873b91ce48b1830be6648e4452cccec9db0578280f81e0546c2879698bd7e9f54d8887a5954e76568410dddc766382d2072a3270589ff494f9af54210cd6f1c1f2ead61d902c2dcb04df841412c35a307353e6c06ed7ac2c8455ebf3ace5e9b47bba5caf8c0cc6305c288fc361c4ff4e08fd7715e92c1d2adb7d11e17084dddc8371cbd33c67abd1bb2c21a0c300835036a4d47ffcae48abcfb8c52b4eee9b1f7f30bb50ad724d8b95216f392dcd7e5f34a59ebdd50046631ce3f47ac1f672bfe31a668e9aec1a47b7f0bfca795327caa610a396babd6f40816be122d2993dee17ec78b635a2c331dbbe53cc9c6ecd265af2ef13ce03e47131dc146627cae540a7977634035d01e3c19cabf1f93cab44707e48356f3b50ac7ca83627bc57829f3935a65dada36ba71c1ec183b05158abafb933e0bf5c61f1b00f0a3b2215b54196c39f5dcf40af01a675117f42b4c70d01c8d24ea81033ee57a431a11b23f2486e465d384617e93579e83aaae1d2cefee7b073b8086d0082e088bce4715ebd303be0ab3df44431088b810384266f1154eebb74b04a9a3607ed49fb4d81a6e0012dac6364bdf255d7d7fa8627a6708545819e3d5fce1dc57d03268a288d13a8944d01fa3fd4a5f7312099131ed150379e92d406a2f837304df3ca0fd174a3f48b81e99c6e503bfb89608c923444ac77f92ef324186cbcf438c84e1bf9630da13a9575d503d97639a89c1314f64703fd6df88e10d1b2da979ab2034fe11ae09e4d3b0a6655cf8bd19724ba09a38732d51aa0f3d00b8b17e4fb3b89dd369d1bdf036c4e8655d7e5552374c1395100e2c0cd820910e266977a008d4fd229b5c16da89df112112f595585461bbc6f384a38d10f3215447fee8d259d54fafdf1fe4eb379f5780d474499f32e2f5404d059b215526034fa78a48b59a832248d2d4277e224a8dade8c77bca4dd3488826714e00324c078973546a85a621804193f1acd97a3457ef1678220767d5ae3f30317bae74a084c71ddf156ce8f5bdd95fb63a1e54dba2e9a18f1988430a2",
        "v6.public.e30xXeB1iJAhzcWwnFjcFRp8qfUEu8XypAZ5_MKVdZChSMzRuzAvN0VRcpovRwy-iTeLFRh-sv4LcjhdpuB1h6wy86y-T9_qO_OVaI5mOcliJ_U5dHkO7XwTYDCoxDI0V1pJudWxcvl6VGNnkFvriq2JFF6i4Bw-OUrecY13QUO4qyqhcXIpYv5YXa7s7RE42pYmIfXUYV4VPeXcmDvlHGuSmn71HbzpJPFC1nTkL6MrFLog0MC1DGUYx3cehAbIt2p6Q8URtKpKcUg_WxH4JiJxh4Q30uUdvAhs91NAP3cVkNVYfnVDN1jC5FJuOfbSeL5enxYaz15N_-7PxgJ5gQxHb8A43kVxJoeUIBWxDbPJ7q67MLqRNHjYiLIju7WPecJvtiwMDs7bFc_a6VSHNwK3swvFyBCXlM_U9ocAGktJCkySQQjK2DJmEdE1_DPEz0XK91JlSrbVePVjXj187h9pe_lHDpepmPhSfSdm5Z2fVBM85036NdsHL_ccJzEn_Iiirc4RaLfSvQ7Os9l_shA2nvaXweTL3ixobwCZPjh2RyuXIqPqXmz3GhJg2oa-2cYmmIpJpHoDeCJs0clx3xbps1bHZCkUNE9HUdgrG1Bx4jXXuX7c8UX4R1ydtzXKibvEhb9iQ7xFWJOKxNEIC4f4NevcH8U8p9CemM_V5353w9AIo5hfVnmcGA_Vv5FAnOGE9i9FezkBJwOshF5BZkXvTspb7S5HwNCkCfbOhj-fOaiZBhmVHkxr5BwUK9zD02gIbKXT_Uw7jx8nKEyPJBG2S5SPyasagpupJaY_mteWif4NRVuHSTcZ8HdNIa9FkbW1rDZyVJsHmONK8Egn-Fuura_O5Wo8ylFGR0HUUkVXx8TtN6erTcwg92V7c67mXKEbpXoxpS59Vs5JY_emgK7WDbssViGVzd_MfNGeNXFaObvlAdgtjMqljpJJ50ISw2ctFNz9SKudjsg8XB_Cmzj9heTonOnYr2UmEQcLJWHgh19krlytR99B03rNx4NDmdZQatkT_kAi2ktVOAWgERCEXgGxuZp0kfD7Hb8-GFjv32TxB8X0xeekAUuaJPF7ICmw_MnMVAq3gNXYtozbhilt8CG3ZVGvHnu6-BxXB1KxmKPYOojLCpYOFuVWmD4oonRwVc327dfwOQBi_A0_NT6x3o7DzFfJLXL3E-7FyZIjAZ1EM5g4FpDVXMWfbUK3PH_akxubO1r9P1-DirEjmUWaIs2n8wLK18UBQIV6oV7EAKmT1CJoSO-MXZXpPB0XvrVk-dRrk9D8J0dqbNhL1cTE3ufbb2_dkZ_zjvsXd5CsA4mlu-WBmwu4-IhBOfI3qX6bPTpzwf3kaCCpCksYYv6YpVSPnFElQ1elh-JacjjwerJaVRcIuqzllP2UgaX1YQdlx3zT0B_yg3spE67HeznwK5DMTcvO29WfK-LVIHTc-4PxUXgmv6e5j-EzN4SJDUvgFP0L0aWOBj_jLVRjn2ofKiBtjcT43OYxtbiEnqAgpkD2opxKUuveqA-S0HWmDJwh66g4818qHFok8WF4KnHvzW4l8sixxs-uLkrPijY23C97d0DGMfWb-hN5p5e_7ckV-MlSxF-ipttcCb1PaOf4QyBn0A3RmcHu-sp6V-LcbI9_ESnBN7aiI_QPpJkesk9sZzkvwty9tPyhywKs5bhTqALKtScT6q8MzVXcP2wZuyM_eJbm6Pyf8PPYweefKTxMTmath3G4Z6ZgYGbranES7gvTxVwkdUk-uCM2bPJqwvRLK9pNdgZkuAPtEiNKqZcqXXu2amzLgTueQdimhVfNI12G3zTDEWHOiPzZ338-f97zQt4XWLyokjkXT-qZtXCHZHmdu_d1dbu8s9ekiOriHdCBwusq3sBGL6gFFZpLvdDpb8Oz1Y3WM0w9n1vY9uUbh3ngV45YvNSo8xumqK3WChkSga_9Cz2nWLPoXnjhQxJ7qR0pd2hkEJXxNc6jMT4lRQFeM-IHiTPYLBGCq06F-MxAz20hJmZwZhZOPjES6ClovCOQGZt7jlQnyGkUPHymayiHS8TPwmUuIkBhHvp4v9eHAdCxak00-Exx5WD5RDhyjwX1pEKsHdVuZvdiohXM4o575mh41bOj4LLPQNTvfUWkX5HD0HVCyjrI0kfgih-XiNseQJ2iDsNo2wJolyQjXE1nz-KbEyR9ziAzTmiX0qGIz9tRcA0WCiIPdAcSOoe4tTEKbb7I9vbKqOIoS6g7sUlfP8fkeTCSQb7D2SaHs2P_8v2nh5-oU4suf0hGAjRgCuq8z_K58ye7k5gLuQCtvBKljw-vK5jZ96EHdF7gKOQA5qJ0Jj0WsQlKnPMZdVG6W21XKLeXcqiP66N-xubVmHuBE467wRo8tHyEiCAsJVnN68PWN4Sv7ZNoKYPlRTtGGHK8khnpotICeG5lQ5EhLUglPbAow8IqMiTIFFesKYlfoEJ_GaZyjF2x0BEhn94gRQLwGoawN7AyQppaFexhoVONQc1ddlltwJXGxQQXT7gGB76Y8-qnu1HPAps0S0aWkC2575JucTon0FukUj4jBk5Z04PO1AXuXEbqWgz4uDjQvbxaCYBr-Ztam0Prpe0EFg2KkD031nQ1ZHtQFwRpaBK-bdISQ4_jaS4dRhEPGc4jlBFnEjMoEEAbqbasX9fQBQrQEWLo8cFq3zKr7hH5CstWK7MtxcgCB-UgIRrqKm4fycXaNM6B48XVn5C5HYNZjiSbE1hojB19kYT0BW7ddm9iwpejoeLQi7ZAC4cc5dSVJuDQ371mBVNPly0XHtojpmCLmPuVTKuWBp5yAy8NAozbaCnPDm9M9JQZcUWfzDHy2LWqYrtdalvd8Ikeo-pKUnD_qNltbvtm30WpOEC6cJIkgvw3-sNyDU5Ytm_WqckbyiDKiG5WJgR_ZDCrR5o02yMYyc6vREDMCDG2bRbEigS5iOkP0ALNMy54mPv-w8ZRLC7Ts7PFzeiqydNJwgPxVkeTzMfZAXm260_1CyC5_P61d6elkCItWW9-6cxUmTJm43fmQxoicqiJPMcN715D84W__lFSB07hjbrXyYhbAcr-5ySn7TPeLLDkzrbQzkmCIWjtmr8xb9jSb8PPIgQlKTWBmZucna2zt8XW8_UQETE4TlF2eXy14uMCHB85QkxTdXZ4jLHI2PIAAwsbJUhQUlpbYnB2d4mnu8Xf7_sAAAAAAAAAAAAAAAAAAAAAEBwrQA",
        "{}",
        "",
        "",
        false,
    );
}

const v5_json = @embedFile("testdata/v5.json");
const v6_json = @embedFile("testdata/v6.json");

test "PASETO v5 Test Vectors" {
    const gpa = testing.allocator;

    var parsed = try std.json.parseFromSlice(std.json.Value, gpa, v5_json, .{});
    defer parsed.deinit();

    const cases = parsed.value.object.get("tests").?.array.items;

    var num: usize = 0;
    for (cases) |entry| {
        const o = entry.object;
        const token = o.get("token").?.string;

        if (std.mem.find(u8, token, "local")) |_| {
            const zero_nonce = "0000000000000000000000000000000000000000000000000000000000000000";
            const one_nonce = "000102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f";

            if (std.mem.eql(u8, o.get("nonce").?.string, one_nonce)) {
                testV5LocalVectorT(one_nonce).testLocalVector(
                    o.get("key").?.string,
                    token,
                    o.get("payload").?.string,
                    o.get("footer").?.string,
                    o.get("implicit-assertion").?.string,
                    o.get("expect-fail").?.bool,
                ) catch |err| {
                    std.debug.print("{s} fail: {s} \n", .{ o.get("name").?.string, @errorName(err) });
                };
            } else {
                testV5LocalVectorT(zero_nonce).testLocalVector(
                    o.get("key").?.string,
                    token,
                    o.get("payload").?.string,
                    o.get("footer").?.string,
                    o.get("implicit-assertion").?.string,
                    o.get("expect-fail").?.bool,
                ) catch |err| {
                    std.debug.print("{s} fail: {s} \n", .{ o.get("name").?.string, @errorName(err) });
                };
            }
        } else {
            testV5PublicVector(
                o.get("secret-key").?.string,
                o.get("public-key").?.string,
                token,
                o.get("payload").?.string,
                o.get("footer").?.string,
                o.get("implicit-assertion").?.string,
                o.get("expect-fail").?.bool,
            ) catch |err| {
                std.debug.print("{s} fail: {s} \n", .{ o.get("name").?.string, @errorName(err) });
            };
        }

        num += 1;
    }

    if (num != cases.len) {
        std.debug.print("\nreplay: {d} equal {d} cases failed\n", .{ num, cases.len });
    }
}

test "PASETO v6 Test Vectors" {
    const gpa = testing.allocator;

    var parsed = try std.json.parseFromSlice(std.json.Value, gpa, v6_json, .{});
    defer parsed.deinit();

    const cases = parsed.value.object.get("tests").?.array.items;

    var num: usize = 0;
    for (cases) |entry| {
        const o = entry.object;
        const token = o.get("token").?.string;

        if (std.mem.find(u8, token, "local")) |_| {
            const zero_nonce = "0000000000000000000000000000000000000000000000000000000000000000";
            const one_nonce = "000102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f";

            if (std.mem.eql(u8, o.get("nonce").?.string, one_nonce)) {
                testV6LocalVectorT(one_nonce).testLocalVector(
                    o.get("key").?.string,
                    token,
                    o.get("payload").?.string,
                    o.get("footer").?.string,
                    o.get("implicit-assertion").?.string,
                    o.get("expect-fail").?.bool,
                ) catch |err| {
                    std.debug.print("{s} fail: {s} \n", .{ o.get("name").?.string, @errorName(err) });
                };
            } else {
                testV6LocalVectorT(zero_nonce).testLocalVector(
                    o.get("key").?.string,
                    token,
                    o.get("payload").?.string,
                    o.get("footer").?.string,
                    o.get("implicit-assertion").?.string,
                    o.get("expect-fail").?.bool,
                ) catch |err| {
                    std.debug.print("{s} fail: {s} \n", .{ o.get("name").?.string, @errorName(err) });
                };
            }
        } else {
            testV6PublicVector(
                o.get("secret-key").?.string,
                o.get("public-key").?.string,
                token,
                o.get("payload").?.string,
                o.get("footer").?.string,
                o.get("implicit-assertion").?.string,
                o.get("expect-fail").?.bool,
            ) catch |err| {
                std.debug.print("{s} fail: {s} \n", .{ o.get("name").?.string, @errorName(err) });
            };
        }

        num += 1;
    }

    if (num != cases.len) {
        std.debug.print("\nreplay: {d} equal {d} cases failed\n", .{ num, cases.len });
    }
}
