const std = @import("std");
const fmt = std.fmt;
const testing = std.testing;
const Allocator = std.mem.Allocator;

pub const ecdsa = std.crypto.sign.ecdsa;
pub const Ed25519 = std.crypto.sign.Ed25519;
pub const mldsa = std.crypto.sign.mldsa;

const zpem = @import("zpem");

const rsa = @import("zig-rsa");
pub const der = rsa.der;
pub const oids = rsa.oids;
pub const utils = @import("utils.zig");

const oid_ecdsa_publickey = "1.2.840.10045.2.1";
const oid_ecdsa_p384_namedcurve = "1.3.132.0.34";

pub const ParseEcdsaP384Sha384Key = ParseEcdsaKey(ecdsa.EcdsaP384Sha384, CheckEcdsaOid(oid_ecdsa_p384_namedcurve));

/// check ECDSA namedcurve OID
pub fn CheckEcdsaOid(comptime namedcurve_oid: []const u8) type {
    return struct {
        const Self = @This();

        /// check oid
        pub fn check(oid: []const u8) !void {
            try checkECDSAPublickeyNamedCurveOid(oid, namedcurve_oid);
        }
    };
}

// parse ECDSA key from der bytes or pem string
pub fn ParseEcdsaKey(comptime EC: type, comptime CheckOidFn: type) type {
    return struct {
        const Self = @This();

        pub fn parsePublicKeyPEM(alloc: Allocator, str: []const u8) !EC.PublicKey {
            var p = try zpem.decode(alloc, str);
            defer p.deinit();

            const bytes = try p.getBytes();
            defer alloc.free(bytes);

            const k = try parsePublicKeyDer(bytes);
            return k;
        }

        pub fn parseSecretKeyPEM(alloc: Allocator, str: []const u8) !EC.SecretKey {
            var p = try zpem.decode(alloc, str);
            defer p.deinit();

            const bytes = try p.getBytes();
            defer alloc.free(bytes);

            const k = try parseSecretKeyDer(bytes);
            return k;
        }

        pub fn parseSecretKeyPKCS8PEM(alloc: Allocator, str: []const u8) !EC.SecretKey {
            var p = try zpem.decode(alloc, str);
            defer p.deinit();

            const bytes = try p.getBytes();
            defer alloc.free(bytes);

            const k = try parseSecretKeyPKCS8Der(bytes);
            return k;
        }

        pub fn parseSecretKeyPEMAuto(alloc: Allocator, str: []const u8) !EC.SecretKey {
            var p = try zpem.decode(alloc, str);
            defer p.deinit();

            const bytes = try p.getBytes();
            defer alloc.free(bytes);

            const k = try parseSecretKeyDerAuto(bytes);
            return k;
        }

        pub fn parsePublicKeyDer(bytes: []const u8) !EC.PublicKey {
            var parser = der.Parser{ .bytes = bytes };
            _ = try parser.expectSequence();

            const oid_seq = try parser.expectSequence();
            const oid = try parser.expectOid();

            try checkECDSAPublickeyOid(oid);

            const namedcurve_oid = try parser.expectOid();

            try CheckOidFn.check(namedcurve_oid);

            parser.seek(oid_seq.slice.end);
            const pubkey = try parser.expectBitstring();

            return EC.PublicKey.fromSec1(pubkey.bytes);
        }

        pub fn parseSecretKeyDer(bytes: []const u8) !EC.SecretKey {
            return Self.parseECSecretKeyDer(bytes, null);
        }

        pub fn parseSecretKeyPKCS8Der(bytes: []const u8) !EC.SecretKey {
            var parser = der.Parser{ .bytes = bytes };
            _ = try parser.expectSequence();

            const version = try parser.expectInt(u8);
            if (version != 0) {
                return error.PasetoEcdsaPKCS8VersionError;
            }

            const oid_seq = try parser.expectSequence();
            const oid = try parser.expectOid();

            try checkECDSAPublickeyOid(oid);

            const namedcurve_oid = try parser.expectOid();

            parser.seek(oid_seq.slice.end);
            const prikey_octet = try parser.expect(.universal, false, .octetstring);

            return Self.parseECSecretKeyDer(parser.view(prikey_octet), namedcurve_oid);
        }

        pub fn parseSecretKeyDerAuto(bytes: []const u8) !EC.SecretKey {
            const sk = Self.parseSecretKeyPKCS8Der(bytes) catch {
                return Self.parseSecretKeyDer(bytes);
            };

            return sk;
        }

        fn parseECSecretKeyDer(bytes: []const u8, oid: ?[]const u8) !EC.SecretKey {
            var parser = der.Parser{ .bytes = bytes };
            _ = try parser.expectSequence();

            const version = try parser.expectInt(u8);
            if (version != 1) {
                return error.PasetoEcdsaECVersionError;
            }

            const prikey_octet = try parser.expect(.universal, false, .octetstring);
            const parse_prikey_bytes = parser.view(prikey_octet);

            var namedcurve_oid: []const u8 = "";
            if (oid) |val| {
                namedcurve_oid = val;
            } else {
                const oid_seq = try parser.expect(.context_specific, true, null);
                if (@intFromEnum(oid_seq.identifier.tag) != 0) {
                    return error.PasetoEcdsaOidTagError;
                }
                namedcurve_oid = parser.expectOid() catch "";
            }

            try CheckOidFn.check(namedcurve_oid);

            var prikey: [EC.SecretKey.encoded_length]u8 = undefined;
            @memcpy(prikey[0..], parse_prikey_bytes);

            return EC.SecretKey.fromBytes(prikey);
        }
    };
}

fn checkECDSAPublickeyOid(oid: []const u8) !void {
    var buf: [256]u8 = undefined;
    var stream: std.Io.Writer = .fixed(&buf);
    try oids.decode(oid, &stream);

    const oid_string = stream.buffered();
    if (!std.mem.eql(u8, oid_string, oid_ecdsa_publickey)) {
        return error.PasetoEcdsaOidError;
    }

    return;
}

fn checkECDSAPublickeyNamedCurveOid(oid: []const u8, namedcurve_oid: []const u8) !void {
    var buf: [256]u8 = undefined;
    var stream: std.Io.Writer = .fixed(&buf);
    try oids.decode(oid, &stream);

    const oid_string = stream.buffered();
    if (!std.mem.eql(u8, oid_string, namedcurve_oid)) {
        return error.PasetoEcdsaNamedCurveNotSupport;
    }

    return;
}

// ===========================

const oid_eddsa_publickey = "1.3.101.112";

pub const ParseEddsaKey = ParseEdDSAKey(Ed25519);

// parse EdDSA key
pub fn ParseEdDSAKey(comptime ED: type) type {
    return struct {
        const Self = @This();

        pub fn parseSecretKeyPEM(alloc: Allocator, str: []const u8) !ED.SecretKey {
            var p = try zpem.decode(alloc, str);
            defer p.deinit();

            const bytes = try p.getBytes();
            defer alloc.free(bytes);

            const k = try parseSecretKeyDer(bytes);
            return k;
        }

        pub fn parsePublicKeyPEM(alloc: Allocator, str: []const u8) !ED.PublicKey {
            var p = try zpem.decode(alloc, str);
            defer p.deinit();

            const bytes = try p.getBytes();
            defer alloc.free(bytes);

            const k = try parsePublicKeyDer(bytes);
            return k;
        }

        pub fn parseSecretKeyDer(bytes: []const u8) !ED.SecretKey {
            var parser = der.Parser{ .bytes = bytes };
            _ = try parser.expectSequence();

            const version = try parser.expectInt(u8);
            if (version != 0) {
                return error.PasetoEdDSAPKCS8VersionError;
            }

            const oid_seq = try parser.expectSequence();
            const oid = try parser.expectOid();

            try checkEdDSAPublickeyOid(oid);

            parser.seek(oid_seq.slice.end);
            const prikey_octet = try parser.expect(.universal, false, .octetstring);

            var prikey_parser = der.Parser{ .bytes = parser.view(prikey_octet) };
            const prikey = try prikey_parser.expect(.universal, false, .octetstring);

            const parse_prikey_bytes = prikey_parser.view(prikey);
            if (parse_prikey_bytes.len != ED.KeyPair.seed_length) {
                return error.PasetoEdDSASecretKeyBytesLengthError;
            }

            var seed: [ED.KeyPair.seed_length]u8 = undefined;
            @memcpy(seed[0..], parse_prikey_bytes);

            const kp = try ED.KeyPair.generateDeterministic(seed);

            return kp.secret_key;
        }

        pub fn parsePublicKeyDer(bytes: []const u8) !ED.PublicKey {
            var parser = der.Parser{ .bytes = bytes };
            _ = try parser.expectSequence();

            const oid_seq = try parser.expectSequence();
            const oid = try parser.expectOid();

            try checkEdDSAPublickeyOid(oid);

            parser.seek(oid_seq.slice.end);
            const pubkey = try parser.expectBitstring();

            if (pubkey.bytes.len != ED.PublicKey.encoded_length) {
                return error.PasetoEdDSAPublicKeyBytesLengthError;
            }

            var pubkey_bytes: [ED.PublicKey.encoded_length]u8 = undefined;
            @memcpy(pubkey_bytes[0..], pubkey.bytes);

            return ED.PublicKey.fromBytes(pubkey_bytes);
        }
    };
}

fn checkEdDSAPublickeyOid(oid: []const u8) !void {
    var buf: [256]u8 = undefined;
    var stream: std.Io.Writer = .fixed(&buf);
    try oids.decode(oid, &stream);

    const oid_string = stream.buffered();
    if (!std.mem.eql(u8, oid_string, oid_eddsa_publickey)) {
        return error.PasetoEdDSAOidError;
    }

    return;
}

// ===========================

pub const ParseRSAKey = struct {
    pub fn parseSecretKeyPEM(alloc: Allocator, str: []const u8) !rsa.SecretKey {
        var p = try zpem.decode(alloc, str);
        defer p.deinit();

        const bytes = try p.getBytes();
        defer alloc.free(bytes);

        const k = try rsa.SecretKey.fromDer(alloc, bytes);
        return k;
    }

    pub fn parsePublicKeyPEM(alloc: Allocator, str: []const u8) !rsa.PublicKey {
        var p = try zpem.decode(alloc, str);
        defer p.deinit();

        const bytes = try p.getBytes();
        defer alloc.free(bytes);

        const k = try rsa.PublicKey.fromDer(bytes);
        return k;
    }

    pub fn parseSecretKeyPKCS8PEM(alloc: Allocator, str: []const u8) !rsa.SecretKey {
        var p = try zpem.decode(alloc, str);
        defer p.deinit();

        const bytes = try p.getBytes();
        defer alloc.free(bytes);

        const k = try rsa.SecretKey.fromPKCS8Der(alloc, bytes);
        return k;
    }

    pub fn parsePublicKeyPKCS8PEM(alloc: Allocator, str: []const u8) !rsa.PublicKey {
        var p = try zpem.decode(alloc, str);
        defer p.deinit();

        const bytes = try p.getBytes();
        defer alloc.free(bytes);

        const k = try rsa.PublicKey.fromPKCS8Der(bytes);
        return k;
    }

    pub fn parseSecretKeyPEMAuto(alloc: Allocator, str: []const u8) !rsa.SecretKey {
        var p = try zpem.decode(alloc, str);
        defer p.deinit();

        const bytes = try p.getBytes();
        defer alloc.free(bytes);

        const k = try rsa.SecretKey.fromDerAuto(alloc, bytes);
        return k;
    }

    pub fn parsePublicKeyPEMAuto(alloc: Allocator, str: []const u8) !rsa.PublicKey {
        var p = try zpem.decode(alloc, str);
        defer p.deinit();

        const bytes = try p.getBytes();
        defer alloc.free(bytes);

        const k = try rsa.PublicKey.fromDerAuto(bytes);
        return k;
    }
};

// ===========================

const oid_mldsa44_publickey = "2.16.840.1.101.3.4.3.17";
const oid_mldsa65_publickey = "2.16.840.1.101.3.4.3.18";
const oid_mldsa87_publickey = "2.16.840.1.101.3.4.3.19";

pub const ParseMLDSA44Key = ParseMLDSAKey(mldsa.MLDSA44, CheckMLDSAOid(oid_mldsa44_publickey));
pub const ParseMLDSA65Key = ParseMLDSAKey(mldsa.MLDSA65, CheckMLDSAOid(oid_mldsa65_publickey));
pub const ParseMLDSA87Key = ParseMLDSAKey(mldsa.MLDSA87, CheckMLDSAOid(oid_mldsa87_publickey));

/// check publickey OID
pub fn CheckMLDSAOid(comptime publickey_oid: []const u8) type {
    return struct {
        const Self = @This();

        /// check oid
        pub fn check(oid: []const u8) !void {
            try checkMLDSAPublickeyOid(oid, publickey_oid);
        }
    };
}

// parse key der
pub fn ParseMLDSAKey(comptime MLDSA: type, comptime CheckOidFn: type) type {
    return struct {
        const Self = @This();

        pub fn parseSecretKeyPEM(alloc: Allocator, str: []const u8) !MLDSA.SecretKey {
            var p = try zpem.decode(alloc, str);
            defer p.deinit();

            const bytes = try p.getBytes();
            defer alloc.free(bytes);

            const k = try parseSecretKeyDer(bytes);
            return k;
        }

        pub fn parsePublicKeyPEM(alloc: Allocator, str: []const u8) !MLDSA.PublicKey {
            var p = try zpem.decode(alloc, str);
            defer p.deinit();

            const bytes = try p.getBytes();
            defer alloc.free(bytes);

            const k = try parsePublicKeyDer(bytes);
            return k;
        }

        pub fn parsePublicKeyDer(bytes: []const u8) !MLDSA.PublicKey {
            var parser = der.Parser{ .bytes = bytes };
            _ = try parser.expectSequence();

            const oid_seq = try parser.expectSequence();
            const oid = try parser.expectOid();

            try CheckOidFn.check(oid);

            parser.seek(oid_seq.slice.end);
            const pubkey = try parser.expectBitstring();

            if (pubkey.bytes.len != MLDSA.PublicKey.encoded_length) {
                return error.JWTMLDSAPublicKeyBytesLengthError;
            }

            var pubkey_bytes: [MLDSA.PublicKey.encoded_length]u8 = undefined;
            @memcpy(pubkey_bytes[0..], pubkey.bytes);

            return MLDSA.PublicKey.fromBytes(pubkey_bytes);
        }

        pub fn parseSecretKeyDer(bytes: []const u8) !MLDSA.SecretKey {
            var parser = der.Parser{ .bytes = bytes };
            _ = try parser.expectSequence();

            const version = try parser.expectInt(u8);
            if (version != 0) {
                return error.JWTMLDSAPKCS8VersionError;
            }

            const oid_seq = try parser.expectSequence();
            const oid = try parser.expectOid();

            try CheckOidFn.check(oid);

            parser.seek(oid_seq.slice.end);

            const prikey_octet = try parser.expect(.universal, false, .octetstring);
            const parse_prikey_bytes = parser.view(prikey_octet);

            if (parse_prikey_bytes[0] != 0x80) {
                return error.JWTInvalidMLDSASecretKey;
            }

            if (parse_prikey_bytes.len != 2 + MLDSA.KeyPair.seed_length) {
                return error.JWTMLDSASecretKeyBytesLengthError;
            }

            if (parse_prikey_bytes[1] != MLDSA.KeyPair.seed_length) {
                return error.JWTInvalidMLDSASecretKeyASN1Encoding;
            }

            var seed: [MLDSA.KeyPair.seed_length]u8 = undefined;
            @memcpy(seed[0..], parse_prikey_bytes[2..]);

            const kp = try MLDSA.KeyPair.generateDeterministic(seed);

            return kp.secret_key;
        }
    };
}

fn checkMLDSAPublickeyOid(oid: []const u8, namedcurve_oid: []const u8) !void {
    var buf: [256]u8 = undefined;
    var stream: std.Io.Writer = .fixed(&buf);
    try oids.decode(oid, &stream);

    const oid_string = stream.buffered();
    if (!std.mem.eql(u8, oid_string, namedcurve_oid)) {
        return error.JWTEcdsaOIDNotSupport;
    }

    return;
}

test "ecdsa" {
    const alloc = testing.allocator;

    const prikey = "MIGkAgEBBDDqWgdCzllebram3uEH+cbKAjsu5xHwL/kZa97cfTJVdZ4j+IMj99PHZkdfxli2vo2gBwYFK4EEACKhZANiAAS5Zzmt6BAsk5mfpCqYBXK3PVy8Vgvkof3+8XLoRpq04PjnwLtdtY/M5pnMxsyWbIRbZHtB8Qkeb71EF+jg7WAtb9B013H1rvlbtVXu0uCmUE3J8hQ3EqY6ugmwqUUhi0M=";
    const pubkey = "MHYwEAYHKoZIzj0CAQYFK4EEACIDYgAEuWc5regQLJOZn6QqmAVytz1cvFYL5KH9/vFy6EaatOD458C7XbWPzOaZzMbMlmyEW2R7QfEJHm+9RBfo4O1gLW/QdNdx9a75W7VV7tLgplBNyfIUNxKmOroJsKlFIYtD";

    const prikey_bytes = try utils.base64Decode(alloc, prikey);
    const pubkey_bytes = try utils.base64Decode(alloc, pubkey);

    defer alloc.free(prikey_bytes);
    defer alloc.free(pubkey_bytes);

    const secret_key = try ParseEcdsaP384Sha384Key.parseSecretKeyDer(prikey_bytes);
    const public_key = try ParseEcdsaP384Sha384Key.parsePublicKeyDer(pubkey_bytes);

    const msg = "test-data";

    var sk = try ecdsa.EcdsaP384Sha384.KeyPair.fromSecretKey(secret_key);

    const sig = try sk.sign(msg[0..], null);
    const signed = sig.toBytes();

    try testing.expectEqual(true, signed.len > 0);

    const sig2 = ecdsa.EcdsaP384Sha384.Signature.fromBytes(signed);
    try sig2.verify(msg, public_key);
}

test "eddsa" {
    const alloc = testing.allocator;

    const prikey = "MC4CAQAwBQYDK2VwBCIEIE7YvvGJzvKQ3uZOQ6qAPkRsK7nkpmjPOaqsZKqrFQMw";
    const pubkey = "MCowBQYDK2VwAyEAgbbl7UO5W8ZMmOm+Kw9X2y9PyblBTDcZIRaR/kDFoA0=";

    const prikey_bytes = try utils.base64Decode(alloc, prikey);
    const pubkey_bytes = try utils.base64Decode(alloc, pubkey);

    defer alloc.free(prikey_bytes);
    defer alloc.free(pubkey_bytes);

    const secret_key = try ParseEddsaKey.parseSecretKeyDer(prikey_bytes);
    const public_key = try ParseEddsaKey.parsePublicKeyDer(pubkey_bytes);

    const msg = "test-data";

    var sk = try Ed25519.KeyPair.fromSecretKey(secret_key);

    const sig = try sk.sign(msg[0..], null);
    const signed = sig.toBytes();

    try testing.expectEqual(true, signed.len > 0);

    const sig2 = Ed25519.Signature.fromBytes(signed);
    try sig2.verify(msg, public_key);
}

test "mldsa" {
    const alloc = testing.allocator;

    const prikey = 
        \\-----BEGIN PRIVATE KEY-----
        \\MDQCAQAwCwYJYIZIAWUDBAMSBCKAIBbRB15gndF8gEtIQokaAYvOTNfW9a5U3mt
        \\hqjNJjkVN
        \\-----END PRIVATE KEY-----
        ;
    const pubkey = 
        \\-----BEGIN PUBLIC KEY-----
        \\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
        \\-----END PUBLIC KEY-----
        ;

    const secret_key = try ParseMLDSA65Key.parseSecretKeyPEM(alloc, prikey);
    const public_key = try ParseMLDSA65Key.parsePublicKeyPEM(alloc, pubkey);

    const msg = "test-data";

    var sk = try mldsa.MLDSA65.KeyPair.fromSecretKey(secret_key);

    const sig = try sk.sign(msg[0..], null);
    const signed = sig.toBytes();

    try testing.expectEqual(true, signed.len > 0);

    const sig2 = try mldsa.MLDSA65.Signature.fromBytes(signed);
    try sig2.verify(msg, public_key);
}
