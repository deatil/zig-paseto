const std = @import("std");
const json = std.json;
const Random = std.Random;
const Allocator = std.mem.Allocator;

pub const ecdsa = std.crypto.sign.ecdsa;
pub const Ed25519 = std.crypto.sign.Ed25519;
pub const EcdsaP384Sha384 = ecdsa.EcdsaP384Sha384;
pub const MLDSA44 = std.crypto.sign.mldsa.MLDSA44;
pub const MLDSA87 = std.crypto.sign.mldsa.MLDSA87;

pub const rsa = @import("zig-rsa");
pub const parser = @import("parser.zig");
pub const utils = @import("utils.zig");
pub const Token = @import("token.zig").Token;
pub const Validator = @import("validator.zig").Validator;

pub const v1 = @import("v1.zig");
pub const v1_local = @import("v1_local.zig");
pub const v1_public = @import("v1_public.zig");

pub const v2 = @import("v2.zig");
pub const v2_local = @import("v2_local.zig");
pub const v2_public = @import("v2_public.zig");

pub const v3 = @import("v3.zig");
pub const v3_local = @import("v3_local.zig");
pub const v3_public = @import("v3_public.zig");

pub const v4 = @import("v4.zig");
pub const v4_local = @import("v4_local.zig");
pub const v4_public = @import("v4_public.zig");

pub const v5 = @import("v5.zig");
pub const v5_local = @import("v5_local.zig");
pub const v5_public = @import("v5_public.zig");

pub const v6 = @import("v6.zig");
pub const v6_local = @import("v6_local.zig");
pub const v6_public = @import("v6_public.zig");

pub const V1Local = Paseto(v1_local.V1Local, []const u8, []const u8);
pub const V1Public = Paseto(v1_public.V1Public, rsa.SecretKey, rsa.PublicKey);

pub const V2Local = Paseto(v2_local.V2Local, []const u8, []const u8);
pub const V2Public = Paseto(v2_public.V2Public, Ed25519.SecretKey, Ed25519.PublicKey);

pub const V3Local = Paseto(v3_local.V3Local, []const u8, []const u8);
pub const V3Public = Paseto(v3_public.V3Public, EcdsaP384Sha384.SecretKey, EcdsaP384Sha384.PublicKey);

pub const V4Local = Paseto(v4_local.V4Local, []const u8, []const u8);
pub const V4Public = Paseto(v4_public.V4Public, Ed25519.SecretKey, Ed25519.PublicKey);

pub const V5Local = Paseto(v5_local.V5Local, []const u8, []const u8);
pub const V5StdLocal = Paseto(v5_local.V5StdLocal, []const u8, []const u8);
pub const V5Public = Paseto(v5_public.V5Public, MLDSA87.SecretKey, MLDSA87.PublicKey);

pub const V6Local = Paseto(v6_local.V6Local, []const u8, []const u8);
pub const V6StdLocal = Paseto(v6_local.V6StdLocal, []const u8, []const u8);
pub const V6Public = Paseto(v6_public.V6Public, MLDSA44.SecretKey, MLDSA44.PublicKey);

pub const Error = error{
    PasetoTokenInvalid,
    PasetoTokenAlgoInvalid,
};

// jwt claims struct
pub const JWTClaims = struct {
    // Issuer
    iss: ?[]const u8 = null,
    // Issued At
    iat: ?i64 = null,
    // Expiration Time
    exp: ?i64 = null,
    // Audience
    aud: ?[]const u8 = null,
    // Subject
    sub: ?[]const u8 = null,
    // JWT ID
    jti: ?[]const u8 = null,
    // Not Before
    nbf: ?i64 = null,
};

var prng = Random.DefaultPrng.init(12345678);
const defaultRandom = prng.random();

pub fn Paseto(comptime Encoder: type, comptime EncodeKeyType: type, comptime DecodeKeyType: type) type {
    return struct {
        alloc: Allocator,
        random: Random,
        encoder: Encoder,
        message: []const u8 = "",
        footer: []const u8 = "",
        implicit: []const u8 = "",

        const Self = @This();

        pub fn init(alloc: Allocator) Self {
            return .{
                .alloc = alloc,
                .random = defaultRandom,
                .encoder = Encoder.init(alloc),
            };
        }

        pub fn deinit(self: *Self) void {
            self.alloc.free(self.message);
            self.alloc.free(self.footer);
            self.alloc.free(self.implicit);
        }

        pub fn alg(self: Self) []const u8 {
            return self.encoder.alg();
        }

        pub fn withRandom(self: *Self, random: Random) void {
            self.random = random;
        }

        pub fn withMessage(self: *Self, message: []const u8) !void {
            self.message = try self.alloc.dupe(u8, message);
        }

        pub fn setMessage(self: *Self, message: anytype) !void {
            self.message = try utils.jsonEncode(self.alloc, message);
        }

        pub fn withFooter(self: *Self, footer: []const u8) !void {
            self.footer = try self.alloc.dupe(u8, footer);
        }

        pub fn setFooter(self: *Self, footer: anytype) !void {
            self.footer = try utils.jsonEncode(self.alloc, footer);
        }

        pub fn withImplicit(self: *Self, implicit: []const u8) !void {
            self.implicit = try self.alloc.dupe(u8, implicit);
        }

        pub fn setImplicit(self: *Self, implicit: anytype) !void {
            self.implicit = try utils.jsonEncode(self.alloc, implicit);
        }

        pub fn getMessage(self: Self) !json.Parsed(json.Value) {
            return utils.jsonDecode(self.alloc, self.message);
        }

        pub fn getMessageT(self: Self, comptime T: type) !json.Parsed(T) {
            return utils.jsonDecodeT(T, self.alloc, self.message);
        }

        pub fn getMessageRaw(self: Self) ![]const u8 {
            return self.alloc.dupe(u8, self.message);
        }

        pub fn getFooter(self: Self) !json.Parsed(json.Value) {
            return utils.jsonDecode(self.alloc, self.footer);
        }

        pub fn getFooterT(self: Self, comptime T: type) !json.Parsed(T) {
            return utils.jsonDecodeT(T, self.alloc, self.footer);
        }

        pub fn getFooterRaw(self: Self) ![]const u8 {
            return self.alloc.dupe(u8, self.footer);
        }

        pub fn getImplicit(self: Self) !json.Parsed(json.Value) {
            return utils.jsonDecode(self.alloc, self.implicit);
        }

        pub fn getImplicitT(self: Self, comptime T: type) !json.Parsed(T) {
            return utils.jsonDecodeT(T, self.alloc, self.implicit);
        }

        pub fn getImplicitRaw(self: Self) ![]const u8 {
            return self.alloc.dupe(u8, self.implicit);
        }

        pub fn getEncoder(self: Self) Encoder {
            return self.encoder;
        }

        // encode paseto token
        pub fn encode(self: *Self, encode_key: EncodeKeyType) ![]const u8 {
            const encoded = try self.encoder.encode(self.random, self.message, encode_key, self.footer, self.implicit);
            defer self.alloc.free(encoded);

            var t = Token.init(self.alloc);
            try t.withHeader(self.encoder.alg());
            try t.withClaims(encoded);
            try t.withFooter(self.footer);

            defer t.deinit();

            const encoded_string = try t.encode();
            return encoded_string;
        }

        // decode paseto token
        pub fn decode(self: *Self, token_string: []const u8, decode_key: DecodeKeyType) !void {
            var t = try self.parse(token_string, decode_key);
            defer t.deinit();
        }

        // parse token string
        pub fn parse(self: *Self, token_string: []const u8, decode_key: DecodeKeyType) !Token {
            var t = Token.init(self.alloc);
            t.parse(token_string);

            if (t.getPartCount() < 3 or t.getPartCount() > 4) {
                defer t.deinit();
                return Error.PasetoTokenInvalid;
            }

            const header = try t.getHeaderRaw();
            defer self.alloc.free(header);

            if (!utils.eql(header, self.encoder.alg())) {
                defer t.deinit();
                return error.PasetoTokenAlgoInvalid;
            }

            const claims = try t.getClaims();
            defer self.alloc.free(claims);

            const footer = try t.getFooterRaw();
            defer self.alloc.free(footer);

            const decoded = self.encoder.decode(claims, decode_key, footer, self.implicit) catch |err| {
                defer t.deinit();
                return err;
            };

            self.alloc.free(self.message);
            self.alloc.free(self.footer);

            self.message = decoded;
            self.footer = try self.alloc.dupe(u8, footer);

            return t;
        }

        // validator message
        pub fn validator(self: Self) !Validator {
            const msg = try self.getMessage();

            return Validator.init(msg, .{});
        }
    };
}

test {
    _ = @import("paseto_test.zig");
}
