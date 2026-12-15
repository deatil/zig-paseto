const std = @import("std");
const crypto = std.crypto;
const testing = std.testing;
const Allocator = std.mem.Allocator;

const utils = @import("utils.zig");
const parser = @import("parser.zig");

pub const MLDSA65 = std.crypto.sign.mldsa.MLDSA65;

pub const V5Public = EncodeV5Public("v5.public");

pub fn EncodeV5Public(comptime name: []const u8) type {
    return struct {
        alloc: Allocator,

        const Self = @This();

        const public_prefix = name ++ ".";
        const encoded_length = MLDSA65.Signature.encoded_length;

        pub fn init(alloc: Allocator) Self {
            return .{
                .alloc = alloc,
            };
        }

        pub fn alg(self: Self) []const u8 {
            _ = self;
            return name;
        }

        // Sign a message (m) with the private key (sk).
        // PASETO v5 public signature primitive.
        pub fn encode(self: Self, r: std.Random, msg: []const u8, key: MLDSA65.SecretKey, f: []const u8, i: []const u8) ![]u8 {
            _ = r;

            // Compute pre-authentication message
            const m2 = try utils.preAuthEncoding(self.alloc, &[_][]const u8{ public_prefix, msg, f, i });
            defer self.alloc.free(m2);

            var secret_key = try MLDSA65.KeyPair.fromSecretKey(key);

            const sig = try secret_key.sign(m2[0..], null);
            var siged = sig.toBytes();

            // Combine message + sign for base64 encoding
            var out = try self.alloc.alloc(u8, msg.len + encoded_length);
            @memcpy(out[0..msg.len], msg[0..]);
            @memcpy(out[msg.len..][0..siged.len], siged[0..]);

            return out;
        }

        // PASETO v5 signature verification primitive.
        pub fn decode(self: Self, encoded: []const u8, key: MLDSA65.PublicKey, f: []const u8, i: []const u8) ![]u8 {
            if (encoded.len < encoded_length) {
                return error.PasetoIncorrectTokenFormat;
            }

            // Extract components
            const m = encoded[0 .. encoded.len - encoded_length];
            const s = encoded[encoded.len - encoded_length ..];

            // Compute pre-authentication message
            const m2 = try utils.preAuthEncoding(self.alloc, &[_][]const u8{ public_prefix, m, f, i });
            defer self.alloc.free(m2);

            var signed: [encoded_length]u8 = undefined;
            @memcpy(signed[0..], s);

            const sig = try MLDSA65.Signature.fromBytes(signed);
            sig.verify(m2, key) catch {
                return error.PasetoInvalidTokenSignature;
            };

            return self.alloc.dupe(u8, m);
        }
    };
}

test "V5Public EncryptDecrypt" {
    const alloc = testing.allocator;
    const e = V5Public.init(alloc);

    const alg = e.alg();
    try testing.expectEqualStrings("v5.public", alg);

    const msg = "test-data";
    const f = "test-f";
    const i = "test-i";

    const kp = MLDSA65.KeyPair.generate(testing.io);

    var prng = std.Random.DefaultPrng.init(1234);

    const encoded = try e.encode(prng.random(), msg, kp.secret_key, f, i);
    defer alloc.free(encoded);

    // try testing.expectFmt("000", "{x}", .{encoded});
    try testing.expectEqual(true, encoded.len > 0);

    const res = try e.decode(encoded[0..], kp.public_key, f, i);
    defer alloc.free(res);

    try testing.expectFmt(msg, "{s}", .{res});
}

test "V5Public fail" {
    const alloc = testing.allocator;

    {
        const pubkey = 
            \\-----BEGIN PUBLIC KEY-----
            \\MIIHsjALBglghkgBZQMEAxIDggehAKwspNFm+PcvJLc8ZtLLVt+g11TsdFEAtN1
            \\5TgJVlqfBqTWwpsORLb3AONlXRgokIItLJqjSTlCTtFdFPXuSrenf4QiJh/Rg4g
            \\fnN2wrSHzbMS2+uDva85RE9ghUAIvLv1QnD5nC5Nm3YH8ppQXnYSZIfiqW8AoWt
            \\0r5MQo87R74X4+Lp2KwFqosiXAQHgQ1sf8p08pKaekeNdpThCHly5MQTafTImNd
            \\wov2s1v/tOq1u2jFbROh0TnBOMR0SvD2jmcdD1kHt4sRgHgzPq/YSKXMimPX7EE
            \\ZABF9bDFpMsZgYyFQ6ZBTkpPqg6zms4YgDltEzn22XHE8bpNHAsmsUlYFATyrLx
            \\IGQ865ZooiqaDma/f8TsJSBG0cbrokGqDuSX2+TuYUL28yGKhZL+LzjCoOetxzI
            \\HfsiFNhNNPy65X9VO2c5rH2GoSGnY51rJS7RlnzvP0UuRsHGBCT8+eZKkJFv5Qy
            \\TsdUwBH4hm4FUG4s+vOA2xrM7LayWPLki0yfeUN2+Ndq1U/Zb4/w9hM4bSt+G0b
            \\Lb/OHR/TXtsrnGxd4xF4XBqOhO+7eMo1nyfPV9Ya3LKEcXPTS5XYVP589u6uCeZ
            \\g8uYH37FKA5ByS7/QCD6Jk1RX2XXfGIG6t3HwgbiY32U5+QYWfGYdiU/SpyN8rC
            \\SgAXyttFpquZmcWpGluVt9k8jXMpn5UfR9r9OwLOULcZFC7ikpLy8GLiYNc4Ac8
            \\eeBLWI2pgBJT+AWGow02W+8mhYqne+FSFT/Pt+RC36/iWH2blldbxoHD6pS0Cyl
            \\XAoN3NCz+xWqpNNGn+d5KBLmsHNqfBZs2CSbanWqMy5U1fRUxfooGWSG1FDdp0Z
            \\zcexB+2zj9XMUNGv8J22RroPpzP5LSZW5hIoXTA6ZR4ZBI6M7BhcpjBoo9oKJT0
            \\OdFAoYcwhuG89NhkS5rVr20KnYU5E1BOwnbpGuWJVRP66H6EeI+ZTJwE3nPA8o3
            \\++HNxsojwr5oUOEV97V3F+bRrPKK17BbEeio83YBh0SONf+avT5S8oNDOrp/ENE
            \\zZrfyXXU3aKDYyKRgiUvb+jvtBgJ1/3feGX5zlJEfN+SxWGn4BlgLROXkGfZHsY
            \\/iSeXaLqGbP7pvQRgbVK1gQpJ0gGyD1/GVYhWOlxtgraOyklT/1hdgp873VJ1Q/
            \\9p4jA+rIJfJaWnTDLWyl8EqLtJO+BsPnruPD4UVB/b3DEX6FO7+ywPe5jDLzY0K
            \\2MKGgDC1aEKoivoq5dBHlxcfCMnbk/1oVafSduqWocQIEzGNzUqHJYO0Kr3RAho
            \\nEiXlaJ6R8ulUoxU+GA4UsBEPRiOYfbrgYA8odkLlNXrQEX95iDUEygi/mZcHFp
            \\0v4Cpj0ivN4prd3lzdFE3LMmab6B74nUVa/+zpBVv6i/II2ZUnP9GZMfnUq070U
            \\z40pwV6aCUZWXdz4GMsfA4AZxsVYrebNISAtoS7TSn/YSP4cPe/Cm+wFEEEkBUv
            \\fRbJIV1Xy8ssN9isMT01aZudjuAsW7SKjEbYIsmUcThlSAKFhKLlvVVSzG9nu4R
            \\kb7Z6hhq67gVf8dauJrmj2+zotS+vt/hOYAmh23Gwhzr6DJ7fdmx2jvKX5QWamH
            \\QJ84WqqfzLuGzXpMOtR4/r/9hQIAo9EFOygWMiIB8HGvACK6Cq9tMLF87gDgwo3
            \\7igERAEEvKNIBHPjlNTi5riQ2cpvd4qbdPefIV2EjAFQHpCebr2SI2DOqN4u06g
            \\QOUng2xe9cF3tzpYefs10jHzzJStEHCDdZB/v+Ghq/WZdu+fjl4cd28JK+W3/PR
            \\jMkqLpy9IJkNQMgUeACxcCKHusTuGO3wYpLGA3j42M8/iLs0XdBfFNb3QkLayY7
            \\wqbNqcrs/QthFsJJFqotooxKXrcD30ZGo17kmUMEkYNAnztuHsFvjyH3yhww8rN
            \\YyFLUbwzvesRSJc0D+rQduqYbSUYtj2/8Po11KXZgPXiO1Q+i422V4A2VLxzB41
            \\finw4UhAShmDhZmqU0S4VtCFXq6ID9RiqqWm5oN7FopxHiD+/S+0ule4lZLmRad
            \\siJ1v5jQU+KME19UNEYpTB707jmwDbN4mKYhTXh0Hl/NYN1BZqiW9XzwbGqPXeI
            \\qD8Oyg5H2wuzGRhtWL5sWfCJcyMrqCVLEe2qIS9/3JKsq5VJvLoOHR2PtoHSbou
            \\igzf63jAsvBgTRCgcKYYOX+z6XFWUIwXTVJXySz+gFGOrCI6DpONdSDdF/tbmLs
            \\//a6TSdARpYPASc2ohxXKFgEyd9eAZXFBjzw8MyhJm/Fz4TgFqqAIrI1QGBvZAj
            \\hSNAZfvNP15neevaOlxE4R5ZL2RUDXyg71OMSrnKtfluE2PoZOvVVGjDlHbywC+
            \\va2jGydw6zbFq0FnN0LRyMzT+lorV58V4PBgEbrwYWH5HT4dk5XAgyeKZQtx722
            \\DueOYV/m0BIx4MIF4KvDI2eRBbQUxJul1XoE1/Z1unL5CWFUHSVPwVPOF7AJ8kQ
            \\ZjIi4zq+C0KEAc6C2oXkGH8jSbtaToGCTVyljDc2VOdgLpwB6Ul4H9Hc5KuuzgF
            \\93cAn/cq8+KnvHQac1VegdwVhKd/htVBnFlMSAVQjd7I9IbCD
            \\-----END PUBLIC KEY-----
            ;

        const f = "{\"kid\":\"zVhMiPBP9fRf2snEcT7gFTioeA9COcNy9DfgL1W60haN\"}";
        const i = "{\"test-vector\":\"4-S-3\"}";

        const encoded = 
            \\746573742d6461746133b24cce480b02ca65ebf583eb83d9f2f2805a1930a062df459ee57ec640f790ecea8acbd8e7967daa07a18e66e918822a2f07353a59accce45a1af8d88574fbc2a095144d6b1e2882cd7837241ceae538bc9803683defac36b6a85576d302917e968b857fd3d63c415a095098353ce343abbee34d39e29d35d3a73ca45ea4c845307c9ba692beb9f7c5bde9de086ba401a7c06a24b652b84ed769ce1d2a95090889653d05b46668f4df830aa249005b257a248074ee1e26836ad4d03d4c7fb314e201efa16337479922f34cb48177515fd1b056d8434aa389e31f06a63e85ed8e4908d166326142ad0d375643a326d819796bc1fe8809d111ae9ca7c3519064453fb94c4cc529d8dbb03dcae4bbf4e78c54e414722165d9a7ec8c38eefed11bad13bbd1ba57c36b96dd9099f3fce20a0562086364a367aa065d1489db27ccb122a0eaf1472c0d0cda61b74b4d820585e76d12977a0391c65e6f5cea239627d89ecf0909995d34fde85f7848975161368ebdbacf05582d073ea7ac51e19ae1d69b5fbdbe551d79f151c57216b1cc2c9c54bcb9056467f3d341e428d779636dde9f1086ba9b73c92a4a1c6ffa16840ff2512a2789d91324b4f28a3b96fcd880b66ea748ab976178ae708e2cf45235f564084008f4e775405e50483c640fa5bda2b969884c8561c91963679e5c9b3ef0561c73bac8e79452af8767c26667155486d0133ff38c6d0a2471bc90c7b136acd53bd475c18c4e139c3a023e2ee6ce1eb5fa54c599fe5b905cfa7f4af1d3e8b2fd531fff327bfeac1584310643545391b6edff5e7cf356838746667f70c073e605b771ca15900bff55faa982b6372322703ff16f66f456b674a4e9614a06dccf142244efffb1b56c94229afc6cb63b1fd2517a1c0ff64c6eefcd3c107c6976114642e21591b56e3a141dad9e4b62a306860e8db1db1081e8d2f0e7128cb3c3be97f0479fa3dcc2218ab32c8d890bab274ad82d63f6e69a2b46c202ce036dfae851a0ce1fbf8916e3ac3bfb85389c3522efa9ff77281c7ce4b496bef04f15412839cb802667d2e5459741b3e3c4ba1211dba844ae1f841f73bae6c32d04a79b4d43993a0c2d8bd35dd16a1c3ef70613bf23c224a02e10870173aff5de59c0b790c0fab3f8a9b60eb95ca4d03b8189502663720430df7aed6c24a2fc8581ab6a63c68c2898b352e8ac41dd745b7ee70c8757c27aa96c281659c68dfe9e5c54c9e336274f633fe6830cfdb6d0271b0fce38ca132686589372e18c7d4ed438d0cf1897962bbc6bd704bad0fd6d9067e49d167a51cb8c8a3c381ec2fd39f2546592e4b649f80adcb0e415f7609294ad401b3a8421b49c4638a20e7939535ad966afd58e70f6582e3cd9c27ed0a325eecfe0699cbe73ac82084e56ce13196b77bd7e71a4e6a375a7b29c476825b7d729ed8ca40fffdfa32e3a8e0fbdd566653948c3d3ec925088126aff00b520ccf874d2df011166207ef5f234e78bfd0927c9e88502259de3ac6e911ba6cf2ce88fc9d7adfc63c1b66547972067fcb6e1529214a98eab39993c8eac7a7638d9accd91c4aff240c7ea4507ddf5466e0c7278a86f5be5127b721b7216d5ee193c87b08f5990bfc1bcac45485cad92403bb7440752dd8a5f10e55ef35710babe5817f4c121a4fcfc73a43a75fd71f3545ed7acfa8c7102b8480f3dab6f1611e2857dcf54cff81b3a165c0146f87b321e401d4f0b8dce50dc89d49ae24f9e034c4f173a079f6f5353759405d76d329598e0268048dbb0f85cee3972252074e233a0276a1dc34ecb25079a4ce86bcedd59d2b0d2fad2f5119fe118400e02423962a1dd2931d8b20389516850e20d57e22ef7ada24ef989deef6f5f8a985b9643d91e2f59eba596de68b97c476f8ab049be6559ae3f1e7c0b3e8d862e54f8a80d920691f29efffe18dd314452341b999aed8324f33b6ecd032eeccf81a6892c4a092c8323842a444de2f5fb275ce8e177cc709f4d17aa1713970206735dae6ef7105a4b1960cd0b1a19fe3c6ee4d2487411b7f617b1886b2886d078d13af7a8cdfcd1c93c6ba79325197de3d98cecbd9cf64ce282006ce513e2d76873c1d9f266732fb0762db386c537b22f48cfc85aafbb0d4cf68ec162a49ec97f55723fe10d135a7222b518a56be8afe6c987585d94d3e89b00acd7e3f512da1edb15416a33f06419ccd28081d136e3bcecdf90b265b76d39ccce174594a7ed97f3b1ed9b382bbd3ad4add6af6dfc309030a602946c858936e9a84b5904cdab224a48e42df958bd05a5ce1a3e9fc6aa223bb7917899cfc5e072b8abe8fc1c5cebae1f1237bbed78d4e23d220d0c0457534089e07376211f877673be1cea2c1dda603239500ea088cdb087c8a7d9bdcedeb69c0eaa2301bcfa05b6a86dcd45ffbe408339f1e7abb65fa534b9cf3b7689a99218bd6e04799ca8bc367d66b7d1ef750d74dfff1289dfd35c60f17b0535c077194841605e06e4c59010f7dfeaddc89d02201b41ac7abca60e9ec2c2ed0e192392b40648786a919384b1f5cc827e3908199a0b6751c95e16b4a09e3823a01aebd958fc3d4d1404b5703e82ede4f582c83f71b435b46d057d442567e244f0d7330f89c08e4951b14ca667ca6fc66c4b7704764acc5b1fa539284ca92e754335dd67d9b098d5da7ed43b85c39b7dbbf8dbad73559a1cc2f8c86dad37b8353f2dc94a99bb10aae326ae84031b7fe96f595a2f1e842bfb71c58dd995fd5e209ece6c83be5e07d87ae97653d9e54be44f24398447cfbf9fee7081975f92b37567006d66a2338fece2d1ca95895039d04d7bc9bdf4c984a4db7c09c4f6034a8b40d53961f2044a0d3d78d4d4dd1da7b2509867d111976fd57ec1cd89c1a9eb6871825b15a3998607ab2921544705a8d7d2f61de12a7ffb056a4f855c383f106538f8c11c00883449525e736c4525e00a69444d8860691ee7aefdab455a66bc41e8e76875f3381eb07c2bd1a3282f6e699f7f37b6883cc123d2985c50933b1dbec3e61d0baa29f461d011768ea15bc0ee18e36c43a1b4f1ad4cd4fc8700fd40ec2b6fb4b105c2a6b500ae34aebeab382dbe7a24aeb9f13a0a8520880ce248815acd89805c1ae55e0325b68d6dcbb4e196629205115bd352e43191e9129b3caa87744dfb974142ea58cb0bd4e9b311c89006e2be682af528ae894354f328593e647389ff170ad5085514b51292eba81aa062d7a1fa85b5e9905734c1bc081dc99c282c6691d2886b85267d3ad1a46ffdbffd47963b9c0208bf2775ebce3bf85b124f6de1d92074b586937ee3bf727cc32b0c2bdc8211db62582283304623d5bcbe8d829b832d72e128807d55b53d295bd81a6c9f9533d611463e1587997cc29614488fa996bae19ee01e34552ce06048aa5f9137fba5e9a6657f50cf6f8fbe1087bd3d23ff85b28de950aecdd75de080097311710ca851a6e7ae39eb76ab26178ad9629f4e4be469cb4359f2a563dfc35cbed0eabee67361c0d9d5eaf8690ffcf1d14f4c378e7f29460cc34ca166628189e7352444beb48f2e9ac3d9435272cb40a9973024d8663c0fe5c5ac8a70ca18c494536fddfba2ff9ee51472699dec86805c32e3f897cf5854eb1356c5c6d9c49eb175de3ebabcc24c54fa68cfdc7b1b781fdc722b1a0fcd75124ec2fe02cd67bba73264d1db7cc4111240ecb77bad9c69ceb24caad74b56ce2712de997c8383fc70645abd10adce9961c1e14c89722e41e743ea825ad7bdc1b7f44ba5e5f6ba4801a3f0e060bc126ac508ce510c63571f37ee59beba75a2d92964a55e62ee51f40c43285c1c4cde9137a0eb4b139d94d19c9d489c98bf9871d8cd0f5214e16029b4c0a6579f5d18b66643ee2084fa502e30128a3e6ec549c339cd4fc424ccd6e4195d577b99e178bce2549abf7d7c1ae39257d79f6f485029687c86e1fb99f8ec1ad6b6228c731014ec26bf76173b120df8d3c8c1a8e4158ad5620f923f920c174c3495c5f36840558b7216d7ce3b5300a663b5f1442f3054d52d5f895b7087edfcc48a4471c5cc8e768dabdfbbdbeda3ac8cd83cfaeaa9a15aa43181dc090c36887290dd5c51c0c5147dfe959dc2f22a9e9af549db02e5e6e3d3abb17c56adf794904da89f70b70fe08ef01ea5f92dbec9a1cde99939ff82c7ef11a7c39f09c394e229789d80f3ac6e402ae6e4be579ccf9ee9437a17f20f58ce8e071aa5c08490c9870a429a6a4466f396fe3b524d663ed7ee1182c76d62b8234cc4d0ca3cb7cf1765b9b5d9ea08966f2af4316fdc89b57f0154bc3dfbbd0ec80c74d7a3a1128f76a06f9daa2a5be94d15cb111fad0696fd7dcd1d09631c21c4962f96c9dbabae8ee8a9cb5f55ac3630ff0b2d3af7500960b6092653a348b1a08057d5dfb5d71adb2b604ea41347c667afaba959835f043e2b4143d6887f00023ae129a277f2f93057315d7c18385e63e42ddd024f62a797a7b3b399965562be23abff8923c336416057aca62f53157362bcda69a3725bbbe48aac28263de60adca74eac992496e2c08c1a4e06bee53acbcfb48cdda7a0eec42e40f1115b93027de229b01bb33e1a202c931c4f6c78e0fa225983a1ccd72f507c9ed1f6154ee4f776777981859598c0000000000000000000000000000000000000000000040a10161a22
            ;

        var encoded2: [3318]u8 = undefined;
        const encoded3 = try std.fmt.hexToBytes(&encoded2, encoded);

        const public_key = try parser.ParseMLDSA65Key.parsePublicKeyPEM(alloc, pubkey);

        const e = V5Public.init(alloc);

        const res = e.decode(encoded3[0..], public_key, f, i);
        try testing.expectError(error.PasetoInvalidTokenSignature, res);
    }
}

