// SPDX-FileCopyrightText: 2026 The mkv-crypto contributors
// SPDX-License-Identifier: MIT
#ifndef INCLUDED_FIXTURES_HPP_ztxDZ4
#define INCLUDED_FIXTURES_HPP_ztxDZ4

// Synthetic regression fixtures generated independently of this code.
struct Fixture {
    unsigned size;
    const char* ciphertext;
    const char* tag;
};

constexpr Fixture fixtures[] = {
    {0, "", "68be2a205d4f4cbf97f509e8e359fc02"},
    {16, "e6bc203efe537715c10e638ee7e22e31", "6dde987df9ea234f42b1aa2bad5b8b24"},
    {37,
     "e6bc203efe537715c10e638ee7e22e3183fc7ed52427e431a46d0f0fae6ab73d19bea5f7"
     "50",
     "df38df2c6a052778de96e4022f6cc137"},
    {545,
     "e6bc203efe537715c10e638ee7e22e3183fc7ed52427e431a46d0f0fae6ab73d19bea5f7"
     "5094af94abefd9b275191fec78334a68dc81f6ffd0681a0f1dc39c8f0bee62331f3776e7"
     "f00116974c79755b66bb48a3160e2417890ac3aa57dfa29d9d533d1a87ab944ba7ecf117"
     "a5fa927476c9c708ab67ff364afec7697524daaed068899246c1ed6b67354fd5ca2ce174"
     "4fbd2c591ee499b1add625fb88641238d7ad4346dfdef05c284e9b2c34c56e08e4a547a7"
     "fa2b4429dbee69a34825d32ceb33364e25999e5845eee0b6b2bdaa4862ca7f840ab28dad"
     "f30431ad407e370e59d4365eb8f672b6817e437161ee60e40a29fc907ae4a3dde7b4d240"
     "bfe84299cec73185bc8ed157b5f81ce390fc4ae745cf6895e30f8d2fa9bb22c1254aa466"
     "b293aa584f0accf5c4de95579abc17bcbb39e8c225890d9a056a0ab8cef03588d966b43a"
     "d26fc0f5dda9dc9cc534233eb4ac56ce33d5272a7d73be615ac133c314372c8593217d1e"
     "0e79a9ad0f43972d14a6f68a227dd7946bd599d3dcb4ecbc06d88b8baabbb52682c20e50"
     "227a1f82d4ef1f49bbd1132f25e1652176a988899b3adafb3f70a7e22c6589f2e3f424a9"
     "4cd0630093be514f4fd01b988eb418bf1157653a061d890c2c6701b47c5a87b9cdf13e12"
     "9c6f32aad087d642feaa4241d0d5275b1713304d27a6777ba466fb9e0b37868379489528"
     "b52ec2082905f70cf353b068b32b0aca98976718ad1afee58b698f9404e4ee29f14a243d"
     "dccbcd3f9c",
     "264850b81d3f837e29a4fde6be75af01"},
};

#endif // INCLUDED_FIXTURES_HPP_ztxDZ4
