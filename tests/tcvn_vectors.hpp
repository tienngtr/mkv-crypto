// SPDX-FileCopyrightText: 2026 The mkv-crypto contributors
// SPDX-License-Identifier: MIT
#ifndef INCLUDED_TCVN_VECTORS_HPP_Wq7cN2
#define INCLUDED_TCVN_VECTORS_HPP_Wq7cN2
// MKV-128 test vectors from TCVN 14263:2024, Annex A.

namespace mkv::test::tcvn {

// A.1.3: MKV-128 with a 256-bit key.
inline constexpr const char* a13_key =
    "000102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f";
inline constexpr const char* a13_plaintext = "ffeeddccbbaa99887766554433221100";
inline constexpr const char* a13_ciphertext = "893f15625e29414002725c12781a7a34";

// Round keys K_0^0, K_0^1, K_1^0, ..., K_8^1, K_post.
inline constexpr const char* a13_round_keys[] = {
    "000102030405060708090a0b0c0d0e0f", "0245745ddfea1357def521118ba49ce0",
    "9170ca680a941246124b5c6df786756c", "b9b8ed28c66fe79679a50cf67f6aa785",
    "cc3be6a52cded32d852977c1db3898d0", "86705e6d604f091cc65988a976759eb4",
    "33256f80713e800227a8ca326d7d9cee", "889def558db00e71cfb7443252036f3c",
    "55b49f356ad25fa8b4b0cbba2bf161e4", "598baea429b0cbb02cb63265de5bd360",
    "492ac6c4d6d03a6a258090f595343f43", "f1f54620035e950ee52f66f60234c35e",
    "6fd2330a776992e14674cfda797a30d7", "80d8f11b2c5d802097eb3972a03bf5f2",
    "78e511691742843a82d2faa0cacb9418", "7cdf75e2efdd3b909469d0159845e7a8",
    "69a6fa5a1a013f02d9b65c1342adad75", "5e6ccf40c7eb8fc13d321ba1251297ed",
    "f1c80eaef2dd216fd182f2002c83a271",
};

} // namespace mkv::test::tcvn

#endif // INCLUDED_TCVN_VECTORS_HPP_Wq7cN2
