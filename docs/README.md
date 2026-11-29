# Public references

## MKV specification

- N. B. Cuong and D. V. Truong, *Encryption algorithms – Block cipher MKV*.
  Internet-Draft `draft-nbcuong-mkv-block-cipher-00`, July 2026, work in
  progress. See [Test vectors](#test-vectors) for its errors.
  [Local text](draft-nbcuong-mkv-block-cipher-00.txt) ·
  [IETF archive](https://www.ietf.org/archive/id/draft-nbcuong-mkv-block-cipher-00.html) ·
  [Draft status](https://datatracker.ietf.org/doc/draft-nbcuong-mkv-block-cipher/)
- *TCVN 14263:2024*, Vietnam's national MKV block cipher standard. Annex A
  gives test vectors for all six variants, with every round key and the
  state after each step. The standard is not freely redistributable, so it
  is not part of this repository.
  [VSQI catalog](https://tieuchuan.vsqi.gov.vn/tieuchuan/view?sohieu=TCVN+14263%3A2024)

The local draft is the unmodified IETF text. Its own copyright notice and
[IETF Trust terms](https://trustee.ietf.org/documents/trust-legal-provisions/tlp-5/)
apply to that file. Its SHA-256 is
`0d7690796a43e6c17f54701ca5033273ccacc52ef46457b49b033f1582af1be9`.
The repository's MIT license applies to the project source.

### Test vectors

The block cipher test vectors in this repository come from TCVN
14263:2024. The Internet-Draft describes the same algorithm, but its
Appendix A test vectors are incorrect, and its displayed M₄ matrix has a
typo: `0x0C` for two entries that its component-wise definition and the
standard give as `0x0D`.

## Design paper

B. C. Nguyen, V. L. Nguyen, T. A. Nguyen, S. N. Tran, D. L. Tran and
D. L. Hoang, *MKV: a new block cipher for the post-quantum cryptography
transition*, Mathematical Aspects of Cryptography, 16(2), 113–138, 2025.
The paper describes the cipher's design and includes implementation
experiments. The publisher provides the full-text PDF on Math-Net.
[Math-Net article and PDF](https://www.mathnet.ru/eng/mvk497) ·
[DOI 10.4213/mvk497](https://doi.org/10.4213/mvk497)

## GCM

M. Dworkin, *Recommendation for Block Cipher Modes of Operation:
Galois/Counter Mode (GCM) and GMAC*, NIST SP 800-38D, 2007.
Sections 6–7 describe GHASH and the authenticated encryption construction.
[NIST publication](https://csrc.nist.gov/pubs/sp/800/38/d/final)

The AES-GCM test vectors come from the NIST Cryptographic Algorithm
Validation Program (CAVS 14.0 GCM files).
[CAVP block cipher modes](https://csrc.nist.gov/projects/cryptographic-algorithm-validation-program/cavp-testing-block-cipher-modes)
