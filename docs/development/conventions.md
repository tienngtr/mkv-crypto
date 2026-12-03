# Conventions

## Code style

Editors can use [`.editorconfig`](../../.editorconfig) for whitespace settings.
[`.clang-format`](../../.clang-format) defines the C++ style: LLVM style with
four-space indents and 100 columns, blank lines inside namespaces and
before each function or class (above its comment), and includes grouped as
the file's own header, project headers, `<mkv/...>`, third-party libraries,
system C headers and the C++ standard library. Use clang-format 20 or later,
since older versions reject `WrapNamespaceBodyWithEmptyLines`. These
commands check and apply the style to the tracked C++ files from the
repository root.

```sh
git ls-files -z -- '*.cpp' '*.hpp' '*.inc' | xargs -0 clang-format --dry-run --Werror
git ls-files -z -- '*.cpp' '*.hpp' '*.inc' | xargs -0 clang-format -i
```

A braced list that does not fit on one line breaks after its opening
brace, is indented like a block and closes on a line of its own. End it
with a trailing comma to put one element per line, as for an engine's
designated initializers.

clang-format separates functions and classes with blank lines, but not
variable definitions. Put a blank line between multi-line definitions,
and between them and a group of one-line definitions, where that makes
the groups easier to read, as for the batch tables in
`src/arch/x86/dispatch.cpp`.

CI checks formatting with the clang-format version pinned in the
[CI workflow](../../.github/workflows/ci.yml). If another version formats
differently, follow CI and update the pin when moving to a newer release.

### License comments

The repository follows the [REUSE specification](https://reuse.software/spec/),
and CI runs `reuse lint`. Start every source, build and configuration file
with its copyright and license in SPDX tags, in the file's comment syntax,
before a header's include guard:

<!-- REUSE-IgnoreStart -->
```cpp
// SPDX-FileCopyrightText: 2026 The mkv-crypto contributors
// SPDX-License-Identifier: MIT
```

Use `#` for CMake, YAML, Python and shell scripts. Code or data taken from
elsewhere keeps its own copyright and license: add an
`SPDX-FileCopyrightText` line for its authors, as `src/gcm/ghash_portable.cpp`
does for BearSSL, and use its license identifier, as
`tests/wycheproof_aes_gcm.hpp` does for Apache-2.0. Put the license text in
`LICENSES/` (`reuse download <identifier>`). Files that cannot hold
comments, such as fuzz corpora, JSON and CSV, and Markdown documents get
their tags from [`REUSE.toml`](../../REUSE.toml).
<!-- REUSE-IgnoreEnd -->

### Header guards

Use include guards instead of `#pragma once`, which is not part of standard
C++. Name the guard `INCLUDED_`, then the header path in upper case with
every other character replaced by `_`, then `_` and six random letters or
digits. Public header paths start at `mkv/`, and internal and test header
paths start below `src/` or `tests/`. Close the guard with a comment.
Files meant to be included more than once, or once per configuration with
a macro set before them, such as `src/arch/arm64/neon_kernels.inc`, end in
`.inc` and have no guard.

<!-- REUSE-IgnoreStart -->
```cpp
// SPDX-FileCopyrightText: 2026 The mkv-crypto contributors
// SPDX-License-Identifier: MIT
#ifndef INCLUDED_MKV_GCM_HPP_8S93HA
#define INCLUDED_MKV_GCM_HPP_8S93HA
...
#endif // INCLUDED_MKV_GCM_HPP_8S93HA
```
<!-- REUSE-IgnoreEnd -->

## Names

Name the cipher's steps and keys as the MKV specification does (SubCells,
MixWords, XWords, round, RKᵢ), and techniques by their names in the
literature or in established libraries, such as xtime, bitslicing or
aggregated reduction. Add a technique the code adopts to
[reading the code](reading-the-code.md), with a reference.

## Commit messages

- Use an imperative subject of up to 72 characters.
- For changes that need context, add a blank line and a body wrapped at
  72 columns. Explain why the change is needed and note relevant tradeoffs
  and verification. Keep literal commands, URLs, and Git trailers intact if
  they need a longer line.
- Keep each commit focused. A subject alone is enough for a small change
  when the reason is clear from the subject.

```text
Speed up AVX2 GCM packet processing

Inline the cached CTR kernel to remove per-word calls and repeated
table loads. Offer a fast-reject build for workloads with forged
packets.

Check reference vectors and benchmark 1,400-byte packets on Ryzen.
```
