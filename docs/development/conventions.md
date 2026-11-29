# Conventions

## Code style

Editors can use [`.editorconfig`](../../.editorconfig) for whitespace settings.
[`.clang-format`](../../.clang-format) defines the C++ style. Use a recent
clang-format, such as the one your distribution or LLVM provides. These
commands check and apply the style to the tracked C++ files from the
repository root.

```sh
git ls-files -z -- '*.cpp' '*.hpp' | xargs -0 clang-format --dry-run --Werror
git ls-files -z -- '*.cpp' '*.hpp' | xargs -0 clang-format -i
```

CI checks formatting with the clang-format version pinned in the
[CI workflow](../../.github/workflows/ci.yml). If another version formats
differently, follow CI and update the pin when moving to a newer release.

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
