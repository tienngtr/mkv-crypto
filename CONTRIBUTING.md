# Contributing to MKV Crypto

## Formatting and tests

Editors can use [`.editorconfig`](.editorconfig) for whitespace settings.
[`clang-format`](.clang-format) defines the C++ style. Use version **18.1.8**
to match CI. These commands install the formatter in an isolated environment
and check the tracked C++ files from the repository root.

```sh
mkv_format_env=$(mktemp -d)
python3 -m venv "$mkv_format_env"
"$mkv_format_env/bin/python" -m pip install --only-binary=:all: clang-format==18.1.8
git ls-files -z -- '*.cpp' '*.hpp' |
  xargs -0 "$mkv_format_env/bin/clang-format" --dry-run --Werror
```

To apply the formatter, run the same file selection with `-i`.

```sh
git ls-files -z -- '*.cpp' '*.hpp' |
  xargs -0 "$mkv_format_env/bin/clang-format" -i
```

Build and test on x86-64 Linux with a C++20 compiler.

```sh
cmake -S . -B build -DCMAKE_BUILD_TYPE=Release -DBUILD_TESTING=ON
cmake --build build --parallel
ctest --test-dir build --output-on-failure
```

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
