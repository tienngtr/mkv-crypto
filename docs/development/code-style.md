# Code style

Editors can use [`.editorconfig`](../../.editorconfig) for whitespace settings.
[`.clang-format`](../../.clang-format) defines the C++ style. Use clang-format
**18.1.8** to match CI. These commands install the formatter in an isolated
environment and check the tracked C++ files from the repository root.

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
