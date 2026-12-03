# Repository Guidelines

## Documentation

Start with [CONTRIBUTING.md](CONTRIBUTING.md) for build, test, benchmark, and
style guides. Use the [README](README.md) for library integration and API usage.

## Working in the codebase

- Read [reading the code](docs/development/reading-the-code.md) for how the
  specification's steps and the standard techniques map onto the source,
  and follow its names.
- For API or dispatch changes, trace calls from [`include/mkv/gcm.hpp`](include/mkv/gcm.hpp)
  through [`src/gcm/gcm.cpp`](src/gcm/gcm.cpp), [`src/gcm/seal_open.cpp`](src/gcm/seal_open.cpp),
  [`src/engine/engine.hpp`](src/engine/engine.hpp) and
  [`src/arch/dispatch.hpp`](src/arch/dispatch.hpp) to the affected backends.
  See the [source layout](docs/development/backends.md#source-layout) for
  where new modes and architectures go.
- Before optimizing, read [performance work](docs/development/performance.md)
  for what was already tried, and add the results of each experiment there.
- For cryptographic changes, review the [timing properties](docs/development/backends.md#timing-properties)
  and follow the [backend validation guide](docs/development/build-and-test.md#backend-validation).
- Put regression cases in the matching `tests/*_test.cpp` file, with failure
  messages specific to the behavior. Follow the portable test subset in the
  [unit test guide](docs/development/build-and-test.md#unit-tests). Use [`tests/consumer/`](tests/consumer/)
  for CMake integration cases.
