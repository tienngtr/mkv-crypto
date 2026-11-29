# Repository Guidelines

## Documentation

Start with [CONTRIBUTING.md](CONTRIBUTING.md) for build, test, benchmark, and
style guides. Use the [README](README.md) for library integration and API usage.

## Working in the codebase

- For API or dispatch changes, trace calls from [`include/mkv/gcm.hpp`](include/mkv/gcm.hpp)
  through [`src/gcm.cpp`](src/gcm.cpp) to the affected backends.
- For cryptographic changes, review the [timing properties](docs/development/backends.md#timing-properties)
  and follow the [backend validation guide](docs/development/build-and-test.md#backend-validation).
- Put regression cases in [`tests/test.cpp`](tests/test.cpp) with failure
  messages specific to the behavior. Use [`tests/consumer/`](tests/consumer/)
  for CMake integration cases.
