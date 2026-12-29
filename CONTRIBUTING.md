# Contributing to Carbon

This document explains how to set up a development build, the conventions the code follows, and
what a pull request needs before it can be merged.

## Contents

- [Code of conduct](#code-of-conduct)
- [Development setup](#development-setup)
- [Reporting bugs and requesting features](#reporting-bugs-and-requesting-features)
- [Making changes](#making-changes)
- [Code style](#code-style)
- [Conventions in the code base](#conventions-in-the-code-base)
- [Testing](#testing)
- [The C server](#the-c-server)
- [Pull requests](#pull-requests)
- [Where help is useful](#where-help-is-useful)
- [License](#license)

## Code of conduct

Be respectful in issues, reviews and pull requests. Criticise code, not people.

## Development setup

Carbon is developed on the `rust-kernel` branch as a Rust program: the kernel in `kernel/` and
mods, which are WebAssembly programs, in `mods/` with their SDK in `sdk/`. The earlier C server is
still in `src/`; see [The C server](#the-c-server) if you work on it.

You need Linux, `rustup` and a C compiler (the TLS cryptography library is built from C). The
tests also need Python 3, `openssl` and `curl` with HTTP/2 support. `rust-toolchain.toml` selects
the Rust version and the WebAssembly target; `rustup` installs both on first use.

Fork the repository, then:

```sh
git clone https://github.com/<your-user>/Carbon.git
cd Carbon
git remote add upstream https://github.com/Azreyo/Carbon.git
cargo build -p carbon
(cd mods && cargo build --release)
./target/debug/carbon server.conf
```

## Reporting bugs and requesting features

Search the existing issues first. When opening a bug report, use the template and include the
commit you built, your distribution and kernel version, the relevant parts of `server.conf`, the
steps to reproduce and the log output.

Do not report security vulnerabilities in public issues. Follow [SECURITY.md](SECURITY.md)
instead.

## Making changes

1. Create a branch, for example `fix/keep-alive-timeout` or `feat/ipv6`.
2. Keep each commit focused on one change.
3. Run the checks described under [Testing](#testing).
4. Update [DOCUMENTATION.md](DOCUMENTATION.md), [README.md](README.md) and
   [mods/README.md](mods/README.md) if you change anything a user or a mod author can see:
   configuration keys, defaults, responses, limits, the mod interface or build steps.

## Code style

- `cargo fmt` decides the formatting. Run `cargo fmt --all` in the repository root and
  `cargo fmt` in `mods/`.
- `cargo clippy -p carbon --all-targets -- -D warnings` must be clean.
- The kernel crate forbids `unsafe`. A change that needs it belongs in a dependency that offers a
  safe interface, not in the kernel.
- Comments say why, or what a reader cannot see from the code. Error and log messages are written
  for the person running the server: say what is wrong and, where it is known, what to change.

### Safety rules

- Treat everything that comes from the network as untrusted, including header lengths and frame
  sizes.
- Treat every mod as hostile. A mod's pointers and lengths are checked before use, its calls run
  under the CPU budget, and whatever the kernel holds for it outside its instance (request bodies,
  responses, queued messages) needs a limit. A failing mod may cost one instance, never the
  kernel: no `unwrap` or `expect` on anything a mod or a client controls.
- Nothing after the sandbox is entered may need a file outside the web root and the log
  directory, a name lookup, a non-TCP socket or new executable memory. Work of that kind belongs
  before `enter_sandbox` in `kernel/src/main.rs`.
- Do not log secrets or private keys.

## Conventions in the code base

- **Startup order.** `kernel/src/main.rs` loads everything that needs the whole system first
  (configuration, certificates, backend addresses, compiled mods), then enters the sandbox, then
  starts threads and runs mod code. Keep new startup work on the right side of that line.
- **One request path.** `kernel/src/http.rs` applies the HTTPS redirect, the rate limit and the
  routing for HTTP/1.1 and HTTP/2 alike. Change security checks there, not per protocol.
- **Static files.** Paths go through `sanitize_url` and are opened below the web root with
  `openat2(RESOLVE_BENEATH)` in `kernel/src/services/static_files.rs`. A mod's `resp_file` uses the
  same code.
- **Mods.** The interface between kernel and mods is `carbon_v1` in `kernel/src/mods/api.rs`.
  A new host function needs: the function under its capability in `api.rs`, the description at
  the top of that file, the Rust SDK (`sdk/carbon-mod`), the C header (`sdk/c/carbon_mod.h`), the
  guide (`mods/README.md`), and a hostile case in `mods/tests/` with a check in
  `tests/mod_test.py`.
- **Logging.** Use `log_error!`, `log_warn!`, `log_info!`, `log_debug!` and `log_trace!` with a
  `Category`.
- **Adding a configuration key.** A field in `Config`, its default and its parsing in
  `kernel/src/config.rs`, the `every_key` test there, and `DOCUMENTATION.md`. Checks that involve
  more than one key go at the end of `parse`, because keys can appear in any order. A key that
  matters for security must refuse an unknown value instead of falling back. If the Docker image
  should expose the key, add it to `entrypoint.sh` with a matching `ENV` line in the `Dockerfile`.

## Testing

```sh
cargo fmt --all --check
cargo clippy -p carbon --all-targets -- -D warnings
cargo test -p carbon           # unit tests, an allocator fuzz test and the sandbox test
tests/rust_tests.sh            # black-box suites: HTTP, TLS with HTTP/2, mods
tests/rust_tests.sh stress     # the same, plus a 20 s load test with descriptor and memory checks
```

The black-box suites start a server in a temporary directory and test it over the network, on
ports 18080, 18081 (a test backend; 18082 must be free too) and 18443. Set `CARBON_TEST_PORT`,
`CARBON_TEST_BACKEND_PORT` and `CARBON_TEST_HTTPS_PORT` to use others. To run one suite against a
binary you built: `CARBON_SERVER=$PWD/target/release/carbon tests/mod_test.sh`.

`tests/run_tests.sh`, `tests/tls_test.sh` and `tests/smoke_test.py` are shared with the C server,
so a change to them must pass against both. When you add a check to `tests/smoke_test.py`, make it
depend only on files in `www/` or on the files `tests/run_tests.sh` creates (`large.bin`,
`subdir/`, `escape.conf`), and skip it cleanly if the file is missing. The script is also meant
to run against any server that is already running: `tests/smoke_test.py HOST PORT`.

Checks of what a mod must not be able to do go into `tests/mod_test.py`, with a test mod in
`mods/tests/`. Checks of what the sandboxed process must not be able to do go into
`kernel/tests/sandbox.rs`.

## The C server

The previous implementation in `src/` builds with GCC and GNU Make and needs the development
headers for OpenSSL, libnghttp2, libmagic and zlib:

```sh
sudo apt-get install build-essential pkg-config libssl-dev libnghttp2-dev libmagic-dev zlib1g-dev
make                                     # -Werror: a new warning fails the build
make test && make test-tls               # the shared suites against ./server
make asan && make test && make test-tls  # the same under ASan and UBSan
make clean && make                       # restore the normal build afterwards
```

Its style: 4-space indentation, Allman braces, lines up to 100 characters, `snake_case`, a `_t`
suffix for new types, bounded string functions, every return value checked and every resource
released on every error path.

## Pull requests

Titles start with a type prefix:

| Prefix      | Use for                                  |
| ----------- | ---------------------------------------- |
| `feat:`     | new functionality                        |
| `fix:`      | bug fixes                                |
| `security:` | fixes for security issues                |
| `perf:`     | performance changes                      |
| `refactor:` | code changes that do not change behaviour |
| `docs:`     | documentation only                       |

In the description, explain what changed and why, link related issues, and list how you tested
it. Before requesting review, check that:

- formatting and clippy are clean
- `cargo test -p carbon` and `tests/rust_tests.sh` pass
- documentation matches the new behaviour

Expect review comments. Push follow-up commits to the same branch rather than opening a new pull
request.

## Where help is useful

- IPv6 support
- Range requests (`206 Partial Content`) and `If-Modified-Since`
- A per-client limit on open connections
- Example mods, and SDKs for more languages that compile to WebAssembly
- Shared state for mods (a key-value service behind a capability)

## License

By contributing, you agree that your contributions are released under the project's
[license](LICENSE): a modified MIT license that prohibits commercial use without written permission
from the copyright holders.
