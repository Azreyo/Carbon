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
- [Pull requests](#pull-requests)
- [Where help is useful](#where-help-is-useful)
- [License](#license)

## Code of conduct

Be respectful in issues, reviews and pull requests. Criticise code, not people.

## Development setup

You need Linux, GCC, GNU Make and the development headers for OpenSSL, libnghttp2, libmagic and
zlib. On Debian or Ubuntu:

```sh
sudo apt-get install build-essential pkg-config libssl-dev libnghttp2-dev libmagic-dev zlib1g-dev
```

The tests also need Python 3 and `curl` with HTTP/2 support.

Fork the repository, then:

```sh
git clone https://github.com/<your-user>/Carbon.git
cd Carbon
git remote add upstream https://github.com/Azreyo/Carbon.git
make
./server
```

`make debug` builds without optimisation and with debug symbols. See the
[README](README.md#building) for the other build targets.

## Reporting bugs and requesting features

Search the existing issues first. When opening a bug report, use the template and include the
commit you built, your distribution, compiler version, the relevant parts of `server.conf`, the
steps to reproduce and the log output.

Do not report security vulnerabilities in public issues. Follow [SECURITY.md](SECURITY.md)
instead.

## Making changes

1. Create a branch from `main`, for example `fix/keep-alive-timeout` or `feat/ipv6`.
2. Keep each commit focused on one change.
3. Build with the default target. It uses `-Werror`, so any new warning fails the build.
4. Run the tests described below, including the sanitizer build if you touched memory handling,
   parsing or I/O.
5. Update [DOCUMENTATION.md](DOCUMENTATION.md) and [README.md](README.md) if you change
   anything a user can see: configuration keys, defaults, responses or build steps.

## Code style

- 4-space indentation, no tabs.
- Allman braces: the opening brace goes on its own line, including for `if`, loops and
  `typedef struct`.
- Lines up to 100 characters.
- `snake_case` for functions and variables, `UPPER_SNAKE_CASE` for macros and constants.
- New types use a `_t` suffix (`conn_t`, `http2_session_t`). `ServerConfig` and `LogMode` predate
  this rule.
- Pointer declarations attach the `*` to the type: `const char* path`.

```c
typedef struct
{
    int fd;
    SSL* ssl;
    bool keep_alive;
} example_conn_t;

static int close_example(example_conn_t* conn)
{
    if (!conn)
    {
        return -1;
    }

    close(conn->fd);
    return 0;
}
```

The repository does not contain a `.clang-format` file, so follow the existing code by hand.

### Safety rules

- Use bounded string functions (`snprintf`, never `sprintf` or `strcpy` into fixed buffers from
  untrusted input).
- Check every return value, and release every resource on every error path.
- Treat everything that comes from the network as untrusted, including header lengths and frame
  sizes.
- Do not log secrets or private keys.

## Conventions in the code base

- **I/O.** Request code reads and writes through the `conn_*` functions in `src/conn.h`, which
  handle both plain sockets and TLS. Do not call `send`, `recv`, `SSL_read` or `SSL_write`
  directly.
- **Shared request logic.** URL sanitising, opening files under the web root, MIME detection, rate
  limiting and the compression decision are declared in `src/http_common.h` and are used by both the
  HTTP/1.1 and HTTP/2 paths. Change security checks there, not in one protocol only.
- **Waiting on clients.** Client sockets are non-blocking. Code that would have to wait for a
  client hands the connection to the idle poller with `idle_park()` and returns, so the worker can
  serve someone else. Anything that does wait in a worker must have a timeout.
- **Logging.** Use `LOG_ERROR`, `LOG_WARN`, `LOG_INFO`, `LOG_DEBUG` and `LOG_TRACE` with a
  `LOG_CAT_*` category. `log_event()` is kept only for old call sites.
- **Adding a configuration key.** Four places need changes:
  1. a field in `ServerConfig` (`src/server_config.h`)
  2. its default in `init_config` (`src/server_config.c`)
  3. a `ConfigKey` value, a `key_map` entry and a `switch` case in `src/config_parser.c`
  4. the generated config in `entrypoint.sh`, with a matching `ENV` line in the `Dockerfile`

  Checks that involve more than one key go at the end of `load_config`, because keys can appear in
  any order.

## Testing

There are no unit tests. The test suites start a server in a temporary directory and test it over
the network:

```sh
make test                                # HTTP/1.1 checks on port 18080
make test-tls                            # HTTPS, HTTP/2 and WSS checks on ports 18080 and 18443
make stress                              # 20 s load test, then file descriptor and memory checks
make asan && make test && make test-tls  # the same suites under ASan and UBSan
make tsan && make test && make test-tls  # the same suites under ThreadSanitizer
make clean && make                       # restore the normal build afterwards
```

`make stress` works with any of these builds. To run a suite under valgrind, build with
`make debug` and set `CARBON_TEST_WRAPPER="valgrind --leak-check=full"`. CI runs all of these on
every push and pull request (`.github/workflows/checks.yml`).

Set `CARBON_TEST_PORT` and `CARBON_TEST_HTTPS_PORT` to use other ports.

When you add a check to `tests/smoke_test.py`, make it depend only on files in `www/` or on the
files `tests/run_tests.sh` creates (`large.bin`, `subdir/`, `escape.conf`), and skip it cleanly if
the file is missing. The script is also meant to run against a plain `./server` started from the
repository root.

CI also runs static analysis. To run it locally:

```sh
cppcheck --enable=all --inconclusive --suppress=missingIncludeSystem src/
flawfinder --minlevel=1 src/
```

For a rough performance comparison before and after a change, `wrk` or `h2load` against a release
build is enough:

```sh
wrk -t4 -c100 -d30s http://localhost:8080/
```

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

- `make` succeeds with no warnings
- `make test` and `make test-tls` pass, under `make asan` as well for memory-sensitive changes
- documentation matches the new behaviour

Expect review comments. Push follow-up commits to the same branch rather than opening a new pull
request.

## Where help is useful

- Unit tests for the parser, URL sanitising and WebSocket framing
- IPv6 support
- Range requests (`206 Partial Content`) and `If-Modified-Since`
- Non-blocking WebSocket frame I/O, so a slow frame stops occupying a worker thread
- A per-client limit on open connections
- Portability beyond Linux

## License

By contributing, you agree that your contributions are released under the project's
[license](LICENSE): a modified MIT license that prohibits commercial use without written permission
from the copyright holders.
