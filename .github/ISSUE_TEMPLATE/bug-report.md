---
name: Bug report
about: Report incorrect behaviour, a crash or a build failure
title: ''
labels: bug
assignees: ''

---

<!--
Security vulnerabilities must not be reported here. See SECURITY.md.
-->

## Description

<!-- What went wrong, in one or two sentences. -->

## Environment

- Commit: <!-- output of `git rev-parse --short HEAD` -->
- Distribution: <!-- e.g. Debian 12, Ubuntu 24.04, Alpine (Docker image) -->
- Architecture: <!-- e.g. x86_64, aarch64 -->
- Compiler: <!-- output of `gcc --version | head -1` -->
- Build target: <!-- make, make debug, make release, make asan, Docker -->

## Configuration

<!-- The relevant lines from server.conf, or the environment variables if you use Docker. -->

```conf
port =
use_https =
https_port =
enable_http2 =
enable_websocket =
max_threads =
```

## Steps to reproduce

<!-- The exact commands or requests, e.g. a curl, h2load or wscat invocation. -->

1.
2.
3.

## Expected behaviour

## Actual behaviour

<!-- Include the status code, response headers or error message you received. -->

## Logs

<!-- Relevant lines from the log file (log/server.log by default). Remove client IP addresses
     you do not want to publish. For crashes, a backtrace or a `make asan` report helps most. -->

```
```

## Affected area

- [ ] HTTP/1.1
- [ ] TLS
- [ ] HTTP/2
- [ ] WebSocket
- [ ] Configuration parsing
- [ ] File cache or compression
- [ ] Logging
- [ ] Docker image
- [ ] Build

## Additional context

<!-- Anything else: whether it worked on an earlier commit, a possible cause, related issues. -->
