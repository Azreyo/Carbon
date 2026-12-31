# The official image's toolchain matches rust-toolchain.toml; its host target is
# musl, so the server is a static binary.
FROM rust:1.101-alpine3.24 AS builder

# aws-lc (TLS) is compiled from C
RUN apk add --no-cache gcc musl-dev linux-headers

RUN rustup target add wasm32-unknown-unknown

WORKDIR /build

# Dependencies first, against empty sources, so that editing the server does not
# rebuild them.
COPY Cargo.toml Cargo.lock ./
COPY kernel/Cargo.toml kernel/
RUN mkdir -p kernel/src kernel/tests && \
    echo 'fn main() {}' > kernel/src/main.rs && \
    touch kernel/src/lib.rs && \
    echo 'fn main() {}' > kernel/tests/sandbox.rs && \
    cargo build --release --locked -p carbon && \
    rm -rf kernel/src kernel/tests

COPY kernel/ kernel/
# The copied files may be older than the placeholders cargo has just built
RUN find kernel -name '*.rs' -exec touch {} + && \
    cargo build --release --locked -p carbon

COPY sdk/ sdk/
COPY mods/ mods/
RUN cd mods && cargo build --release --locked -p hello -p headers -p ws_echo

# Permissions are set here: a chmod in the final stage would store the files twice
RUN mkdir -p /out/mods && \
    cp target/release/carbon /out/ && \
    cd mods/target/wasm32-unknown-unknown/release && \
    cp hello.wasm headers.wasm ws_echo.wasm /out/mods/ && \
    chmod 555 /out/carbon && \
    chmod 444 /out/mods/*.wasm


FROM alpine:3.24

LABEL maintainer="Carbon Team" \
      version="3.0.0-dev" \
      description="HTTP and HTTPS server made in Rust with high opportunity to mod it to your liking."

RUN addgroup -g 1000 carbon && \
    adduser -D -u 1000 -G carbon -s /sbin/nologin carbon

WORKDIR /app

RUN mkdir -p /app/www /app/log /app/ssl/cert /app/ssl/key /app/mods /app/conf.d && \
    chown carbon:carbon /app/log && \
    chown -R root:carbon /app/ssl && \
    chmod 755 /app /app/www /app/log /app/mods /app/conf.d && \
    chmod 750 /app/ssl /app/ssl/cert /app/ssl/key

# The server runs as carbon and can write in /app/log only: not its own
# program, its start script or the files it serves. The generated
# configuration goes to /tmp.
COPY --from=builder /out/carbon /app/carbon
COPY --from=builder /out/mods/ /app/mods/
COPY www/ /app/www/
COPY README.md DOCUMENTATION.md LICENSE server.conf /app/
COPY entrypoint.sh /app/entrypoint.sh

RUN chmod 555 /app/entrypoint.sh && \
    chmod 644 /app/README.md /app/DOCUMENTATION.md /app/LICENSE

USER carbon

ENV SERVER_NAME=0.0.0.0 \
    PORT=8080 \
    HTTPS_PORT=8443 \
    USE_HTTPS=false \
    ENABLE_HTTP2=false \
    ENABLE_WEBSOCKET=false \
    WS_ECHO=false \
    SANDBOX=on \
    MAX_THREADS=0 \
    MAX_CONNECTIONS=1024 \
    LOG_MODE=classic \
    PROXY_PASS="" \
    PROXY_TIMEOUT=60 \
    PROXY_MAX_BODY=10485760

EXPOSE 8080 8443

ENTRYPOINT ["/app/entrypoint.sh"]

# busybox wget follows redirects, so with USE_HTTPS=true it would chase the 301 and fail on
# certificate checks. Accept any 2xx or 3xx from the HTTP listener instead.
HEALTHCHECK --interval=30s --timeout=10s --start-period=5s --retries=3 \
    CMD wget -S --spider http://127.0.0.1:${PORT:-8080}/ 2>&1 | grep -q "HTTP/1.1 [23]" || exit 1
