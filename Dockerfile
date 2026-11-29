FROM alpine:3.24 AS builder

# Install build dependencies
RUN apk add --no-cache \
    gcc \
    g++ \
    make \
    musl-dev \
    linux-headers \
    openssl-dev \
    file-dev \
    nghttp2-dev \
    zlib-dev \
    git \
    ca-certificates \
    && rm -rf /var/cache/apk/*

WORKDIR /build

COPY . .

# Portable CPU target so the published image runs on any x86-64-v2 CPU (2009 or newer).
# Override with --build-arg MARCH=native --build-arg MTUNE=native for a host-tuned build.
ARG MARCH=x86-64-v2
ARG MTUNE=generic
RUN make clean && make release MARCH=$MARCH MTUNE=$MTUNE


FROM alpine:3.24

LABEL maintainer="Carbon Team" \
      version="1.0" \
      description="Carbon Web Server - High Performance HTTP Server"

RUN apk add --no-cache \
    libssl3 \
    libmagic \
    nghttp2-libs \
    zlib \
    ca-certificates \
    && rm -rf /var/cache/apk/* /tmp/*

RUN addgroup -g 1000 carbon && \
    adduser -D -u 1000 -G carbon -s /sbin/nologin carbon

WORKDIR /app

RUN mkdir -p /app/www /app/log /app/ssl/cert /app/ssl/key && \
    chown -R carbon:carbon /app && \
    chmod 755 /app /app/www /app/log && \
    chmod 700 /app/ssl /app/ssl/cert /app/ssl/key

COPY --from=builder --chown=carbon:carbon /build/server /app/
COPY --from=builder --chown=carbon:carbon /build/www/ /app/www/
COPY --from=builder --chown=carbon:carbon /build/README.md /app/
COPY --from=builder --chown=carbon:carbon /build/DOCUMENTATION.md /app/
COPY --from=builder --chown=carbon:carbon /build/LICENSE /app/
COPY --from=builder --chown=carbon:carbon /build/server.conf /app/server.conf
COPY --chown=carbon:carbon entrypoint.sh /app/entrypoint.sh

RUN chmod 500 /app/server /app/entrypoint.sh && \
    chmod 644 /app/README.md /app/DOCUMENTATION.md /app/LICENSE 2>/dev/null || true

USER carbon

ENV SERVER_NAME=0.0.0.0 \
    PORT=8080 \
    HTTPS_PORT=8443 \
    USE_HTTPS=false \
    ENABLE_HTTP2=false \
    ENABLE_WEBSOCKET=false \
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
