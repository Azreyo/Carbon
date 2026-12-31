#!/bin/sh
set -e

# Carbon Web Server - Docker Entrypoint Script
# This script handles configuration and startup of the Carbon server

CONFIG_FILE="/app/server.conf"
FRAGMENT_DIR="/app/conf.d"
FRAGMENTS=""

# Helper: normalize boolean env vars (true/false/yes/no/on/off/1/0 -> true/false).
# Anything else stops the start: a typo must not switch a setting off.
normalize_bool() {
    case "$(echo "$2" | tr '[:upper:]' '[:lower:]')" in
        true|yes|on|1) echo "true" ;;
        false|no|off|0) echo "false" ;;
        *)
            echo "ERROR: $1 must be true or false, not '$2'" >&2
            exit 1
            ;;
    esac
}

# Normalize environment variables
USE_HTTPS=$(normalize_bool USE_HTTPS "${USE_HTTPS:-false}")
ENABLE_HTTP2=$(normalize_bool ENABLE_HTTP2 "${ENABLE_HTTP2:-false}")
ENABLE_WEBSOCKET=$(normalize_bool ENABLE_WEBSOCKET "${ENABLE_WEBSOCKET:-false}")
WS_ECHO=$(normalize_bool WS_ECHO "${WS_ECHO:-false}")
SANDBOX="${SANDBOX:-on}"

# Each of these becomes part of one line of server.conf: a line break would
# add lines of its own
validate_values() {
    CR=$(printf '\r')
    NL='
'
    for name in PORT HTTPS_PORT SERVER_NAME MAX_THREADS MAX_CONNECTIONS LOG_MODE \
        SSL_CERT_PATH SSL_KEY_PATH PROXY_TIMEOUT PROXY_MAX_BODY PROXY_PASS; do
        # The names are the fixed list above
        eval "value=\${$name:-}"
        case "$value" in
            *"$NL"*|*"$CR"*)
                echo "ERROR: $name must not contain a line break"
                exit 1
                ;;
        esac
    done

    for name in PORT HTTPS_PORT MAX_THREADS MAX_CONNECTIONS PROXY_TIMEOUT PROXY_MAX_BODY; do
        eval "value=\${$name:-}"
        # Empty means the default
        case "$value" in
            *[!0-9]*)
                echo "ERROR: $name must be a number, not '$value'"
                exit 1
                ;;
        esac
    done
}

# Validate configuration constraints
validate_config() {
    # HTTP/2 requires HTTPS
    if [ "$ENABLE_HTTP2" = "true" ] && [ "$USE_HTTPS" != "true" ]; then
        echo "ERROR: HTTP/2 requires HTTPS to be enabled"
        echo "Set USE_HTTPS=true or disable HTTP/2 with ENABLE_HTTP2=false"
        exit 1
    fi

    case "$SANDBOX" in
        on|off|required) ;;
        *)
            echo "ERROR: SANDBOX must be on, off or required, not '$SANDBOX'"
            exit 1
            ;;
    esac

    # The echo is a mod on a WebSocket route, which needs the transport
    if [ "$WS_ECHO" = "true" ] && [ "$ENABLE_WEBSOCKET" != "true" ]; then
        echo "ERROR: WS_ECHO requires WebSocket to be enabled"
        echo "Set ENABLE_WEBSOCKET=true or disable the echo with WS_ECHO=false"
        exit 1
    fi
}

# Generate server.conf from environment variables
generate_config() {
    # Skip generation if user mounted a custom config and KEEP_CONFIG is set
    if [ -f "$CONFIG_FILE" ] && [ "${KEEP_CONFIG:-false}" = "true" ]; then
        echo "Using existing server.conf (KEEP_CONFIG=true)"
        return 0
    fi

    # With a read-only root filesystem (as in docker-compose.yml) /app cannot
    # be written; the generated config then goes to /tmp, which is a tmpfs.
    if ! ( : >> "$CONFIG_FILE" ) 2>/dev/null; then
        CONFIG_FILE="/tmp/server.conf"
    fi

    echo "Generating $CONFIG_FILE from environment variables..."
    cat > "$CONFIG_FILE" << EOF
# Carbon Web Server Configuration (Auto-generated)
# Generated at: $(date -u +"%Y-%m-%d %H:%M:%S UTC")

running = true

# Network configuration
port = ${PORT:-8080}
https_port = ${HTTPS_PORT:-8443}
use_https = ${USE_HTTPS}
enable_http2 = ${ENABLE_HTTP2}
enable_websocket = ${ENABLE_WEBSOCKET}
server_name = ${SERVER_NAME:-0.0.0.0}

# Security
sandbox = ${SANDBOX}

# Performance configuration
max_threads = ${MAX_THREADS:-0}
max_connections = ${MAX_CONNECTIONS:-1024}

# Logging configuration
log_file = /app/log/server.log
log_mode = ${LOG_MODE:-classic}

# Path configuration
www_path = /app/www

# SSL configuration (if HTTPS enabled)
ssl_cert_path = ${SSL_CERT_PATH:-/app/ssl/cert/cert.pem}
ssl_key_path = ${SSL_KEY_PATH:-/app/ssl/key/key.key}
EOF

    if [ $? -ne 0 ]; then
        echo "ERROR: Failed to write configuration file"
        exit 1
    fi

    # Reverse proxy: PROXY_PASS holds routes separated by ';', each "<prefix> <url>"
    {
        echo ""
        echo "# Reverse proxy"
        echo "proxy_timeout = ${PROXY_TIMEOUT:-60}"
        echo "proxy_max_body = ${PROXY_MAX_BODY:-10485760}"
        OLD_IFS="$IFS"
        IFS=';'
        for route in ${PROXY_PASS:-}; do
            # Trim surrounding whitespace; skip empty entries
            route=$(echo "$route" | sed 's/^[[:space:]]*//;s/[[:space:]]*$//')
            if [ -n "$route" ]; then echo "proxy_pass = $route"; fi
        done
        IFS="$OLD_IFS"
    } >> "$CONFIG_FILE"

    if [ "$WS_ECHO" = "true" ]; then
        cat >> "$CONFIG_FILE" << EOF

# WebSocket echo
mod = ws_echo /app/mods/ws_echo.wasm
mod_allow = ws_echo ws
ws_route = / ws_echo
EOF
    fi

    append_fragments
}

# Append the user's config fragments (own mods and the like), in name order
append_fragments() {
    for fragment in "$FRAGMENT_DIR"/*.conf; do
        # An unmatched pattern stays as it is
        [ -f "$fragment" ] || continue
        if [ ! -r "$fragment" ]; then
            echo "ERROR: Config fragment $fragment is not readable"
            exit 1
        fi
        {
            echo ""
            echo "# From $fragment"
            cat "$fragment"
            # In case the fragment does not end with a newline
            echo ""
        } >> "$CONFIG_FILE"
        FRAGMENTS="$FRAGMENTS ${fragment##*/}"
    done
}

# Validate SSL certificates if HTTPS is enabled
validate_ssl() {
    if [ "$USE_HTTPS" = "true" ]; then
        CERT_PATH="${SSL_CERT_PATH:-/app/ssl/cert/cert.pem}"
        KEY_PATH="${SSL_KEY_PATH:-/app/ssl/key/key.key}"

        if [ ! -f "$CERT_PATH" ]; then
            echo "ERROR: SSL certificate not found at $CERT_PATH"
            echo "Please mount your SSL certificate or set SSL_CERT_PATH"
            exit 1
        fi

        if [ ! -r "$CERT_PATH" ]; then
            echo "ERROR: SSL certificate at $CERT_PATH is not readable"
            exit 1
        fi

        if [ ! -f "$KEY_PATH" ]; then
            echo "ERROR: SSL key not found at $KEY_PATH"
            echo "Please mount your SSL key or set SSL_KEY_PATH"
            exit 1
        fi

        if [ ! -r "$KEY_PATH" ]; then
            echo "ERROR: SSL key at $KEY_PATH is not readable"
            exit 1
        fi

        echo "SSL certificates validated successfully"
    fi
}

# Create necessary directories
setup_directories() {
    mkdir -p /app/log 2>/dev/null || true
    mkdir -p /app/www 2>/dev/null || true
}

# Print startup banner
print_banner() {
    echo "========================================"
    echo " Carbon Web Server"
    echo "========================================"
    echo " Port:       ${PORT:-8080}"
    echo " HTTPS:      ${USE_HTTPS}"
    echo " HTTP/2:     ${ENABLE_HTTP2}"
    echo " WebSocket:  ${ENABLE_WEBSOCKET}"
    echo " WS echo:    ${WS_ECHO}"
    echo " Sandbox:    ${SANDBOX}"
    echo " Log Mode:   ${LOG_MODE:-classic}"
    if [ -n "${PROXY_PASS:-}" ]; then
        echo " Proxy:      ${PROXY_PASS}"
    fi
    if [ -n "$FRAGMENTS" ]; then
        echo " Fragments: ${FRAGMENTS}"
    fi
    echo "========================================"
}

# Main entry point
main() {
    setup_directories
    validate_values
    validate_config
    generate_config
    validate_ssl
    print_banner

    # Verify server binary exists and is executable
    if [ ! -x /app/carbon ]; then
        echo "ERROR: Server binary not found or not executable at /app/carbon"
        exit 1
    fi

    echo "Starting Carbon server..."

    # Execute the server (replaces shell process)
    exec /app/carbon "$CONFIG_FILE"
}

main "$@"
