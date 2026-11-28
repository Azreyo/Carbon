#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <strings.h>
#include <stdbool.h>
#include <stdint.h>
#include <limits.h>
#include <unistd.h>
#include <ctype.h>
#include <time.h>
#include <sys/stat.h>

#include "http1.h"
#include "server_config.h"
#include "http_common.h"
#include "idle.h"
#include "websocket.h"
#include "performance.h"
#include "logging.h"

// Request limits
#define MAX_REQUEST_SIZE 16384 // Header block (request line + headers)
#define MAX_KEEP_ALIVE_REQUESTS 100

#define WRITEV_THRESHOLD 65536

#define SECURITY_HEADERS                                                                                           \
    "X-Content-Type-Options: nosniff\r\n"                                                                          \
    "X-Frame-Options: DENY\r\n"                                                                                    \
    "Referrer-Policy: strict-origin-when-cross-origin\r\n"                                                         \
    "Permissions-Policy: geolocation=(), microphone=(), camera=()\r\n"                                             \
    "Content-Security-Policy: default-src 'self'; style-src 'self' 'unsafe-inline' https://fonts.googleapis.com; " \
    "font-src 'self' https://fonts.gstatic.com; script-src 'self'; img-src 'self' data:; "                        \
    "frame-ancestors 'none'; base-uri 'self'; form-action 'self';\r\n"                                            \
    "Strict-Transport-Security: max-age=31536000; includeSubDomains\r\n"

// Parsed request head
typedef struct
{
    char method[8];
    char target[MAX_URL_LENGTH + 1];
    int minor_version;
    bool keep_alive;
    bool accepts_gzip;
    bool upgrade_websocket;
    bool has_body;
    char if_none_match[256];
} http_request_t;

// Input buffer that survives across keep-alive requests (pipelining safe)
typedef struct
{
    char data[MAX_REQUEST_SIZE + 1];
    size_t len;
} inbuf_t;

// ---------------------------------------------------------------------------
// HTTP/1.x request parsing
// ---------------------------------------------------------------------------

static const char* stristr(const char* haystack, const char* needle)
{
    size_t needle_len = strlen(needle);
    for (const char* p = haystack; *p; p++)
    {
        if (strncasecmp(p, needle, needle_len) == 0)
            return p;
    }
    return NULL;
}

static char* trim(char* s)
{
    while (*s == ' ' || *s == '\t')
        s++;
    char* end = s + strlen(s);
    while (end > s && (end[-1] == ' ' || end[-1] == '\t'))
        *--end = '\0';
    return s;
}

// Parses a NUL-terminated header block in place. Returns 0 on success,
// -1 for a malformed request, -2 for an unsupported HTTP version and
// -3 for an over-long request target.
static int parse_request(char* buf, http_request_t* req)
{
    memset(req, 0, sizeof(*req));

    char* line_end = strstr(buf, "\r\n");
    if (!line_end)
        return -1;
    *line_end = '\0';

    char* sp1 = strchr(buf, ' ');
    if (!sp1)
        return -1;
    *sp1 = '\0';
    char* sp2 = strchr(sp1 + 1, ' ');
    if (!sp2)
        return -1;
    *sp2 = '\0';

    const char* method = buf;
    const char* target = sp1 + 1;
    const char* version = sp2 + 1;

    size_t method_len = strlen(method);
    if (method_len == 0 || method_len >= sizeof(req->method))
        return -1;
    for (size_t i = 0; i < method_len; i++)
    {
        if (!isalpha((unsigned char)method[i]))
            return -1;
    }
    memcpy(req->method, method, method_len + 1);

    size_t target_len = strlen(target);
    if (target_len == 0)
        return -1;
    if (target_len > MAX_URL_LENGTH)
        return -3;
    memcpy(req->target, target, target_len + 1);

    if (strncmp(version, "HTTP/1.", 7) != 0 || !isdigit((unsigned char)version[7]) || version[8] != '\0')
        return -2;
    req->minor_version = version[7] - '0';
    req->keep_alive = req->minor_version >= 1;

    bool connection_upgrade = false;
    bool upgrade_websocket = false;

    char* p = line_end + 2;
    while (*p && !(p[0] == '\r' && p[1] == '\n'))
    {
        char* eol = strstr(p, "\r\n");
        if (!eol)
            break;
        *eol = '\0';

        char* colon = strchr(p, ':');
        if (colon)
        {
            *colon = '\0';
            const char* name = trim(p);
            const char* value = trim(colon + 1);

            if (strcasecmp(name, "connection") == 0)
            {
                if (stristr(value, "close"))
                    req->keep_alive = false;
                else if (stristr(value, "keep-alive"))
                    req->keep_alive = true;
                if (stristr(value, "upgrade"))
                    connection_upgrade = true;
            }
            else if (strcasecmp(name, "upgrade") == 0)
            {
                if (strcasecmp(value, "websocket") == 0)
                    upgrade_websocket = true;
            }
            else if (strcasecmp(name, "accept-encoding") == 0)
            {
                if (stristr(value, "gzip"))
                    req->accepts_gzip = true;
            }
            else if (strcasecmp(name, "if-none-match") == 0)
            {
                snprintf(req->if_none_match, sizeof(req->if_none_match), "%s", value);
            }
            else if (strcasecmp(name, "content-length") == 0)
            {
                if (strtoull(value, NULL, 10) > 0)
                    req->has_body = true;
            }
            else if (strcasecmp(name, "transfer-encoding") == 0)
            {
                req->has_body = true;
            }
        }
        p = eol + 2;
    }

    req->upgrade_websocket = connection_upgrade && upgrade_websocket;
    return 0;
}

// Reads until a full header block is buffered. Returns its length (including
// the terminating CRLFCRLF), 0 on a clean EOF, -1 on error/timeout, -2 if the
// headers exceed MAX_REQUEST_SIZE.
static ssize_t read_request_headers(conn_t* c, inbuf_t* in)
{
    struct timespec start;
    clock_gettime(CLOCK_MONOTONIC, &start);

    for (;;)
    {
        if (in->len >= 4)
        {
            const char* end = memmem(in->data, in->len, "\r\n\r\n", 4);
            if (end)
                return (ssize_t)(end - in->data) + 4;
        }
        if (in->len >= MAX_REQUEST_SIZE)
            return -2;

        struct timespec now;
        clock_gettime(CLOCK_MONOTONIC, &now);
        if (in->len > 0 && now.tv_sec - start.tv_sec >= REQUEST_HEADER_TIMEOUT_SEC)
            return -1;

        ssize_t n = conn_read(c, in->data + in->len, MAX_REQUEST_SIZE - in->len);
        if (n == 0)
            return in->len == 0 ? 0 : -1;
        if (n < 0)
            return -1;
        in->len += (size_t)n;
    }
}

// ---------------------------------------------------------------------------
// Responses
// ---------------------------------------------------------------------------

static const char* status_reason(int status)
{
    switch (status)
    {
    case 200: return "OK";
    case 301: return "Moved Permanently";
    case 304: return "Not Modified";
    case 400: return "Bad Request";
    case 403: return "Forbidden";
    case 404: return "Not Found";
    case 405: return "Method Not Allowed";
    case 408: return "Request Timeout";
    case 414: return "URI Too Long";
    case 429: return "Too Many Requests";
    case 431: return "Request Header Fields Too Large";
    case 500: return "Internal Server Error";
    case 503: return "Service Unavailable";
    case 505: return "HTTP Version Not Supported";
    default: return "Error";
    }
}

static const char* connection_header(bool keep_alive)
{
    return keep_alive ? "Connection: keep-alive\r\nKeep-Alive: timeout=5, max=100\r\n" : "Connection: close\r\n";
}

static int send_status_response(conn_t* c, int status, bool keep_alive, bool head_only, const char* extra_headers)
{
    const char* reason = status_reason(status);
    char body[128];
    int body_len = snprintf(body, sizeof(body), "%d %s\n", status, reason);

    char header[1536];
    int header_len = snprintf(header, sizeof(header),
                              "HTTP/1.1 %d %s\r\n"
                              "Content-Type: text/plain; charset=utf-8\r\n"
                              "Content-Length: %d\r\n"
                              "%s%s" SECURITY_HEADERS "\r\n",
                              status, reason, body_len, extra_headers ? extra_headers : "",
                              connection_header(keep_alive));
    if (header_len < 0 || header_len >= (int)sizeof(header))
        return -1;

    if (head_only)
        return conn_write_all(c, header, (size_t)header_len);
    return conn_write2(c, header, (size_t)header_len, body, (size_t)body_len);
}

static bool etag_matches(const char* if_none_match, const char* etag)
{
    if (strcmp(if_none_match, "*") == 0)
        return true;
    return strstr(if_none_match, etag) != NULL;
}

// Serves a GET/HEAD for a static file; returns the status code sent
static int serve_static(conn_t* c, const http_request_t* req, bool* keep_alive)
{
    bool head_only = req->method[0] == 'H';

    char* sanitized = sanitize_url(req->target);
    if (!sanitized)
    {
        LOG_WARN(LOG_CAT_SECURITY, "Blocked malicious URL from %s", c->client_ip_str);
        send_status_response(c, 403, *keep_alive, head_only, NULL);
        return 403;
    }

    char filepath[PATH_MAX];
    struct stat st;
    int status = 500;
    int fd = open_static_file(sanitized, filepath, sizeof(filepath), &st, &status);
    free(sanitized);

    if (fd < 0)
    {
        send_status_response(c, status, *keep_alive, head_only, NULL);
        return status;
    }

    char etag[64];
    snprintf(etag, sizeof(etag), "\"%llx-%llx\"", (unsigned long long)st.st_size, (unsigned long long)st.st_mtime);

    char last_modified[64];
    struct tm tm;
    gmtime_r(&st.st_mtime, &tm);
    strftime(last_modified, sizeof(last_modified), "%a, %d %b %Y %H:%M:%S GMT", &tm);

    if (req->if_none_match[0] && etag_matches(req->if_none_match, etag))
    {
        close(fd);
        char header[512];
        int header_len = snprintf(header, sizeof(header),
                                  "HTTP/1.1 304 Not Modified\r\n"
                                  "ETag: %s\r\n"
                                  "Last-Modified: %s\r\n"
                                  "Cache-Control: public, max-age=86400\r\n"
                                  "%s\r\n",
                                  etag, last_modified, connection_header(*keep_alive));
        if (conn_write_all(c, header, (size_t)header_len) != 0)
            *keep_alive = false;
        return 304;
    }

    char mime[96];
    get_mime_type(filepath, mime, sizeof(mime));
    bool compressible = should_compress(mime);

    mmap_cache_entry_t* cached = cache_acquire(filepath, fd, &st, mime);
    const void* body = NULL;
    size_t body_len = (size_t)st.st_size;
    bool gzip = false;

    if (cached)
    {
        body = cached->mmap_data;
        if (req->accepts_gzip && compressible && cached->size >= MIN_COMPRESS_SIZE)
        {
            const void* gz = NULL;
            size_t gz_len = 0;
            if (!cache_get_compressed(cached, &gz, &gz_len))
            {
                size_t clen = 0;
                unsigned char* cdata = gzip_compress(cached->mmap_data, cached->size, &clen);
                if (cdata && clen < cached->size - cached->size / 10)
                {
                    gz_len = clen;
                    gz = cache_set_compressed(cached, cdata, &gz_len);
                }
                else
                {
                    free(cdata);
                }
            }
            if (gz)
            {
                body = gz;
                body_len = gz_len;
                gzip = true;
            }
        }
    }

    char header[2048];
    int header_len = snprintf(header, sizeof(header),
                              "HTTP/1.1 200 OK\r\n"
                              "Content-Type: %s\r\n"
                              "Content-Length: %zu\r\n"
                              "ETag: %s\r\n"
                              "Last-Modified: %s\r\n"
                              "Cache-Control: public, max-age=86400\r\n"
                              "%s%s%s" SECURITY_HEADERS "\r\n",
                              mime, body_len, etag, last_modified,
                              gzip ? "Content-Encoding: gzip\r\n" : "",
                              compressible ? "Vary: Accept-Encoding\r\n" : "",
                              connection_header(*keep_alive));

    int rc;
    if (head_only)
    {
        rc = conn_write_all(c, header, (size_t)header_len);
    }
    else if (body && (c->ssl || gzip || body_len <= WRITEV_THRESHOLD))
    {
        rc = conn_write2(c, header, (size_t)header_len, body, body_len);
    }
    else
    {
        rc = conn_write_all(c, header, (size_t)header_len);
        if (rc == 0)
            rc = conn_send_file(c, fd, st.st_size);
    }

    cache_release(cached);
    close(fd);

    if (rc != 0)
        *keep_alive = false;
    return 200;
}

static int send_https_redirect(conn_t* c, const http_request_t* req, bool keep_alive)
{
    bool head_only = req->method[0] == 'H';
    char* sanitized = sanitize_url(req->target);
    if (!sanitized)
    {
        send_status_response(c, 403, keep_alive, head_only, NULL);
        return 403;
    }

    char port_suffix[16] = "";
    if (config.https_port != 443)
        snprintf(port_suffix, sizeof(port_suffix), ":%d", config.https_port);

    char location[MAX_URL_LENGTH + 512];
    snprintf(location, sizeof(location), "Location: https://%s%s%s\r\n", config.server_name, port_suffix, sanitized);
    free(sanitized);

    send_status_response(c, 301, keep_alive, head_only, location);
    return 301;
}

// ---------------------------------------------------------------------------
// Request loop
// ---------------------------------------------------------------------------

bool handle_http1(conn_t* c, int requests_done)
{
    inbuf_t in;
    in.len = 0;

    for (int requests = requests_done; requests < MAX_KEEP_ALIVE_REQUESTS && server_running; requests++)
    {
        // Nothing buffered and nothing on the wire: wait for the next request
        // in the idle poller instead of blocking this worker
        if (in.len == 0 && !conn_readable(c, idle_linger_ms()) &&
            idle_park(c, TASK_HTTP1, false, requests, NULL, NULL))
        {
            return true;
        }

        ssize_t header_len = read_request_headers(c, &in);
        if (header_len == 0)
            return false;
        if (header_len == -2)
        {
            send_status_response(c, 431, false, false, NULL);
            return false;
        }
        if (header_len < 0)
        {
            if (in.len > 0)
                send_status_response(c, 408, false, false, NULL);
            return false;
        }

        // Tolerate blank lines before the request line
        size_t start = 0;
        while (start + 2 <= (size_t)header_len && in.data[start] == '\r' && in.data[start + 1] == '\n')
            start += 2;

        // Keep an unmodified copy for the WebSocket handshake; parsing is destructive
        char raw[MAX_REQUEST_SIZE + 1];
        size_t raw_len = (size_t)header_len - start;
        memcpy(raw, in.data + start, raw_len);
        raw[raw_len] = '\0';

        http_request_t req;
        in.data[header_len] = '\0';
        int parse_rc = parse_request(in.data + start, &req);

        // Consume the header block; anything left is the next pipelined request
        memmove(in.data, in.data + header_len, in.len - (size_t)header_len);
        in.len -= (size_t)header_len;

        if (parse_rc != 0)
        {
            int status = parse_rc == -2 ? 505 : parse_rc == -3 ? 414 : 400;
            send_status_response(c, status, false, false, NULL);
            LOG_INFO(LOG_CAT_HTTP, "%s malformed request -> %d", c->client_ip_str, status);
            return false;
        }

        bool keep_alive = req.keep_alive && requests + 1 < MAX_KEEP_ALIVE_REQUESTS;
        int status;

        if (config.enable_websocket && req.upgrade_websocket)
        {
            char response[512];
            if (strcmp(req.method, "GET") == 0 &&
                ws_handle_handshake(c->fd, raw, response, sizeof(response)) == 0 &&
                conn_write_all(c, response, strlen(response)) == 0)
            {
                LOG_INFO(LOG_CAT_WEBSOCKET, "%s WebSocket upgrade %s", c->client_ip_str, req.target);
                return handle_websocket(c, (const uint8_t*)in.data, in.len);
            }
            else
            {
                send_status_response(c, 400, false, false, NULL);
            }
            return false;
        }

        if (!is_supported_method(req.method))
        {
            keep_alive = false; // A request body may follow that we will not parse
            send_status_response(c, 405, false, false, "Allow: GET, HEAD\r\n");
            status = 405;
        }
        else if (req.has_body)
        {
            keep_alive = false;
            send_status_response(c, 400, false, req.method[0] == 'H', NULL);
            status = 400;
        }
        else if (!c->ssl && config.use_https)
        {
            status = send_https_redirect(c, &req, keep_alive);
        }
        else if (!check_rate_limit(c->client_ip))
        {
            keep_alive = false;
            send_status_response(c, 429, false, req.method[0] == 'H', "Retry-After: 60\r\n");
            status = 429;
        }
        else
        {
            status = serve_static(c, &req, &keep_alive);
        }

        LOG_INFO(LOG_CAT_HTTP, "%s \"%s %s\" %d", c->client_ip_str, req.method, req.target, status);

        if (!keep_alive)
            return false;
    }
    return false;
}
