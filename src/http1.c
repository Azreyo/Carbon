#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <strings.h>
#include <stdbool.h>
#include <stdint.h>
#include <limits.h>
#include <unistd.h>
#include <ctype.h>
#include <errno.h>
#include <poll.h>
#include <time.h>
#include <sys/stat.h>

#include "http1.h"
#include "server_config.h"
#include "http_common.h"
#include "idle.h"
#include "websocket.h"
#include "proxy.h"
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
    char host[256];   // Host header as sent, may include a port
    char origin[256]; // Origin header, set by browsers on WebSocket upgrades
} http_request_t;

// Everything a connection needs between two calls of handle_http1(): the
// input not consumed yet and the response still being sent. It lives on the
// worker's stack and moves to the heap only when the connection is parked
// with a partial request or an unfinished response.
#define RESPONSE_HEAD_SIZE (MAX_URL_LENGTH + 2048)

typedef struct
{
    // Input: bytes received and not yet consumed (pipelining safe)
    char data[MAX_REQUEST_SIZE + 1];
    size_t len;
    time_t header_started; // CLOCK_MONOTONIC seconds; 0 while no header block is half received

    // Output: the response in progress. It is sent as head, then body (memory)
    // or the file behind fd.
    bool sending;
    bool keep_alive; // Whether the connection stays open after this response
    bool on_heap;
    char head[RESPONSE_HEAD_SIZE];
    size_t head_len, head_off;
    mmap_cache_entry_t* cached; // Reference held while body points into the cache
    const char* body;
    size_t body_len, body_off;
    int fd; // File being streamed, or -1
    off_t file_off, file_end;
    char* chunk; // TLS only: the piece of the file currently being written
    size_t chunk_len, chunk_off;
} http1_state_t;

static void state_init(http1_state_t* hs)
{
    hs->len = 0;
    hs->header_started = 0;
    hs->sending = false;
    hs->keep_alive = false;
    hs->on_heap = false;
    hs->head_len = hs->head_off = 0;
    hs->cached = NULL;
    hs->body = NULL;
    hs->body_len = hs->body_off = 0;
    hs->fd = -1;
    hs->file_off = hs->file_end = 0;
    hs->chunk = NULL;
    hs->chunk_len = hs->chunk_off = 0;
}

// Drops the response in progress and releases what it holds
static void response_reset(http1_state_t* hs)
{
    cache_release(hs->cached);
    hs->cached = NULL;
    if (hs->fd >= 0)
        close(hs->fd);
    hs->fd = -1;
    free(hs->chunk);
    hs->chunk = NULL;
    hs->chunk_len = hs->chunk_off = 0;
    hs->body = NULL;
    hs->body_len = hs->body_off = 0;
    hs->head_len = hs->head_off = 0;
    hs->file_off = hs->file_end = 0;
    hs->sending = false;
}

// state_free callback for a parked connection
static void http1_state_free(void* state)
{
    http1_state_t* hs = state;
    response_reset(hs);
    free(hs);
}

// Moves the state to the heap so it can outlive this worker's stack frame.
// Returns the heap copy (hs itself if it already is one) or NULL.
static http1_state_t* state_to_heap(http1_state_t* hs)
{
    if (hs->on_heap)
        return hs;
    http1_state_t* copy = malloc(sizeof(*copy));
    if (!copy)
        return NULL;
    *copy = *hs;
    copy->on_heap = true;
    state_init(hs); // The copy now owns the cache reference, the file and the chunk
    return copy;
}

static time_t monotonic_seconds(void)
{
    struct timespec ts;
    clock_gettime(CLOCK_MONOTONIC, &ts);
    return ts.tv_sec;
}

static bool would_block(void)
{
    return errno == EAGAIN || errno == EWOULDBLOCK;
}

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
                req->accepts_gzip = accepts_gzip(value);
            }
            else if (strcasecmp(name, "if-none-match") == 0)
            {
                snprintf(req->if_none_match, sizeof(req->if_none_match), "%s", value);
            }
            else if (strcasecmp(name, "host") == 0)
            {
                snprintf(req->host, sizeof(req->host), "%s", value);
            }
            else if (strcasecmp(name, "origin") == 0)
            {
                snprintf(req->origin, sizeof(req->origin), "%s", value);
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

#define HEADERS_INCOMPLETE (-3)

// Reads what has arrived until a full header block is buffered. Returns its
// length (including the terminating CRLFCRLF), 0 on a clean EOF, -1 on error,
// -2 if the headers exceed MAX_REQUEST_SIZE and HEADERS_INCOMPLETE if the
// rest has not arrived yet.
static ssize_t read_request_headers(conn_t* c, http1_state_t* hs)
{
    for (;;)
    {
        if (hs->len >= 4)
        {
            const char* end = memmem(hs->data, hs->len, "\r\n\r\n", 4);
            if (end)
                return (ssize_t)(end - hs->data) + 4;
        }
        if (hs->len >= MAX_REQUEST_SIZE)
            return -2;

        ssize_t n = conn_read(c, hs->data + hs->len, MAX_REQUEST_SIZE - hs->len);
        if (n == 0)
            return hs->len == 0 ? 0 : -1;
        if (n < 0)
            return would_block() ? HEADERS_INCOMPLETE : -1;
        hs->len += (size_t)n;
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

// Makes a status-only response the one to send next. Returns the status.
static int queue_status(http1_state_t* hs, int status, bool keep_alive, bool head_only, const char* extra_headers)
{
    const char* reason = status_reason(status);
    char body[128];
    int body_len = snprintf(body, sizeof(body), "%d %s\n", status, reason);

    int len = snprintf(hs->head, sizeof(hs->head),
                       "HTTP/1.1 %d %s\r\n"
                       "Date: %s\r\n"
                       "Content-Type: text/plain; charset=utf-8\r\n"
                       "Content-Length: %d\r\n"
                       "%s%s" SECURITY_HEADERS "\r\n"
                       "%s",
                       status, reason, http_date_now(), body_len, extra_headers ? extra_headers : "",
                       connection_header(keep_alive), head_only ? "" : body);
    if (len < 0 || len >= (int)sizeof(hs->head))
    {
        static const char fallback[] = "HTTP/1.1 500 Internal Server Error\r\nContent-Length: 0\r\n"
                                       "Connection: close\r\n\r\n";
        memcpy(hs->head, fallback, sizeof(fallback) - 1);
        len = (int)sizeof(fallback) - 1;
        keep_alive = false;
        status = 500;
    }
    hs->head_len = (size_t)len;
    hs->head_off = 0;
    hs->keep_alive = keep_alive;
    hs->sending = true;
    return status;
}

// Sends as much of the pending response as the socket takes. Returns 1 when
// it is complete, 0 when the socket is full (c->want says what to wait for)
// and -1 when the connection has failed.
static int response_pump(conn_t* c, http1_state_t* hs)
{
    while (hs->head_off < hs->head_len || hs->body_off < hs->body_len)
    {
        size_t head_left = hs->head_len - hs->head_off;
        ssize_t n = conn_write2_some(c, hs->head + hs->head_off, head_left,
                                     hs->body ? hs->body + hs->body_off : NULL, hs->body_len - hs->body_off);
        if (n <= 0)
            return (n < 0 && would_block()) ? 0 : -1;

        size_t from_head = (size_t)n < head_left ? (size_t)n : head_left;
        hs->head_off += from_head;
        hs->body_off += (size_t)n - from_head;
    }

    while (hs->fd >= 0)
    {
        if (!c->ssl)
        {
            if (hs->file_off >= hs->file_end)
                break;
            ssize_t n = conn_sendfile_some(c, hs->fd, &hs->file_off, (size_t)(hs->file_end - hs->file_off));
            if (n == 0)
                return -1; // File shrank underneath us
            if (n < 0)
                return would_block() ? 0 : -1;
            continue;
        }

        // TLS cannot use sendfile(): read one record's worth at a time
        if (hs->chunk_off == hs->chunk_len)
        {
            if (hs->file_off >= hs->file_end)
                break;
            if (!hs->chunk && !(hs->chunk = malloc(TLS_RECORD_SIZE)))
                return -1;
            off_t left = hs->file_end - hs->file_off;
            ssize_t got;
            do
            {
                got = pread(hs->fd, hs->chunk, left < TLS_RECORD_SIZE ? (size_t)left : TLS_RECORD_SIZE,
                            hs->file_off);
            } while (got < 0 && errno == EINTR);
            if (got <= 0)
                return -1;
            hs->chunk_len = (size_t)got;
            hs->chunk_off = 0;
            hs->file_off += got;
        }
        ssize_t n = conn_write_some(c, hs->chunk + hs->chunk_off, hs->chunk_len - hs->chunk_off);
        if (n <= 0)
            return (n < 0 && would_block()) ? 0 : -1;
        hs->chunk_off += (size_t)n;
    }
    return 1;
}

// Sends the pending response to the end. A peer that reads slowly does not
// keep the worker: the connection waits in the idle poller until the socket
// takes more. Returns 1 when the response is out, 0 when the connection was
// parked and -1 when it must be closed. *hsp is updated if the state moved
// to the heap.
static int response_flush(conn_t* c, http1_state_t** hsp, int requests)
{
    for (;;)
    {
        http1_state_t* hs = *hsp;
        int rc = response_pump(c, hs);
        if (rc != 0)
        {
            response_reset(hs);
            return rc;
        }
        if (conn_wait(c, idle_linger_ms()))
            continue;

        http1_state_t* heap = state_to_heap(hs);
        if (heap)
        {
            *hsp = hs = heap;
            if (idle_park(c, TASK_HTTP1_SEND, c->want == POLLIN ? IDLE_READ : IDLE_WRITE, requests, heap,
                          http1_state_free))
                return 0;
        }
        // The poller is full: wait here, as a last resort
        if (!conn_wait(c, SEND_TIMEOUT_SEC * 1000) || !server_running)
        {
            response_reset(hs);
            return -1;
        }
    }
}

static bool etag_matches(const char* if_none_match, const char* etag)
{
    if (strcmp(if_none_match, "*") == 0)
        return true;
    return strstr(if_none_match, etag) != NULL;
}


// Prepares the response to a GET/HEAD for a static file; returns its status
static int serve_static(conn_t* c, http1_state_t* hs, const http_request_t* req, bool keep_alive)
{
    bool head_only = req->method[0] == 'H';

    char* sanitized = sanitize_url(req->target);
    if (!sanitized)
    {
        LOG_WARN(LOG_CAT_SECURITY, "Blocked malicious URL from %s", c->client_ip_str);
        return queue_status(hs, 403, keep_alive, head_only, NULL);
    }

    char filepath[PATH_MAX];
    struct stat st;
    int status = 500;
    int fd = open_static_file(sanitized, filepath, sizeof(filepath), &st, &status);
    free(sanitized);

    if (fd < 0)
        return queue_status(hs, status, keep_alive, head_only, NULL);

    char etag[64];
    snprintf(etag, sizeof(etag), "\"%llx-%llx\"", (unsigned long long)st.st_size, (unsigned long long)st.st_mtime);

    char last_modified[64];
    struct tm tm;
    gmtime_r(&st.st_mtime, &tm);
    strftime(last_modified, sizeof(last_modified), "%a, %d %b %Y %H:%M:%S GMT", &tm);

    if (req->if_none_match[0] && etag_matches(req->if_none_match, etag))
    {
        close(fd);
        int len = snprintf(hs->head, sizeof(hs->head),
                           "HTTP/1.1 304 Not Modified\r\n"
                           "Date: %s\r\n"
                           "ETag: %s\r\n"
                           "Last-Modified: %s\r\n"
                           "Cache-Control: public, max-age=86400\r\n"
                           "%s\r\n",
                           http_date_now(), etag, last_modified, connection_header(keep_alive));
        hs->head_len = (size_t)len;
        hs->head_off = 0;
        hs->keep_alive = keep_alive;
        hs->sending = true;
        return 304;
    }

    char mime[96];
    get_mime_type(filepath, &st, mime, sizeof(mime));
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

    int len = snprintf(hs->head, sizeof(hs->head),
                       "HTTP/1.1 200 OK\r\n"
                       "Date: %s\r\n"
                       "Content-Type: %s\r\n"
                       "Content-Length: %zu\r\n"
                       "ETag: %s\r\n"
                       "Last-Modified: %s\r\n"
                       "Cache-Control: public, max-age=86400\r\n"
                       "%s%s%s" SECURITY_HEADERS "\r\n",
                       http_date_now(), mime, body_len, etag, last_modified,
                       gzip ? "Content-Encoding: gzip\r\n" : "",
                       compressible ? "Vary: Accept-Encoding\r\n" : "",
                       connection_header(keep_alive));
    if (len < 0 || len >= (int)sizeof(hs->head))
    {
        cache_release(cached);
        close(fd);
        return queue_status(hs, 500, false, head_only, NULL);
    }
    hs->head_len = (size_t)len;
    hs->head_off = 0;
    hs->keep_alive = keep_alive;
    hs->sending = true;

    if (head_only)
    {
        cache_release(cached);
        close(fd);
    }
    else if (body && (c->ssl || gzip || body_len <= WRITEV_THRESHOLD))
    {
        // From memory; the cache reference is held until the body is out
        hs->cached = cached;
        hs->body = body;
        hs->body_len = body_len;
        hs->body_off = 0;
        close(fd);
    }
    else
    {
        // From the file: sendfile() on plain sockets, record by record over TLS
        cache_release(cached);
        hs->fd = fd;
        hs->file_off = 0;
        hs->file_end = st.st_size;
    }
    return 200;
}

// Copies the host name of a Host header (without the port) into out if it
// is a plain DNS name or IP literal. Returns false for anything else.
static bool host_without_port(const char* host, char* out, size_t out_size)
{
    size_t len;
    if (host[0] == '[')
    {
        const char* close = strchr(host, ']');
        if (!close)
            return false;
        len = (size_t)(close - host) + 1;
    }
    else
    {
        len = strcspn(host, ":");
    }
    if (len == 0 || len >= out_size)
        return false;
    for (size_t i = 0; i < len; i++)
    {
        unsigned char ch = (unsigned char)host[i];
        if (!isalnum(ch) && ch != '.' && ch != '-' && ch != '[' && ch != ']' && ch != ':')
            return false;
    }
    memcpy(out, host, len);
    out[len] = '\0';
    return true;
}


// Redirects to the same host, path and query string over HTTPS
static int queue_https_redirect(http1_state_t* hs, const http_request_t* req, bool keep_alive)
{
    bool head_only = req->method[0] == 'H';

    // The target is echoed back, so it must pass the same checks as a file path
    char* sanitized = sanitize_url(req->target);
    if (!sanitized)
        return queue_status(hs, 403, keep_alive, head_only, NULL);
    free(sanitized);

    // absolute-form target (GET http://host/path): keep only path and query
    const char* target = req->target;
    if (strncasecmp(target, "http://", 7) == 0 || strncasecmp(target, "https://", 8) == 0)
    {
        target = strchr(target + (target[4] == ':' ? 7 : 8), '/');
        if (!target)
            target = "/";
    }
    size_t target_len = strcspn(target, "#");
    for (size_t i = 0; i < target_len; i++)
    {
        // The query string was not checked by sanitize_url
        if ((unsigned char)target[i] <= 0x20 || (unsigned char)target[i] > 0x7E)
            return queue_status(hs, 400, keep_alive, head_only, NULL);
    }

    char host[256];
    if (!host_without_port(req->host, host, sizeof(host)))
        snprintf(host, sizeof(host), "%s", config.server_name);

    char port_suffix[16] = "";
    if (config.https_port != 443)
        snprintf(port_suffix, sizeof(port_suffix), ":%d", config.https_port);

    char location[MAX_URL_LENGTH + 512];
    snprintf(location, sizeof(location), "Location: https://%s%s%s%.*s\r\n", host, port_suffix,
             target[0] == '/' ? "" : "/", (int)target_len, target);

    return queue_status(hs, 301, keep_alive, head_only, location);
}

// A browser sends Origin with a WebSocket upgrade. Only pages served from
// this host may connect; clients that send no Origin (scripts, command line
// tools) are not browsers and are let through.
static bool websocket_origin_allowed(const http_request_t* req)
{
    if (!req->origin[0])
        return true;

    const char* origin_host = strstr(req->origin, "://");
    if (!origin_host)
        return false; // "null" and other opaque origins
    origin_host += 3;

    return req->host[0] && strcasecmp(origin_host, req->host) == 0;
}

// ---------------------------------------------------------------------------
// Request loop
// ---------------------------------------------------------------------------

// Serves requests until the connection ends (returns false) or is handed to
// the idle poller (returns true). requests counts the responses started.
static bool http1_run(conn_t* c, int requests, http1_state_t** hsp)
{
    for (;;)
    {
        // A response is on its way out: finish it before reading on
        if ((*hsp)->sending)
        {
            int rc = response_flush(c, hsp, requests);
            if (rc == 0)
                return true;
            if (rc < 0 || !(*hsp)->keep_alive)
                return false;
        }
        http1_state_t* hs = *hsp;

        if (requests >= MAX_KEEP_ALIVE_REQUESTS || !server_running)
            return false;

        // Between two requests the next one has usually not arrived yet, so
        // asking the socket first saves a read that would come back empty.
        bool waited = hs->len == 0 && requests > 0;
        ssize_t header_len =
            (waited && !conn_readable(c, idle_linger_ms())) ? HEADERS_INCOMPLETE : read_request_headers(c, hs);
        if (header_len == HEADERS_INCOMPLETE)
        {
            if (hs->len > 0)
            {
                // The client gets REQUEST_HEADER_TIMEOUT_SEC for a header block
                time_t now = monotonic_seconds();
                if (!hs->header_started)
                {
                    hs->header_started = now;
                }
                else if (now - hs->header_started >= REQUEST_HEADER_TIMEOUT_SEC)
                {
                    queue_status(hs, 408, false, false, NULL);
                    continue;
                }
            }
            if (!waited && conn_wait(c, idle_linger_ms()))
                continue;

            // Nothing more on the wire: wait in the idle poller, not in this worker
            int events = c->want == POLLOUT ? IDLE_WRITE : IDLE_READ;
            if (hs->len == 0)
            {
                if (idle_park(c, TASK_HTTP1, events, requests, NULL, NULL))
                {
                    if (hs->on_heap)
                        free(hs);
                    return true;
                }
            }
            else
            {
                http1_state_t* heap = state_to_heap(hs);
                if (heap)
                {
                    *hsp = heap;
                    if (idle_park(c, TASK_HTTP1, events, requests, heap, http1_state_free))
                        return true;
                }
            }
            // The poller is full: wait here, as a last resort
            if (!conn_wait(c, KEEP_ALIVE_TIMEOUT_SEC * 1000))
                return false;
            continue;
        }
        if (header_len == 0 || header_len == -1)
            return false;

        hs->header_started = 0;
        requests++;

        if (header_len == -2)
        {
            queue_status(hs, 431, false, false, NULL);
            continue;
        }

        // Tolerate blank lines before the request line
        size_t start = 0;
        while (start + 2 <= (size_t)header_len && hs->data[start] == '\r' && hs->data[start + 1] == '\n')
            start += 2;

        // Keep an unmodified copy for the WebSocket handshake; parsing is destructive
        char raw[MAX_REQUEST_SIZE + 1];
        size_t raw_len = (size_t)header_len - start;
        memcpy(raw, hs->data + start, raw_len);
        raw[raw_len] = '\0';

        http_request_t req;
        char after_headers = hs->data[header_len]; // First byte of a pipelined request, if any
        hs->data[header_len] = '\0';
        int parse_rc = parse_request(hs->data + start, &req);
        hs->data[header_len] = after_headers;

        // Consume the header block; anything left is the next pipelined request
        memmove(hs->data, hs->data + header_len, hs->len - (size_t)header_len);
        hs->len -= (size_t)header_len;

        if (parse_rc != 0)
        {
            int status = parse_rc == -2 ? 505 : parse_rc == -3 ? 414 : 400;
            queue_status(hs, status, false, false, NULL);
            LOG_INFO(LOG_CAT_HTTP, "%s malformed request -> %d", c->client_ip_str, status);
            continue;
        }

        bool keep_alive = req.keep_alive && requests < MAX_KEEP_ALIVE_REQUESTS;
        int status;

        int route = proxy_match(req.target);

        if (route >= 0 && !c->ssl && config.use_https)
        {
            // A request body may follow that is not read here, so close
            status = queue_https_redirect(hs, &req, false);
        }
        else if (route >= 0 && !check_rate_limit(c->client_ip))
        {
            status = queue_status(hs, 429, false, req.method[0] == 'H', "Retry-After: 60\r\n");
        }
        else if (route >= 0)
        {
            // The proxy writes the access line itself once the exchange is over
            proxy_result_t result = proxy_start(c, route, raw, raw_len, keep_alive, requests, hs->data,
                                                &hs->len, MAX_REQUEST_SIZE);
            if (result == PROXY_KEEP_ALIVE)
                continue;
            if (result == PROXY_PARKED && hs->on_heap)
                free(hs);
            return result == PROXY_PARKED;
        }
        else if (config.enable_websocket && req.upgrade_websocket)
        {
            // An upgrade is a request like any other: it has to come over TLS
            // when HTTPS is on, fit the rate limit and come from this site.
            char response[512];
            if (!c->ssl && config.use_https)
            {
                status = queue_https_redirect(hs, &req, false);
            }
            else if (!check_rate_limit(c->client_ip))
            {
                status = queue_status(hs, 429, false, false, "Retry-After: 60\r\n");
            }
            else if (!websocket_origin_allowed(&req))
            {
                LOG_WARN(LOG_CAT_SECURITY, "%s WebSocket upgrade from foreign origin refused", c->client_ip_str);
                status = queue_status(hs, 403, false, false, NULL);
            }
            else if (strcmp(req.method, "GET") == 0 &&
                     ws_handle_handshake(c->fd, raw, response, sizeof(response)) == 0 &&
                     conn_write_all(c, response, strlen(response)) == 0)
            {
                LOG_INFO(LOG_CAT_WEBSOCKET, "%s WebSocket upgrade %s", c->client_ip_str, req.target);
                // handle_websocket() copies the bytes that followed the request
                bool parked = handle_websocket(c, (const uint8_t*)hs->data, hs->len);
                if (parked && hs->on_heap)
                    free(hs);
                return parked;
            }
            else
            {
                status = queue_status(hs, 400, false, false, NULL);
            }
            hs->keep_alive = false;
        }
        else if (!is_supported_method(req.method))
        {
            // A request body may follow that we will not parse, so close
            status = queue_status(hs, 405, false, false, "Allow: GET, HEAD\r\n");
        }
        else if (req.has_body)
        {
            status = queue_status(hs, 400, false, req.method[0] == 'H', NULL);
        }
        else if (!c->ssl && config.use_https)
        {
            status = queue_https_redirect(hs, &req, keep_alive);
        }
        else if (!check_rate_limit(c->client_ip))
        {
            status = queue_status(hs, 429, false, req.method[0] == 'H', "Retry-After: 60\r\n");
        }
        else
        {
            status = serve_static(c, hs, &req, keep_alive);
        }

        // Start sending before the access line is written, so logging does
        // not delay the response. The top of the loop sends whatever is left.
        response_pump(c, hs);

        LOG_INFO(LOG_CAT_HTTP, "%s \"%s %s\" %d", c->client_ip_str, req.method, req.target, status);
    }
}

void* http1_state_from_pending(const char* data, size_t len, bool* failed)
{
    *failed = false;
    if (len == 0)
        return NULL;
    http1_state_t* hs = len <= MAX_REQUEST_SIZE ? malloc(sizeof(*hs)) : NULL;
    if (!hs)
    {
        *failed = true;
        return NULL;
    }
    state_init(hs);
    hs->on_heap = true;
    memcpy(hs->data, data, len);
    hs->len = len;
    return hs;
}

bool handle_http1(conn_t* c, int requests_done, void* state)
{
    http1_state_t local;
    http1_state_t* hs = state;
    if (!hs)
    {
        hs = &local;
        state_init(hs);
    }

    bool parked = http1_run(c, requests_done, &hs);
    if (!parked)
    {
        response_reset(hs);
        if (hs->on_heap)
            free(hs);
    }
    return parked;
}
