#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <strings.h>
#include <stdarg.h>
#include <stdbool.h>
#include <stdint.h>
#include <unistd.h>
#include <errno.h>
#include <poll.h>
#include <netdb.h>
#include <sys/socket.h>
#include <netinet/in.h>
#include <netinet/tcp.h>
#include <arpa/inet.h>
#include <openssl/ssl.h>
#include <openssl/err.h>

#include "proxy.h"
#include "http1.h"
#include "http_common.h"
#include "idle.h"
#include "server_config.h"
#include "logging.h"

#define PROXY_CLIENT_BUF 16384    // Client input; same size as an HTTP/1.1 header block
#define PROXY_HEAD_MAX 16384      // Largest response head accepted from a backend
#define PROXY_UP_BUF (16384 + MAX_URL_LENGTH + 1024) // Rewritten request head
#define PROXY_OUT_BUF (PROXY_HEAD_MAX + 1024)        // Data on its way to the client
#define PROXY_DRAIN_MAX (1024 * 1024) // Unread request body discarded after an error response
#define CHUNK_LINE_MAX 8192           // Chunk extensions and trailers of a backend response

// ---------------------------------------------------------------------------
// Message body framing
// ---------------------------------------------------------------------------

typedef enum
{
    FR_NONE,    // No body
    FR_LENGTH,  // Content-Length
    FR_CHUNKED, // Transfer-Encoding: chunked, passed on as it is
    FR_CLOSE    // Ends when the sender closes (responses only)
} frame_mode_t;

typedef enum
{
    CS_SIZE,
    CS_EXT,
    CS_SIZE_LF,
    CS_DATA,
    CS_DATA_CR,
    CS_DATA_LF,
    CS_TRAILER_START,
    CS_TRAILER_LINE,
    CS_TRAILER_LF,
    CS_END_LF
} chunk_state_t;

// Follows a body as it streams past and finds where it ends. Chunked bodies
// are forwarded byte for byte, so the parser only tracks the framing. In
// strict mode (requests) nothing but the canonical form is accepted - hex
// size, CRLF, data, CRLF, no extensions and no trailers - so the backend
// cannot read the framing differently than this parser did.
typedef struct
{
    frame_mode_t mode;
    chunk_state_t cs;
    bool strict;
    bool done;
    bool error;
    int digits;
    uint64_t remaining; // Bytes left of the body (FR_LENGTH) or of the current chunk
    uint64_t total;     // Payload bytes seen so far
    size_t extra;       // Bytes of chunk extensions and trailers seen
} framer_t;

static void framer_init(framer_t* f, frame_mode_t mode, uint64_t length, bool strict)
{
    memset(f, 0, sizeof(*f));
    f->mode = mode;
    f->strict = strict;
    f->remaining = mode == FR_LENGTH ? length : 0;
    f->done = mode == FR_NONE || (mode == FR_LENGTH && length == 0);
}

static int hex_value(unsigned char ch)
{
    if (ch >= '0' && ch <= '9')
        return ch - '0';
    if (ch >= 'a' && ch <= 'f')
        return ch - 'a' + 10;
    if (ch >= 'A' && ch <= 'F')
        return ch - 'A' + 10;
    return -1;
}

// Returns how many of the len bytes belong to the body. Sets done at its end
// and error if the framing is invalid.
static size_t framer_scan(framer_t* f, const char* buf, size_t len)
{
    if (f->done || f->error)
        return 0;
    if (f->mode == FR_CLOSE)
    {
        f->total += len;
        return len;
    }
    if (f->mode == FR_LENGTH)
    {
        size_t take = len < f->remaining ? len : (size_t)f->remaining;
        f->remaining -= take;
        f->total += take;
        if (f->remaining == 0)
            f->done = true;
        return take;
    }

    size_t i = 0;
    while (i < len && !f->done)
    {
        unsigned char ch = (unsigned char)buf[i];
        switch (f->cs)
        {
        case CS_SIZE:
        {
            int value = hex_value(ch);
            if (value >= 0)
            {
                if (++f->digits > 15)
                    goto invalid;
                f->remaining = f->remaining * 16 + (uint64_t)value;
            }
            else if (f->digits == 0)
                goto invalid;
            else if (ch == '\r')
                f->cs = CS_SIZE_LF;
            else if (!f->strict && (ch == ';' || ch == ' ' || ch == '\t'))
                f->cs = CS_EXT;
            else
                goto invalid;
            i++;
            break;
        }
        case CS_EXT:
            if (ch == '\r')
                f->cs = CS_SIZE_LF;
            else if (ch == '\n' || ++f->extra > CHUNK_LINE_MAX)
                goto invalid;
            i++;
            break;
        case CS_SIZE_LF:
            if (ch != '\n')
                goto invalid;
            f->digits = 0;
            f->cs = f->remaining ? CS_DATA : CS_TRAILER_START;
            i++;
            break;
        case CS_DATA:
        {
            size_t take = len - i < f->remaining ? len - i : (size_t)f->remaining;
            f->remaining -= take;
            f->total += take;
            i += take;
            if (f->remaining == 0)
                f->cs = CS_DATA_CR;
            break;
        }
        case CS_DATA_CR:
            if (ch != '\r')
                goto invalid;
            f->cs = CS_DATA_LF;
            i++;
            break;
        case CS_DATA_LF:
            if (ch != '\n')
                goto invalid;
            f->cs = CS_SIZE;
            i++;
            break;
        case CS_TRAILER_START:
            if (ch == '\r')
                f->cs = CS_END_LF;
            else if (f->strict || ch == '\n' || ++f->extra > CHUNK_LINE_MAX)
                goto invalid;
            else
                f->cs = CS_TRAILER_LINE;
            i++;
            break;
        case CS_TRAILER_LINE:
            if (ch == '\r')
                f->cs = CS_TRAILER_LF;
            else if (ch == '\n' || ++f->extra > CHUNK_LINE_MAX)
                goto invalid;
            i++;
            break;
        case CS_TRAILER_LF:
            if (ch != '\n')
                goto invalid;
            f->cs = CS_TRAILER_START;
            i++;
            break;
        case CS_END_LF:
            if (ch != '\n')
                goto invalid;
            f->done = true;
            i++;
            break;
        }
    }
    return i;

invalid:
    f->error = true;
    return i;
}

// ---------------------------------------------------------------------------
// State of one exchange
// ---------------------------------------------------------------------------

typedef enum
{
    PX_CONNECT, // Waiting for the backend connection
    PX_REQUEST, // Sending the request head and body to the backend
    PX_HEAD,    // Reading the response head
    PX_BODY,    // Relaying the response to the client
    PX_ERROR,   // Sending a response of our own (502, 504, 400, 413...)
    PX_DRAIN    // Discarding the rest of a request we refused, then closing
} proxy_phase_t;

typedef enum
{
    ST_CONTINUE,      // Phase changed, step again
    ST_WAIT_UP_READ,  // Backend has nothing to read yet
    ST_WAIT_UP_WRITE, // Backend is not taking more
    ST_WAIT_CLIENT,   // Client is not ready, direction in conn_t.want
    ST_DONE,          // A complete response has been sent
    ST_CLOSE          // Give up without (or in the middle of) a response
} step_t;

typedef struct
{
    proxy_phase_t phase;
    step_t waiting;       // What the exchange was parked for
    int up_fd;            // Backend socket, or -1
    int requests;         // Requests served on the client connection
    int status;           // Response status, for the access line
    bool keep_alive;      // The client connection may stay open afterwards
    bool head_request;
    bool http10;          // The client speaks HTTP/1.0
    bool client_started;  // Part of the backend's response has reached the client
    bool request_aborted; // The backend stopped reading before the request was complete
    size_t drained;
    char method[8];
    char target[MAX_URL_LENGTH + 1];

    framer_t req_fr;
    framer_t resp_fr;

    // Client input: cin_ok bytes at the front are request body ready to be
    // forwarded, anything after the end of the body is the next request.
    char cin[PROXY_CLIENT_BUF];
    size_t cin_len, cin_ok;
    // To the backend: the rewritten request head. Afterwards the same buffer
    // collects the response head.
    char up[PROXY_UP_BUF];
    size_t up_len, up_off;
    // To the client
    char out[PROXY_OUT_BUF];
    size_t out_len, out_off;
} proxy_state_t;

static struct sockaddr_in route_addr[PROXY_MAX_ROUTES];
static size_t route_prefix_len[PROXY_MAX_ROUTES];

static bool would_block(void)
{
    return errno == EAGAIN || errno == EWOULDBLOCK;
}

static void close_upstream(proxy_state_t* ps)
{
    if (ps->up_fd >= 0)
        close(ps->up_fd);
    ps->up_fd = -1;
}

// state_free callback for a parked exchange
static void proxy_state_free(void* state)
{
    proxy_state_t* ps = state;
    close_upstream(ps);
    free(ps);
}

// ---------------------------------------------------------------------------
// Bounded output and header helpers
// ---------------------------------------------------------------------------

typedef struct
{
    char* buf;
    size_t cap, len;
    bool overflow;
} sink_t;

static void put(sink_t* s, const char* data, size_t len)
{
    if (s->overflow || len > s->cap - s->len)
    {
        s->overflow = true;
        return;
    }
    memcpy(s->buf + s->len, data, len);
    s->len += len;
}

__attribute__((format(printf, 2, 3))) static void putf(sink_t* s, const char* fmt, ...)
{
    if (s->overflow)
        return;
    va_list ap;
    va_start(ap, fmt);
    int n = vsnprintf(s->buf + s->len, s->cap - s->len, fmt, ap);
    va_end(ap);
    if (n < 0 || (size_t)n >= s->cap - s->len)
        s->overflow = true;
    else
        s->len += (size_t)n;
}

static bool name_is(const char* name, size_t len, const char* lower)
{
    return strlen(lower) == len && strncasecmp(name, lower, len) == 0;
}

static bool is_tchar(unsigned char ch)
{
    if ((ch >= '0' && ch <= '9') || (ch >= 'a' && ch <= 'z') || (ch >= 'A' && ch <= 'Z'))
        return true;
    return ch != '\0' && strchr("!#$%&'*+-.^_`|~", ch) != NULL;
}

// Headers that describe one connection and must not travel further
static bool is_hop_by_hop(const char* name, size_t len)
{
    static const char* const names[] = {"connection",          "keep-alive", "proxy-connection",
                                        "te",                  "trailer",    "upgrade",
                                        "proxy-authorization", "proxy-authenticate"};
    for (size_t i = 0; i < sizeof(names) / sizeof(names[0]); i++)
    {
        if (name_is(name, len, names[i]))
            return true;
    }
    return false;
}

// Whether name is one of the comma-separated tokens of a Connection value
static bool token_listed(const char* list, const char* name, size_t len)
{
    const char* p = list;
    while (*p)
    {
        while (*p == ',' || *p == ' ' || *p == '\t')
            p++;
        const char* start = p;
        while (*p && *p != ',')
            p++;
        const char* end = p;
        while (end > start && (end[-1] == ' ' || end[-1] == '\t'))
            end--;
        if ((size_t)(end - start) == len && len > 0 && strncasecmp(start, name, len) == 0)
            return true;
    }
    return false;
}

// One header line of a block: name and value (surrounding blanks removed)
typedef struct
{
    const char* line;
    size_t line_len;
    const char* name;
    size_t name_len;
    const char* value;
    size_t value_len;
} header_t;

// Splits the line at p (which ends at eol). Returns false if it has no name.
static bool split_header(const char* p, const char* eol, header_t* h)
{
    const char* colon = memchr(p, ':', (size_t)(eol - p));
    if (!colon || colon == p)
        return false;
    h->line = p;
    h->line_len = (size_t)(eol - p);
    h->name = p;
    h->name_len = (size_t)(colon - p);
    const char* v = colon + 1;
    while (v < eol && (*v == ' ' || *v == '\t'))
        v++;
    const char* ve = eol;
    while (ve > v && (ve[-1] == ' ' || ve[-1] == '\t'))
        ve--;
    h->value = v;
    h->value_len = (size_t)(ve - v);
    return true;
}

// Parses a Content-Length value: digits only. Returns false if it is not one.
static bool parse_length(const char* value, size_t len, uint64_t* out)
{
    if (len == 0 || len > 18)
        return false;
    uint64_t n = 0;
    for (size_t i = 0; i < len; i++)
    {
        if (value[i] < '0' || value[i] > '9')
            return false;
        n = n * 10 + (uint64_t)(value[i] - '0');
    }
    *out = n;
    return true;
}

// ---------------------------------------------------------------------------
// Request
// ---------------------------------------------------------------------------

// A proxied target must be an absolute path without control characters and
// without "." or ".." segments (also written as %2e), so that the prefix that
// selected the route is the prefix the backend sees.
static bool target_is_safe(const char* target)
{
    if (target[0] != '/')
        return false;
    for (const char* p = target; *p; p++)
    {
        unsigned char ch = (unsigned char)*p;
        if (ch <= 0x20 || ch == 0x7f || ch == '#' || ch == '\\')
            return false;
    }

    const char* p = target;
    while (*p == '/')
    {
        p++;
        int dots = 0;
        bool only_dots = true;
        while (*p && *p != '/' && *p != '?')
        {
            if (*p == '.')
            {
                dots++;
                p++;
            }
            else if (p[0] == '%' && p[1] == '2' && (p[2] == 'e' || p[2] == 'E'))
            {
                dots++;
                p += 3;
            }
            else
            {
                only_dots = false;
                p++;
            }
        }
        if (only_dots && (dots == 1 || dots == 2))
            return false;
    }
    return true;
}

// Validates the request and writes the head for the backend into ps->up.
// Returns 0, or the status to answer with. *expect_continue is set if the
// client waits for "100 Continue" before sending the body.
static int build_request(const conn_t* c, proxy_state_t* ps, const proxy_route_t* route, const char* raw,
                         size_t raw_len, bool* expect_continue)
{
    *expect_continue = false;
    if (raw_len < 4 || memchr(raw, '\0', raw_len))
        return 400;

    // Request line: METHOD SP target SP HTTP/1.x
    const char* line_end = memmem(raw, raw_len, "\r\n", 2);
    if (!line_end)
        return 400;
    const char* sp1 = memchr(raw, ' ', (size_t)(line_end - raw));
    const char* sp2 = sp1 ? memchr(sp1 + 1, ' ', (size_t)(line_end - sp1 - 1)) : NULL;
    if (!sp1 || !sp2)
        return 400;

    size_t method_len = (size_t)(sp1 - raw);
    size_t target_len = (size_t)(sp2 - sp1 - 1);
    const char* version = sp2 + 1;
    if (method_len == 0 || method_len >= sizeof(ps->method))
        return 400;
    if (target_len == 0)
        return 400;
    if (target_len > MAX_URL_LENGTH)
        return 414;
    if (line_end - version != 8 || memcmp(version, "HTTP/1.", 7) != 0 || version[7] < '0' || version[7] > '9')
        return 400;
    memcpy(ps->method, raw, method_len);
    ps->method[method_len] = '\0';
    memcpy(ps->target, sp1 + 1, target_len);
    ps->target[target_len] = '\0';
    ps->http10 = version[7] == '0';
    ps->head_request = strcmp(ps->method, "HEAD") == 0;

    for (size_t i = 0; i < method_len; i++)
    {
        if (ps->method[i] < 'A' || ps->method[i] > 'Z')
            return 400;
    }
    if (strcmp(ps->method, "CONNECT") == 0 || strcmp(ps->method, "TRACE") == 0)
        return 405;
    if (!target_is_safe(ps->target))
        return 400;

    // First pass: validate every header line and work out the body framing
    const char* headers = line_end + 2;
    const char* end = raw + raw_len - 2; // The empty line that ends the block
    char connection[256] = "";
    size_t connection_len = 0;
    char host[256] = "";
    int host_count = 0;
    bool length_seen = false, chunked = false;
    uint64_t length = 0;

    for (const char* p = headers; p < end;)
    {
        const char* eol = memmem(p, (size_t)(raw + raw_len - p), "\r\n", 2);
        header_t h;
        // No folded lines, no line without a name, nothing but token
        // characters before the colon and no stray CR, LF or control
        // character in the value: each of these is read differently by
        // different servers, which is what request smuggling lives on.
        if (!eol || *p == ' ' || *p == '\t' || !split_header(p, eol, &h))
            return 400;
        for (size_t i = 0; i < h.name_len; i++)
        {
            if (!is_tchar((unsigned char)h.name[i]))
                return 400;
        }
        for (const char* v = p + h.name_len + 1; v < eol; v++)
        {
            unsigned char ch = (unsigned char)*v;
            if ((ch < 0x20 && ch != '\t') || ch == 0x7f)
                return 400;
        }

        if (name_is(h.name, h.name_len, "content-length"))
        {
            uint64_t n;
            if (!parse_length(h.value, h.value_len, &n) || (length_seen && n != length))
                return 400;
            length = n;
            length_seen = true;
        }
        else if (name_is(h.name, h.name_len, "transfer-encoding"))
        {
            if (chunked || !name_is(h.value, h.value_len, "chunked"))
                return 400;
            chunked = true;
        }
        else if (name_is(h.name, h.name_len, "connection"))
        {
            if (connection_len + h.value_len + 2 > sizeof(connection))
                return 400;
            if (connection_len)
                connection[connection_len++] = ',';
            memcpy(connection + connection_len, h.value, h.value_len);
            connection_len += h.value_len;
            connection[connection_len] = '\0';
        }
        else if (name_is(h.name, h.name_len, "host"))
        {
            if (++host_count > 1 || h.value_len == 0 || h.value_len >= sizeof(host))
                return 400;
            memcpy(host, h.value, h.value_len);
            host[h.value_len] = '\0';
        }
        else if (name_is(h.name, h.name_len, "expect"))
        {
            if (!name_is(h.value, h.value_len, "100-continue"))
                return 417;
            *expect_continue = true;
        }
        p = eol + 2;
    }

    if (length_seen && chunked)
        return 400;
    if (chunked && ps->http10)
        return 400;
    if (host_count == 0 && !ps->http10)
        return 400;
    if (length_seen && length > (uint64_t)config.proxy_max_body)
        return 413;

    framer_init(&ps->req_fr, chunked ? FR_CHUNKED : length_seen ? FR_LENGTH : FR_NONE, length, true);
    if (ps->req_fr.done)
        *expect_continue = false;

    // Second pass: write the request for the backend
    sink_t s = {.buf = ps->up, .cap = sizeof(ps->up)};
    put(&s, ps->method, method_len);
    put(&s, " ", 1);
    if (route->path[0])
    {
        // The matched prefix is replaced by the path of the backend URL
        const char* rest = ps->target + strlen(route->prefix);
        size_t path_len = strlen(route->path);
        if (route->path[path_len - 1] == '/' && rest[0] == '/')
            rest++;
        put(&s, route->path, path_len);
        put(&s, rest, strlen(rest));
    }
    else
    {
        put(&s, ps->target, target_len);
    }
    putf(&s, " HTTP/1.%c\r\n", ps->http10 ? '0' : '1');

    for (const char* p = headers; p < end;)
    {
        const char* eol = memmem(p, (size_t)(raw + raw_len - p), "\r\n", 2);
        header_t h;
        if (!split_header(p, eol, &h))
            return 400; // Cannot happen: the first pass accepted every line
        // Dropped: per-connection headers, the ones the client named in
        // Connection, forwarding headers (ours replace them, a client must
        // not be able to forge its address) and the framing headers, which
        // are written again below in one unambiguous form.
        bool drop = is_hop_by_hop(h.name, h.name_len) || name_is(h.name, h.name_len, "content-length") ||
                    name_is(h.name, h.name_len, "transfer-encoding") || name_is(h.name, h.name_len, "expect") ||
                    name_is(h.name, h.name_len, "x-forwarded-for") ||
                    name_is(h.name, h.name_len, "x-forwarded-proto") ||
                    name_is(h.name, h.name_len, "x-forwarded-host") || name_is(h.name, h.name_len, "forwarded") ||
                    name_is(h.name, h.name_len, "x-real-ip") ||
                    (!name_is(h.name, h.name_len, "host") && token_listed(connection, h.name, h.name_len));
        if (!drop)
        {
            put(&s, h.line, h.line_len);
            put(&s, "\r\n", 2);
        }
        p = eol + 2;
    }

    putf(&s, "X-Forwarded-For: %s\r\nX-Forwarded-Proto: %s\r\n", c->client_ip_str, c->ssl ? "https" : "http");
    if (host[0])
        putf(&s, "X-Forwarded-Host: %s\r\n", host);
    if (chunked)
        put(&s, "Transfer-Encoding: chunked\r\n", 28);
    else if (length_seen)
        putf(&s, "Content-Length: %llu\r\n", (unsigned long long)length);
    put(&s, "Connection: close\r\n\r\n", 21);

    if (s.overflow)
        return 431;
    ps->up_len = s.len;
    ps->up_off = 0;
    return 0;
}

// ---------------------------------------------------------------------------
// Responses
// ---------------------------------------------------------------------------

static const char* error_reason(int status)
{
    switch (status)
    {
    case 400: return "Bad Request";
    case 405: return "Method Not Allowed";
    case 413: return "Content Too Large";
    case 414: return "URI Too Long";
    case 417: return "Expectation Failed";
    case 431: return "Request Header Fields Too Large";
    case 502: return "Bad Gateway";
    case 504: return "Gateway Timeout";
    default: return "Error";
    }
}

// Answers with a status of our own instead of the backend's response and
// closes the connection afterwards. Only valid while nothing of a backend
// response has been sent to the client.
static step_t fail(proxy_state_t* ps, int status)
{
    close_upstream(ps);

    const char* reason = error_reason(status);
    char body[64];
    int body_len = snprintf(body, sizeof(body), "%d %s\n", status, reason);
    int len = snprintf(ps->out, sizeof(ps->out),
                       "HTTP/1.1 %d %s\r\n"
                       "Date: %s\r\n"
                       "Content-Type: text/plain; charset=utf-8\r\n"
                       "Content-Length: %d\r\n"
                       "X-Content-Type-Options: nosniff\r\n"
                       "Connection: close\r\n"
                       "\r\n%s",
                       status, reason, http_date_now(), body_len, ps->head_request ? "" : body);
    ps->out_len = (size_t)len;
    ps->out_off = 0;
    ps->status = status;
    ps->keep_alive = false;
    ps->phase = PX_ERROR;
    return ST_CONTINUE;
}

// Turns the response head in ps->up (head_len bytes) into the one for the
// client in ps->out, followed by the body bytes that arrived with it.
// Returns 0 on success, 1 if it was an interim (1xx) response to skip and -1
// if the backend's response cannot be used.
static int build_response(proxy_state_t* ps, size_t head_len)
{
    const char* raw = ps->up;
    const char* line_end = memmem(raw, head_len, "\r\n", 2);
    size_t line_len = (size_t)(line_end - raw);

    // Status line: HTTP/1.x SP 3 digits
    if (line_len < 12 || memcmp(raw, "HTTP/1.", 7) != 0 || raw[8] != ' ')
        return -1;
    int status = 0;
    for (int i = 9; i < 12; i++)
    {
        if (raw[i] < '0' || raw[i] > '9')
            return -1;
        status = status * 10 + (raw[i] - '0');
    }
    if (line_len > 12 && raw[12] != ' ')
        return -1;
    if (status == 101 || status < 100)
        return -1; // Upgrades are not forwarded, so nothing may switch protocols
    if (status < 200)
        return 1;

    const char* headers = line_end + 2;
    const char* end = raw + head_len - 2;
    char connection[256] = "";
    size_t connection_len = 0;
    bool length_seen = false, encoded = false, chunked = false;
    uint64_t length = 0;

    for (const char* p = headers; p < end;)
    {
        const char* eol = memmem(p, (size_t)(raw + head_len - p), "\r\n", 2);
        header_t h;
        if (split_header(p, eol, &h))
        {
            if (name_is(h.name, h.name_len, "content-length"))
            {
                uint64_t n;
                if (!parse_length(h.value, h.value_len, &n) || (length_seen && n != length))
                    return -1;
                length = n;
                length_seen = true;
            }
            else if (name_is(h.name, h.name_len, "transfer-encoding"))
            {
                // Chunked has to be the last coding applied
                encoded = true;
                chunked = h.value_len >= 7 && strncasecmp(h.value + h.value_len - 7, "chunked", 7) == 0;
            }
            else if (name_is(h.name, h.name_len, "connection") &&
                     connection_len + h.value_len + 2 <= sizeof(connection))
            {
                if (connection_len)
                    connection[connection_len++] = ',';
                memcpy(connection + connection_len, h.value, h.value_len);
                connection_len += h.value_len;
                connection[connection_len] = '\0';
            }
        }
        p = eol + 2;
    }

    frame_mode_t mode;
    if (ps->head_request || status == 204 || status == 304)
        mode = FR_NONE;
    else if (encoded)
        mode = chunked ? FR_CHUNKED : FR_CLOSE;
    else if (length_seen)
        mode = FR_LENGTH;
    else
        mode = FR_CLOSE;
    if (mode == FR_CHUNKED && ps->http10)
        return -1; // The request went out as HTTP/1.0, the backend may not chunk
    if (mode == FR_CLOSE)
        ps->keep_alive = false; // The end of the body is the end of the connection
    framer_init(&ps->resp_fr, mode, length, false);

    sink_t s = {.buf = ps->out, .cap = sizeof(ps->out)};
    put(&s, "HTTP/1.1 ", 9);
    put(&s, raw + 9, line_len - 9);
    put(&s, "\r\n", 2);
    for (const char* p = headers; p < end;)
    {
        const char* eol = memmem(p, (size_t)(raw + head_len - p), "\r\n", 2);
        header_t h;
        if (split_header(p, eol, &h) && !is_hop_by_hop(h.name, h.name_len) &&
            !name_is(h.name, h.name_len, "transfer-encoding") &&
            !token_listed(connection, h.name, h.name_len))
        {
            put(&s, h.line, h.line_len);
            put(&s, "\r\n", 2);
        }
        p = eol + 2;
    }
    if (mode == FR_CHUNKED)
        put(&s, "Transfer-Encoding: chunked\r\n", 28);
    if (ps->keep_alive)
        put(&s, "Connection: keep-alive\r\nKeep-Alive: timeout=5, max=100\r\n\r\n", 58);
    else
        put(&s, "Connection: close\r\n\r\n", 21);

    // Body bytes that came in the same read as the head
    size_t body_len = framer_scan(&ps->resp_fr, ps->up + head_len, ps->up_len - head_len);
    if (ps->resp_fr.error)
        return -1;
    put(&s, ps->up + head_len, body_len);
    if (s.overflow)
        return -1;

    ps->out_len = s.len;
    ps->out_off = 0;
    ps->status = status;
    return 0;
}

// ---------------------------------------------------------------------------
// State machine
// ---------------------------------------------------------------------------

// The backend stopped taking the request. It may have answered already (a
// 413 or 401 sent without reading the body), so look for a response.
static step_t request_aborted(proxy_state_t* ps)
{
    ps->request_aborted = true;
    ps->keep_alive = false;
    ps->up_len = ps->up_off = 0;
    ps->phase = PX_HEAD;
    return ST_CONTINUE;
}

static step_t step_connect(proxy_state_t* ps)
{
    struct pollfd pfd = {.fd = ps->up_fd, .events = POLLOUT};
    if (poll(&pfd, 1, 0) <= 0)
        return ST_WAIT_UP_WRITE;

    int err = 0;
    socklen_t len = sizeof(err);
    if (getsockopt(ps->up_fd, SOL_SOCKET, SO_ERROR, &err, &len) != 0 || err != 0)
    {
        LOG_WARN(LOG_CAT_HTTP, "Proxy: backend connection failed: %s", strerror(err ? err : errno));
        return fail(ps, 502);
    }
    ps->phase = PX_REQUEST;
    return ST_CONTINUE;
}

static step_t step_request(conn_t* c, proxy_state_t* ps)
{
    while (ps->up_off < ps->up_len)
    {
        ssize_t n = send(ps->up_fd, ps->up + ps->up_off, ps->up_len - ps->up_off, MSG_NOSIGNAL);
        if (n < 0)
        {
            if (errno == EINTR)
                continue;
            return would_block() ? ST_WAIT_UP_WRITE : request_aborted(ps);
        }
        ps->up_off += (size_t)n;
    }

    for (;;)
    {
        if (ps->cin_len > ps->cin_ok && !ps->req_fr.done)
        {
            ps->cin_ok += framer_scan(&ps->req_fr, ps->cin + ps->cin_ok, ps->cin_len - ps->cin_ok);
            if (ps->req_fr.error)
                return fail(ps, 400);
            if (ps->req_fr.total > (uint64_t)config.proxy_max_body)
                return fail(ps, 413);
        }
        if (ps->cin_ok > 0)
        {
            ssize_t n = send(ps->up_fd, ps->cin, ps->cin_ok, MSG_NOSIGNAL);
            if (n < 0)
            {
                if (errno == EINTR)
                    continue;
                return would_block() ? ST_WAIT_UP_WRITE : request_aborted(ps);
            }
            memmove(ps->cin, ps->cin + n, ps->cin_len - (size_t)n);
            ps->cin_len -= (size_t)n;
            ps->cin_ok -= (size_t)n;
            continue;
        }
        if (ps->req_fr.done)
            break;

        // Everything buffered has been forwarded, so the buffer is empty here
        ssize_t n = conn_read(c, ps->cin + ps->cin_len, sizeof(ps->cin) - ps->cin_len);
        if (n == 0)
            return ST_CLOSE;
        if (n < 0)
            return would_block() ? ST_WAIT_CLIENT : ST_CLOSE;
        ps->cin_len += (size_t)n;
    }

    ps->up_len = ps->up_off = 0;
    ps->phase = PX_HEAD;
    return ST_CONTINUE;
}

static step_t step_head(proxy_state_t* ps)
{
    for (;;)
    {
        const char* end = ps->up_len >= 4 ? memmem(ps->up, ps->up_len, "\r\n\r\n", 4) : NULL;
        if (end)
        {
            size_t head_len = (size_t)(end - ps->up) + 4;
            int rc = build_response(ps, head_len);
            if (rc < 0)
            {
                LOG_WARN(LOG_CAT_HTTP, "Proxy: unusable response from backend for %s", ps->target);
                return fail(ps, 502);
            }
            if (rc == 1)
            {
                memmove(ps->up, ps->up + head_len, ps->up_len - head_len);
                ps->up_len -= head_len;
                continue;
            }
            ps->client_started = true;
            ps->phase = PX_BODY;
            return ST_CONTINUE;
        }
        if (ps->up_len >= PROXY_HEAD_MAX)
            return fail(ps, 502);

        ssize_t n = recv(ps->up_fd, ps->up + ps->up_len, PROXY_HEAD_MAX - ps->up_len, 0);
        if (n < 0 && errno == EINTR)
            continue;
        if (n < 0 && would_block())
            return ST_WAIT_UP_READ;
        if (n <= 0)
            return fail(ps, 502);
        ps->up_len += (size_t)n;
    }
}

// Writes what is in ps->out. Returns ST_CONTINUE once it is empty.
static step_t flush_out(conn_t* c, proxy_state_t* ps)
{
    while (ps->out_off < ps->out_len)
    {
        ssize_t n = conn_write_some(c, ps->out + ps->out_off, ps->out_len - ps->out_off);
        if (n <= 0)
            return (n < 0 && would_block()) ? ST_WAIT_CLIENT : ST_CLOSE;
        ps->out_off += (size_t)n;
    }
    return ST_CONTINUE;
}

static step_t step_body(conn_t* c, proxy_state_t* ps)
{
    for (;;)
    {
        step_t st = flush_out(c, ps);
        if (st != ST_CONTINUE)
            return st;
        if (ps->resp_fr.done)
            return ST_DONE;

        ssize_t n = recv(ps->up_fd, ps->out, sizeof(ps->out), 0);
        if (n < 0 && errno == EINTR)
            continue;
        if (n < 0)
            return would_block() ? ST_WAIT_UP_READ : ST_CLOSE;
        if (n == 0)
        {
            // Only a body without a declared length may end like this
            return ps->resp_fr.mode == FR_CLOSE ? ST_DONE : ST_CLOSE;
        }
        ps->out_len = framer_scan(&ps->resp_fr, ps->out, (size_t)n);
        ps->out_off = 0;
        if (ps->resp_fr.error)
            return ST_CLOSE;
    }
}

static step_t step_error(conn_t* c, proxy_state_t* ps)
{
    step_t st = flush_out(c, ps);
    if (st != ST_CONTINUE)
        return st;
    if (ps->req_fr.done || ps->req_fr.mode == FR_NONE)
        return ST_DONE;

    // The client may still be sending its body. Closing now would reset the
    // connection and could destroy the response before it is read, so end
    // our side only and discard what still arrives.
    if (c->ssl)
    {
        ERR_clear_error();
        SSL_shutdown(c->ssl);
    }
    else
    {
        shutdown(c->fd, SHUT_WR);
    }
    ps->phase = PX_DRAIN;
    return ST_CONTINUE;
}

static step_t step_drain(conn_t* c, proxy_state_t* ps)
{
    for (;;)
    {
        ssize_t n = conn_read(c, ps->cin, sizeof(ps->cin));
        if (n < 0 && would_block() && c->want == POLLIN)
            return ST_WAIT_CLIENT;
        if (n <= 0)
            return ST_DONE;
        ps->drained += (size_t)n;
        if (ps->drained > PROXY_DRAIN_MAX)
            return ST_DONE;
    }
}

static step_t proxy_step(conn_t* c, proxy_state_t* ps)
{
    switch (ps->phase)
    {
    case PX_CONNECT:
        return step_connect(ps);
    case PX_REQUEST:
        return step_request(c, ps);
    case PX_HEAD:
        return step_head(ps);
    case PX_BODY:
        return step_body(c, ps);
    case PX_ERROR:
        return step_error(c, ps);
    case PX_DRAIN:
        return step_drain(c, ps);
    }
    return ST_CLOSE;
}

// The exchange waited too long. A backend that has not answered yet earns
// the client a 504; in every other case the connection is just closed.
static step_t on_timeout(proxy_state_t* ps)
{
    if (ps->waiting != ST_WAIT_CLIENT && !ps->client_started && ps->phase != PX_ERROR &&
        ps->phase != PX_DRAIN)
    {
        LOG_WARN(LOG_CAT_HTTP, "Proxy: backend timed out for %s", ps->target);
        return fail(ps, 504);
    }
    return ps->phase == PX_DRAIN ? ST_DONE : ST_CLOSE;
}

// Waits for fd without the idle poller. Returns 1 when it is ready, 0 on
// timeout and -1 if the client connection failed meanwhile (which is also
// how a worker stuck here is woken at shutdown).
static int wait_fd(const conn_t* c, int fd, short events, int timeout_ms)
{
    struct pollfd pfds[2] = {{.fd = fd, .events = events}, {.fd = c->fd, .events = 0}};
    int n;
    do
    {
        n = poll(pfds, fd == c->fd ? 1 : 2, timeout_ms);
    } while (n < 0 && errno == EINTR);
    if (n <= 0)
        return 0;
    if (fd != c->fd && pfds[1].revents && !pfds[0].revents)
        return -1;
    return 1;
}

// Runs the exchange until it ends or has to wait. Returns PROXY_PARKED when
// the idle poller took it; otherwise the backend connection is closed, the
// access line written and ps still belongs to the caller.
static proxy_result_t proxy_drive(conn_t* c, proxy_state_t* ps, bool timed_out)
{
    for (;;)
    {
        step_t st = timed_out ? on_timeout(ps) : proxy_step(c, ps);
        timed_out = false;
        if (st == ST_CONTINUE)
            continue;
        if (st == ST_DONE || st == ST_CLOSE || !server_running)
        {
            close_upstream(ps);
            if (st == ST_DONE)
                LOG_INFO(LOG_CAT_HTTP, "%s \"%s %s\" %d", c->client_ip_str, ps->method, ps->target, ps->status);
            else
                LOG_INFO(LOG_CAT_HTTP, "%s \"%s %s\" aborted", c->client_ip_str, ps->method, ps->target);
            bool reusable = st == ST_DONE && ps->keep_alive && ps->req_fr.done && !ps->request_aborted;
            return reusable ? PROXY_KEEP_ALIVE : PROXY_CLOSE;
        }

        bool on_client = st == ST_WAIT_CLIENT;
        int fd = on_client ? c->fd : ps->up_fd;
        short events = on_client ? (c->want == POLLOUT ? POLLOUT : POLLIN)
                                 : (st == ST_WAIT_UP_WRITE ? POLLOUT : POLLIN);

        // The other side usually answers within a moment; a short look saves
        // the trip through the poller.
        int linger = idle_linger_ms();
        if (linger > 0 && wait_fd(c, fd, events, linger) == 1)
            continue;

        ps->waiting = st;
        if (idle_park_fd(c, fd, on_client ? TASK_PROXY_CLIENT : TASK_PROXY,
                         events == POLLOUT ? IDLE_WRITE : IDLE_READ, ps->requests, ps, proxy_state_free))
            return PROXY_PARKED;

        // The poller is full: wait here, as a last resort
        int rc = wait_fd(c, fd, events, (on_client ? SEND_TIMEOUT_SEC : config.proxy_timeout) * 1000);
        if (rc < 0)
        {
            ps->waiting = ST_WAIT_CLIENT; // The client is gone: close without a 504
            timed_out = true;
        }
        else if (rc == 0)
        {
            timed_out = true;
        }
    }
}

// ---------------------------------------------------------------------------
// Entry points
// ---------------------------------------------------------------------------

int proxy_init(void)
{
    for (int i = 0; i < config.proxy_route_count; i++)
    {
        const proxy_route_t* route = &config.proxy_routes[i];
        struct addrinfo hints = {.ai_family = AF_INET, .ai_socktype = SOCK_STREAM};
        struct addrinfo* res = NULL;
        char port[8];
        snprintf(port, sizeof(port), "%d", route->port);

        int rc = getaddrinfo(route->host, port, &hints, &res);
        if (rc != 0 || !res)
        {
            LOG_ERROR(LOG_CAT_GENERAL, "proxy_pass %s: cannot resolve %s: %s", route->prefix, route->host,
                      gai_strerror(rc));
            return -1;
        }
        memcpy(&route_addr[i], res->ai_addr, sizeof(route_addr[i]));
        freeaddrinfo(res);
        route_prefix_len[i] = strlen(route->prefix);

        LOG_INFO(LOG_CAT_GENERAL, "Proxying %s to http://%s:%d%s", route->prefix, route->host, route->port,
                 route->path);
    }
    return 0;
}

int proxy_match(const char* target)
{
    int best = -1;
    for (int i = 0; i < config.proxy_route_count; i++)
    {
        const char* prefix = config.proxy_routes[i].prefix;
        size_t len = route_prefix_len[i];
        if (strncmp(target, prefix, len) != 0)
            continue;
        // "/api" covers "/api", "/api/x" and "/api?x", but not "/apiary"
        if (prefix[len - 1] != '/' && target[len] != '\0' && target[len] != '/' && target[len] != '?')
            continue;
        if (best < 0 || len > route_prefix_len[best])
            best = i;
    }
    return best;
}

// Starts connecting to the backend of a route. Returns false on failure.
static bool connect_upstream(proxy_state_t* ps, int route)
{
    int fd = socket(AF_INET, SOCK_STREAM | SOCK_NONBLOCK | SOCK_CLOEXEC, 0);
    if (fd < 0)
    {
        LOG_ERROR(LOG_CAT_NETWORK, "Proxy: socket() failed: %s", strerror(errno));
        return false;
    }
    int one = 1;
    setsockopt(fd, IPPROTO_TCP, TCP_NODELAY, &one, sizeof(one));

    int rc;
    do
    {
        rc = connect(fd, (const struct sockaddr*)&route_addr[route], sizeof(route_addr[route]));
    } while (rc != 0 && errno == EINTR);
    if (rc != 0 && errno != EINPROGRESS)
    {
        LOG_WARN(LOG_CAT_HTTP, "Proxy: backend connection failed: %s", strerror(errno));
        close(fd);
        return false;
    }
    ps->up_fd = fd;
    ps->phase = PX_CONNECT;
    return true;
}

proxy_result_t proxy_start(conn_t* c, int route, const char* raw, size_t raw_len, bool keep_alive,
                           int requests, char* pending, size_t* pending_len, size_t pending_cap)
{
    if (route < 0 || route >= config.proxy_route_count || *pending_len > PROXY_CLIENT_BUF)
        return PROXY_CLOSE;

    proxy_state_t* ps = malloc(sizeof(*ps));
    if (!ps)
        return PROXY_CLOSE;
    ps->phase = PX_ERROR;
    ps->waiting = ST_CONTINUE;
    ps->up_fd = -1;
    ps->requests = requests;
    ps->status = 0;
    ps->keep_alive = keep_alive;
    ps->head_request = false;
    ps->http10 = false;
    ps->client_started = false;
    ps->request_aborted = false;
    ps->drained = 0;
    ps->method[0] = '\0';
    ps->target[0] = '\0';
    framer_init(&ps->req_fr, FR_NONE, 0, true);
    framer_init(&ps->resp_fr, FR_NONE, 0, false);
    memcpy(ps->cin, pending, *pending_len);
    ps->cin_len = *pending_len;
    ps->cin_ok = 0;
    ps->up_len = ps->up_off = 0;
    ps->out_len = ps->out_off = 0;

    bool expect_continue = false;
    int status = build_request(c, ps, &config.proxy_routes[route], raw, raw_len, &expect_continue);
    if (status != 0)
    {
        // Whether a body follows is unknown for a request we could not read
        framer_init(&ps->req_fr, FR_CLOSE, 0, true);
        fail(ps, status);
    }
    else if (expect_continue && ps->cin_len == 0 &&
             conn_write_all(c, "HTTP/1.1 100 Continue\r\n\r\n", 25) != 0)
    {
        free(ps);
        return PROXY_CLOSE;
    }
    else if (!connect_upstream(ps, route))
    {
        fail(ps, 502);
    }

    proxy_result_t result = proxy_drive(c, ps, false);
    if (result == PROXY_PARKED)
        return result;

    if (result == PROXY_KEEP_ALIVE)
    {
        if (ps->cin_len > pending_cap)
        {
            result = PROXY_CLOSE;
        }
        else
        {
            memcpy(pending, ps->cin, ps->cin_len);
            *pending_len = ps->cin_len;
        }
    }
    free(ps);
    return result;
}

bool proxy_resume(conn_t* c, void* state, bool timed_out)
{
    proxy_state_t* ps = state;
    proxy_result_t result = proxy_drive(c, ps, timed_out);
    if (result == PROXY_PARKED)
        return true;

    // The connection goes on as an ordinary HTTP/1.1 one, starting with
    // whatever the client sent after this request
    bool failed = true;
    void* http1_state = NULL;
    int requests = ps->requests;
    if (result == PROXY_KEEP_ALIVE)
        http1_state = http1_state_from_pending(ps->cin, ps->cin_len, &failed);
    free(ps);
    if (failed)
        return false;
    return handle_http1(c, requests, http1_state);
}
