#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <strings.h>
#include <stdbool.h>
#include <stdint.h>
#include <limits.h>
#include <unistd.h>
#include <errno.h>
#include <signal.h>
#include <ctype.h>
#include <time.h>
#include <poll.h>
#include <pthread.h>
#include <fcntl.h>
#include <sys/socket.h>
#include <sys/stat.h>
#include <sys/sendfile.h>
#include <sys/uio.h>
#include <sys/syscall.h>
#include <netinet/in.h>
#include <netinet/tcp.h>
#include <arpa/inet.h>
#include <openssl/ssl.h>
#include <openssl/err.h>
#include <magic.h>
#include <zlib.h>

#if defined(__linux__) && defined(__has_include)
#if __has_include(<linux/openat2.h>)
#include <linux/openat2.h>
#define HAVE_OPENAT2 1
#endif
#endif

#include "server_config.h"
#include "http_common.h"
#include "websocket.h"
#include "http2.h"
#include "performance.h"
#include "logging.h"

// Request limits
#define MAX_REQUEST_SIZE 16384 // Header block (request line + headers)
#define MAX_URL_LENGTH 2048
#define MAX_KEEP_ALIVE_REQUESTS 100

// Timeouts (seconds)
#define KEEP_ALIVE_TIMEOUT_SEC 5      // Idle time allowed between requests
#define REQUEST_HEADER_TIMEOUT_SEC 10 // Time allowed to deliver a full header block
#define SEND_TIMEOUT_SEC 30           // Time allowed for the peer to drain a send
#define TLS_HANDSHAKE_TIMEOUT_SEC 10
#define WS_PING_INTERVAL_SEC 30 // Idle WebSocket connections are pinged this often
#define WS_MAX_MISSED_PINGS 2

#define WS_READ_BUFFER_SIZE 65536
#define SOCKET_BACKLOG 256
#define LISTEN_POLL_INTERVAL_MS 250
#define MAX_THREAD_POOL_SIZE 64
#define RATE_LIMIT_WINDOW 60 // seconds
#define MIN_COMPRESS_SIZE 1024
#define TLS_WRITE_CHUNK 16384 // Maximum TLS record payload
#define WRITEV_THRESHOLD 65536
#define FILE_BUFFER_SIZE 65536

#define SECURITY_HEADERS                                                                                           \
    "X-Content-Type-Options: nosniff\r\n"                                                                          \
    "X-Frame-Options: DENY\r\n"                                                                                    \
    "Referrer-Policy: strict-origin-when-cross-origin\r\n"                                                         \
    "Permissions-Policy: geolocation=(), microphone=(), camera=()\r\n"                                             \
    "Content-Security-Policy: default-src 'self'; style-src 'self' 'unsafe-inline' https://fonts.googleapis.com; " \
    "font-src 'self' https://fonts.gstatic.com; script-src 'self'; img-src 'self' data:; "                        \
    "frame-ancestors 'none'; base-uri 'self'; form-action 'self';\r\n"                                            \
    "Strict-Transport-Security: max-age=31536000; includeSubDomains\r\n"

// One client connection, plain or TLS
typedef struct
{
    int fd;
    SSL* ssl;
    uint32_t client_ip; // network byte order
    char client_ip_str[INET_ADDRSTRLEN];
} conn_t;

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

typedef struct
{
    uint32_t ip;
    time_t window_start;
    int request_count;
} RateLimit;

ServerConfig config;

static volatile sig_atomic_t server_running = 1;
static SSL_CTX* ssl_ctx = NULL;
static int http_socket = -1;
static int https_socket = -1;

static task_queue_t worker_queue;
static pthread_t* worker_threads = NULL;
static int* worker_current_fd = NULL; // Socket each worker is serving (-1 if idle)
static int num_worker_threads = 0;

static char www_root[PATH_MAX];
static size_t www_root_len = 0;
static int www_root_fd = -1;

static RateLimit* rate_limits = NULL;
static int rate_limit_count = 0;
static pthread_mutex_t rate_limit_mutex = PTHREAD_MUTEX_INITIALIZER;
static int MAX_REQUESTS_DYNAMIC = 500; // Calculated at startup

static magic_t magic_cookie = NULL;
static bool magic_failed = false;
static pthread_mutex_t magic_mutex = PTHREAD_MUTEX_INITIALIZER;

// ---------------------------------------------------------------------------
// TLS setup
// ---------------------------------------------------------------------------

static void initialize_openssl(void)
{
#if OPENSSL_VERSION_NUMBER < 0x10100000L
    SSL_library_init();
    SSL_load_error_strings();
    OpenSSL_add_all_algorithms();
#else
    OPENSSL_init_ssl(OPENSSL_INIT_LOAD_SSL_STRINGS | OPENSSL_INIT_LOAD_CRYPTO_STRINGS, NULL);
#endif
}

static void cleanup_openssl(void)
{
    if (ssl_ctx)
    {
        SSL_CTX_free(ssl_ctx);
        ssl_ctx = NULL;
    }
#if OPENSSL_VERSION_NUMBER < 0x10100000L
    EVP_cleanup();
#endif
}

static SSL_CTX* create_ssl_context(void)
{
    SSL_CTX* ctx = SSL_CTX_new(TLS_server_method());
    if (!ctx)
    {
        ERR_print_errors_fp(stderr);
        fprintf(stderr, "Unable to create SSL context\n");
        exit(EXIT_FAILURE);
    }
    return ctx;
}

static void configure_ssl_context(SSL_CTX* ctx)
{
    if (SSL_CTX_use_certificate_chain_file(ctx, config.ssl_cert_path) <= 0)
    {
        ERR_print_errors_fp(stderr);
        fprintf(stderr, "Failed to load certificate %s\n", config.ssl_cert_path);
        exit(EXIT_FAILURE);
    }
    if (SSL_CTX_use_PrivateKey_file(ctx, config.ssl_key_path, SSL_FILETYPE_PEM) <= 0)
    {
        ERR_print_errors_fp(stderr);
        fprintf(stderr, "Failed to load private key %s\n", config.ssl_key_path);
        exit(EXIT_FAILURE);
    }
    if (SSL_CTX_check_private_key(ctx) != 1)
    {
        LOG_ERROR(LOG_CAT_SSL, "Private key does not match certificate");
        ERR_print_errors_fp(stderr);
        exit(EXIT_FAILURE);
    }

    // Security hardening - enforce TLS 1.2 minimum (TLS 1.3 preferred)
    SSL_CTX_set_min_proto_version(ctx, TLS1_2_VERSION);

    SSL_CTX_set_options(ctx,
                        SSL_OP_NO_SSLv2 | SSL_OP_NO_SSLv3 | SSL_OP_NO_TLSv1 | SSL_OP_NO_TLSv1_1 |
                        SSL_OP_NO_COMPRESSION |                      // CRIME
                        SSL_OP_NO_SESSION_RESUMPTION_ON_RENEGOTIATION |
                        SSL_OP_NO_RENEGOTIATION |
                        SSL_OP_NO_TICKET |                           // Forward secrecy
                        SSL_OP_CIPHER_SERVER_PREFERENCE |
                        SSL_OP_SINGLE_DH_USE | SSL_OP_SINGLE_ECDH_USE);

    // Partial writes let the HTTP/2 send callback report exactly what was written
    SSL_CTX_set_mode(ctx, SSL_MODE_ENABLE_PARTIAL_WRITE | SSL_MODE_ACCEPT_MOVING_WRITE_BUFFER |
                              SSL_MODE_AUTO_RETRY);

    // TLS 1.3 suites plus strong TLS 1.2 AEAD suites only
    const char* cipher_list =
        "ECDHE-ECDSA-AES256-GCM-SHA384:"
        "ECDHE-RSA-AES256-GCM-SHA384:"
        "ECDHE-ECDSA-CHACHA20-POLY1305:"
        "ECDHE-RSA-CHACHA20-POLY1305:"
        "ECDHE-ECDSA-AES128-GCM-SHA256:"
        "ECDHE-RSA-AES128-GCM-SHA256:"
        "!aNULL:!eNULL:!EXPORT:!DES:!3DES:!RC4:!MD5:!PSK:!SRP:!DSS:!CBC";

    if (SSL_CTX_set_cipher_list(ctx, cipher_list) != 1)
    {
        ERR_print_errors_fp(stderr);
        exit(EXIT_FAILURE);
    }
#if OPENSSL_VERSION_NUMBER >= 0x10101000L
    SSL_CTX_set_ciphersuites(ctx, "TLS_AES_256_GCM_SHA384:TLS_CHACHA20_POLY1305_SHA256:TLS_AES_128_GCM_SHA256");
    if (SSL_CTX_set1_groups_list(ctx, "X25519:P-256:P-384") != 1)
    {
        LOG_WARN(LOG_CAT_SSL, "Failed to set ECDH groups, using defaults");
    }
#endif

    if (config.enable_http2)
    {
        SSL_CTX_set_alpn_select_cb(ctx, alpn_select_proto_cb, NULL);
        LOG_INFO(LOG_CAT_SSL, "HTTP/2 ALPN enabled");
    }

    LOG_INFO(LOG_CAT_SSL, "SSL/TLS context configured with secure settings");
}

// ---------------------------------------------------------------------------
// Socket helpers
// ---------------------------------------------------------------------------

static void set_socket_timeouts(int fd, int recv_sec, int send_sec)
{
    struct timeval tv = {.tv_sec = recv_sec, .tv_usec = 0};
    setsockopt(fd, SOL_SOCKET, SO_RCVTIMEO, &tv, sizeof(tv));
    tv.tv_sec = send_sec;
    setsockopt(fd, SOL_SOCKET, SO_SNDTIMEO, &tv, sizeof(tv));
}

static void configure_client_socket(int fd)
{
    int one = 1;
    setsockopt(fd, IPPROTO_TCP, TCP_NODELAY, &one, sizeof(one));
    setsockopt(fd, SOL_SOCKET, SO_KEEPALIVE, &one, sizeof(one));
    set_socket_timeouts(fd, KEEP_ALIVE_TIMEOUT_SEC, SEND_TIMEOUT_SEC);
}

static int create_listener(int port)
{
    int fd = socket(AF_INET, SOCK_STREAM | SOCK_CLOEXEC | SOCK_NONBLOCK, 0);
    if (fd < 0)
    {
        perror("socket");
        return -1;
    }

    int one = 1;
    setsockopt(fd, SOL_SOCKET, SO_REUSEADDR, &one, sizeof(one));
#ifdef TCP_DEFER_ACCEPT
    int defer = 1;
    setsockopt(fd, IPPROTO_TCP, TCP_DEFER_ACCEPT, &defer, sizeof(defer));
#endif
#ifdef TCP_FASTOPEN
    int qlen = 128;
    setsockopt(fd, IPPROTO_TCP, TCP_FASTOPEN, &qlen, sizeof(qlen));
#endif

    struct sockaddr_in address = {0};
    address.sin_family = AF_INET;
    address.sin_addr.s_addr = INADDR_ANY;
    address.sin_port = htons((uint16_t)port);

    if (bind(fd, (struct sockaddr*)&address, sizeof(address)) < 0)
    {
        fprintf(stderr, "Error binding port %d: %s\n", port, strerror(errno));
        close(fd);
        return -1;
    }
    if (listen(fd, SOCKET_BACKLOG) < 0)
    {
        fprintf(stderr, "Error listening on port %d: %s\n", port, strerror(errno));
        close(fd);
        return -1;
    }
    return fd;
}

// ---------------------------------------------------------------------------
// Connection I/O (plain or TLS)
// ---------------------------------------------------------------------------

// Returns bytes read, 0 on EOF, -1 on error (errno == EAGAIN on timeout)
static ssize_t conn_read(conn_t* c, void* buf, size_t len)
{
    for (;;)
    {
        ssize_t n;
        if (c->ssl)
        {
            n = SSL_read(c->ssl, buf, (int)(len > INT_MAX ? INT_MAX : len));
            if (n > 0)
                return n;

            int err = SSL_get_error(c->ssl, (int)n);
            if (err == SSL_ERROR_ZERO_RETURN)
                return 0;
            if (err == SSL_ERROR_SYSCALL && errno == EINTR)
                continue;
            if (err == SSL_ERROR_WANT_READ || err == SSL_ERROR_WANT_WRITE)
            {
                errno = EAGAIN; // SO_RCVTIMEO expired underneath OpenSSL
            }
            return -1;
        }

        n = recv(c->fd, buf, len, 0);
        if (n < 0 && errno == EINTR)
            continue;
        return n;
    }
}

// Writes everything or returns -1
static int conn_write_all(conn_t* c, const void* buf, size_t len)
{
    const char* p = buf;
    while (len > 0)
    {
        ssize_t n;
        if (c->ssl)
        {
            int chunk = len > TLS_WRITE_CHUNK ? TLS_WRITE_CHUNK : (int)len;
            n = SSL_write(c->ssl, p, chunk);
            if (n <= 0)
            {
                int err = SSL_get_error(c->ssl, (int)n);
                if (err == SSL_ERROR_SYSCALL && errno == EINTR)
                    continue;
                return -1;
            }
        }
        else
        {
            n = send(c->fd, p, len, MSG_NOSIGNAL);
            if (n < 0)
            {
                if (errno == EINTR)
                    continue;
                return -1;
            }
        }
        p += n;
        len -= (size_t)n;
    }
    return 0;
}

// Sends header + body, using a single writev() for plain sockets
static int conn_write2(conn_t* c, const void* head, size_t head_len, const void* body, size_t body_len)
{
    if (c->ssl)
    {
        if (conn_write_all(c, head, head_len) != 0)
            return -1;
        return body_len ? conn_write_all(c, body, body_len) : 0;
    }

    struct iovec iov[2] = {{(void*)head, head_len}, {(void*)body, body_len}};
    int idx = 0;
    while (idx < 2)
    {
        ssize_t n = writev(c->fd, iov + idx, 2 - idx);
        if (n < 0)
        {
            if (errno == EINTR)
                continue;
            return -1;
        }
        size_t done = (size_t)n;
        while (idx < 2 && done >= iov[idx].iov_len)
        {
            done -= iov[idx].iov_len;
            idx++;
        }
        if (idx < 2)
        {
            iov[idx].iov_base = (char*)iov[idx].iov_base + done;
            iov[idx].iov_len -= done;
        }
    }
    return 0;
}

// Streams size bytes of fd to the client (zero-copy on plain sockets)
static int conn_send_file(conn_t* c, int fd, off_t size)
{
    if (!c->ssl)
    {
        off_t offset = 0;
        while (offset < size)
        {
            ssize_t n = sendfile(c->fd, fd, &offset, (size_t)(size - offset));
            if (n < 0)
            {
                if (errno == EINTR)
                    continue;
                return -1;
            }
            if (n == 0)
                return -1; // File shrank underneath us
        }
        return 0;
    }

    char buf[FILE_BUFFER_SIZE];
    off_t remaining = size;
    while (remaining > 0)
    {
        size_t want = remaining < (off_t)sizeof(buf) ? (size_t)remaining : sizeof(buf);
        ssize_t n = read(fd, buf, want);
        if (n < 0)
        {
            if (errno == EINTR)
                continue;
            return -1;
        }
        if (n == 0)
            return -1;
        if (conn_write_all(c, buf, (size_t)n) != 0)
            return -1;
        remaining -= n;
    }
    return 0;
}

// ---------------------------------------------------------------------------
// Shared request helpers (also used by the HTTP/2 path)
// ---------------------------------------------------------------------------

int is_supported_method(const char* method)
{
    return strcmp(method, "GET") == 0 || strcmp(method, "HEAD") == 0;
}

static const struct
{
    const char* ext;
    const char* mime;
} mime_table[] = {
    {"html", "text/html; charset=utf-8"},
    {"htm", "text/html; charset=utf-8"},
    {"css", "text/css; charset=utf-8"},
    {"js", "application/javascript; charset=utf-8"},
    {"mjs", "application/javascript; charset=utf-8"},
    {"json", "application/json; charset=utf-8"},
    {"txt", "text/plain; charset=utf-8"},
    {"xml", "application/xml"},
    {"svg", "image/svg+xml"},
    {"png", "image/png"},
    {"jpg", "image/jpeg"},
    {"jpeg", "image/jpeg"},
    {"gif", "image/gif"},
    {"webp", "image/webp"},
    {"avif", "image/avif"},
    {"ico", "image/x-icon"},
    {"woff", "font/woff"},
    {"woff2", "font/woff2"},
    {"ttf", "font/ttf"},
    {"otf", "font/otf"},
    {"pdf", "application/pdf"},
    {"wasm", "application/wasm"},
    {"mp4", "video/mp4"},
    {"webm", "video/webm"},
    {"mp3", "audio/mpeg"},
    {"zip", "application/zip"},
    {"gz", "application/gzip"},
    {NULL, NULL}
};

void get_mime_type(const char* filepath, char* out, size_t out_len)
{
    const char* slash = strrchr(filepath, '/');
    const char* base = slash ? slash + 1 : filepath;
    const char* ext = strrchr(base, '.');

    if (ext && ext[1])
    {
        ext++;
        for (int i = 0; mime_table[i].ext; i++)
        {
            if (strcasecmp(ext, mime_table[i].ext) == 0)
            {
                snprintf(out, out_len, "%s", mime_table[i].mime);
                return;
            }
        }
    }

    // Unknown extension: sniff the content with libmagic (not thread-safe, so serialised)
    const char* mime = NULL;
    pthread_mutex_lock(&magic_mutex);
    if (!magic_cookie && !magic_failed)
    {
        magic_cookie = magic_open(MAGIC_MIME_TYPE | MAGIC_ERROR);
        if (!magic_cookie || magic_load(magic_cookie, NULL) != 0)
        {
            if (magic_cookie)
                magic_close(magic_cookie);
            magic_cookie = NULL;
            magic_failed = true;
        }
    }
    if (magic_cookie)
    {
        mime = magic_file(magic_cookie, filepath);
    }
    snprintf(out, out_len, "%s", mime ? mime : "application/octet-stream");
    pthread_mutex_unlock(&magic_mutex);
}

int should_compress(const char* mime_type)
{
    return (strncmp(mime_type, "text/", 5) == 0 ||
            strstr(mime_type, "application/javascript") != NULL ||
            strstr(mime_type, "application/json") != NULL ||
            strstr(mime_type, "application/xml") != NULL ||
            strstr(mime_type, "image/svg+xml") != NULL ||
            strstr(mime_type, "application/wasm") != NULL);
}

char* sanitize_url(const char* url)
{
    if (!url)
        return NULL;

    // absolute-form target (GET http://host/path): keep only the path
    if (strncasecmp(url, "http://", 7) == 0 || strncasecmp(url, "https://", 8) == 0)
    {
        const char* path = strchr(url + (url[4] == ':' ? 7 : 8), '/');
        url = path ? path : "/";
    }

    // Query string and fragment are not part of the file path
    size_t url_len = strcspn(url, "?#");
    if (url_len == 0 || url_len > MAX_URL_LENGTH)
        return NULL;

    char* sanitized = calloc(1, url_len + 3);
    if (!sanitized)
        return NULL;

    size_t j = 0;
    int slash_count = 0;
    int consecutive_dots = 0;
    bool last_was_slash = false;

    if (url[0] != '/')
    {
        sanitized[j++] = '/';
    }

    for (size_t i = 0; i < url_len; i++)
    {
        char c = url[i];

        if (c == '/')
        {
            if (last_was_slash)
                continue;
            last_was_slash = true;
            consecutive_dots = 0;
            if (++slash_count > 20)
            {
                free(sanitized);
                return NULL;
            }
            sanitized[j++] = c;
            continue;
        }
        last_was_slash = false;

        if (c == '.')
        {
            consecutive_dots++;
            // ".." directly after a slash (or at the start) is a traversal attempt
            if (consecutive_dots > 2 || (consecutive_dots == 2 && (i < 2 || url[i - 2] == '/')))
            {
                free(sanitized);
                return NULL;
            }
        }
        else
        {
            consecutive_dots = 0;
        }

        if (isalnum((unsigned char)c) || c == '-' || c == '_' || c == '.' || c == '~')
        {
            sanitized[j++] = c;
        }
        else if (c == '%')
        {
            if (i + 2 < url_len && isxdigit((unsigned char)url[i + 1]) && isxdigit((unsigned char)url[i + 2]))
            {
                char hex[3] = {url[i + 1], url[i + 2], 0};
                int decoded = (int)strtol(hex, NULL, 16);

                // Never decode into path separators, dots or control characters
                if (decoded == '.' || decoded == '/' || decoded == '\\' || decoded < 0x20 || decoded > 0x7E)
                {
                    free(sanitized);
                    return NULL;
                }
                sanitized[j++] = (char)decoded;
                i += 2;
            }
            else
            {
                free(sanitized);
                return NULL;
            }
        }
        else if (c == '\\' || (unsigned char)c < 0x20 || (unsigned char)c > 0x7E)
        {
            free(sanitized);
            return NULL;
        }
        // Other printable characters (space, +, @, ...) are dropped silently
    }

    sanitized[j] = '\0';

    if (j == 0 || strstr(sanitized, "/../") || strstr(sanitized, "/./") ||
        (j >= 3 && strcmp(sanitized + j - 3, "/..") == 0) ||
        (j >= 2 && strcmp(sanitized + j - 2, "/.") == 0))
    {
        free(sanitized);
        return NULL;
    }

    return sanitized;
}

static int errno_to_status(int err)
{
    switch (err)
    {
    case EACCES:
    case EPERM:
    case ELOOP:
    case EXDEV:
        return 403;
    case ENAMETOOLONG:
        return 414;
    case ENOENT:
    case ENOTDIR:
        return 404;
    default:
        return 500;
    }
}

static bool path_within_root(const char* resolved)
{
    return strncmp(resolved, www_root, www_root_len) == 0 &&
           (resolved[www_root_len] == '/' || resolved[www_root_len] == '\0');
}

// Opens relative (no leading slash) below the web root. Symlinks are followed
// but must not point outside the root.
static int open_in_webroot(const char* relative, const char* filepath, int* http_status)
{
#ifdef HAVE_OPENAT2
    static int openat2_unsupported = 0;
    if (!__atomic_load_n(&openat2_unsupported, __ATOMIC_RELAXED))
    {
        struct open_how how = {
            .flags = O_RDONLY | O_CLOEXEC | O_NOCTTY,
            .mode = 0,
            .resolve = RESOLVE_BENEATH | RESOLVE_NO_MAGICLINKS,
        };
        int fd = (int)syscall(SYS_openat2, www_root_fd, relative, &how, sizeof(how));
        if (fd >= 0)
            return fd;
        if (errno != ENOSYS)
        {
            *http_status = errno_to_status(errno);
            return -1;
        }
        __atomic_store_n(&openat2_unsupported, 1, __ATOMIC_RELAXED);
    }
#endif

    int fd = openat(www_root_fd, relative, O_RDONLY | O_CLOEXEC | O_NOCTTY);
    if (fd < 0)
    {
        *http_status = errno_to_status(errno);
        return -1;
    }

    char resolved[PATH_MAX];
    if (!realpath(filepath, resolved) || !path_within_root(resolved))
    {
        close(fd);
        *http_status = 403;
        return -1;
    }
    return fd;
}

int open_static_file(const char* sanitized_url, char* filepath, size_t filepath_len,
                     struct stat* st, int* http_status)
{
    const char* rel = (sanitized_url[0] == '/' && sanitized_url[1] == '\0') ? "/index.html" : sanitized_url;

    int written = snprintf(filepath, filepath_len, "%s%s", www_root, rel);
    if (written < 0 || (size_t)written >= filepath_len)
    {
        *http_status = 414;
        return -1;
    }

    int fd = open_in_webroot(rel + 1, filepath, http_status);
    if (fd < 0)
        return -1;

    if (fstat(fd, st) != 0)
    {
        close(fd);
        *http_status = 500;
        return -1;
    }
    if (!S_ISREG(st->st_mode))
    {
        close(fd);
        *http_status = S_ISDIR(st->st_mode) ? 403 : 404;
        return -1;
    }
    return fd;
}

int check_rate_limit(uint32_t ip)
{
    pthread_mutex_lock(&rate_limit_mutex);

    time_t now = time(NULL);

    // Drop expired entries
    for (int i = 0; i < rate_limit_count; i++)
    {
        if (now - rate_limits[i].window_start >= RATE_LIMIT_WINDOW)
        {
            rate_limits[i] = rate_limits[rate_limit_count - 1];
            rate_limit_count--;
            i--;
        }
    }

    for (int i = 0; i < rate_limit_count; i++)
    {
        if (rate_limits[i].ip == ip)
        {
            int allowed = rate_limits[i].request_count < MAX_REQUESTS_DYNAMIC;
            if (allowed)
                rate_limits[i].request_count++;
            pthread_mutex_unlock(&rate_limit_mutex);
            return allowed;
        }
    }

    RateLimit* grown = realloc(rate_limits, (size_t)(rate_limit_count + 1) * sizeof(RateLimit));
    if (!grown)
    {
        pthread_mutex_unlock(&rate_limit_mutex);
        return 0;
    }
    rate_limits = grown;
    rate_limits[rate_limit_count].ip = ip;
    rate_limits[rate_limit_count].window_start = now;
    rate_limits[rate_limit_count].request_count = 1;
    rate_limit_count++;

    pthread_mutex_unlock(&rate_limit_mutex);
    return 1;
}

// Calculate dynamic rate limit based on system resources
static int calculate_dynamic_rate_limit(void)
{
    long cpu_cores = sysconf(_SC_NPROCESSORS_ONLN);
    if (cpu_cores <= 0)
        cpu_cores = 4;

    long pages = sysconf(_SC_PHYS_PAGES);
    long page_size = sysconf(_SC_PAGE_SIZE);
    long ram_mb = (pages > 0 && page_size > 0) ? (pages / 1024) * (page_size / 1024) : 1024;

    int base_rate = 100; // requests per IP per minute

    double cpu_factor = 1.0 + ((double)cpu_cores / 4.0);
    if (cpu_factor > 4.0)
        cpu_factor = 4.0;

    double ram_factor = 1.0 + (((double)ram_mb / 4096.0) * 2.0);
    if (ram_factor > 3.0)
        ram_factor = 3.0;

    double conn_factor = 1.0 + ((double)config.max_connections / 2048.0);
    if (conn_factor > 2.0)
        conn_factor = 2.0;

    int dynamic_limit = (int)(base_rate * cpu_factor * ram_factor * conn_factor);

    if (dynamic_limit < 200)
        dynamic_limit = 200;
    if (dynamic_limit > 10000)
        dynamic_limit = 10000;

    return dynamic_limit;
}

static unsigned char* gzip_compress(const unsigned char* data, size_t size, size_t* compressed_size)
{
    z_stream stream = {0};

    if (deflateInit2(&stream, Z_DEFAULT_COMPRESSION, Z_DEFLATED, 15 + 16, 8, Z_DEFAULT_STRATEGY) != Z_OK)
    {
        return NULL;
    }

    size_t max_compressed = deflateBound(&stream, (uLong)size);
    unsigned char* compressed = malloc(max_compressed);
    if (!compressed)
    {
        deflateEnd(&stream);
        return NULL;
    }

    stream.avail_in = (uInt)size;
    stream.next_in = (unsigned char*)data;
    stream.avail_out = (uInt)max_compressed;
    stream.next_out = compressed;

    if (deflate(&stream, Z_FINISH) != Z_STREAM_END)
    {
        free(compressed);
        deflateEnd(&stream);
        return NULL;
    }

    *compressed_size = stream.total_out;
    deflateEnd(&stream);

    return compressed;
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
// WebSocket echo handling
// ---------------------------------------------------------------------------

static void handle_websocket(conn_t* c, const uint8_t* initial, size_t initial_len)
{
    ws_connection_t ws = {.socket_fd = c->fd, .ssl = c->ssl, .is_ssl = c->ssl != NULL, .handshake_complete = true};

    set_socket_timeouts(c->fd, WS_PING_INTERVAL_SEC, SEND_TIMEOUT_SEC);

    size_t cap = WS_READ_BUFFER_SIZE;
    uint8_t* buf = malloc(cap);
    if (!buf)
        return;

    size_t len = initial_len < cap ? initial_len : cap;
    if (len)
        memcpy(buf, initial, len);

    int missed_pings = 0;
    uint16_t close_code = 1000;
    bool peer_gone = false;

    for (;;)
    {
        size_t off = 0;
        bool done = false;

        while (off < len && !done)
        {
            ws_frame_header_t header;
            uint8_t* payload = NULL;
            int consumed = ws_parse_frame(buf + off, len - off, &header, &payload);
            if (consumed == 0)
                break;
            if (consumed < 0)
            {
                close_code = 1002;
                done = true;
                break;
            }
            off += (size_t)consumed;
            size_t plen = (size_t)header.payload_length;

            if (!header.mask)
            {
                close_code = 1002; // Clients must mask every frame
                done = true;
            }
            else
            {
                switch (header.opcode)
                {
                case WS_OPCODE_TEXT:
                    if (header.fin && !ws_is_valid_utf8(payload, plen))
                    {
                        close_code = 1007;
                        done = true;
                        break;
                    }
                    /* fall through */
                case WS_OPCODE_BINARY:
                case WS_OPCODE_CONTINUATION:
                    if (ws_send_frame_ex(&ws, header.opcode, header.fin, payload, plen) != 0)
                    {
                        peer_gone = true;
                        done = true;
                    }
                    break;
                case WS_OPCODE_PING:
                    if (ws_send_pong(&ws, payload, plen) != 0)
                    {
                        peer_gone = true;
                        done = true;
                    }
                    break;
                case WS_OPCODE_PONG:
                    break;
                case WS_OPCODE_CLOSE:
                    if (plen >= 2)
                    {
                        uint16_t code = (uint16_t)((payload[0] << 8) | payload[1]);
                        close_code = (code >= 1000 && code != 1005 && code != 1006) ? code : 1002;
                    }
                    done = true;
                    break;
                default:
                    close_code = 1002;
                    done = true;
                    break;
                }
            }
            free(payload);
        }

        if (done)
            break;

        if (off > 0)
        {
            memmove(buf, buf + off, len - off);
            len -= off;
        }

        if (len == cap)
        {
            if (cap >= WS_MAX_FRAME_PAYLOAD + 14)
            {
                close_code = 1009; // Message too big
                break;
            }
            size_t new_cap = cap * 2 > WS_MAX_FRAME_PAYLOAD + 14 ? WS_MAX_FRAME_PAYLOAD + 14 : cap * 2;
            uint8_t* grown = realloc(buf, new_cap);
            if (!grown)
            {
                close_code = 1011;
                break;
            }
            buf = grown;
            cap = new_cap;
        }

        if (!server_running)
        {
            close_code = 1001; // Going away
            break;
        }

        ssize_t n = conn_read(c, buf + len, cap - len);
        if (n == 0)
        {
            peer_gone = true;
            break;
        }
        if (n < 0)
        {
            if (errno == EAGAIN || errno == EWOULDBLOCK)
            {
                if (++missed_pings > WS_MAX_MISSED_PINGS || ws_send_ping(&ws) != 0)
                {
                    close_code = 1001;
                    break;
                }
                continue;
            }
            peer_gone = true;
            break;
        }
        missed_pings = 0;
        len += (size_t)n;
    }

    if (!peer_gone)
        ws_send_close(&ws, close_code);
    free(buf);
    LOG_DEBUG(LOG_CAT_WEBSOCKET, "WebSocket connection from %s closed (%u)", c->client_ip_str, close_code);
}

// ---------------------------------------------------------------------------
// Connection handling
// ---------------------------------------------------------------------------

static void handle_http1(conn_t* c)
{
    inbuf_t in;
    in.len = 0;

    for (int requests = 0; requests < MAX_KEEP_ALIVE_REQUESTS && server_running; requests++)
    {
        ssize_t header_len = read_request_headers(c, &in);
        if (header_len == 0)
            return;
        if (header_len == -2)
        {
            send_status_response(c, 431, false, false, NULL);
            return;
        }
        if (header_len < 0)
        {
            if (in.len > 0)
                send_status_response(c, 408, false, false, NULL);
            return;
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
            return;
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
                handle_websocket(c, (const uint8_t*)in.data, in.len);
            }
            else
            {
                send_status_response(c, 400, false, false, NULL);
            }
            return;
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
            return;
    }
}

static void handle_connection(conn_t* c, bool is_https)
{
    configure_client_socket(c->fd);

    if (is_https)
    {
        c->ssl = SSL_new(ssl_ctx);
        if (!c->ssl)
        {
            LOG_ERROR(LOG_CAT_SSL, "SSL_new failed");
            close(c->fd);
            return;
        }
        SSL_set_fd(c->ssl, c->fd);

        set_socket_timeouts(c->fd, TLS_HANDSHAKE_TIMEOUT_SEC, SEND_TIMEOUT_SEC);
        if (SSL_accept(c->ssl) <= 0)
        {
            LOG_DEBUG(LOG_CAT_SSL, "TLS handshake with %s failed", c->client_ip_str);
            ERR_clear_error();
            SSL_free(c->ssl);
            close(c->fd);
            return;
        }
        set_socket_timeouts(c->fd, KEEP_ALIVE_TIMEOUT_SEC, SEND_TIMEOUT_SEC);

        const unsigned char* alpn = NULL;
        unsigned int alpn_len = 0;
        SSL_get0_alpn_selected(c->ssl, &alpn, &alpn_len);

        if (config.enable_http2 && alpn && alpn_len == 2 && memcmp(alpn, "h2", 2) == 0)
        {
            int flags = fcntl(c->fd, F_GETFL, 0);
            if (flags != -1)
                fcntl(c->fd, F_SETFL, flags | O_NONBLOCK);

            http2_session_t h2;
            if (http2_session_init(&h2, c->fd, c->ssl, c->client_ip) == 0)
            {
                LOG_DEBUG(LOG_CAT_HTTP, "%s HTTP/2 session started", c->client_ip_str);
                http2_handle_connection(&h2, &server_running);
                http2_session_cleanup(&h2);
            }
            goto done;
        }
    }

    handle_http1(c);

done:
    if (c->ssl)
    {
        SSL_shutdown(c->ssl);
        SSL_free(c->ssl);
        c->ssl = NULL;
    }
    close(c->fd);
}

// ---------------------------------------------------------------------------
// Worker pool and listeners
// ---------------------------------------------------------------------------

static void* worker_thread(void* arg)
{
    int id = (int)(intptr_t)arg;

    for (;;)
    {
        connection_task_t* task = dequeue_task(&worker_queue);
        if (!task)
            break;

        conn_t c = {.fd = task->socket_fd, .ssl = NULL, .client_ip = task->client_ip};
        bool is_https = task->is_https;
        free(task);

        if (!server_running)
        {
            close(c.fd);
            continue;
        }

        inet_ntop(AF_INET, &c.client_ip, c.client_ip_str, sizeof(c.client_ip_str));

        __atomic_store_n(&worker_current_fd[id], c.fd, __ATOMIC_SEQ_CST);
        handle_connection(&c, is_https);
        __atomic_store_n(&worker_current_fd[id], -1, __ATOMIC_SEQ_CST);
    }

    return NULL;
}

static void initialize_thread_pool(void)
{
    init_task_queue(&worker_queue);

    long num_cpus = sysconf(_SC_NPROCESSORS_ONLN);
    if (config.max_threads > 0)
        num_worker_threads = config.max_threads;
    else
        num_worker_threads = (num_cpus > 0) ? (int)num_cpus * 2 : 8;
    if (num_worker_threads > MAX_THREAD_POOL_SIZE)
        num_worker_threads = MAX_THREAD_POOL_SIZE;

    worker_threads = calloc((size_t)num_worker_threads, sizeof(pthread_t));
    worker_current_fd = calloc((size_t)num_worker_threads, sizeof(int));
    if (!worker_threads || !worker_current_fd)
    {
        fprintf(stderr, "Failed to allocate worker pool\n");
        exit(EXIT_FAILURE);
    }

    int created = 0;
    for (int i = 0; i < num_worker_threads; i++)
    {
        worker_current_fd[i] = -1;
        if (pthread_create(&worker_threads[i], NULL, worker_thread, (void*)(intptr_t)i) != 0)
        {
            LOG_ERROR(LOG_CAT_GENERAL, "Failed to create worker thread %d", i);
            break;
        }
        created++;
    }
    num_worker_threads = created;
    if (created == 0)
    {
        fprintf(stderr, "Could not start any worker threads\n");
        exit(EXIT_FAILURE);
    }

    LOG_INFO(LOG_CAT_GENERAL, "Initialized %d worker threads on %ld CPUs", num_worker_threads, num_cpus);
}

static void cleanup_thread_pool(void)
{
    shutdown_task_queue(&worker_queue);

    // Wake workers blocked in recv()/SSL_read() on a client socket
    for (int i = 0; i < num_worker_threads; i++)
    {
        int fd = __atomic_load_n(&worker_current_fd[i], __ATOMIC_SEQ_CST);
        if (fd >= 0)
            shutdown(fd, SHUT_RDWR);
    }

    for (int i = 0; i < num_worker_threads; i++)
    {
        pthread_join(worker_threads[i], NULL);
    }
    free(worker_threads);
    worker_threads = NULL;
    free(worker_current_fd);
    worker_current_fd = NULL;

    destroy_task_queue(&worker_queue);
}

typedef struct
{
    int listen_fd;
    bool is_https;
} listener_args_t;

static void* listener_thread(void* arg)
{
    listener_args_t* la = arg;
    const char* proto = la->is_https ? "HTTPS" : "HTTP";
    LOG_INFO(LOG_CAT_NETWORK, "%s server started", proto);

    while (server_running)
    {
        struct pollfd pfd = {.fd = la->listen_fd, .events = POLLIN, .revents = 0};
        int ready = poll(&pfd, 1, LISTEN_POLL_INTERVAL_MS);
        if (ready < 0)
        {
            if (errno == EINTR)
                continue;
            LOG_ERROR(LOG_CAT_NETWORK, "%s listener poll failed: %s", proto, strerror(errno));
            break;
        }
        if (ready == 0)
            continue;

        struct sockaddr_in client_addr;
        socklen_t addr_len = sizeof(client_addr);
        int client_fd = accept4(la->listen_fd, (struct sockaddr*)&client_addr, &addr_len, SOCK_CLOEXEC);
        if (client_fd < 0)
        {
            if (errno == EINTR || errno == EAGAIN || errno == EWOULDBLOCK || errno == ECONNABORTED)
                continue;
            if (errno == EMFILE || errno == ENFILE)
            {
                LOG_ERROR(LOG_CAT_NETWORK, "Out of file descriptors; pausing accept");
                usleep(50000);
                continue;
            }
            if (server_running)
                LOG_ERROR(LOG_CAT_NETWORK, "%s accept failed: %s", proto, strerror(errno));
            break;
        }

        if (!enqueue_task(&worker_queue, client_fd, client_addr.sin_addr.s_addr, la->is_https))
        {
            LOG_WARN(LOG_CAT_NETWORK, "Worker queue full, rejecting %s connection", proto);
            if (!la->is_https)
            {
                static const char overload[] = "HTTP/1.1 503 Service Unavailable\r\nContent-Length: 0\r\n"
                                               "Connection: close\r\n\r\n";
                send(client_fd, overload, sizeof(overload) - 1, MSG_NOSIGNAL | MSG_DONTWAIT);
            }
            close(client_fd);
        }
    }

    LOG_INFO(LOG_CAT_NETWORK, "%s server stopped", proto);
    return NULL;
}

// ---------------------------------------------------------------------------
// Lifecycle
// ---------------------------------------------------------------------------

static void signal_handler(int sig)
{
    (void)sig;
    server_running = 0; // Everything else happens in main() after the loop exits
}

static void shutdown_server(void)
{
    LOG_INFO(LOG_CAT_GENERAL, "Initiating server shutdown...");
    server_running = 0;

    cleanup_thread_pool();

    if (http_socket != -1)
    {
        close(http_socket);
        http_socket = -1;
    }
    if (https_socket != -1)
    {
        close(https_socket);
        https_socket = -1;
    }

    cleanup_mmap_cache();
    cleanup_openssl();

    pthread_mutex_lock(&rate_limit_mutex);
    free(rate_limits);
    rate_limits = NULL;
    rate_limit_count = 0;
    pthread_mutex_unlock(&rate_limit_mutex);

    pthread_mutex_lock(&magic_mutex);
    if (magic_cookie)
    {
        magic_close(magic_cookie);
        magic_cookie = NULL;
    }
    pthread_mutex_unlock(&magic_mutex);

    if (www_root_fd != -1)
    {
        close(www_root_fd);
        www_root_fd = -1;
    }

    LOG_INFO(LOG_CAT_GENERAL, "Server shutdown completed.");
    log_cleanup();
}

static void resolve_web_root(void)
{
    if (!realpath(config.www_path, www_root))
    {
        fprintf(stderr, "www_path '%s' is not accessible: %s\n", config.www_path, strerror(errno));
        exit(EXIT_FAILURE);
    }
    www_root_len = strlen(www_root);
    if (www_root_len > 1 && www_root[www_root_len - 1] == '/')
    {
        www_root[--www_root_len] = '\0';
    }

    www_root_fd = open(www_root, O_RDONLY | O_DIRECTORY | O_CLOEXEC);
    if (www_root_fd < 0)
    {
        fprintf(stderr, "Cannot open www_path '%s': %s\n", www_root, strerror(errno));
        exit(EXIT_FAILURE);
    }
}

int main(int argc, char** argv)
{
    const char* config_path = argc > 1 ? argv[1] : "server.conf";

    init_config(&config);
    if (load_config(config_path, &config) != 0)
    {
        printf("Using default configuration.\n");
    }
    config.running = true;

    if (config.port < 1 || config.port > 65535 || config.https_port < 1 || config.https_port > 65535)
    {
        fprintf(stderr, "Invalid port configuration\n");
        return EXIT_FAILURE;
    }

    LogConfig log_cfg = {
        .level = (config.log_mode == LOG_MODE_OFF)
                     ? LOG_LEVEL_OFF
                     : (config.log_mode == LOG_MODE_DEBUG)
                     ? LOG_LEVEL_DEBUG
                     : (config.log_mode == LOG_MODE_ADVANCED)
                     ? LOG_LEVEL_TRACE
                     : LOG_LEVEL_INFO,
        .categories = LOG_CAT_ALL,
        .format = LOG_FORMAT_PLAIN,
        .console_output = true,
        .file_output = true,
        .include_timestamp = true,
        .include_thread_id = true,
        .include_source_location = (config.log_mode == LOG_MODE_ADVANCED),
        .colorize_console = true,
        .max_file_size = 100 * 1024 * 1024,
        .max_backup_files = 5
    };
    snprintf(log_cfg.log_file, sizeof(log_cfg.log_file), "%s", config.log_file);
    log_init(&log_cfg);

    // A peer closing mid-response must not kill the process
    signal(SIGPIPE, SIG_IGN);

    struct sigaction sa = {0};
    sa.sa_handler = signal_handler;
    sigemptyset(&sa.sa_mask);
    if (sigaction(SIGINT, &sa, NULL) == -1 || sigaction(SIGTERM, &sa, NULL) == -1)
    {
        perror("Failed to set up signal handlers");
        return EXIT_FAILURE;
    }

    resolve_web_root();
    LOG_INFO(LOG_CAT_GENERAL, "Serving files from %s", www_root);

    MAX_REQUESTS_DYNAMIC = calculate_dynamic_rate_limit();
    LOG_INFO(LOG_CAT_GENERAL, "Dynamic rate limit set to %d requests per IP per minute", MAX_REQUESTS_DYNAMIC);

    init_mmap_cache();

    if (config.use_https)
    {
        initialize_openssl();
        ssl_ctx = create_ssl_context();
        configure_ssl_context(ssl_ctx);
    }

    // Bind before starting workers so a port clash fails fast
    http_socket = create_listener(config.port);
    if (http_socket < 0)
        return EXIT_FAILURE;
    if (config.use_https)
    {
        https_socket = create_listener(config.https_port);
        if (https_socket < 0)
            return EXIT_FAILURE;
    }

    initialize_thread_pool();

    listener_args_t http_args = {.listen_fd = http_socket, .is_https = false};
    listener_args_t https_args = {.listen_fd = https_socket, .is_https = true};
    pthread_t http_thread, https_thread;

    if (pthread_create(&http_thread, NULL, listener_thread, &http_args) != 0)
    {
        perror("Failed to create HTTP listener thread");
        return EXIT_FAILURE;
    }
    if (config.use_https && pthread_create(&https_thread, NULL, listener_thread, &https_args) != 0)
    {
        perror("Failed to create HTTPS listener thread");
        return EXIT_FAILURE;
    }

    LOG_INFO(LOG_CAT_GENERAL, "Carbon listening on port %d%s", config.port,
             config.use_https ? " (HTTPS enabled)" : "");

    while (server_running)
    {
        sleep(1);
    }

    pthread_join(http_thread, NULL);
    if (config.use_https)
    {
        pthread_join(https_thread, NULL);
    }

    shutdown_server();
    return 0;
}
