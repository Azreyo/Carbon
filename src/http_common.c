#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <strings.h>
#include <stdbool.h>
#include <stdint.h>
#include <limits.h>
#include <unistd.h>
#include <errno.h>
#include <ctype.h>
#include <pthread.h>
#include <fcntl.h>
#include <sys/stat.h>
#include <sys/syscall.h>
#include <magic.h>
#include <malloc.h>
#include <zlib.h>
#include <time.h>

#if defined(__linux__) && defined(__has_include)
#if __has_include(<linux/openat2.h>)
#include <linux/openat2.h>
#define HAVE_OPENAT2 1
#endif
#endif

#include "http_common.h"
#include "server_config.h"

static char www_root[PATH_MAX];
static size_t www_root_len = 0;
static int www_root_fd = -1;

static magic_t magic_cookie = NULL;
static bool magic_failed = false;
static pthread_mutex_t magic_mutex = PTHREAD_MUTEX_INITIALIZER;

// Results of content sniffing, one per slot; guarded by magic_mutex
#define SNIFF_CACHE_SLOTS 256
typedef struct
{
    char* path;
    off_t size;
    time_t mtime;
    char mime[96];
} sniffed_t;
static sniffed_t sniff_cache[SNIFF_CACHE_SLOTS];

const char* resolve_web_root(void)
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
    return www_root;
}

void http_common_cleanup(void)
{
    pthread_mutex_lock(&magic_mutex);
    if (magic_cookie)
    {
        magic_close(magic_cookie);
        magic_cookie = NULL;
    }
    for (int i = 0; i < SNIFF_CACHE_SLOTS; i++)
    {
        free(sniff_cache[i].path);
        sniff_cache[i].path = NULL;
    }
    pthread_mutex_unlock(&magic_mutex);

    if (www_root_fd != -1)
    {
        close(www_root_fd);
        www_root_fd = -1;
    }
}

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

void get_mime_type(const char* filepath, const struct stat* st, char* out, size_t out_len)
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

    // Unknown extension: sniff the content with libmagic. That is slow and
    // leaves a lot of freed memory behind, so the answer is remembered until
    // the file changes. libmagic is not thread-safe, hence the mutex.
    unsigned slot = 0;
    for (const char* p = filepath; *p; p++)
        slot = slot * 31 + (unsigned char)*p;
    slot %= SNIFF_CACHE_SLOTS;

    pthread_mutex_lock(&magic_mutex);
    sniffed_t* known = &sniff_cache[slot];
    if (known->path && known->size == st->st_size && known->mtime == st->st_mtime &&
        strcmp(known->path, filepath) == 0)
    {
        snprintf(out, out_len, "%s", known->mime);
        pthread_mutex_unlock(&magic_mutex);
        return;
    }

    const char* mime = NULL;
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

    char* path_copy = strdup(filepath);
    if (path_copy)
    {
        free(known->path);
        known->path = path_copy;
        known->size = st->st_size;
        known->mtime = st->st_mtime;
        snprintf(known->mime, sizeof(known->mime), "%s", out);
    }
    pthread_mutex_unlock(&magic_mutex);

#ifdef __GLIBC__
    // Hand the buffers libmagic just freed back to the kernel (glibc only;
    // musl, used by the Docker image, has no malloc_trim)
    malloc_trim(0);
#endif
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
        else
        {
            // Other printable characters (+, @, comma, ...) are part of the name
            sanitized[j++] = c;
        }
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
    // A path that names a directory ("/" or "/docs/") serves its index.html
    size_t url_len = strlen(sanitized_url);
    const char* index = (url_len > 0 && sanitized_url[url_len - 1] == '/') ? "index.html" : "";

    int written = snprintf(filepath, filepath_len, "%s%s%s", www_root, sanitized_url, index);
    if (written < 0 || (size_t)written >= filepath_len)
    {
        *http_status = 414;
        return -1;
    }

    int fd = open_in_webroot(filepath + www_root_len + 1, filepath, http_status);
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

bool accepts_gzip(const char* accept_encoding)
{
    bool wildcard = false;
    const char* p = accept_encoding;

    while (*p)
    {
        while (*p == ' ' || *p == '\t' || *p == ',')
            p++;
        size_t item_len = strcspn(p, ",");
        size_t name_len = strcspn(p, ";, \t");
        if (name_len > item_len)
            name_len = item_len;

        bool is_gzip = (name_len == 4 && strncasecmp(p, "gzip", 4) == 0) ||
                       (name_len == 6 && strncasecmp(p, "x-gzip", 6) == 0);
        bool is_wildcard = name_len == 1 && p[0] == '*';

        if (is_gzip || is_wildcard)
        {
            // Look for a "q=" parameter; a missing one means q=1
            bool refused = false;
            const char* q = memchr(p, ';', item_len);
            while (q && q < p + item_len)
            {
                q++;
                while (q < p + item_len && (*q == ' ' || *q == '\t'))
                    q++;
                if (q + 1 < p + item_len && (q[0] == 'q' || q[0] == 'Q') && q[1] == '=')
                {
                    refused = strtod(q + 2, NULL) <= 0.0;
                    break;
                }
                q = memchr(q, ';', (size_t)(p + item_len - q));
            }
            if (is_gzip)
                return !refused;
            wildcard = !refused;
        }
        p += item_len;
    }
    return wildcard;
}

const char* http_date_now(void)
{
    static __thread time_t cached_at = 0;
    static __thread char cached[40];

    time_t now = time(NULL);
    if (now != cached_at || !cached[0])
    {
        struct tm tm;
        gmtime_r(&now, &tm);
        strftime(cached, sizeof(cached), "%a, %d %b %Y %H:%M:%S GMT", &tm);
        cached_at = now;
    }
    return cached;
}

unsigned char* gzip_compress(const unsigned char* data, size_t size, size_t* compressed_size)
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
