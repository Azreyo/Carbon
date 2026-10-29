#ifndef HTTP_COMMON_H
#define HTTP_COMMON_H

#include <stddef.h>
#include <stdint.h>
#include <sys/stat.h>

// Helpers implemented in server.c and shared with the HTTP/2 code path.

// Returns a newly allocated, normalised path ("/a/b.html") or NULL if the
// request target is unsafe. Query strings and fragments are dropped.
char* sanitize_url(const char* url);

// Writes the MIME type for a file path into out (always NUL-terminated).
void get_mime_type(const char* filepath, char* out, size_t out_len);

// Opens the regular file that a sanitized URL maps to inside the web root.
// Returns an fd >= 0 and fills st and filepath; otherwise returns -1 and sets
// *http_status to the status code that should be sent (403/404/414/500).
int open_static_file(const char* sanitized_url, char* filepath, size_t filepath_len,
                     struct stat* st, int* http_status);

// Returns 1 if the request is allowed, 0 if the per-IP rate limit is exceeded.
int check_rate_limit(uint32_t ip);

// Returns 1 if a body of this MIME type is worth gzip-compressing.
int should_compress(const char* mime_type);

// Returns 1 if the HTTP method is one the server serves (GET or HEAD).
int is_supported_method(const char* method);

#endif
