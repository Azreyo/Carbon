#ifndef HTTP_COMMON_H
#define HTTP_COMMON_H

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>
#include <sys/stat.h>

#include "rate_limit.h"

// Request helpers shared by the HTTP/1.1 and HTTP/2 code paths
// (implemented in http_common.c; rate limiting lives in rate_limit.c).

#define MAX_URL_LENGTH 2048
#define MIN_COMPRESS_SIZE 1024

// Resolves www_path and opens the web root. Exits the process on failure.
// Returns the canonical path of the web root.
const char* resolve_web_root(void);

// Releases the web root descriptor and the libmagic handle.
void http_common_cleanup(void);

// Returns a newly allocated, normalised path ("/a/b.html") or NULL if the
// request target is unsafe. Query strings and fragments are dropped.
char* sanitize_url(const char* url);

// Writes the MIME type for a file into out (always NUL-terminated). st is the
// file's fstat() result; it tells when a remembered answer is out of date.
void get_mime_type(const char* filepath, const struct stat* st, char* out, size_t out_len);

// Opens the regular file that a sanitized URL maps to inside the web root.
// Returns an fd >= 0 and fills st and filepath; otherwise returns -1 and sets
// *http_status to the status code that should be sent (403/404/414/500).
int open_static_file(const char* sanitized_url, char* filepath, size_t filepath_len,
                     struct stat* st, int* http_status);

// Returns 1 if a body of this MIME type is worth gzip-compressing.
int should_compress(const char* mime_type);

// Returns true if an Accept-Encoding value allows a gzip response. "gzip;q=0"
// and "*;q=0" (without a gzip entry of its own) refuse it.
bool accepts_gzip(const char* accept_encoding);

// Current time in the format of the Date header. The string belongs to the
// calling thread and stays valid until its next call.
const char* http_date_now(void);

// Returns 1 if the HTTP method is one the server serves (GET or HEAD).
int is_supported_method(const char* method);

// Returns a malloc'd gzip stream of data and stores its length in
// *compressed_size, or NULL on failure.
unsigned char* gzip_compress(const unsigned char* data, size_t size, size_t* compressed_size);

#endif
