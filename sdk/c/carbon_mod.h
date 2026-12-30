/*
 * carbon_mod.h - C SDK for Carbon mods (mod ABI version 1).
 *
 * A mod is a WebAssembly program the Carbon kernel runs in a sandbox. It has
 * no libc, no files and no sockets: it can only call the functions below.
 * See mods/README.md for the guide and mods/c/ for an example.
 *
 * Build with clang --target=wasm32 -ffreestanding -nostdlib.
 *
 * A mod must export carbon_abi_version() and carbon_on_request(), and may
 * export carbon_init():
 *
 *     CARBON_EXPORT("carbon_abi_version") int32_t abi(void) { return CARBON_ABI_VERSION; }
 *     CARBON_EXPORT("carbon_on_request") int32_t serve(void) { return CARBON_DONE; }
 *
 * The memory must be exported under the name "memory" (wasm-ld does this by
 * default).
 *
 * A function that is declared here but never called is not imported. This
 * matters for carbon_log and carbon_resp_file: a mod that imports one without
 * the matching mod_allow capability is refused at startup.
 */
#ifndef CARBON_MOD_H
#define CARBON_MOD_H

#include <stddef.h>
#include <stdint.h>

#define CARBON_ABI_VERSION 1

/* Return values of carbon_on_request. */
#define CARBON_DONE 0    /* the response is ready */
#define CARBON_DECLINE 1 /* serve the path as a static file, with the headers set so far */

/* Error codes returned by the kernel. */
#define CARBON_E_FAULT (-1)     /* a buffer is outside the mod's memory */
#define CARBON_E_NOT_FOUND (-2) /* what was asked for does not exist */
#define CARBON_E_LIMIT (-3)     /* a kernel limit was reached */
#define CARBON_E_INVALID (-4)   /* the kernel does not accept this value */

/* Scopes of carbon_mem_alloc. */
#define CARBON_SCOPE_REQUEST 0 /* freed by the kernel when the request ends */
#define CARBON_SCOPE_MOD 1     /* lives until carbon_mem_free */

/* Levels of carbon_log. */
#define CARBON_LOG_ERROR 1
#define CARBON_LOG_WARN 2
#define CARBON_LOG_INFO 3
#define CARBON_LOG_DEBUG 4
#define CARBON_LOG_TRACE 5

#define CARBON_EXPORT(name) __attribute__((export_name(name), used))
#define CARBON_IMPORT(name) __attribute__((import_module("carbon_v1"), import_name(name)))

/*
 * "Copy out" functions write at most cap bytes, without a terminating NUL, and
 * return the full length of the value, so a mod can retry with a larger buffer.
 */

/* Returns the length of the request method, or an error code. */
CARBON_IMPORT("req_method") int32_t carbon_req_method(char *buf, size_t cap);
/* Returns the length of the path (without the query string), or an error code. */
CARBON_IMPORT("req_path") int32_t carbon_req_path(char *buf, size_t cap);
/* Returns the length of the query string (without '?'), or an error code. */
CARBON_IMPORT("req_query") int32_t carbon_req_query(char *buf, size_t cap);
/* Returns the length of the client address as text, or an error code. */
CARBON_IMPORT("req_client_ip") int32_t carbon_req_client_ip(char *buf, size_t cap);
/* Returns the length of the first value of a header, or CARBON_E_NOT_FOUND or another error. */
CARBON_IMPORT("req_header")
int32_t carbon_req_header(const char *name, size_t name_len, char *buf, size_t cap);
/* Returns the length of the request body. */
CARBON_IMPORT("req_body_len") int32_t carbon_req_body_len(void);
/* Returns the number of body bytes copied from offset (not the full length), or an error code. */
CARBON_IMPORT("req_body") int32_t carbon_req_body(size_t offset, void *buf, size_t cap);

/* Sets the status, 200 to 599. Returns 0 or an error code. */
CARBON_IMPORT("resp_status") int32_t carbon_resp_status(int32_t code);
/* Adds a response header. Returns 0 or an error code (CARBON_E_LIMIT: too many or too
 * long; CARBON_E_INVALID: a bad name or value, or a header the kernel owns). */
CARBON_IMPORT("resp_header")
int32_t carbon_resp_header(const char *name, size_t name_len, const char *value, size_t value_len);
/* Appends to the response body. Returns 0, or CARBON_E_LIMIT past mod_max_response. */
CARBON_IMPORT("resp_body") int32_t carbon_resp_body(const void *ptr, size_t len);
/* Answers with a file below the web root. The path is a URL path starting with '/'.
 * Needs "static". Returns 0 or an error code. */
CARBON_IMPORT("resp_file") int32_t carbon_resp_file(const char *path, size_t len);

/* WebSocket, for a mod on a ws_route. Needs "ws". A mod exports
 *   int32_t carbon_on_ws_message(int32_t kind)   0 keeps the connection, 1 closes it
 * and optionally
 *   int32_t carbon_on_ws_open(void)    0 accepts, 1 refuses with the response the mod built
 *   int32_t carbon_on_ws_close(void)   the connection is gone
 * During these the request functions describe the request that opened the
 * connection and the body is the message. Any free instance gets an event. */
#define CARBON_WS_TEXT 1
#define CARBON_WS_BINARY 2
/* Queues a message for the connection of the current event. Returns 0 or an error code. */
CARBON_IMPORT("ws_send") int32_t carbon_ws_send(int32_t kind, const void *ptr, size_t len);
/* Closes the connection after the queued messages. Returns 0 or an error code. */
CARBON_IMPORT("ws_close") int32_t carbon_ws_close(int32_t code, const char *reason, size_t len);
/* A number for the connection, the same in all its events. */
CARBON_IMPORT("ws_conn_id") int64_t carbon_ws_conn_id(void);

/* Key-value data that every instance of the mod sees (needs "mod_allow = <name> kv").
 * An instance is replaced without notice and a request goes to whichever is
 * free, so a static variable is neither shared nor kept. A key is 1 to 256
 * bytes, a value up to 64 KiB, all of a mod's data up to mod_kv_limit; a full
 * store returns CARBON_E_LIMIT and drops nothing. The data is gone when the
 * server stops. */
/* Copies out the value of a key and returns its full length, or CARBON_E_NOT_FOUND. */
CARBON_IMPORT("kv_get") int32_t carbon_kv_get(const void *key, size_t key_len, void *buf, size_t cap);
/* Stores a value. ttl_ms > 0: gone after that many milliseconds; 0: kept. */
CARBON_IMPORT("kv_set")
int32_t carbon_kv_set(const void *key, size_t key_len, const void *value, size_t value_len, int64_t ttl_ms);
/* Removes a key. Returns 0, or CARBON_E_NOT_FOUND. */
CARBON_IMPORT("kv_delete") int32_t carbon_kv_delete(const void *key, size_t key_len);
/* Adds delta to the number a key holds (decimal text; no key counts as 0) and
 * writes the sum to *sum. One step for all instances. ttl_ms applies when the
 * key is created. CARBON_E_INVALID if the value is not a number. */
CARBON_IMPORT("kv_add")
int32_t carbon_kv_add(const void *key, size_t key_len, int64_t delta, int64_t ttl_ms, int64_t *sum);

/* Returns a block aligned to at least 16 bytes, or NULL when out of memory. */
CARBON_IMPORT("mem_alloc") void *carbon_mem_alloc(size_t size, int32_t scope);
/* Frees a block (NULL is allowed). Returns 0, or CARBON_E_INVALID for an unknown pointer. */
CARBON_IMPORT("mem_free") int32_t carbon_mem_free(void *ptr);
/* Returns the resized block in the same scope (NULL ptr: a new mod-scope block), or NULL. */
CARBON_IMPORT("mem_realloc") void *carbon_mem_realloc(void *ptr, size_t size);

/* Returns milliseconds since the Unix epoch. */
CARBON_IMPORT("time_ms") int64_t carbon_time_ms(void);
/* Fills the buffer with up to 4096 random bytes. Returns 0 or an error code. */
CARBON_IMPORT("random") int32_t carbon_random(void *buf, size_t len);
/* Writes a line to the server log. Needs "log". Returns 0 or an error code. */
CARBON_IMPORT("log") int32_t carbon_log(int32_t level, const char *text, size_t len);

/* Returns the length of a NUL-terminated string. */
static inline size_t carbon_strlen(const char *s)
{
    size_t n = 0;
    while (s[n] != '\0')
    {
        n++;
    }
    return n;
}

/* Appends a string to the response body. Returns 0 or an error code. */
static inline int32_t carbon_write_str(const char *s)
{
    return carbon_resp_body(s, carbon_strlen(s));
}

/* Adds a response header from two strings. Returns 0 or an error code. */
static inline int32_t carbon_set_header(const char *name, const char *value)
{
    return carbon_resp_header(name, carbon_strlen(name), value, carbon_strlen(value));
}

/* Like carbon_req_header, with the name given as a string. */
static inline int32_t carbon_get_header(const char *name, char *buf, size_t cap)
{
    return carbon_req_header(name, carbon_strlen(name), buf, cap);
}

/* Logs a string. Needs "log". Returns 0 or an error code. */
static inline int32_t carbon_log_str(int32_t level, const char *s)
{
    return carbon_log(level, s, carbon_strlen(s));
}

#endif /* CARBON_MOD_H */
