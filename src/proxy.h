#ifndef PROXY_H
#define PROXY_H

#include <stdbool.h>
#include <stddef.h>

#include "conn.h"

// Reverse proxy for HTTP/1.x clients. Requests whose target starts with a
// configured prefix (proxy_pass in server.conf) are forwarded to a plain-HTTP
// backend and the response is streamed back.
//
// One exchange is a small state machine (connect, send the request, read the
// response head, relay the body) that never waits inside a worker: whenever
// the backend or the client is not ready the connection is handed to the idle
// poller (TASK_PROXY while waiting for the backend, TASK_PROXY_CLIENT while
// waiting for the client) and continued by proxy_resume().

typedef enum
{
    PROXY_CLOSE = 0, // Finished; the caller must close the client connection
    PROXY_PARKED,    // Handed to the idle poller, which now owns the connection
    PROXY_KEEP_ALIVE // Finished; the client connection can serve another request
} proxy_result_t;

// Resolves the backends of all configured routes. Returns 0 on success.
int proxy_init(void);

// Returns the index of the route with the longest prefix matching a request
// target, or -1 if the target is not proxied.
int proxy_match(const char* target);

// Forwards one request. raw is the unmodified header block (request line to
// the empty line, raw_len bytes). pending holds the *pending_len bytes that
// were received after it: the start of the request body and possibly further
// pipelined requests. requests is the number of requests served on the
// connection, this one included; keep_alive says whether the client
// connection may stay open afterwards.
//
// On PROXY_KEEP_ALIVE the bytes that followed the request body are back in
// pending (at most pending_cap) and *pending_len is their count.
proxy_result_t proxy_start(conn_t* c, int route, const char* raw, size_t raw_len, bool keep_alive,
                           int requests, char* pending, size_t* pending_len, size_t pending_cap);

// Continues an exchange coming back from the idle poller. timed_out is set
// when it waited longer than its timeout. Returns true if the connection was
// parked again, false if the caller must close it.
bool proxy_resume(conn_t* c, void* state, bool timed_out);

#endif
