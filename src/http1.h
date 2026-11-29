#ifndef HTTP1_H
#define HTTP1_H

#include <stdbool.h>

#include "conn.h"

// Serves HTTP/1.x requests on the connection (keep-alive and pipelining).
// requests_done is the number already answered on it (0 for a new
// connection). state is NULL, or what a parked connection handed to the idle
// poller: a partial request or a response that is not sent completely yet.
// A WebSocket upgrade is handed to handle_websocket().
//
// The socket must be non-blocking. A client that is slow to send a request or
// to read a response does not keep the calling worker: the connection waits
// in the idle poller (idle.h) instead.
//
// Returns false when the connection is finished and the caller must close
// it. Returns true when it was handed to the idle poller, which now owns the
// socket, the TLS session and state.
bool handle_http1(conn_t* c, int requests_done, void* state);

// Builds the state for handle_http1() from input that was read past the end
// of a proxied request. Returns NULL when len is 0 (no state is needed); sets
// *failed if the state could not be allocated.
void* http1_state_from_pending(const char* data, size_t len, bool* failed);

#endif
