#ifndef HTTP1_H
#define HTTP1_H

#include <stdbool.h>

#include "conn.h"

// Serves HTTP/1.x requests on the connection (keep-alive and pipelining).
// requests_done is the number already served on it (0 for a new connection).
// A WebSocket upgrade is handed to handle_websocket().
//
// Returns false when the connection is finished and the caller must close
// it. Returns true when it went idle and was handed to the idle poller
// (idle.h), which now owns the socket and the TLS session.
bool handle_http1(conn_t* c, int requests_done);

#endif
