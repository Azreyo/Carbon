#ifndef IDLE_H
#define IDLE_H

#include <stdbool.h>

#include "conn.h"
#include "performance.h"

// Connections with nothing to do wait in an epoll set instead of occupying a
// worker thread: HTTP/1.1 keep-alive connections between requests, WebSocket
// connections between frames and HTTP/2 connections between frames or while
// the peer is not reading. When the socket is ready, or the idle timeout of
// its protocol expires, the connection is put back on the worker queue.

// Starts the poller thread. Ready connections are enqueued on queue.
// Returns 0 on success, -1 on failure.
int idle_init(task_queue_t* queue);

// How long (ms) a worker should wait for the next request before parking the
// connection: a short grace period while no other connection is waiting for a
// worker, 0 otherwise.
int idle_linger_ms(void);

// What a parked connection waits for
#define IDLE_READ 1
#define IDLE_WRITE 2

// Hands a connection to the poller until it can be read or written, as
// selected by events (IDLE_READ, IDLE_WRITE or both). kind selects the worker
// entry point and what happens when nothing arrives in time:
//   TASK_HTTP1          closed after KEEP_ALIVE_TIMEOUT_SEC
//   TASK_HTTP1_SEND     closed after SEND_TIMEOUT_SEC
//   TASK_TLS_HANDSHAKE  closed after TLS_HANDSHAKE_TIMEOUT_SEC
//   TASK_WEBSOCKET      resumed with timed_out set after WS_PING_INTERVAL_SEC
//   TASK_HTTP2          resumed with timed_out set after HTTP2_IDLE_TIMEOUT_SEC
//   TASK_PROXY          resumed with timed_out set after proxy_timeout
//   TASK_PROXY_CLIENT   resumed with timed_out set after SEND_TIMEOUT_SEC
// requests is the number of HTTP/1.1 requests already served. state is the
// protocol state handed back on resume; state_free releases it if the
// connection is dropped while parked.
//
// Returns true if ownership was taken; the caller must then not touch the
// socket, the TLS session or state again. Returns false if the connection
// cannot be parked (limit reached or shutting down).
bool idle_park(const conn_t* c, task_kind_t kind, int events, int requests, void* state,
               void (*state_free)(void*));

// Same, but waits on watch_fd instead of the client socket. The proxy uses it
// to wait for a backend socket, which stays owned by state: the poller only
// watches it and never closes it.
bool idle_park_fd(const conn_t* c, int watch_fd, task_kind_t kind, int events, int requests, void* state,
                  void (*state_free)(void*));

// Stops the poller and closes every parked connection. Call after the worker
// pool has stopped.
void idle_shutdown(void);

#endif
