#ifndef IDLE_H
#define IDLE_H

#include <stdbool.h>

#include "conn.h"
#include "performance.h"

// Idle keep-alive connections wait in an epoll set instead of occupying a
// worker thread. When one becomes readable it is put back on the worker queue.

// Starts the poller thread. Readable connections are enqueued on queue.
// Returns 0 on success, -1 on failure.
int idle_init(task_queue_t* queue);

// How long (ms) a worker should wait for the next request before parking the
// connection: a short grace period while no other connection is waiting for a
// worker, 0 otherwise.
int idle_linger_ms(void);

// Hands an idle connection to the poller. requests is the number of requests
// already served on it. Returns true if ownership was taken; the caller must
// then not touch the socket or the TLS session again. Returns false if the
// connection cannot be parked (limit reached or shutting down).
bool idle_park(const conn_t* c, int requests);

// Stops the poller and closes every parked connection. Call after the worker
// pool has stopped.
void idle_shutdown(void);

#endif
