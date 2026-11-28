#ifndef HTTP1_H
#define HTTP1_H

#include "conn.h"

// Serves HTTP/1.x requests on the connection (keep-alive and pipelining)
// until it should be closed. A WebSocket upgrade is handed to
// handle_websocket(). The caller closes the socket.
void handle_http1(conn_t* c);

#endif
