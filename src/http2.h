#ifndef HTTP2_H
#define HTTP2_H

#include <nghttp2/nghttp2.h>
#include <openssl/ssl.h>
#include <stdbool.h>
#include <stdint.h>
#include <signal.h>

#include "conn.h"

struct http2_stream_data_t;

// HTTP/2 session context
typedef struct
{
    nghttp2_session* session;
    SSL* ssl;
    int client_socket;
    uint32_t client_ip; // IPv4, network byte order (for rate limiting)
    struct http2_stream_data_t* streams; // Streams currently open
} http2_session_t;

// HTTP/2 stream data
typedef struct http2_stream_data_t
{
    int32_t stream_id;
    char request_path[2048];
    char request_method[8];
    int fd; // File descriptor for response
    size_t file_size;
    char content_length[32];
    char etag[64];
    char mime_type[96];
    struct http2_stream_data_t* prev;
    struct http2_stream_data_t* next;
} http2_stream_data_t;

// Creates the session for a connection whose TLS handshake selected "h2".
// The socket must be non-blocking. Returns NULL on failure.
http2_session_t* http2_session_new(int client_socket, SSL* ssl, uint32_t client_ip);
// Releases a session (state is an http2_session_t*). Does not close the socket.
void http2_session_free(void* state);

// Sends GOAWAY on a parked session when the server shuts down. Never blocks.
void http2_goodbye(void* state);

// Serves the session until it has nothing to do. Returns true when the
// connection was handed to the idle poller (idle.h), which now owns the
// socket, the TLS session and h2_session. Returns false when the session is
// over: it has been freed and the caller must close the connection.
bool http2_serve(conn_t* c, http2_session_t* h2_session, bool timed_out);
// Continues a connection coming back from the idle poller. timed_out means
// the idle timeout expired: GOAWAY is sent and the session ends.
bool http2_resume(conn_t* c, void* state, bool timed_out);

// ALPN callback for protocol selection
int alpn_select_proto_cb(SSL* ssl, const unsigned char** out,
                         unsigned char* outlen, const unsigned char* in,
                         unsigned int inlen, void* arg);

#endif
