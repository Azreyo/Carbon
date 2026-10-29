#ifndef HTTP2_H
#define HTTP2_H

#include <nghttp2/nghttp2.h>
#include <openssl/ssl.h>
#include <stdbool.h>
#include <stdint.h>
#include <signal.h>

// HTTP/2 session context
typedef struct
{
    nghttp2_session* session;
    SSL* ssl;
    int client_socket;
    uint32_t client_ip; // IPv4, network byte order (for rate limiting)
    bool handshake_complete;
} http2_session_t;

// HTTP/2 stream data
typedef struct
{
    int32_t stream_id;
    char request_path[2048];
    char request_method[8];
    int fd; // File descriptor for response
    size_t file_size;
    char content_length[32];
    char etag[64];
    char mime_type[96];
} http2_stream_data_t;

// Function prototypes
int http2_session_init(http2_session_t* session, int client_socket, SSL* ssl, uint32_t client_ip);
void http2_session_cleanup(http2_session_t* session);

// Serves the connection until the peer closes it, an error occurs, the idle
// timeout expires or *running becomes 0. The socket must be non-blocking.
void http2_handle_connection(http2_session_t* session, volatile sig_atomic_t* running);

// ALPN callback for protocol selection
int alpn_select_proto_cb(SSL* ssl, const unsigned char** out,
                         unsigned char* outlen, const unsigned char* in,
                         unsigned int inlen, void* arg);

#endif
