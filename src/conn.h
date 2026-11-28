#ifndef CONN_H
#define CONN_H

#include <signal.h>
#include <stddef.h>
#include <stdint.h>
#include <sys/types.h>
#include <netinet/in.h>
#include <openssl/ssl.h>

// Timeouts (seconds)
#define KEEP_ALIVE_TIMEOUT_SEC 5      // Idle time allowed between requests
#define REQUEST_HEADER_TIMEOUT_SEC 10 // Time allowed to deliver a full header block
#define SEND_TIMEOUT_SEC 30           // Time allowed for the peer to drain a send
#define TLS_HANDSHAKE_TIMEOUT_SEC 10
#define WS_PING_INTERVAL_SEC 30 // Idle WebSocket connections are pinged this often
#define HTTP2_IDLE_TIMEOUT_SEC 30 // An HTTP/2 connection with no activity gets GOAWAY

// One client connection, plain or TLS
typedef struct
{
    int fd;
    SSL* ssl;
    uint32_t client_ip; // network byte order
    char client_ip_str[INET_ADDRSTRLEN];
} conn_t;

// Cleared by SIGINT/SIGTERM (defined in server.c); long-running loops poll it.
extern volatile sig_atomic_t server_running;

void set_socket_timeouts(int fd, int recv_sec, int send_sec);
void configure_client_socket(int fd);

// Returns a bound, listening, non-blocking IPv4 socket or -1.
int create_listener(int port);

// Returns bytes read, 0 on EOF, -1 on error (errno == EAGAIN on timeout).
ssize_t conn_read(conn_t* c, void* buf, size_t len);

// Returns 1 if a read would not block (data, EOF or error pending), waiting
// up to timeout_ms for that to become true; 0 otherwise.
int conn_readable(conn_t* c, int timeout_ms);

// Writes everything or returns -1.
int conn_write_all(conn_t* c, const void* buf, size_t len);

// Sends header + body, using a single writev() for plain sockets.
int conn_write2(conn_t* c, const void* head, size_t head_len, const void* body, size_t body_len);

// Streams size bytes of fd to the client (zero-copy on plain sockets).
int conn_send_file(conn_t* c, int fd, off_t size);

#endif
