#ifndef CONN_H
#define CONN_H

#include <signal.h>
#include <stdbool.h>
#include <stdatomic.h>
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
#define TLS_RECORD_SIZE 16384         // Maximum TLS record payload
#define WS_PING_INTERVAL_SEC 30 // Idle WebSocket connections are pinged this often
#define HTTP2_IDLE_TIMEOUT_SEC 30 // An HTTP/2 connection with no activity gets GOAWAY

// One client connection, plain or TLS
typedef struct
{
    int fd;
    SSL* ssl;
    uint32_t client_ip; // network byte order
    char client_ip_str[INET_ADDRSTRLEN];
    short want; // POLLIN or POLLOUT: what the last call that hit EAGAIN is waiting for
} conn_t;

// Cleared by SIGINT/SIGTERM (defined in server.c); long-running loops poll it.
// Atomic because the signal handler writes it while other threads read it.
extern atomic_int server_running;

void set_socket_timeouts(int fd, int recv_sec, int send_sec);
void configure_client_socket(int fd);
// Switches O_NONBLOCK on or off. Returns 0 on success.
int set_nonblocking(int fd, bool on);

// Returns a bound, listening, non-blocking IPv4 socket or -1.
int create_listener(int port);

// Client sockets are non-blocking, except those of WebSocket connections.
// The calls below never wait on a non-blocking socket: when nothing can be
// transferred they return -1 with errno == EAGAIN and set c->want to the
// direction they need (over TLS a read can wait for a write and vice versa).
// On a blocking socket the same result means the socket timeout expired.

// Returns bytes read, 0 on EOF, -1 on error.
ssize_t conn_read(conn_t* c, void* buf, size_t len);

// Each writes as much as fits. Returns bytes written (> 0) or -1.
ssize_t conn_write_some(conn_t* c, const void* buf, size_t len);
// Header and body in one system call on plain sockets. Either part may be empty.
ssize_t conn_write2_some(conn_t* c, const void* head, size_t head_len, const void* body, size_t body_len);
// Plain sockets only: sendfile() from *offset, which is advanced. 0 means the file ended early.
ssize_t conn_sendfile_some(conn_t* c, int fd, off_t* offset, size_t count);

// Waits up to timeout_ms for the direction in c->want (reading if none is
// set). Returns 1 when the socket is ready or has failed, 0 on timeout.
int conn_wait(conn_t* c, int timeout_ms);

// Returns 1 if a read would not block (data, EOF or error pending), waiting
// up to timeout_ms for that to become true; 0 otherwise.
int conn_readable(conn_t* c, int timeout_ms);

// The calls below finish the whole transfer, waiting up to SEND_TIMEOUT_SEC
// whenever the peer is not reading. Use them only for output that is small
// or cannot be resumed later; they keep the calling worker busy meanwhile.

// Writes everything or returns -1.
int conn_write_all(conn_t* c, const void* buf, size_t len);

// Sends header + body, using a single writev() for plain sockets.
int conn_write2(conn_t* c, const void* head, size_t head_len, const void* body, size_t body_len);

// Streams size bytes of fd to the client (zero-copy on plain sockets).
int conn_send_file(conn_t* c, int fd, off_t size);

#endif
