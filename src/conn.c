#include <limits.h>
#include <stdio.h>
#include <string.h>
#include <unistd.h>
#include <errno.h>
#include <poll.h>
#include <sys/socket.h>
#include <sys/sendfile.h>
#include <sys/time.h>
#include <sys/uio.h>
#include <netinet/in.h>
#include <netinet/tcp.h>
#include <openssl/ssl.h>

#include "conn.h"

#define SOCKET_BACKLOG 256
#define TLS_WRITE_CHUNK 16384 // Maximum TLS record payload
#define FILE_BUFFER_SIZE 65536

// ---------------------------------------------------------------------------
// Socket helpers
// ---------------------------------------------------------------------------

void set_socket_timeouts(int fd, int recv_sec, int send_sec)
{
    struct timeval tv = {.tv_sec = recv_sec, .tv_usec = 0};
    setsockopt(fd, SOL_SOCKET, SO_RCVTIMEO, &tv, sizeof(tv));
    tv.tv_sec = send_sec;
    setsockopt(fd, SOL_SOCKET, SO_SNDTIMEO, &tv, sizeof(tv));
}

void configure_client_socket(int fd)
{
    int one = 1;
    setsockopt(fd, IPPROTO_TCP, TCP_NODELAY, &one, sizeof(one));
    setsockopt(fd, SOL_SOCKET, SO_KEEPALIVE, &one, sizeof(one));
    set_socket_timeouts(fd, KEEP_ALIVE_TIMEOUT_SEC, SEND_TIMEOUT_SEC);
}

int create_listener(int port)
{
    int fd = socket(AF_INET, SOCK_STREAM | SOCK_CLOEXEC | SOCK_NONBLOCK, 0);
    if (fd < 0)
    {
        perror("socket");
        return -1;
    }

    int one = 1;
    setsockopt(fd, SOL_SOCKET, SO_REUSEADDR, &one, sizeof(one));
#ifdef TCP_DEFER_ACCEPT
    int defer = 1;
    setsockopt(fd, IPPROTO_TCP, TCP_DEFER_ACCEPT, &defer, sizeof(defer));
#endif
#ifdef TCP_FASTOPEN
    int qlen = 128;
    setsockopt(fd, IPPROTO_TCP, TCP_FASTOPEN, &qlen, sizeof(qlen));
#endif

    struct sockaddr_in address = {0};
    address.sin_family = AF_INET;
    address.sin_addr.s_addr = INADDR_ANY;
    address.sin_port = htons((uint16_t)port);

    if (bind(fd, (struct sockaddr*)&address, sizeof(address)) < 0)
    {
        fprintf(stderr, "Error binding port %d: %s\n", port, strerror(errno));
        close(fd);
        return -1;
    }
    if (listen(fd, SOCKET_BACKLOG) < 0)
    {
        fprintf(stderr, "Error listening on port %d: %s\n", port, strerror(errno));
        close(fd);
        return -1;
    }
    return fd;
}

// ---------------------------------------------------------------------------
// Connection I/O (plain or TLS)
// ---------------------------------------------------------------------------

// Returns bytes read, 0 on EOF, -1 on error (errno == EAGAIN on timeout)
ssize_t conn_read(conn_t* c, void* buf, size_t len)
{
    for (;;)
    {
        ssize_t n;
        if (c->ssl)
        {
            n = SSL_read(c->ssl, buf, (int)(len > INT_MAX ? INT_MAX : len));
            if (n > 0)
                return n;

            int err = SSL_get_error(c->ssl, (int)n);
            if (err == SSL_ERROR_ZERO_RETURN)
                return 0;
            if (err == SSL_ERROR_SYSCALL && errno == EINTR)
                continue;
            if (err == SSL_ERROR_WANT_READ || err == SSL_ERROR_WANT_WRITE)
            {
                errno = EAGAIN; // SO_RCVTIMEO expired underneath OpenSSL
            }
            return -1;
        }

        n = recv(c->fd, buf, len, 0);
        if (n < 0 && errno == EINTR)
            continue;
        return n;
    }
}

int conn_readable(conn_t* c, int timeout_ms)
{
    if (c->ssl && SSL_has_pending(c->ssl))
        return 1;

    struct pollfd pfd = {.fd = c->fd, .events = POLLIN, .revents = 0};
    int rc;
    do
    {
        rc = poll(&pfd, 1, timeout_ms);
    } while (rc < 0 && errno == EINTR);
    return rc != 0; // A poll error is reported by the read that follows
}

// Writes everything or returns -1
int conn_write_all(conn_t* c, const void* buf, size_t len)
{
    const char* p = buf;
    while (len > 0)
    {
        ssize_t n;
        if (c->ssl)
        {
            int chunk = len > TLS_WRITE_CHUNK ? TLS_WRITE_CHUNK : (int)len;
            n = SSL_write(c->ssl, p, chunk);
            if (n <= 0)
            {
                int err = SSL_get_error(c->ssl, (int)n);
                if (err == SSL_ERROR_SYSCALL && errno == EINTR)
                    continue;
                return -1;
            }
        }
        else
        {
            n = send(c->fd, p, len, MSG_NOSIGNAL);
            if (n < 0)
            {
                if (errno == EINTR)
                    continue;
                return -1;
            }
        }
        p += n;
        len -= (size_t)n;
    }
    return 0;
}

// Sends header + body, using a single writev() for plain sockets
int conn_write2(conn_t* c, const void* head, size_t head_len, const void* body, size_t body_len)
{
    if (c->ssl)
    {
        if (conn_write_all(c, head, head_len) != 0)
            return -1;
        return body_len ? conn_write_all(c, body, body_len) : 0;
    }

    struct iovec iov[2] = {{(void*)head, head_len}, {(void*)body, body_len}};
    int idx = 0;
    while (idx < 2)
    {
        ssize_t n = writev(c->fd, iov + idx, 2 - idx);
        if (n < 0)
        {
            if (errno == EINTR)
                continue;
            return -1;
        }
        size_t done = (size_t)n;
        while (idx < 2 && done >= iov[idx].iov_len)
        {
            done -= iov[idx].iov_len;
            idx++;
        }
        if (idx < 2)
        {
            iov[idx].iov_base = (char*)iov[idx].iov_base + done;
            iov[idx].iov_len -= done;
        }
    }
    return 0;
}

// Streams size bytes of fd to the client (zero-copy on plain sockets)
int conn_send_file(conn_t* c, int fd, off_t size)
{
    if (!c->ssl)
    {
        off_t offset = 0;
        while (offset < size)
        {
            ssize_t n = sendfile(c->fd, fd, &offset, (size_t)(size - offset));
            if (n < 0)
            {
                if (errno == EINTR)
                    continue;
                return -1;
            }
            if (n == 0)
                return -1; // File shrank underneath us
        }
        return 0;
    }

    char buf[FILE_BUFFER_SIZE];
    off_t remaining = size;
    while (remaining > 0)
    {
        size_t want = remaining < (off_t)sizeof(buf) ? (size_t)remaining : sizeof(buf);
        ssize_t n = read(fd, buf, want);
        if (n < 0)
        {
            if (errno == EINTR)
                continue;
            return -1;
        }
        if (n == 0)
            return -1;
        if (conn_write_all(c, buf, (size_t)n) != 0)
            return -1;
        remaining -= n;
    }
    return 0;
}
