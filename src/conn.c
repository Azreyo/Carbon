#include <limits.h>
#include <stdio.h>
#include <string.h>
#include <unistd.h>
#include <errno.h>
#include <fcntl.h>
#include <poll.h>
#include <sys/socket.h>
#include <sys/sendfile.h>
#include <sys/time.h>
#include <sys/uio.h>
#include <netinet/in.h>
#include <netinet/tcp.h>
#include <openssl/ssl.h>
#include <openssl/err.h>

#include "conn.h"

#define SOCKET_BACKLOG 256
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

int set_nonblocking(int fd, bool on)
{
    int flags = fcntl(fd, F_GETFL);
    if (flags == -1)
        return -1;
    int wanted = on ? (flags | O_NONBLOCK) : (flags & ~O_NONBLOCK);
    return wanted == flags ? 0 : fcntl(fd, F_SETFL, wanted);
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

// Translates a failed SSL_read/SSL_write into errno and c->want. Returns
// true if the call was only interrupted and should be repeated.
static bool tls_failed(conn_t* c, int rc, short direction)
{
    int err = SSL_get_error(c->ssl, rc);
    if (err == SSL_ERROR_SYSCALL && errno == EINTR)
        return true;
    if (err == SSL_ERROR_WANT_READ || err == SSL_ERROR_WANT_WRITE)
    {
        c->want = err == SSL_ERROR_WANT_READ ? POLLIN : POLLOUT;
        errno = EAGAIN;
        return false;
    }
    if (errno == EAGAIN || errno == EWOULDBLOCK)
        errno = EIO; // A real failure must not look like "try again"
    c->want = direction;
    ERR_clear_error();
    return false;
}

ssize_t conn_read(conn_t* c, void* buf, size_t len)
{
    for (;;)
    {
        ssize_t n;
        if (c->ssl)
        {
            // SSL_get_error() looks at this thread's error queue first, so an
            // error left behind by another connection must not be in it
            ERR_clear_error();
            n = SSL_read(c->ssl, buf, (int)(len > INT_MAX ? INT_MAX : len));
            if (n > 0)
                return n;
            if (SSL_get_error(c->ssl, (int)n) == SSL_ERROR_ZERO_RETURN)
                return 0;
            if (tls_failed(c, (int)n, POLLIN))
                continue;
            return -1;
        }

        n = recv(c->fd, buf, len, 0);
        if (n < 0 && errno == EINTR)
            continue;
        if (n < 0)
            c->want = POLLIN;
        return n;
    }
}

ssize_t conn_write_some(conn_t* c, const void* buf, size_t len)
{
    for (;;)
    {
        ssize_t n;
        if (c->ssl)
        {
            ERR_clear_error();
            n = SSL_write(c->ssl, buf, len > TLS_RECORD_SIZE ? TLS_RECORD_SIZE : (int)len);
            if (n > 0)
                return n;
            if (tls_failed(c, (int)n, POLLOUT))
                continue;
            return -1;
        }

        n = send(c->fd, buf, len, MSG_NOSIGNAL);
        if (n < 0 && errno == EINTR)
            continue;
        if (n < 0)
            c->want = POLLOUT;
        return n;
    }
}

ssize_t conn_write2_some(conn_t* c, const void* head, size_t head_len, const void* body, size_t body_len)
{
    if (c->ssl || head_len == 0 || body_len == 0)
        return head_len ? conn_write_some(c, head, head_len) : conn_write_some(c, body, body_len);

    struct iovec iov[2] = {{(void*)head, head_len}, {(void*)body, body_len}};
    struct msghdr msg = {.msg_iov = iov, .msg_iovlen = 2};
    for (;;)
    {
        ssize_t n = sendmsg(c->fd, &msg, MSG_NOSIGNAL);
        if (n < 0 && errno == EINTR)
            continue;
        if (n < 0)
            c->want = POLLOUT;
        return n;
    }
}

ssize_t conn_sendfile_some(conn_t* c, int fd, off_t* offset, size_t count)
{
    for (;;)
    {
        ssize_t n = sendfile(c->fd, fd, offset, count);
        if (n < 0 && errno == EINTR)
            continue;
        if (n < 0)
            c->want = POLLOUT;
        return n;
    }
}

int conn_wait(conn_t* c, int timeout_ms)
{
    struct pollfd pfd = {.fd = c->fd, .events = c->want ? c->want : POLLIN, .revents = 0};
    int rc;
    do
    {
        rc = poll(&pfd, 1, timeout_ms);
    } while (rc < 0 && errno == EINTR);
    return rc != 0; // A poll error is reported by the I/O call that follows
}

int conn_readable(conn_t* c, int timeout_ms)
{
    if (c->ssl && SSL_has_pending(c->ssl))
        return 1;
    c->want = POLLIN;
    return conn_wait(c, timeout_ms);
}

// After EAGAIN: waits for a non-blocking socket to accept more output.
// Returns false when the transfer has to be given up.
static bool wait_to_continue(conn_t* c)
{
    if (errno != EAGAIN && errno != EWOULDBLOCK)
        return false;
    int flags = fcntl(c->fd, F_GETFL);
    if (flags == -1 || !(flags & O_NONBLOCK))
        return false; // Blocking socket: SO_SNDTIMEO has already expired
    return conn_wait(c, SEND_TIMEOUT_SEC * 1000) != 0 && server_running;
}

int conn_write_all(conn_t* c, const void* buf, size_t len)
{
    const char* p = buf;
    while (len > 0)
    {
        ssize_t n = conn_write_some(c, p, len);
        if (n <= 0)
        {
            if (n < 0 && wait_to_continue(c))
                continue;
            return -1;
        }
        p += n;
        len -= (size_t)n;
    }
    return 0;
}

int conn_write2(conn_t* c, const void* head, size_t head_len, const void* body, size_t body_len)
{
    const char* h = head;
    const char* b = body;
    while (head_len > 0 || body_len > 0)
    {
        ssize_t n = conn_write2_some(c, h, head_len, b, body_len);
        if (n <= 0)
        {
            if (n < 0 && wait_to_continue(c))
                continue;
            return -1;
        }
        size_t done = (size_t)n;
        size_t from_head = done < head_len ? done : head_len;
        h += from_head;
        head_len -= from_head;
        b += done - from_head;
        body_len -= done - from_head;
    }
    return 0;
}

int conn_send_file(conn_t* c, int fd, off_t size)
{
    if (!c->ssl)
    {
        off_t offset = 0;
        while (offset < size)
        {
            ssize_t n = conn_sendfile_some(c, fd, &offset, (size_t)(size - offset));
            if (n == 0)
                return -1; // File shrank underneath us
            if (n < 0 && !wait_to_continue(c))
                return -1;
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
