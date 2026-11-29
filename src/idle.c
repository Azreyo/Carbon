#include <stdlib.h>
#include <string.h>
#include <time.h>
#include <unistd.h>
#include <errno.h>
#include <fcntl.h>
#include <pthread.h>
#include <sys/epoll.h>
#include <sys/resource.h>
#include <sys/socket.h>
#include <openssl/ssl.h>

#include "idle.h"
#include "http2.h"
#include "server_config.h"
#include "logging.h"

#define IDLE_POLL_INTERVAL_MS 250
#define IDLE_MAX_EVENTS 64
#define IDLE_LINGER_MS 1
#define IDLE_FD_RESERVE 64 // Descriptors kept free for listeners, files and active requests

// A parked connection. There is one list per kind; every entry of a kind gets
// the same timeout, so each list is ordered by deadline and expiry only ever
// looks at the heads.
typedef struct idle_conn_t
{
    connection_task_t task; // What to enqueue when the connection is resumed
    int watch_fd;           // Descriptor registered with epoll (the client socket unless proxying)
    time_t deadline;        // CLOCK_MONOTONIC seconds
    struct idle_conn_t* prev;
    struct idle_conn_t* next;
} idle_conn_t;

static int epoll_fd = -1;
static pthread_t poller_thread;
static bool poller_started = false;
static task_queue_t* resume_queue = NULL;

static pthread_mutex_t idle_mutex = PTHREAD_MUTEX_INITIALIZER;
static idle_conn_t* idle_head[TASK_KINDS];
static idle_conn_t* idle_tail[TASK_KINDS];
static int idle_count = 0;
static int idle_limit = 0;

static int idle_timeout_sec(task_kind_t kind)
{
    switch (kind)
    {
    case TASK_WEBSOCKET:
        return WS_PING_INTERVAL_SEC;
    case TASK_HTTP2:
        return HTTP2_IDLE_TIMEOUT_SEC;
    case TASK_TLS_HANDSHAKE:
        return TLS_HANDSHAKE_TIMEOUT_SEC;
    case TASK_HTTP1_SEND:
    case TASK_PROXY_CLIENT:
        return SEND_TIMEOUT_SEC;
    case TASK_PROXY:
        return config.proxy_timeout;
    default:
        return KEEP_ALIVE_TIMEOUT_SEC;
    }
}

static time_t monotonic_seconds(void)
{
    struct timespec ts;
    clock_gettime(CLOCK_MONOTONIC, &ts);
    return ts.tv_sec;
}

// Must be called with idle_mutex held.
static void unlink_entry(idle_conn_t* e)
{
    task_kind_t kind = e->task.kind;
    if (e->prev)
        e->prev->next = e->next;
    else
        idle_head[kind] = e->next;
    if (e->next)
        e->next->prev = e->prev;
    else
        idle_tail[kind] = e->prev;
    e->prev = e->next = NULL;
    idle_count--;
}

// Closes a connection nobody is waiting on. Nothing is sent to the peer: the
// poller thread must never block on one. Shutdown uses farewell_entry().
static void discard_entry(idle_conn_t* e)
{
    if (e->task.state && e->task.state_free)
        e->task.state_free(e->task.state);
    if (e->task.ssl)
    {
        SSL_set_quiet_shutdown(e->task.ssl, 1);
        SSL_free(e->task.ssl);
    }
    close(e->task.socket_fd);
    free(e);
}

// Closes a parked connection at shutdown and tells the peer why: a WebSocket
// close frame (1001, going away), an HTTP/2 GOAWAY and, over TLS, a
// close_notify. Each is one non-blocking write; a peer that is not reading
// just misses it.
static void farewell_entry(idle_conn_t* e)
{
    int fd = e->task.socket_fd;
    int flags = fcntl(fd, F_GETFL);
    if (flags != -1 && fcntl(fd, F_SETFL, flags | O_NONBLOCK) == 0)
    {
        if (e->task.kind == TASK_WEBSOCKET)
        {
            static const unsigned char going_away[] = {0x88, 0x02, 0x03, 0xE9};
            if (e->task.ssl)
                SSL_write(e->task.ssl, going_away, sizeof(going_away));
            else
                send(fd, going_away, sizeof(going_away), MSG_NOSIGNAL | MSG_DONTWAIT);
        }
        else if (e->task.kind == TASK_HTTP2)
        {
            http2_goodbye(e->task.state);
        }
        if (e->task.ssl && SSL_is_init_finished(e->task.ssl))
            SSL_shutdown(e->task.ssl);
    }
    discard_entry(e);
}

// Gives the connection back to the workers.
static void resume_entry(idle_conn_t* e, bool timed_out)
{
    e->task.timed_out = timed_out;
    if (!enqueue_resumed_task(resume_queue, &e->task))
    {
        if (server_running)
            LOG_WARN(LOG_CAT_NETWORK, "Worker queue full, dropping idle connection");
        discard_entry(e);
        return;
    }
    free(e);
}

static void handle_event(idle_conn_t* e, uint32_t events)
{
    // Whatever happened to a backend socket, the worker has to see it: a
    // refused connection or an early close still owes the client an answer.
    if (e->task.kind == TASK_PROXY)
    {
        resume_entry(e, false);
        return;
    }
    if ((events & (EPOLLERR | EPOLLHUP)) || !(events & (EPOLLIN | EPOLLOUT)))
    {
        discard_entry(e);
        return;
    }
    // A plain FIN with nothing to read needs no worker
    if (!e->task.ssl && (events & EPOLLIN))
    {
        char probe;
        ssize_t n = recv(e->task.socket_fd, &probe, 1, MSG_PEEK | MSG_DONTWAIT);
        if (n == 0 || (n < 0 && errno != EAGAIN && errno != EWOULDBLOCK && errno != EINTR))
        {
            discard_entry(e);
            return;
        }
    }
    resume_entry(e, false);
}

// Removes and returns the first expired entry, or NULL.
static idle_conn_t* pop_expired(time_t now)
{
    idle_conn_t* e = NULL;
    pthread_mutex_lock(&idle_mutex);
    for (int kind = 0; kind < TASK_KINDS && !e; kind++)
    {
        if (idle_head[kind] && idle_head[kind]->deadline <= now)
        {
            e = idle_head[kind];
            unlink_entry(e);
            epoll_ctl(epoll_fd, EPOLL_CTL_DEL, e->watch_fd, NULL);
        }
    }
    pthread_mutex_unlock(&idle_mutex);
    return e;
}

static void* idle_poller(void* arg)
{
    (void)arg;
    struct epoll_event events[IDLE_MAX_EVENTS];

    while (server_running)
    {
        int n = epoll_wait(epoll_fd, events, IDLE_MAX_EVENTS, IDLE_POLL_INTERVAL_MS);
        if (n < 0)
        {
            if (errno == EINTR)
                continue;
            LOG_ERROR(LOG_CAT_NETWORK, "Idle poller epoll_wait failed: %s", strerror(errno));
            break;
        }

        for (int i = 0; i < n; i++)
        {
            idle_conn_t* e = events[i].data.ptr;
            pthread_mutex_lock(&idle_mutex);
            unlink_entry(e);
            epoll_ctl(epoll_fd, EPOLL_CTL_DEL, e->watch_fd, NULL);
            pthread_mutex_unlock(&idle_mutex);
            handle_event(e, events[i].events);
        }

        // WebSocket, HTTP/2 and proxied connections go back to a worker, which
        // sends a ping, GOAWAY or 504. Everything else that ran out of time is
        // closed.
        time_t now = monotonic_seconds();
        idle_conn_t* e;
        while ((e = pop_expired(now)) != NULL)
        {
            if (e->task.kind == TASK_WEBSOCKET || e->task.kind == TASK_HTTP2 || e->task.kind == TASK_PROXY ||
                e->task.kind == TASK_PROXY_CLIENT)
                resume_entry(e, true);
            else
                discard_entry(e);
        }
    }
    return NULL;
}

int idle_init(task_queue_t* queue)
{
    resume_queue = queue;

    idle_limit = config.max_connections > 0 ? config.max_connections : 1024;
    struct rlimit rl;
    if (getrlimit(RLIMIT_NOFILE, &rl) == 0 && rl.rlim_cur != RLIM_INFINITY)
    {
        long usable = (long)rl.rlim_cur - IDLE_FD_RESERVE;
        if (usable < 0)
            usable = 0;
        if (usable < idle_limit)
            idle_limit = (int)usable;
    }

    epoll_fd = epoll_create1(EPOLL_CLOEXEC);
    if (epoll_fd < 0)
        return -1;
    if (pthread_create(&poller_thread, NULL, idle_poller, NULL) != 0)
    {
        close(epoll_fd);
        epoll_fd = -1;
        return -1;
    }
    poller_started = true;
    LOG_INFO(LOG_CAT_NETWORK, "Idle connection poller started (up to %d parked connections)", idle_limit);
    return 0;
}

int idle_linger_ms(void)
{
    return task_queue_length(resume_queue) == 0 ? IDLE_LINGER_MS : 0;
}

bool idle_park(const conn_t* c, task_kind_t kind, int events, int requests, void* state,
               void (*state_free)(void*))
{
    return idle_park_fd(c, c->fd, kind, events, requests, state, state_free);
}

bool idle_park_fd(const conn_t* c, int watch_fd, task_kind_t kind, int events, int requests, void* state,
                  void (*state_free)(void*))
{
    if (!poller_started || !server_running)
        return false;

    idle_conn_t* e = calloc(1, sizeof(*e));
    if (!e)
        return false;
    e->task.socket_fd = c->fd;
    e->task.client_ip = c->client_ip;
    e->task.is_https = c->ssl != NULL;
    e->task.kind = kind;
    e->task.ssl = c->ssl;
    e->task.requests = requests;
    e->task.state = state;
    e->task.state_free = state_free;
    e->watch_fd = watch_fd;
    e->deadline = monotonic_seconds() + idle_timeout_sec(kind);
    // The clock is in whole seconds, so a deadline can come up to a second
    // early. A backend must get all of proxy_timeout before the client is
    // told 504.
    if (kind == TASK_PROXY)
        e->deadline++;

    // A connection that only waits to write must not wake up for input it
    // is not going to read yet, or it would bounce between poller and worker.
    struct epoll_event ev = {.events = EPOLLONESHOT, .data.ptr = e};
    if (events & IDLE_READ)
        ev.events |= EPOLLIN | EPOLLRDHUP;
    if (events & IDLE_WRITE)
        ev.events |= EPOLLOUT;

    // The entry is registered under the lock: once epoll knows it, the poller
    // may resume or expire it at any moment and must find it in the list.
    pthread_mutex_lock(&idle_mutex);
    if (idle_count >= idle_limit || epoll_ctl(epoll_fd, EPOLL_CTL_ADD, watch_fd, &ev) != 0)
    {
        pthread_mutex_unlock(&idle_mutex);
        free(e);
        return false;
    }
    e->prev = idle_tail[kind];
    if (idle_tail[kind])
        idle_tail[kind]->next = e;
    else
        idle_head[kind] = e;
    idle_tail[kind] = e;
    idle_count++;
    pthread_mutex_unlock(&idle_mutex);
    return true;
}

void idle_shutdown(void)
{
    if (poller_started)
    {
        pthread_join(poller_thread, NULL);
        poller_started = false;
    }

    for (int kind = 0; kind < TASK_KINDS; kind++)
    {
        pthread_mutex_lock(&idle_mutex);
        idle_conn_t* e = idle_head[kind];
        idle_head[kind] = idle_tail[kind] = NULL;
        pthread_mutex_unlock(&idle_mutex);

        while (e)
        {
            idle_conn_t* next = e->next;
            farewell_entry(e);
            e = next;
        }
    }
    idle_count = 0;

    if (epoll_fd != -1)
    {
        close(epoll_fd);
        epoll_fd = -1;
    }
}
