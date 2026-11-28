#include <stdlib.h>
#include <string.h>
#include <time.h>
#include <unistd.h>
#include <errno.h>
#include <pthread.h>
#include <sys/epoll.h>
#include <sys/resource.h>
#include <sys/socket.h>
#include <openssl/ssl.h>

#include "idle.h"
#include "server_config.h"
#include "logging.h"

#define IDLE_POLL_INTERVAL_MS 250
#define IDLE_MAX_EVENTS 64
#define IDLE_LINGER_MS 1
#define IDLE_FD_RESERVE 64 // Descriptors kept free for listeners, files and active requests

// A parked connection. The list is ordered by deadline because every entry
// gets the same timeout, so expiry only ever looks at the head.
typedef struct idle_conn_t
{
    int fd;
    SSL* ssl;
    uint32_t client_ip;
    int requests;
    time_t deadline; // CLOCK_MONOTONIC seconds
    struct idle_conn_t* prev;
    struct idle_conn_t* next;
} idle_conn_t;

static int epoll_fd = -1;
static pthread_t poller_thread;
static bool poller_started = false;
static task_queue_t* resume_queue = NULL;

static pthread_mutex_t idle_mutex = PTHREAD_MUTEX_INITIALIZER;
static idle_conn_t* idle_head = NULL;
static idle_conn_t* idle_tail = NULL;
static int idle_count = 0;
static int idle_limit = 0;

static time_t monotonic_seconds(void)
{
    struct timespec ts;
    clock_gettime(CLOCK_MONOTONIC, &ts);
    return ts.tv_sec;
}

// Must be called with idle_mutex held.
static void unlink_entry(idle_conn_t* e)
{
    if (e->prev)
        e->prev->next = e->next;
    else
        idle_head = e->next;
    if (e->next)
        e->next->prev = e->prev;
    else
        idle_tail = e->prev;
    e->prev = e->next = NULL;
    idle_count--;
}

// Closes a connection nobody is waiting on. No close_notify is sent: the
// poller thread must never block on a peer.
static void discard_entry(idle_conn_t* e)
{
    if (e->ssl)
    {
        SSL_set_quiet_shutdown(e->ssl, 1);
        SSL_free(e->ssl);
    }
    close(e->fd);
    free(e);
}

static void resume_entry(idle_conn_t* e, uint32_t events)
{
    // A plain FIN with nothing to read needs no worker
    if (!(events & EPOLLIN) || (events & (EPOLLERR | EPOLLHUP)))
    {
        discard_entry(e);
        return;
    }
    if (!e->ssl)
    {
        char probe;
        ssize_t n = recv(e->fd, &probe, 1, MSG_PEEK | MSG_DONTWAIT);
        if (n == 0 || (n < 0 && errno != EAGAIN && errno != EWOULDBLOCK && errno != EINTR))
        {
            discard_entry(e);
            return;
        }
    }

    if (!enqueue_resumed_task(resume_queue, e->fd, e->client_ip, e->ssl, e->requests))
    {
        LOG_WARN(LOG_CAT_NETWORK, "Worker queue full, dropping keep-alive connection");
        discard_entry(e);
        return;
    }
    free(e);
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
            epoll_ctl(epoll_fd, EPOLL_CTL_DEL, e->fd, NULL);
            pthread_mutex_unlock(&idle_mutex);
            resume_entry(e, events[i].events);
        }

        // Expire connections that stayed idle for the whole keep-alive timeout
        time_t now = monotonic_seconds();
        for (;;)
        {
            pthread_mutex_lock(&idle_mutex);
            idle_conn_t* e = idle_head;
            if (!e || e->deadline > now)
            {
                pthread_mutex_unlock(&idle_mutex);
                break;
            }
            unlink_entry(e);
            epoll_ctl(epoll_fd, EPOLL_CTL_DEL, e->fd, NULL);
            pthread_mutex_unlock(&idle_mutex);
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

bool idle_park(const conn_t* c, int requests)
{
    if (!poller_started || !server_running)
        return false;

    idle_conn_t* e = malloc(sizeof(*e));
    if (!e)
        return false;
    e->fd = c->fd;
    e->ssl = c->ssl;
    e->client_ip = c->client_ip;
    e->requests = requests;
    e->deadline = monotonic_seconds() + KEEP_ALIVE_TIMEOUT_SEC;
    e->next = NULL;

    struct epoll_event ev = {.events = EPOLLIN | EPOLLRDHUP | EPOLLONESHOT, .data.ptr = e};

    // The entry is registered under the lock: once epoll knows it, the poller
    // may resume or expire it at any moment and must find it in the list.
    pthread_mutex_lock(&idle_mutex);
    if (idle_count >= idle_limit || epoll_ctl(epoll_fd, EPOLL_CTL_ADD, e->fd, &ev) != 0)
    {
        pthread_mutex_unlock(&idle_mutex);
        free(e);
        return false;
    }
    e->prev = idle_tail;
    if (idle_tail)
        idle_tail->next = e;
    else
        idle_head = e;
    idle_tail = e;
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

    pthread_mutex_lock(&idle_mutex);
    idle_conn_t* e = idle_head;
    idle_head = idle_tail = NULL;
    idle_count = 0;
    pthread_mutex_unlock(&idle_mutex);

    while (e)
    {
        idle_conn_t* next = e->next;
        discard_entry(e);
        e = next;
    }

    if (epoll_fd != -1)
    {
        close(epoll_fd);
        epoll_fd = -1;
    }
}
