#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <stdbool.h>
#include <stdint.h>
#include <unistd.h>
#include <errno.h>
#include <signal.h>
#include <time.h>
#include <poll.h>
#include <pthread.h>
#include <fcntl.h>
#include <sys/socket.h>
#include <netinet/in.h>
#include <arpa/inet.h>
#include <openssl/ssl.h>
#include <openssl/err.h>

#include "server_config.h"
#include "conn.h"
#include "tls.h"
#include "http1.h"
#include "http2.h"
#include "websocket.h"
#include "proxy.h"
#include "http_common.h"
#include "idle.h"
#include "performance.h"
#include "logging.h"

#define LISTEN_POLL_INTERVAL_MS 250
#define MAX_THREAD_POOL_SIZE 64

ServerConfig config;

atomic_int server_running = 1;
static int http_socket = -1;
static int https_socket = -1;

static task_queue_t worker_queue;
static pthread_t* worker_threads = NULL;
static int* worker_current_fd = NULL; // Socket each worker is serving (-1 if idle)
static int num_worker_threads = 0;

// ---------------------------------------------------------------------------
// Connection handling
// ---------------------------------------------------------------------------

static void close_connection(conn_t* c)
{
    if (c->ssl)
    {
        SSL_shutdown(c->ssl);
        SSL_free(c->ssl);
        c->ssl = NULL;
    }
    close(c->fd);
}

// Serves a freshly accepted connection. Returns true if it was handed to the
// idle poller, false if the caller must close it.
static time_t monotonic_seconds(void)
{
    struct timespec ts;
    clock_gettime(CLOCK_MONOTONIC, &ts);
    return ts.tv_sec;
}

// Runs the TLS handshake as far as the data received so far allows. While it
// waits for the peer the connection sits in the idle poller, not in a worker.
// deadline (CLOCK_MONOTONIC seconds) bounds the whole handshake.
// Returns true when the connection was parked or handed on and parked there.
static bool continue_tls_handshake(conn_t* c, time_t deadline)
{
    for (;;)
    {
        ERR_clear_error();
        int rc = SSL_accept(c->ssl);
        if (rc == 1)
            break;

        int err = SSL_get_error(c->ssl, rc);
        if ((err != SSL_ERROR_WANT_READ && err != SSL_ERROR_WANT_WRITE) || monotonic_seconds() >= deadline)
        {
            LOG_DEBUG(LOG_CAT_SSL, "TLS handshake with %s failed", c->client_ip_str);
            ERR_clear_error();
            SSL_set_quiet_shutdown(c->ssl, 1);
            return false;
        }

        c->want = err == SSL_ERROR_WANT_READ ? POLLIN : POLLOUT;
        if (conn_wait(c, idle_linger_ms()))
            continue;
        if (idle_park(c, TASK_TLS_HANDSHAKE, err == SSL_ERROR_WANT_READ ? IDLE_READ : IDLE_WRITE, (int)deadline,
                      NULL, NULL))
            return true;
        // The poller is full: wait here, as a last resort
        if (!conn_wait(c, (int)(deadline - monotonic_seconds()) * 1000))
        {
            SSL_set_quiet_shutdown(c->ssl, 1);
            return false;
        }
    }

    const unsigned char* alpn = NULL;
    unsigned int alpn_len = 0;
    SSL_get0_alpn_selected(c->ssl, &alpn, &alpn_len);

    if (config.enable_http2 && alpn && alpn_len == 2 && memcmp(alpn, "h2", 2) == 0)
    {
        http2_session_t* h2 = http2_session_new(c->fd, c->ssl, c->client_ip);
        if (!h2)
            return false;
        LOG_DEBUG(LOG_CAT_HTTP, "%s HTTP/2 session started", c->client_ip_str);
        return http2_serve(c, h2, false);
    }
    return handle_http1(c, 0, NULL);
}

// Entry point for a freshly accepted (non-blocking) socket
static bool handle_connection(conn_t* c, bool is_https)
{
    configure_client_socket(c->fd);

    if (!is_https)
        return handle_http1(c, 0, NULL);

    c->ssl = tls_new_session(c->fd);
    if (!c->ssl)
    {
        LOG_ERROR(LOG_CAT_SSL, "SSL_new failed");
        return false;
    }
    return continue_tls_handshake(c, monotonic_seconds() + TLS_HANDSHAKE_TIMEOUT_SEC);
}

static void* worker_thread(void* arg)
{
    int id = (int)(intptr_t)arg;

    for (;;)
    {
        connection_task_t* task = dequeue_task(&worker_queue);
        if (!task)
            break;

        conn_t c = {.fd = task->socket_fd, .ssl = task->ssl, .client_ip = task->client_ip};
        bool is_https = task->is_https;
        connection_task_t t = *task;
        free(task);

        if (!server_running)
        {
            if (t.state && t.state_free)
                t.state_free(t.state);
            if (c.ssl)
                SSL_free(c.ssl);
            close(c.fd);
            continue;
        }

        inet_ntop(AF_INET, &c.client_ip, c.client_ip_str, sizeof(c.client_ip_str));

        __atomic_store_n(&worker_current_fd[id], c.fd, __ATOMIC_SEQ_CST);
        bool parked;
        switch (t.kind)
        {
        case TASK_HTTP1:
        case TASK_HTTP1_SEND:
            parked = handle_http1(&c, t.requests, t.state);
            break;
        case TASK_TLS_HANDSHAKE:
            parked = continue_tls_handshake(&c, (time_t)t.requests);
            break;
        case TASK_WEBSOCKET:
            parked = ws_resume(&c, t.state, t.timed_out);
            break;
        case TASK_HTTP2:
            parked = http2_resume(&c, t.state, t.timed_out);
            break;
        case TASK_PROXY:
        case TASK_PROXY_CLIENT:
            parked = proxy_resume(&c, t.state, t.timed_out);
            break;
        default:
            parked = handle_connection(&c, is_https);
            break;
        }
        if (!parked)
            close_connection(&c);
        __atomic_store_n(&worker_current_fd[id], -1, __ATOMIC_SEQ_CST);
    }

    return NULL;
}

static void initialize_thread_pool(void)
{
    init_task_queue(&worker_queue);

    long num_cpus = sysconf(_SC_NPROCESSORS_ONLN);
    if (config.max_threads > 0)
        num_worker_threads = config.max_threads;
    else
        num_worker_threads = (num_cpus > 0) ? (int)num_cpus * 2 : 8;
    if (num_worker_threads > MAX_THREAD_POOL_SIZE)
        num_worker_threads = MAX_THREAD_POOL_SIZE;

    worker_threads = calloc((size_t)num_worker_threads, sizeof(pthread_t));
    worker_current_fd = calloc((size_t)num_worker_threads, sizeof(int));
    if (!worker_threads || !worker_current_fd)
    {
        fprintf(stderr, "Failed to allocate worker pool\n");
        exit(EXIT_FAILURE);
    }

    int created = 0;
    for (int i = 0; i < num_worker_threads; i++)
    {
        worker_current_fd[i] = -1;
        if (pthread_create(&worker_threads[i], NULL, worker_thread, (void*)(intptr_t)i) != 0)
        {
            LOG_ERROR(LOG_CAT_GENERAL, "Failed to create worker thread %d", i);
            break;
        }
        created++;
    }
    num_worker_threads = created;
    if (created == 0)
    {
        fprintf(stderr, "Could not start any worker threads\n");
        exit(EXIT_FAILURE);
    }

    LOG_INFO(LOG_CAT_GENERAL, "Initialized %d worker threads on %ld CPUs", num_worker_threads, num_cpus);
}

static void cleanup_thread_pool(void)
{
    shutdown_task_queue(&worker_queue);

    // Wake workers blocked in recv()/SSL_read() on a client socket
    for (int i = 0; i < num_worker_threads; i++)
    {
        int fd = __atomic_load_n(&worker_current_fd[i], __ATOMIC_SEQ_CST);
        if (fd >= 0)
            shutdown(fd, SHUT_RDWR);
    }

    for (int i = 0; i < num_worker_threads; i++)
    {
        pthread_join(worker_threads[i], NULL);
    }
    free(worker_threads);
    worker_threads = NULL;
    free(worker_current_fd);
    worker_current_fd = NULL;

    destroy_task_queue(&worker_queue);
}

typedef struct
{
    int listen_fd;
    bool is_https;
} listener_args_t;

static void* listener_thread(void* arg)
{
    listener_args_t* la = arg;
    const char* proto = la->is_https ? "HTTPS" : "HTTP";
    LOG_INFO(LOG_CAT_NETWORK, "%s server started", proto);

    while (server_running)
    {
        struct pollfd pfd = {.fd = la->listen_fd, .events = POLLIN, .revents = 0};
        int ready = poll(&pfd, 1, LISTEN_POLL_INTERVAL_MS);
        if (ready < 0)
        {
            if (errno == EINTR)
                continue;
            LOG_ERROR(LOG_CAT_NETWORK, "%s listener poll failed: %s", proto, strerror(errno));
            break;
        }
        if (ready == 0)
            continue;

        struct sockaddr_in client_addr;
        socklen_t addr_len = sizeof(client_addr);
        int client_fd = accept4(la->listen_fd, (struct sockaddr*)&client_addr, &addr_len,
                                SOCK_CLOEXEC | SOCK_NONBLOCK);
        if (client_fd < 0)
        {
            if (errno == EINTR || errno == EAGAIN || errno == EWOULDBLOCK || errno == ECONNABORTED)
                continue;
            if (errno == EMFILE || errno == ENFILE)
            {
                LOG_ERROR(LOG_CAT_NETWORK, "Out of file descriptors; pausing accept");
                usleep(50000);
                continue;
            }
            if (server_running)
                LOG_ERROR(LOG_CAT_NETWORK, "%s accept failed: %s", proto, strerror(errno));
            break;
        }

        if (!enqueue_task(&worker_queue, client_fd, client_addr.sin_addr.s_addr, la->is_https))
        {
            LOG_WARN(LOG_CAT_NETWORK, "Worker queue full, rejecting %s connection", proto);
            if (!la->is_https)
            {
                static const char overload[] = "HTTP/1.1 503 Service Unavailable\r\nContent-Length: 0\r\n"
                                               "Connection: close\r\n\r\n";
                send(client_fd, overload, sizeof(overload) - 1, MSG_NOSIGNAL | MSG_DONTWAIT);
            }
            close(client_fd);
        }
    }

    LOG_INFO(LOG_CAT_NETWORK, "%s server stopped", proto);
    return NULL;
}

// ---------------------------------------------------------------------------
// Lifecycle
// ---------------------------------------------------------------------------

static void signal_handler(int sig)
{
    (void)sig;
    server_running = 0; // Everything else happens in main() after the loop exits
}

static void shutdown_server(void)
{
    LOG_INFO(LOG_CAT_GENERAL, "Initiating server shutdown...");
    server_running = 0;

    cleanup_thread_pool();
    idle_shutdown();

    if (http_socket != -1)
    {
        close(http_socket);
        http_socket = -1;
    }
    if (https_socket != -1)
    {
        close(https_socket);
        https_socket = -1;
    }

    cleanup_mmap_cache();
    tls_cleanup();
    rate_limit_cleanup();
    http_common_cleanup();

    LOG_INFO(LOG_CAT_GENERAL, "Server shutdown completed.");
    log_cleanup();
}

int main(int argc, char** argv)
{
    const char* config_path = argc > 1 ? argv[1] : "server.conf";

    init_config(&config);
    if (load_config(config_path, &config) != 0)
    {
        printf("Using default configuration.\n");
    }
    config.running = true;

    if (config.port < 1 || config.port > 65535 || config.https_port < 1 || config.https_port > 65535)
    {
        fprintf(stderr, "Invalid port configuration\n");
        return EXIT_FAILURE;
    }

    LogConfig log_cfg = {
        .level = (config.log_mode == LOG_MODE_OFF)
                     ? LOG_LEVEL_OFF
                     : (config.log_mode == LOG_MODE_DEBUG)
                     ? LOG_LEVEL_DEBUG
                     : (config.log_mode == LOG_MODE_ADVANCED)
                     ? LOG_LEVEL_TRACE
                     : LOG_LEVEL_INFO,
        .categories = LOG_CAT_ALL,
        .format = LOG_FORMAT_PLAIN,
        .console_output = true,
        .file_output = true,
        .include_timestamp = true,
        .include_thread_id = true,
        .include_source_location = (config.log_mode == LOG_MODE_ADVANCED),
        .colorize_console = true,
        .max_file_size = 100 * 1024 * 1024,
        .max_backup_files = 5
    };
    snprintf(log_cfg.log_file, sizeof(log_cfg.log_file), "%s", config.log_file);
    log_init(&log_cfg);

    // A peer closing mid-response must not kill the process
    signal(SIGPIPE, SIG_IGN);

    struct sigaction sa = {0};
    sa.sa_handler = signal_handler;
    sigemptyset(&sa.sa_mask);
    if (sigaction(SIGINT, &sa, NULL) == -1 || sigaction(SIGTERM, &sa, NULL) == -1)
    {
        perror("Failed to set up signal handlers");
        return EXIT_FAILURE;
    }

    LOG_INFO(LOG_CAT_GENERAL, "Serving files from %s", resolve_web_root());
    LOG_INFO(LOG_CAT_GENERAL, "Dynamic rate limit set to %d requests per IP per minute", rate_limit_init());

    if (proxy_init() != 0)
        return EXIT_FAILURE;

    init_mmap_cache();

    if (config.use_https)
    {
        tls_init();
    }

    // Bind before starting workers so a port clash fails fast
    http_socket = create_listener(config.port);
    if (http_socket < 0)
        return EXIT_FAILURE;
    if (config.use_https)
    {
        https_socket = create_listener(config.https_port);
        if (https_socket < 0)
            return EXIT_FAILURE;
    }

    initialize_thread_pool();
    if (idle_init(&worker_queue) != 0)
        LOG_WARN(LOG_CAT_NETWORK, "Idle poller unavailable; keep-alive connections will hold workers");

    listener_args_t http_args = {.listen_fd = http_socket, .is_https = false};
    listener_args_t https_args = {.listen_fd = https_socket, .is_https = true};
    pthread_t http_thread, https_thread;

    if (pthread_create(&http_thread, NULL, listener_thread, &http_args) != 0)
    {
        perror("Failed to create HTTP listener thread");
        return EXIT_FAILURE;
    }
    if (config.use_https && pthread_create(&https_thread, NULL, listener_thread, &https_args) != 0)
    {
        perror("Failed to create HTTPS listener thread");
        return EXIT_FAILURE;
    }

    LOG_INFO(LOG_CAT_GENERAL, "Carbon listening on port %d%s", config.port,
             config.use_https ? " (HTTPS enabled)" : "");

    while (server_running)
    {
        sleep(1);
    }

    pthread_join(http_thread, NULL);
    if (config.use_https)
    {
        pthread_join(https_thread, NULL);
    }

    shutdown_server();
    return 0;
}
