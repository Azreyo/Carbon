#ifndef PERFORMANCE_H
#define PERFORMANCE_H

#include <stddef.h>
#include <stdbool.h>
#include <stdint.h>
#include <time.h>
#include <sys/stat.h>
#include <sys/mman.h>
#include <pthread.h>
#include <openssl/ssl.h>

#define WORKER_QUEUE_SIZE 2048

// What a worker has to do with a task
typedef enum
{
    TASK_NEW = 0,   // Freshly accepted socket
    TASK_HTTP1,     // HTTP/1.1 connection coming back from the idle poller
    TASK_WEBSOCKET, // WebSocket connection coming back from the idle poller
    TASK_HTTP2,     // HTTP/2 connection coming back from the idle poller
    TASK_TLS_HANDSHAKE, // TLS handshake waiting for the peer's next message
    TASK_HTTP1_SEND,    // HTTP/1.1 response waiting for the peer to read
    TASK_PROXY,         // Proxied request waiting for its backend
    TASK_PROXY_CLIENT,  // Proxied request waiting for the client
    TASK_KINDS
} task_kind_t;

// Connection task queue. Listeners push accepted sockets and the idle poller
// pushes parked connections that have something to do; workers pop them.
typedef struct connection_task_t
{
    int socket_fd;
    uint32_t client_ip; // IPv4 address in network byte order
    bool is_https;
    task_kind_t kind;
    // The remaining fields are only used by resumed connections
    SSL* ssl;                   // Established TLS session, or NULL
    int requests;               // HTTP/1.1 requests already served (handshake: its deadline)
    void* state;                // Protocol state (HTTP/1.1 buffers, WebSocket buffer, HTTP/2 session), or NULL
    void (*state_free)(void*);  // Releases state when the connection is dropped unserved
    bool timed_out;             // Resumed because its idle timeout expired, not because of I/O
    struct connection_task_t* next;
} connection_task_t;

typedef struct
{
    connection_task_t* head;
    connection_task_t* tail;
    pthread_mutex_t mutex;
    pthread_cond_t cond;
    int count;
    bool shutting_down;
} task_queue_t;

void init_task_queue(task_queue_t* queue);
// Returns false (and does not take ownership of the socket) when the queue is full.
bool enqueue_task(task_queue_t* queue, int socket_fd, uint32_t client_ip, bool is_https);
// Same for a connection returning from the idle poller; *resumed is copied.
bool enqueue_resumed_task(task_queue_t* queue, const connection_task_t* resumed);
// Number of tasks waiting for a worker.
int task_queue_length(task_queue_t* queue);
// Blocks until a task is available; returns NULL once the queue is shutting down.
connection_task_t* dequeue_task(task_queue_t* queue);
// Wakes every blocked dequeue_task() caller and makes them return NULL.
void shutdown_task_queue(task_queue_t* queue);
void destroy_task_queue(task_queue_t* queue);

// Memory-mapped file cache. Entries are validated against the file's current
// size and mtime on every lookup, so a changed file is never served stale.
typedef struct
{
    char* path;
    void* mmap_data;
    size_t size;
    time_t mtime;
    void* compressed_data;
    size_t compressed_size;
    time_t last_access;
    char mime_type[96];
    int ref_count;
} mmap_cache_entry_t;

void init_mmap_cache(void);
// Looks up (or maps and inserts) the file behind fd. Returns an entry with a
// reference held, or NULL if the file is not cacheable or the cache is busy.
mmap_cache_entry_t* cache_acquire(const char* path, int fd, const struct stat* st, const char* mime_type);
void cache_release(mmap_cache_entry_t* entry);
// Returns 1 and fills data/len if a gzip body is cached for the entry.
int cache_get_compressed(mmap_cache_entry_t* entry, const void** data, size_t* len);
// Stores a gzip body for the entry. Takes ownership of data (frees it if another
// thread stored one first) and returns the pointer that is now cached, updating
// *len to its size.
const void* cache_set_compressed(mmap_cache_entry_t* entry, void* data, size_t* len);
void cleanup_mmap_cache(void);

#endif
