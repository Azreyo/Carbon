#include "performance.h"
#include <stdlib.h>
#include <string.h>
#include <unistd.h>
#include <fcntl.h>
#include <errno.h>

#define MAX_MMAP_CACHE_SIZE 100
#define MAX_MMAP_FILE_SIZE (10 * 1024 * 1024) // 10MB

static mmap_cache_entry_t* mmap_cache = NULL;
static int mmap_cache_size = 0;
static pthread_mutex_t mmap_cache_mutex = PTHREAD_MUTEX_INITIALIZER;

// Task queue implementation
void init_task_queue(task_queue_t* queue)
{
    queue->head = NULL;
    queue->tail = NULL;
    queue->count = 0;
    queue->shutting_down = false;
    pthread_mutex_init(&queue->mutex, NULL);
    pthread_cond_init(&queue->cond, NULL);
}

static bool enqueue(task_queue_t* queue, const connection_task_t* src)
{
    connection_task_t* task = malloc(sizeof(connection_task_t));
    if (!task)
        return false;

    *task = *src;
    task->next = NULL;

    pthread_mutex_lock(&queue->mutex);

    if (queue->shutting_down || queue->count >= WORKER_QUEUE_SIZE)
    {
        pthread_mutex_unlock(&queue->mutex);
        free(task);
        return false;
    }

    if (queue->tail)
    {
        queue->tail->next = task;
    }
    else
    {
        queue->head = task;
    }
    queue->tail = task;
    __atomic_fetch_add(&queue->count, 1, __ATOMIC_RELAXED);

    pthread_cond_signal(&queue->cond);
    pthread_mutex_unlock(&queue->mutex);

    return true;
}

bool enqueue_task(task_queue_t* queue, int socket_fd, uint32_t client_ip, bool is_https)
{
    connection_task_t task = {
        .socket_fd = socket_fd, .client_ip = client_ip, .is_https = is_https, .kind = TASK_NEW};
    return enqueue(queue, &task);
}

bool enqueue_resumed_task(task_queue_t* queue, const connection_task_t* resumed)
{
    return enqueue(queue, resumed);
}

int task_queue_length(task_queue_t* queue)
{
    // Read without the lock: callers only use it as a hint
    return __atomic_load_n(&queue->count, __ATOMIC_RELAXED);
}

connection_task_t* dequeue_task(task_queue_t* queue)
{
    pthread_mutex_lock(&queue->mutex);

    while (queue->head == NULL && !queue->shutting_down)
    {
        pthread_cond_wait(&queue->cond, &queue->mutex);
    }

    connection_task_t* task = queue->head;
    if (task)
    {
        queue->head = task->next;
        if (queue->head == NULL)
        {
            queue->tail = NULL;
        }
        __atomic_fetch_sub(&queue->count, 1, __ATOMIC_RELAXED);
    }

    pthread_mutex_unlock(&queue->mutex);
    return task;
}

void shutdown_task_queue(task_queue_t* queue)
{
    pthread_mutex_lock(&queue->mutex);
    queue->shutting_down = true;
    pthread_cond_broadcast(&queue->cond);
    pthread_mutex_unlock(&queue->mutex);
}

void destroy_task_queue(task_queue_t* queue)
{
    pthread_mutex_lock(&queue->mutex);

    connection_task_t* current = queue->head;
    while (current)
    {
        connection_task_t* next = current->next;
        if (current->state && current->state_free)
            current->state_free(current->state);
        if (current->ssl)
            SSL_free(current->ssl);
        close(current->socket_fd);
        free(current);
        current = next;
    }
    queue->head = queue->tail = NULL;
    queue->count = 0;

    pthread_mutex_unlock(&queue->mutex);
    pthread_mutex_destroy(&queue->mutex);
    pthread_cond_destroy(&queue->cond);
}

// Memory-mapped file cache implementation
void init_mmap_cache(void)
{
    mmap_cache = calloc(MAX_MMAP_CACHE_SIZE, sizeof(mmap_cache_entry_t));
}

// Must be called with mmap_cache_mutex held. Leaves the slot fully cleared.
static void evict_entry(mmap_cache_entry_t* entry)
{
    if (entry->mmap_data)
    {
        munmap(entry->mmap_data, entry->size);
    }
    free(entry->compressed_data);
    free(entry->path);
    memset(entry, 0, sizeof(*entry));
}

// Must be called with mmap_cache_mutex held.
static mmap_cache_entry_t* find_entry(const char* path)
{
    for (int i = 0; i < mmap_cache_size; i++)
    {
        if (mmap_cache[i].path && strcmp(mmap_cache[i].path, path) == 0)
        {
            return &mmap_cache[i];
        }
    }
    return NULL;
}

mmap_cache_entry_t* cache_acquire(const char* path, int fd, const struct stat* st, const char* mime_type)
{
    if (!mmap_cache || st->st_size <= 0 || st->st_size > MAX_MMAP_FILE_SIZE)
        return NULL;

    pthread_mutex_lock(&mmap_cache_mutex);

    mmap_cache_entry_t* entry = find_entry(path);
    if (entry)
    {
        if (entry->size == (size_t)st->st_size && entry->mtime == st->st_mtime)
        {
            entry->last_access = time(NULL);
            entry->ref_count++;
            pthread_mutex_unlock(&mmap_cache_mutex);
            return entry;
        }

        // File changed on disk. Re-map it if nobody is reading the old mapping.
        if (entry->ref_count > 0)
        {
            pthread_mutex_unlock(&mmap_cache_mutex);
            return NULL;
        }
        evict_entry(entry);
    }
    else if (mmap_cache_size < MAX_MMAP_CACHE_SIZE)
    {
        entry = &mmap_cache[mmap_cache_size++];
    }
    else
    {
        // Evict the least recently used entry that is not being read.
        time_t oldest = 0;
        for (int i = 0; i < mmap_cache_size; i++)
        {
            if (mmap_cache[i].ref_count == 0 && (!entry || mmap_cache[i].last_access < oldest))
            {
                oldest = mmap_cache[i].last_access;
                entry = &mmap_cache[i];
            }
        }
        if (!entry)
        {
            pthread_mutex_unlock(&mmap_cache_mutex);
            return NULL; // All entries in use
        }
        evict_entry(entry);
    }

    // The file is copied into anonymous memory rather than mapped: a mapping
    // of the file itself raises SIGBUS in whoever reads it after the file has
    // been truncated on disk.
    void* mapped = mmap(NULL, (size_t)st->st_size, PROT_READ | PROT_WRITE, MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
    if (mapped == MAP_FAILED)
    {
        pthread_mutex_unlock(&mmap_cache_mutex);
        return NULL;
    }
    size_t copied = 0;
    while (copied < (size_t)st->st_size)
    {
        ssize_t n = pread(fd, (char*)mapped + copied, (size_t)st->st_size - copied, (off_t)copied);
        if (n < 0 && errno == EINTR)
            continue;
        if (n <= 0)
            break; // Read error, or the file shrank since fstat()
        copied += (size_t)n;
    }
    if (copied < (size_t)st->st_size)
    {
        munmap(mapped, (size_t)st->st_size);
        pthread_mutex_unlock(&mmap_cache_mutex);
        return NULL;
    }
    mprotect(mapped, (size_t)st->st_size, PROT_READ);

    entry->path = strdup(path);
    if (!entry->path)
    {
        munmap(mapped, (size_t)st->st_size);
        memset(entry, 0, sizeof(*entry));
        pthread_mutex_unlock(&mmap_cache_mutex);
        return NULL;
    }
    entry->mmap_data = mapped;
    entry->size = (size_t)st->st_size;
    entry->mtime = st->st_mtime;
    entry->compressed_data = NULL;
    entry->compressed_size = 0;
    entry->last_access = time(NULL);
    strncpy(entry->mime_type, mime_type, sizeof(entry->mime_type) - 1);
    entry->mime_type[sizeof(entry->mime_type) - 1] = '\0';
    entry->ref_count = 1;

    pthread_mutex_unlock(&mmap_cache_mutex);
    return entry;
}

void cache_release(mmap_cache_entry_t* entry)
{
    if (!entry)
        return;
    pthread_mutex_lock(&mmap_cache_mutex);
    if (entry->ref_count > 0)
        entry->ref_count--;
    pthread_mutex_unlock(&mmap_cache_mutex);
}

int cache_get_compressed(mmap_cache_entry_t* entry, const void** data, size_t* len)
{
    int found = 0;
    pthread_mutex_lock(&mmap_cache_mutex);
    if (entry->compressed_data && entry->compressed_size > 0)
    {
        *data = entry->compressed_data;
        *len = entry->compressed_size;
        found = 1;
    }
    pthread_mutex_unlock(&mmap_cache_mutex);
    return found;
}

const void* cache_set_compressed(mmap_cache_entry_t* entry, void* data, size_t* len)
{
    pthread_mutex_lock(&mmap_cache_mutex);
    if (entry->compressed_data)
    {
        // Another thread compressed the same file first; keep theirs.
        free(data);
    }
    else
    {
        entry->compressed_data = data;
        entry->compressed_size = *len;
    }
    const void* result = entry->compressed_data;
    *len = entry->compressed_size;
    pthread_mutex_unlock(&mmap_cache_mutex);
    return result;
}

void cleanup_mmap_cache(void)
{
    pthread_mutex_lock(&mmap_cache_mutex);

    for (int i = 0; i < mmap_cache_size; i++)
    {
        evict_entry(&mmap_cache[i]);
    }

    free(mmap_cache);
    mmap_cache = NULL;
    mmap_cache_size = 0;

    pthread_mutex_unlock(&mmap_cache_mutex);
}
