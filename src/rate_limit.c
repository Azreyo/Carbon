#include <stdbool.h>
#include <stdint.h>
#include <string.h>
#include <time.h>
#include <unistd.h>
#include <pthread.h>

#include "rate_limit.h"
#include "server_config.h"

#define RATE_LIMIT_WINDOW 60 // seconds

// Fixed-size table, so memory use and the work per request stay bounded no
// matter how many client addresses show up. An address hashes to a start
// slot and may live in any of the RATE_LIMIT_PROBES slots that follow.
#define RATE_LIMIT_SLOTS 8192 // Power of two
#define RATE_LIMIT_PROBES 16

typedef struct
{
    uint32_t ip;
    int request_count;
    time_t window_start; // 0 = slot never used
} RateLimit;

static RateLimit rate_limits[RATE_LIMIT_SLOTS];
static pthread_mutex_t rate_limit_mutex = PTHREAD_MUTEX_INITIALIZER;
static int MAX_REQUESTS_DYNAMIC = 500; // Calculated at startup

static uint32_t hash_ip(uint32_t ip)
{
    ip ^= ip >> 16;
    ip *= 0x7feb352dU;
    ip ^= ip >> 15;
    ip *= 0x846ca68bU;
    ip ^= ip >> 16;
    return ip;
}

int check_rate_limit(uint32_t ip)
{
    time_t now = time(NULL);
    uint32_t start = hash_ip(ip);
    RateLimit* victim = NULL;

    pthread_mutex_lock(&rate_limit_mutex);

    for (uint32_t i = 0; i < RATE_LIMIT_PROBES; i++)
    {
        RateLimit* slot = &rate_limits[(start + i) & (RATE_LIMIT_SLOTS - 1)];
        bool expired = slot->window_start == 0 || now - slot->window_start >= RATE_LIMIT_WINDOW;

        if (!expired && slot->ip == ip)
        {
            int allowed = slot->request_count < MAX_REQUESTS_DYNAMIC;
            if (allowed)
                slot->request_count++;
            pthread_mutex_unlock(&rate_limit_mutex);
            return allowed;
        }

        // Remember where a new entry can go: a free or expired slot if there
        // is one, otherwise the slot whose window is closest to running out.
        if (expired)
        {
            if (!victim || victim->window_start != 0)
                victim = slot;
            if (slot->window_start == 0)
                break; // Never used, so the address cannot be further along
        }
        else if (!victim || (victim->window_start != 0 && now - victim->window_start < RATE_LIMIT_WINDOW &&
                             slot->window_start < victim->window_start))
        {
            victim = slot;
        }
    }

    victim->ip = ip;
    victim->window_start = now;
    victim->request_count = 1;

    pthread_mutex_unlock(&rate_limit_mutex);
    return 1;
}

// Calculate dynamic rate limit based on system resources
static int calculate_dynamic_rate_limit(void)
{
    long cpu_cores = sysconf(_SC_NPROCESSORS_ONLN);
    if (cpu_cores <= 0)
        cpu_cores = 4;

    long pages = sysconf(_SC_PHYS_PAGES);
    long page_size = sysconf(_SC_PAGE_SIZE);
    long ram_mb = (pages > 0 && page_size > 0) ? (pages / 1024) * (page_size / 1024) : 1024;

    int base_rate = 100; // requests per IP per minute

    double cpu_factor = 1.0 + ((double)cpu_cores / 4.0);
    if (cpu_factor > 4.0)
        cpu_factor = 4.0;

    double ram_factor = 1.0 + (((double)ram_mb / 4096.0) * 2.0);
    if (ram_factor > 3.0)
        ram_factor = 3.0;

    double conn_factor = 1.0 + ((double)config.max_connections / 2048.0);
    if (conn_factor > 2.0)
        conn_factor = 2.0;

    int dynamic_limit = (int)(base_rate * cpu_factor * ram_factor * conn_factor);

    if (dynamic_limit < 200)
        dynamic_limit = 200;
    if (dynamic_limit > 10000)
        dynamic_limit = 10000;

    return dynamic_limit;
}

int rate_limit_init(void)
{
    MAX_REQUESTS_DYNAMIC = calculate_dynamic_rate_limit();
    return MAX_REQUESTS_DYNAMIC;
}

void rate_limit_cleanup(void)
{
    pthread_mutex_lock(&rate_limit_mutex);
    memset(rate_limits, 0, sizeof(rate_limits));
    pthread_mutex_unlock(&rate_limit_mutex);
}
