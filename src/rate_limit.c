#include <stdint.h>
#include <stdlib.h>
#include <time.h>
#include <unistd.h>
#include <pthread.h>

#include "rate_limit.h"
#include "server_config.h"

#define RATE_LIMIT_WINDOW 60 // seconds

typedef struct
{
    uint32_t ip;
    time_t window_start;
    int request_count;
} RateLimit;

static RateLimit* rate_limits = NULL;
static int rate_limit_count = 0;
static pthread_mutex_t rate_limit_mutex = PTHREAD_MUTEX_INITIALIZER;
static int MAX_REQUESTS_DYNAMIC = 500; // Calculated at startup

int check_rate_limit(uint32_t ip)
{
    pthread_mutex_lock(&rate_limit_mutex);

    time_t now = time(NULL);

    // Drop expired entries
    for (int i = 0; i < rate_limit_count; i++)
    {
        if (now - rate_limits[i].window_start >= RATE_LIMIT_WINDOW)
        {
            rate_limits[i] = rate_limits[rate_limit_count - 1];
            rate_limit_count--;
            i--;
        }
    }

    for (int i = 0; i < rate_limit_count; i++)
    {
        if (rate_limits[i].ip == ip)
        {
            int allowed = rate_limits[i].request_count < MAX_REQUESTS_DYNAMIC;
            if (allowed)
                rate_limits[i].request_count++;
            pthread_mutex_unlock(&rate_limit_mutex);
            return allowed;
        }
    }

    RateLimit* grown = realloc(rate_limits, (size_t)(rate_limit_count + 1) * sizeof(RateLimit));
    if (!grown)
    {
        pthread_mutex_unlock(&rate_limit_mutex);
        return 0;
    }
    rate_limits = grown;
    rate_limits[rate_limit_count].ip = ip;
    rate_limits[rate_limit_count].window_start = now;
    rate_limits[rate_limit_count].request_count = 1;
    rate_limit_count++;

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
    free(rate_limits);
    rate_limits = NULL;
    rate_limit_count = 0;
    pthread_mutex_unlock(&rate_limit_mutex);
}
