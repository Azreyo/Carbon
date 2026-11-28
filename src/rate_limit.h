#ifndef RATE_LIMIT_H
#define RATE_LIMIT_H

#include <stdint.h>

// Derives the per-IP request budget from CPU count, RAM and max_connections.
// Returns the limit (requests per IP per minute).
int rate_limit_init(void);

// Returns 1 if the request is allowed, 0 if the per-IP rate limit is exceeded.
int check_rate_limit(uint32_t ip);

void rate_limit_cleanup(void);

#endif
