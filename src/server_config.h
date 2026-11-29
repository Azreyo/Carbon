#ifndef SERVER_CONFIG_H
#define SERVER_CONFIG_H

#include <stdbool.h>

// Log modes
typedef enum
{
    LOG_MODE_OFF = 0,
    LOG_MODE_CLASSIC = 1,
    LOG_MODE_DEBUG = 2,
    LOG_MODE_ADVANCED = 3
} LogMode;

#define PROXY_MAX_ROUTES 16

// One proxy_pass line: requests under prefix go to http://host:port
typedef struct
{
    char prefix[128];
    char host[128];
    int port;
    char path[128]; // Replaces the prefix in the forwarded target; empty = forward unchanged
} proxy_route_t;

typedef struct
{
    int port;
    int https_port;
    bool use_https;
    char log_file[256];
    int max_threads; // 0 = pick automatically from the CPU count
    bool running;
    bool automatic_startup;
    char server_name[256];
    LogMode log_mode; // Replaces verbose - supports off/classic/debug/advanced
    bool enable_http2;
    bool enable_websocket;
    char www_path[256];
    int max_connections;
    char ssl_cert_path[256];
    char ssl_key_path[256];
    proxy_route_t proxy_routes[PROXY_MAX_ROUTES];
    int proxy_route_count;
    int proxy_timeout;   // Seconds the backend may take to connect or to send more
    long proxy_max_body; // Largest request body (bytes) forwarded to a backend
} ServerConfig;

// The one configuration instance (defined in server.c)
extern ServerConfig config;

int load_config(const char* filename, ServerConfig* config);
void init_config(ServerConfig* config);
void log_event(const char* message);

#endif
