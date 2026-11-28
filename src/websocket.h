#ifndef WEBSOCKET_H
#define WEBSOCKET_H

#include <stdint.h>
#include <stdbool.h>
#include <stddef.h>
#include <openssl/ssl.h>

#include "conn.h"

// WebSocket opcodes
#define WS_OPCODE_CONTINUATION 0x0
#define WS_OPCODE_TEXT 0x1
#define WS_OPCODE_BINARY 0x2
#define WS_OPCODE_CLOSE 0x8
#define WS_OPCODE_PING 0x9
#define WS_OPCODE_PONG 0xA

// Largest frame payload the server accepts from a client
#define WS_MAX_FRAME_PAYLOAD (1024 * 1024)

// WebSocket frame header structure
typedef struct
{
    uint8_t fin;
    uint8_t opcode;
    uint8_t mask;
    uint64_t payload_length;
    uint8_t masking_key[4];
} ws_frame_header_t;

// WebSocket connection context
typedef struct
{
    int socket_fd;
    SSL* ssl;
    bool is_ssl;
    bool handshake_complete;
} ws_connection_t;

// Function prototypes
int ws_handle_handshake(int client_socket, const char* request, char* response, size_t response_size);
int ws_handle_handshake_ssl(const SSL* ssl, const char* request, char* response, size_t response_size);

// Parses one frame from data. Returns the number of bytes consumed, 0 if the
// frame is incomplete (read more data), or -1 if the frame is malformed.
// On success *payload is a malloc'd, unmasked copy (NULL when empty).
int ws_parse_frame(const uint8_t* data, size_t len, ws_frame_header_t* header, uint8_t** payload);
int ws_create_frame(uint8_t* buffer, size_t buffer_size, uint8_t opcode, const uint8_t* payload, size_t payload_len);

// Sends a complete frame of any size. Returns 0 on success, -1 on error.
int ws_send_frame(const ws_connection_t* conn, uint8_t opcode, const uint8_t* payload, size_t payload_len);
int ws_send_frame_ex(const ws_connection_t* conn, uint8_t opcode, bool fin, const uint8_t* payload,
                     size_t payload_len);
int ws_send_text(ws_connection_t* conn, const char* text);
int ws_send_pong(ws_connection_t* conn, const uint8_t* payload, size_t payload_len);
int ws_send_ping(ws_connection_t* conn);
// Sends a close frame. Does not close the socket; the caller owns it.
int ws_send_close(const ws_connection_t* conn, uint16_t status_code);

// Runs the echo server on an upgraded connection. initial holds any bytes
// that were read past the handshake request. Between frames the connection
// waits in the idle poller (idle.h) rather than on a worker.
//
// Both return false when the connection is finished and the caller must close
// it, and true when the idle poller has taken it over.
bool handle_websocket(conn_t* c, const uint8_t* initial, size_t initial_len);
// Continues a connection coming back from the idle poller. state is the value
// the poller was given; timed_out means a ping interval passed without data.
bool ws_resume(conn_t* c, void* state, bool timed_out);

// Helper functions
char* ws_generate_accept_key(const char* client_key);
bool ws_is_valid_utf8(const uint8_t* data, size_t len);

#endif
