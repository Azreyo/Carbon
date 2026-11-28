#include "websocket.h"
#include "logging.h"
#include "idle.h"
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <strings.h>
#include <stdint.h>
#include <unistd.h>
#include <errno.h>
#include <sys/socket.h>
#include <sys/uio.h>
#include <openssl/evp.h>
#include <openssl/bio.h>
#include <openssl/buffer.h>

#define WS_GUID "258EAFA5-E914-47DA-95CA-C5AB0DC85B11"
#define SHA1_DIGEST_LENGTH 20
#define WS_MAX_MISSED_PINGS 2
#define WS_READ_BUFFER_SIZE 65536

// Case-insensitive substring search
static const char* ws_stristr(const char* haystack, const char* needle)
{
    size_t needle_len = strlen(needle);
    for (const char* p = haystack; *p; p++)
    {
        if (strncasecmp(p, needle, needle_len) == 0)
            return p;
    }
    return NULL;
}

// Base64 encode function
static char* base64_encode(const unsigned char* input, int length)
{
    BIO* bmem = BIO_new(BIO_s_mem());
    BIO* b64 = BIO_new(BIO_f_base64());
    if (!bmem || !b64)
    {
        BIO_free(bmem);
        BIO_free(b64);
        return NULL;
    }
    BUF_MEM* bptr;
    b64 = BIO_push(b64, bmem);
    BIO_set_flags(b64, BIO_FLAGS_BASE64_NO_NL);
    BIO_write(b64, input, length);
    BIO_flush(b64);
    BIO_get_mem_ptr(b64, &bptr);

    char* buff = (char*)malloc(bptr->length + 1);
    if (!buff)
    {
        BIO_free_all(b64);
        return NULL;
    }
    memcpy(buff, bptr->data, bptr->length);
    buff[bptr->length] = '\0';

    BIO_free_all(b64);

    return buff;
}

// Generate WebSocket accept key from client key
char* ws_generate_accept_key(const char* client_key)
{
    if (!client_key || strlen(client_key) > 128)
    {
        return NULL; // Security: validate input length
    }

    char combined[256];
    int written = snprintf(combined, sizeof(combined), "%s%s", client_key, WS_GUID);

    if (written < 0 || written >= (int)sizeof(combined))
    {
        return NULL;
    }

    unsigned char hash[SHA1_DIGEST_LENGTH];
    unsigned int hash_len = 0;

    EVP_MD_CTX* ctx = EVP_MD_CTX_new();
    if (!ctx)
    {
        return NULL;
    }

    if (EVP_DigestInit_ex(ctx, EVP_sha1(), NULL) != 1 ||
        EVP_DigestUpdate(ctx, combined, strlen(combined)) != 1 ||
        EVP_DigestFinal_ex(ctx, hash, &hash_len) != 1)
    {
        EVP_MD_CTX_free(ctx);
        return NULL;
    }
    EVP_MD_CTX_free(ctx);

    return base64_encode(hash, (int)hash_len);
}

// Extracts a header value (trimmed, NUL-terminated) into out. Returns 0 on success.
static int get_header(const char* request, const char* name, char* out, size_t out_size)
{
    const char* p = ws_stristr(request, name);
    if (!p)
        return -1;
    p += strlen(name);
    while (*p == ' ' || *p == '\t')
        p++;

    const char* end = strstr(p, "\r\n");
    if (!end)
        return -1;
    while (end > p && (end[-1] == ' ' || end[-1] == '\t'))
        end--;

    size_t len = (size_t)(end - p);
    if (len == 0 || len >= out_size)
        return -1;
    memcpy(out, p, len);
    out[len] = '\0';
    return 0;
}

// Handle WebSocket handshake
int ws_handle_handshake(int client_socket, const char* request, char* response, size_t response_size)
{
    (void)client_socket; // Unused in this implementation

    char client_key[256];
    if (get_header(request, "\r\nSec-WebSocket-Key:", client_key, sizeof(client_key)) != 0)
    {
        return -1;
    }

    char version[16];
    if (get_header(request, "\r\nSec-WebSocket-Version:", version, sizeof(version)) != 0 ||
        strcmp(version, "13") != 0)
    {
        return -1;
    }

    // Generate accept key
    char* accept_key = ws_generate_accept_key(client_key);
    if (!accept_key)
    {
        return -1;
    }

    // Create handshake response
    const int written = snprintf(response, response_size,
                                 "HTTP/1.1 101 Switching Protocols\r\n"
                                 "Upgrade: websocket\r\n"
                                 "Connection: Upgrade\r\n"
                                 "Sec-WebSocket-Accept: %s\r\n"
                                 "\r\n",
                                 accept_key);

    free(accept_key);

    if (written < 0 || written >= (int)response_size)
    {
        return -1;
    }
    return 0;
}

// Handle WebSocket handshake for SSL connections
int ws_handle_handshake_ssl(const SSL* ssl, const char* request, char* response, const size_t response_size)
{
    (void)ssl; // Use the same logic, just different transport
    return ws_handle_handshake(0, request, response, response_size);
}

// Parse WebSocket frame
int ws_parse_frame(const uint8_t* data, const size_t len, ws_frame_header_t* header, uint8_t** payload)
{
    *payload = NULL;

    if (len < 2)
        return 0;

    // RSV1-3 must be zero (no extensions are negotiated)
    if (data[0] & 0x70)
        return -1;

    header->fin = (data[0] & 0x80) >> 7;
    header->opcode = data[0] & 0x0F;
    header->mask = (data[1] & 0x80) >> 7;

    size_t offset = 2;
    const uint8_t payload_len = data[1] & 0x7F;

    if (payload_len == 126)
    {
        if (len < 4)
            return 0;
        header->payload_length = ((uint64_t)data[2] << 8) | data[3];
        offset = 4;
    }
    else if (payload_len == 127)
    {
        if (len < 10)
            return 0;
        header->payload_length = 0;
        for (int i = 0; i < 8; i++)
        {
            header->payload_length = (header->payload_length << 8) | data[2 + i];
        }
        offset = 10;
    }
    else
    {
        header->payload_length = payload_len;
    }

    if (header->payload_length > WS_MAX_FRAME_PAYLOAD)
        return -1;

    // Control frames must be unfragmented and carry at most 125 bytes
    if ((header->opcode & 0x08) && (!header->fin || header->payload_length > 125))
        return -1;

    if (header->mask)
    {
        if (len < offset + 4)
            return 0;
        memcpy(header->masking_key, data + offset, 4);
        offset += 4;
    }

    if (len < offset + header->payload_length)
    {
        return 0;
    }

    // Allocate payload buffer if there is payload data
    if (header->payload_length > 0)
    {
        *payload = malloc(header->payload_length);
        if (!*payload)
        {
            return -1; // Allocation failed
        }

        if (header->mask)
        {
            for (uint64_t i = 0; i < header->payload_length; i++)
            {
                (*payload)[i] = data[offset + i] ^ header->masking_key[i % 4];
            }
        }
        else
        {
            memcpy(*payload, data + offset, header->payload_length);
        }
    }

    return (int)(offset + header->payload_length);
}

// Writes the frame header for an unmasked server frame; returns its length.
static size_t ws_build_header(uint8_t* buffer, uint8_t opcode, bool fin, size_t payload_len)
{
    size_t offset = 0;
    buffer[offset++] = (uint8_t)((fin ? 0x80 : 0x00) | (opcode & 0x0F));

    if (payload_len < 126)
    {
        buffer[offset++] = (uint8_t)payload_len;
    }
    else if (payload_len < 65536)
    {
        buffer[offset++] = 126;
        buffer[offset++] = (payload_len >> 8) & 0xFF;
        buffer[offset++] = payload_len & 0xFF;
    }
    else
    {
        buffer[offset++] = 127;
        for (int i = 7; i >= 0; i--)
        {
            buffer[offset++] = ((uint64_t)payload_len >> (i * 8)) & 0xFF;
        }
    }
    return offset;
}

// Create WebSocket frame
int ws_create_frame(uint8_t* buffer, const size_t buffer_size, const uint8_t opcode, const uint8_t* payload,
                    size_t payload_len)
{
    size_t header_size = (payload_len < 126) ? 2 : (payload_len < 65536) ? 4 : 10;

    // Check buffer size before writing anything
    if (buffer_size < header_size + payload_len)
    {
        return -1;
    }

    size_t offset = ws_build_header(buffer, opcode, true, payload_len);

    // Copy payload
    if (payload && payload_len > 0)
    {
        memcpy(buffer + offset, payload, payload_len);
        offset += payload_len;
    }

    return (int)offset;
}

// Writes the whole buffer, retrying on partial writes. Returns 0 on success.
static int ws_write_all(const ws_connection_t* conn, const uint8_t* data, size_t len)
{
    while (len > 0)
    {
        ssize_t sent;
        if (conn->is_ssl && conn->ssl)
        {
            int chunk = len > 16384 ? 16384 : (int)len;
            sent = SSL_write(conn->ssl, data, chunk);
            if (sent <= 0)
                return -1;
        }
        else
        {
            sent = send(conn->socket_fd, data, len, MSG_NOSIGNAL);
            if (sent < 0)
            {
                if (errno == EINTR)
                    continue;
                return -1;
            }
            if (sent == 0)
                return -1;
        }
        data += sent;
        len -= (size_t)sent;
    }
    return 0;
}

int ws_send_frame_ex(const ws_connection_t* conn, const uint8_t opcode, bool fin, const uint8_t* payload,
                     const size_t payload_len)
{
    uint8_t header[10];
    size_t header_len = ws_build_header(header, opcode, fin, payload_len);

    if (!payload || payload_len == 0)
        return ws_write_all(conn, header, header_len);

    // Send header and payload together so small frames leave in one segment
    if (conn->is_ssl && conn->ssl)
    {
        if (header_len + payload_len <= 16384)
        {
            uint8_t frame[16384];
            memcpy(frame, header, header_len);
            memcpy(frame + header_len, payload, payload_len);
            return ws_write_all(conn, frame, header_len + payload_len);
        }
        if (ws_write_all(conn, header, header_len) != 0)
            return -1;
        return ws_write_all(conn, payload, payload_len);
    }

    struct iovec iov[2] = {{header, header_len}, {(void*)payload, payload_len}};
    struct msghdr msg = {.msg_iov = iov, .msg_iovlen = 2};
    int idx = 0;
    while (idx < 2)
    {
        ssize_t n = sendmsg(conn->socket_fd, &msg, MSG_NOSIGNAL);
        if (n < 0)
        {
            if (errno == EINTR)
                continue;
            return -1;
        }
        size_t done = (size_t)n;
        while (idx < 2 && done >= iov[idx].iov_len)
        {
            done -= iov[idx].iov_len;
            idx++;
        }
        if (idx < 2)
        {
            iov[idx].iov_base = (uint8_t*)iov[idx].iov_base + done;
            iov[idx].iov_len -= done;
            msg.msg_iov = iov + idx;
            msg.msg_iovlen = (size_t)(2 - idx);
        }
    }
    return 0;
}

// Send WebSocket frame
int ws_send_frame(const ws_connection_t* conn, const uint8_t opcode, const uint8_t* payload, const size_t payload_len)
{
    return ws_send_frame_ex(conn, opcode, true, payload, payload_len);
}

// Send text message
int ws_send_text(ws_connection_t* conn, const char* text)
{
    return ws_send_frame(conn, WS_OPCODE_TEXT, (const uint8_t*)text, strlen(text));
}

// Send pong response
int ws_send_pong(ws_connection_t* conn, const uint8_t* payload, size_t payload_len)
{
    return ws_send_frame(conn, WS_OPCODE_PONG, payload, payload_len);
}

int ws_send_ping(ws_connection_t* conn)
{
    return ws_send_frame(conn, WS_OPCODE_PING, NULL, 0);
}

int ws_send_close(const ws_connection_t* conn, const uint16_t status_code)
{
    uint8_t close_payload[2];
    close_payload[0] = (status_code >> 8) & 0xFF;
    close_payload[1] = status_code & 0xFF;

    return ws_send_frame(conn, WS_OPCODE_CLOSE, close_payload, 2);
}

// Validate UTF-8 encoding
bool ws_is_valid_utf8(const uint8_t* data, const size_t len)
{
    size_t i = 0;
    while (i < len)
    {
        if (data[i] < 0x80)
        {
            i++;
        }
        else if ((data[i] & 0xE0) == 0xC0)
        {
            if (i + 1 >= len || (data[i + 1] & 0xC0) != 0x80)
                return false;
            if (data[i] < 0xC2) // Overlong encoding
                return false;
            i += 2;
        }
        else if ((data[i] & 0xF0) == 0xE0)
        {
            if (i + 2 >= len || (data[i + 1] & 0xC0) != 0x80 || (data[i + 2] & 0xC0) != 0x80)
                return false;
            if (data[i] == 0xE0 && data[i + 1] < 0xA0) // Overlong
                return false;
            if (data[i] == 0xED && data[i + 1] >= 0xA0) // UTF-16 surrogates
                return false;
            i += 3;
        }
        else if ((data[i] & 0xF8) == 0xF0)
        {
            if (i + 3 >= len || (data[i + 1] & 0xC0) != 0x80 || (data[i + 2] & 0xC0) != 0x80 ||
                (data[i + 3] & 0xC0) != 0x80)
                return false;
            if (data[i] == 0xF0 && data[i + 1] < 0x90) // Overlong
                return false;
            if (data[i] > 0xF4 || (data[i] == 0xF4 && data[i + 1] >= 0x90)) // > U+10FFFF
                return false;
            i += 4;
        }
        else
        {
            return false;
        }
    }
    return true;
}

// ---------------------------------------------------------------------------
// Echo server
// ---------------------------------------------------------------------------

// State of one WebSocket connection. It lives on the heap so that the
// connection can wait in the idle poller between frames.
typedef struct
{
    uint8_t* buf; // Bytes received but not yet parsed into complete frames
    size_t cap;
    size_t len;
    int missed_pings;
} ws_session_t;

static void ws_session_free(void* state)
{
    ws_session_t* s = state;
    if (s)
    {
        free(s->buf);
        free(s);
    }
}

// Echoes every complete frame, then waits for more data: in the idle poller
// if possible (returns true; the poller owns the connection and s), otherwise
// on this thread. Returns false once the connection is finished and s freed.
static bool ws_serve(conn_t* c, ws_session_t* s, bool timed_out)
{
    ws_connection_t ws = {.socket_fd = c->fd, .ssl = c->ssl, .is_ssl = c->ssl != NULL, .handshake_complete = true};
    uint16_t close_code = 1000;
    bool peer_gone = false;

    // Nothing arrived for a whole ping interval
    if (timed_out && (++s->missed_pings > WS_MAX_MISSED_PINGS || ws_send_ping(&ws) != 0))
    {
        close_code = 1001;
        goto finish;
    }

    for (;;)
    {
        size_t off = 0;
        bool done = false;

        while (off < s->len && !done)
        {
            ws_frame_header_t header;
            uint8_t* payload = NULL;
            int consumed = ws_parse_frame(s->buf + off, s->len - off, &header, &payload);
            if (consumed == 0)
                break;
            if (consumed < 0)
            {
                close_code = 1002;
                done = true;
                break;
            }
            off += (size_t)consumed;
            size_t plen = (size_t)header.payload_length;

            if (!header.mask)
            {
                close_code = 1002; // Clients must mask every frame
                done = true;
            }
            else
            {
                switch (header.opcode)
                {
                case WS_OPCODE_TEXT:
                    if (header.fin && !ws_is_valid_utf8(payload, plen))
                    {
                        close_code = 1007;
                        done = true;
                        break;
                    }
                    /* fall through */
                case WS_OPCODE_BINARY:
                case WS_OPCODE_CONTINUATION:
                    if (ws_send_frame_ex(&ws, header.opcode, header.fin, payload, plen) != 0)
                    {
                        peer_gone = true;
                        done = true;
                    }
                    break;
                case WS_OPCODE_PING:
                    if (ws_send_pong(&ws, payload, plen) != 0)
                    {
                        peer_gone = true;
                        done = true;
                    }
                    break;
                case WS_OPCODE_PONG:
                    break;
                case WS_OPCODE_CLOSE:
                    if (plen >= 2)
                    {
                        uint16_t code = (uint16_t)((payload[0] << 8) | payload[1]);
                        close_code = (code >= 1000 && code != 1005 && code != 1006) ? code : 1002;
                    }
                    done = true;
                    break;
                default:
                    close_code = 1002;
                    done = true;
                    break;
                }
            }
            free(payload);
        }

        if (done)
            break;

        if (off > 0)
        {
            memmove(s->buf, s->buf + off, s->len - off);
            s->len -= off;
        }

        if (s->len == s->cap)
        {
            if (s->cap >= WS_MAX_FRAME_PAYLOAD + 14)
            {
                close_code = 1009; // Message too big
                break;
            }
            size_t new_cap = s->cap * 2 > WS_MAX_FRAME_PAYLOAD + 14 ? WS_MAX_FRAME_PAYLOAD + 14 : s->cap * 2;
            uint8_t* grown = realloc(s->buf, new_cap);
            if (!grown)
            {
                close_code = 1011;
                break;
            }
            s->buf = grown;
            s->cap = new_cap;
        }

        if (!server_running)
        {
            close_code = 1001; // Going away
            break;
        }

        if (!conn_readable(c, idle_linger_ms()) &&
            idle_park(c, TASK_WEBSOCKET, IDLE_READ, 0, s, ws_session_free))
        {
            return true;
        }

        ssize_t n = conn_read(c, s->buf + s->len, s->cap - s->len);
        if (n == 0)
        {
            peer_gone = true;
            break;
        }
        if (n < 0)
        {
            if (errno == EAGAIN || errno == EWOULDBLOCK)
            {
                if (++s->missed_pings > WS_MAX_MISSED_PINGS || ws_send_ping(&ws) != 0)
                {
                    close_code = 1001;
                    break;
                }
                continue;
            }
            peer_gone = true;
            break;
        }
        s->missed_pings = 0;
        s->len += (size_t)n;
    }

finish:
    if (!peer_gone)
        ws_send_close(&ws, close_code);
    ws_session_free(s);
    LOG_DEBUG(LOG_CAT_WEBSOCKET, "WebSocket connection from %s closed (%u)", c->client_ip_str, close_code);
    return false;
}

bool handle_websocket(conn_t* c, const uint8_t* initial, size_t initial_len)
{
    // The frame loop reads and writes with socket timeouts, so it needs a
    // blocking socket; HTTP/1.1 connections are non-blocking until here.
    set_nonblocking(c->fd, false);
    set_socket_timeouts(c->fd, WS_PING_INTERVAL_SEC, SEND_TIMEOUT_SEC);

    ws_session_t* s = calloc(1, sizeof(*s));
    if (!s)
        return false;
    s->cap = WS_READ_BUFFER_SIZE;
    s->buf = malloc(s->cap);
    if (!s->buf)
    {
        free(s);
        return false;
    }

    s->len = initial_len < s->cap ? initial_len : s->cap;
    if (s->len)
        memcpy(s->buf, initial, s->len);

    return ws_serve(c, s, false);
}

bool ws_resume(conn_t* c, void* state, bool timed_out)
{
    return ws_serve(c, state, timed_out);
}
