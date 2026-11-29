#include <openssl/err.h>

#include "proxy.h"
#include "http2.h"
#include "http_common.h"
#include "idle.h"
#include "logging.h"
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>
#include <fcntl.h>
#include <poll.h>
#include <time.h>
#include <sys/stat.h>
#include <errno.h>

#define HTTP2_POLL_INTERVAL_MS 500

#define NV(name, value, value_len) \
    {(uint8_t*)(name), (uint8_t*)(value), sizeof(name) - 1, (value_len), NGHTTP2_NV_FLAG_NONE}
#define NV_LIT(name, value) NV(name, value, sizeof(value) - 1)

// ALPN callback - select HTTP/2 protocol
int alpn_select_proto_cb(SSL* ssl, const unsigned char** out,
                         unsigned char* outlen, const unsigned char* in,
                         unsigned int inlen, void* arg)
{
    (void)ssl;
    (void)arg;

    // Falls back to HTTP/1.1 when the client does not offer h2
    nghttp2_select_next_protocol((unsigned char**)out, outlen, in, inlen);
    return SSL_TLSEXT_ERR_OK;
}

// Data read callback for nghttp2
static ssize_t file_read_callback(nghttp2_session* session, int32_t stream_id,
                                  uint8_t* buf, size_t length,
                                  uint32_t* data_flags,
                                  nghttp2_data_source* source,
                                  void* user_data)
{
    (void)session;
    (void)stream_id;
    (void)user_data;

    int fd = source->fd;
    ssize_t nread;

    while ((nread = read(fd, buf, length)) == -1 && errno == EINTR) {}

    if (nread == -1)
    {
        return NGHTTP2_ERR_TEMPORAL_CALLBACK_FAILURE;
    }

    if (nread == 0)
    {
        *data_flags |= NGHTTP2_DATA_FLAG_EOF;
    }

    return nread;
}

// Send callback for nghttp2
static ssize_t send_callback(nghttp2_session* session, const uint8_t* data,
                             size_t length, int flags, void* user_data)
{
    (void)session;
    (void)flags;

    http2_session_t* h2_session = (http2_session_t*)user_data;
    ssize_t rv;

    if (h2_session->ssl)
    {
        ERR_clear_error(); // SSL_get_error() below reads this thread's error queue
        rv = SSL_write(h2_session->ssl, data, (int)length);
        if (rv <= 0)
        {
            int ssl_error = SSL_get_error(h2_session->ssl, (int)rv);
            if (ssl_error == SSL_ERROR_WANT_WRITE || ssl_error == SSL_ERROR_WANT_READ)
            {
                return NGHTTP2_ERR_WOULDBLOCK;
            }
            return NGHTTP2_ERR_CALLBACK_FAILURE;
        }
    }
    else
    {
        rv = write(h2_session->client_socket, data, length);
        if (rv < 0)
        {
            if (errno == EAGAIN || errno == EWOULDBLOCK)
            {
                return NGHTTP2_ERR_WOULDBLOCK;
            }
            return NGHTTP2_ERR_CALLBACK_FAILURE;
        }
    }

    return rv;
}

// Receive callback for nghttp2
static ssize_t recv_callback(nghttp2_session* session, uint8_t* buf,
                             size_t length, int flags, void* user_data)
{
    (void)session;
    (void)flags;

    http2_session_t* h2_session = (http2_session_t*)user_data;
    ssize_t rv;

    if (h2_session->ssl)
    {
        ERR_clear_error();
        rv = SSL_read(h2_session->ssl, buf, (int)length);
        if (rv < 0)
        {
            int ssl_error = SSL_get_error(h2_session->ssl, (int)rv);
            if (ssl_error == SSL_ERROR_WANT_READ || ssl_error == SSL_ERROR_WANT_WRITE)
            {
                return NGHTTP2_ERR_WOULDBLOCK;
            }
            return NGHTTP2_ERR_CALLBACK_FAILURE;
        }
        if (rv == 0)
        {
            return NGHTTP2_ERR_EOF;
        }
    }
    else
    {
        rv = read(h2_session->client_socket, buf, length);
        if (rv < 0)
        {
            if (errno == EAGAIN || errno == EWOULDBLOCK)
            {
                return NGHTTP2_ERR_WOULDBLOCK;
            }
            return NGHTTP2_ERR_CALLBACK_FAILURE;
        }
        if (rv == 0)
        {
            return NGHTTP2_ERR_EOF;
        }
    }

    return rv;
}

// Sends a headers-only error response for a stream
static void submit_error(nghttp2_session* session, int32_t stream_id, int status)
{
    char status_str[4];
    snprintf(status_str, sizeof(status_str), "%d", status);
    const char* date = http_date_now(); // nghttp2 copies header values

    nghttp2_nv hdrs[] = {
        NV(":status", status_str, 3),
        NV_LIT("content-type", "text/plain"),
        NV_LIT("content-length", "0"),
        NV("date", date, strlen(date)),
        NV_LIT("x-content-type-options", "nosniff"),
    };
    if (status == 405)
    {
        nghttp2_nv hdrs405[] = {
            NV(":status", status_str, 3),
            NV_LIT("content-length", "0"),
            NV("date", date, strlen(date)),
            NV_LIT("allow", "GET, HEAD"),
        };
        nghttp2_submit_response(session, stream_id, hdrs405, sizeof(hdrs405) / sizeof(hdrs405[0]), NULL);
        return;
    }
    nghttp2_submit_response(session, stream_id, hdrs, sizeof(hdrs) / sizeof(hdrs[0]), NULL);
}

// Handles a complete request on a stream
static void serve_request(http2_session_t* h2_session, http2_stream_data_t* stream_data)
{
    nghttp2_session* session = h2_session->session;
    int32_t stream_id = stream_data->stream_id;

    if (!is_supported_method(stream_data->request_method))
    {
        submit_error(session, stream_id, 405);
        return;
    }

    if (!check_rate_limit(h2_session->client_ip))
    {
        LOG_WARN(LOG_CAT_SECURITY, "HTTP/2: rate limit exceeded");
        submit_error(session, stream_id, 429);
        return;
    }

    char* path = stream_data->request_path;
    if (path[0] == '\0')
    {
        strcpy(path, "/");
    }

    char* sanitized = sanitize_url(path);
    if (!sanitized)
    {
        LOG_WARN(LOG_CAT_SECURITY, "HTTP/2: blocked malicious URL");
        submit_error(session, stream_id, 403);
        return;
    }

    char filepath[PATH_MAX];
    struct stat st;
    int status = 500;
    int fd = open_static_file(sanitized, filepath, sizeof(filepath), &st, &status);
    free(sanitized);

    if (fd < 0)
    {
        submit_error(session, stream_id, status);
        return;
    }

    get_mime_type(filepath, &st, stream_data->mime_type, sizeof(stream_data->mime_type));
    snprintf(stream_data->content_length, sizeof(stream_data->content_length), "%lld", (long long)st.st_size);
    snprintf(stream_data->etag, sizeof(stream_data->etag), "\"%llx-%llx\"",
             (unsigned long long)st.st_size, (unsigned long long)st.st_mtime);
    stream_data->fd = fd;
    stream_data->file_size = (size_t)st.st_size;

    const char* date = http_date_now(); // nghttp2 copies header values
    nghttp2_nv hdrs[] = {
        NV_LIT(":status", "200"),
        NV("date", date, strlen(date)),
        NV("content-type", stream_data->mime_type, strlen(stream_data->mime_type)),
        NV("content-length", stream_data->content_length, strlen(stream_data->content_length)),
        NV("etag", stream_data->etag, strlen(stream_data->etag)),
        NV_LIT("cache-control", "public, max-age=86400"),
        NV_LIT("x-content-type-options", "nosniff"),
        NV_LIT("x-frame-options", "DENY"),
        NV_LIT("referrer-policy", "strict-origin-when-cross-origin"),
        NV_LIT("strict-transport-security", "max-age=31536000; includeSubDomains"),
        NV_LIT("server", "Carbon/2.0"),
    };

    nghttp2_data_provider data_prd;
    data_prd.source.fd = fd;
    data_prd.read_callback = file_read_callback;

    bool is_head = strcmp(stream_data->request_method, "HEAD") == 0;
    int rv = nghttp2_submit_response(session, stream_id, hdrs, sizeof(hdrs) / sizeof(hdrs[0]),
                                     is_head ? NULL : &data_prd);
    if (rv != 0)
    {
        LOG_ERROR(LOG_CAT_HTTP, "HTTP/2: submit_response failed: %s", nghttp2_strerror(rv));
        return;
    }

    LOG_INFO(LOG_CAT_HTTP, "HTTP/2 %s %s -> 200 (%s bytes)", stream_data->request_method, filepath,
             stream_data->content_length);
}

// Frame receive callback
static int on_frame_recv_callback(nghttp2_session* session,
                                  const nghttp2_frame* frame,
                                  void* user_data)
{
    http2_session_t* h2_session = (http2_session_t*)user_data;

    switch (frame->hd.type)
    {
    case NGHTTP2_HEADERS:
        if (frame->headers.cat == NGHTTP2_HCAT_REQUEST)
        {
            http2_stream_data_t* stream_data =
                (http2_stream_data_t*)nghttp2_session_get_stream_user_data(session, frame->hd.stream_id);

            // Proxying is HTTP/1.1 only: this error makes the client repeat
            // the request on an HTTP/1.1 connection (RFC 9113, section 7).
            if (stream_data && proxy_match(stream_data->request_path) >= 0)
            {
                nghttp2_submit_rst_stream(session, NGHTTP2_FLAG_NONE, frame->hd.stream_id,
                                          NGHTTP2_HTTP_1_1_REQUIRED);
            }
            else if (stream_data && (frame->hd.flags & NGHTTP2_FLAG_END_STREAM))
            {
                serve_request(h2_session, stream_data);
            }
        }
        break;
    case NGHTTP2_DATA:
        // Request bodies are not supported; answer once the body has been received
        if (frame->hd.flags & NGHTTP2_FLAG_END_STREAM)
        {
            http2_stream_data_t* stream_data =
                (http2_stream_data_t*)nghttp2_session_get_stream_user_data(session, frame->hd.stream_id);
            if (stream_data && stream_data->fd == -1)
            {
                submit_error(session, frame->hd.stream_id, 405);
            }
        }
        break;
    default:
        break;
    }

    return 0;
}

// Unlinks a stream from its session and releases its file descriptor.
static void stream_free(http2_session_t* h2_session, http2_stream_data_t* stream_data)
{
    if (stream_data->prev)
        stream_data->prev->next = stream_data->next;
    else
        h2_session->streams = stream_data->next;
    if (stream_data->next)
        stream_data->next->prev = stream_data->prev;

    if (stream_data->fd != -1)
    {
        close(stream_data->fd);
    }
    free(stream_data);
}

// Stream close callback
static int on_stream_close_callback(nghttp2_session* session, int32_t stream_id,
                                    uint32_t error_code, void* user_data)
{
    (void)error_code;
    http2_session_t* h2_session = (http2_session_t*)user_data;

    http2_stream_data_t* stream_data =
        (http2_stream_data_t*)nghttp2_session_get_stream_user_data(session, stream_id);

    if (stream_data)
    {
        nghttp2_session_set_stream_user_data(session, stream_id, NULL);
        stream_free(h2_session, stream_data);
    }

    return 0;
}

// Header callback
static int on_header_callback(nghttp2_session* session,
                              const nghttp2_frame* frame,
                              const uint8_t* name, size_t namelen,
                              const uint8_t* value, size_t valuelen,
                              uint8_t flags, void* user_data)
{
    (void)flags;
    (void)user_data;

    if (frame->hd.type != NGHTTP2_HEADERS ||
        frame->headers.cat != NGHTTP2_HCAT_REQUEST)
    {
        return 0;
    }

    http2_stream_data_t* stream_data =
        (http2_stream_data_t*)nghttp2_session_get_stream_user_data(session, frame->hd.stream_id);

    if (!stream_data)
    {
        return 0;
    }

    if (namelen == 5 && memcmp(name, ":path", 5) == 0)
    {
        size_t copy_len = valuelen < sizeof(stream_data->request_path) - 1
                              ? valuelen
                              : sizeof(stream_data->request_path) - 1;
        memcpy(stream_data->request_path, value, copy_len);
        stream_data->request_path[copy_len] = '\0';
    }
    else if (namelen == 7 && memcmp(name, ":method", 7) == 0)
    {
        size_t copy_len = valuelen < sizeof(stream_data->request_method) - 1
                              ? valuelen
                              : sizeof(stream_data->request_method) - 1;
        memcpy(stream_data->request_method, value, copy_len);
        stream_data->request_method[copy_len] = '\0';
    }

    return 0;
}

// Begin headers callback
static int on_begin_headers_callback(nghttp2_session* session,
                                     const nghttp2_frame* frame,
                                     void* user_data)
{
    http2_session_t* h2_session = (http2_session_t*)user_data;

    if (frame->hd.type != NGHTTP2_HEADERS ||
        frame->headers.cat != NGHTTP2_HCAT_REQUEST)
    {
        return 0;
    }

    http2_stream_data_t* stream_data = calloc(1, sizeof(http2_stream_data_t));
    if (!stream_data)
    {
        return NGHTTP2_ERR_CALLBACK_FAILURE;
    }

    stream_data->stream_id = frame->hd.stream_id;
    stream_data->fd = -1;

    if (nghttp2_session_set_stream_user_data(session, frame->hd.stream_id, stream_data) != 0)
    {
        free(stream_data);
        return NGHTTP2_ERR_CALLBACK_FAILURE;
    }

    // Tracked per session so that streams still open when the connection
    // ends are released too
    stream_data->next = h2_session->streams;
    if (h2_session->streams)
        h2_session->streams->prev = stream_data;
    h2_session->streams = stream_data;

    return 0;
}

// Creates the HTTP/2 session for a connection and queues the server SETTINGS.
http2_session_t* http2_session_new(int client_socket, SSL* ssl, uint32_t client_ip)
{
    http2_session_t* h2_session = calloc(1, sizeof(*h2_session));
    if (!h2_session)
    {
        return NULL;
    }
    h2_session->client_socket = client_socket;
    h2_session->ssl = ssl;
    h2_session->client_ip = client_ip;

    nghttp2_session_callbacks* callbacks;
    if (nghttp2_session_callbacks_new(&callbacks) != 0)
    {
        free(h2_session);
        return NULL;
    }

    nghttp2_session_callbacks_set_send_callback(callbacks, send_callback);
    nghttp2_session_callbacks_set_recv_callback(callbacks, recv_callback);
    nghttp2_session_callbacks_set_on_frame_recv_callback(callbacks, on_frame_recv_callback);
    nghttp2_session_callbacks_set_on_stream_close_callback(callbacks, on_stream_close_callback);
    nghttp2_session_callbacks_set_on_header_callback(callbacks, on_header_callback);
    nghttp2_session_callbacks_set_on_begin_headers_callback(callbacks, on_begin_headers_callback);

    int rv = nghttp2_session_server_new(&h2_session->session, callbacks, h2_session);
    nghttp2_session_callbacks_del(callbacks);

    if (rv != 0)
    {
        LOG_ERROR(LOG_CAT_HTTP, "HTTP/2: Failed to create session");
        free(h2_session);
        return NULL;
    }

    nghttp2_settings_entry settings[] = {
        {NGHTTP2_SETTINGS_MAX_CONCURRENT_STREAMS, 100},
        {NGHTTP2_SETTINGS_INITIAL_WINDOW_SIZE, 65535},
        {NGHTTP2_SETTINGS_MAX_HEADER_LIST_SIZE, 16384},
    };

    rv = nghttp2_submit_settings(h2_session->session, NGHTTP2_FLAG_NONE,
                                 settings, sizeof(settings) / sizeof(settings[0]));
    if (rv != 0)
    {
        LOG_ERROR(LOG_CAT_HTTP, "HTTP/2: Failed to submit settings");
        http2_session_free(h2_session);
        return NULL;
    }

    LOG_DEBUG(LOG_CAT_HTTP, "HTTP/2: Session initialized");
    return h2_session;
}

// Releases the session and every stream still open on it. Does not close the
// socket or the TLS session.
void http2_session_free(void* state)
{
    http2_session_t* h2_session = state;
    if (!h2_session)
    {
        return;
    }
    if (h2_session->session)
    {
        nghttp2_session_del(h2_session->session);
    }
    while (h2_session->streams)
    {
        stream_free(h2_session, h2_session->streams);
    }
    free(h2_session);
}

// Tells the peer no new streams will be accepted. Best effort: the socket is
// non-blocking and the connection is closed right after.
static void send_goaway(nghttp2_session* session)
{
    int32_t last_stream = nghttp2_session_get_last_proc_stream_id(session);
    if (nghttp2_submit_goaway(session, NGHTTP2_FLAG_NONE, last_stream, NGHTTP2_NO_ERROR, NULL, 0) == 0)
        nghttp2_session_send(session);
}

void http2_goodbye(void* state)
{
    http2_session_t* h2_session = state;
    if (h2_session && h2_session->session)
        send_goaway(h2_session->session);
}

// Runs the session until it has nothing to do. Whenever the socket is not
// ready the connection is handed to the idle poller (returns true), which
// brings it back when the peer sends something, when the peer can take more
// data, or when the idle timeout expires (timed_out). Returns false once the
// session is over and freed; the caller closes the connection.
bool http2_serve(conn_t* c, http2_session_t* h2_session, bool timed_out)
{
    nghttp2_session* session = h2_session->session;
    struct pollfd pfd = {.fd = h2_session->client_socket, .events = 0, .revents = 0};
    time_t blocked_since = 0; // Only used when the connection cannot be parked

    if (timed_out)
    {
        send_goaway(session);
        goto finish;
    }

    while (server_running)
    {
        int rv = nghttp2_session_send(session);
        if (rv != 0)
        {
            LOG_DEBUG(LOG_CAT_HTTP, "HTTP/2: send failed: %s", nghttp2_strerror(rv));
            break;
        }

        rv = nghttp2_session_recv(session);
        if (rv != 0)
        {
            if (rv != NGHTTP2_ERR_EOF)
                LOG_DEBUG(LOG_CAT_HTTP, "HTTP/2: recv failed: %s", nghttp2_strerror(rv));
            break;
        }

        bool want_read = nghttp2_session_want_read(session);
        bool want_write = nghttp2_session_want_write(session);
        if (!want_read && !want_write)
        {
            break; // Session finished normally
        }

        // Give the socket a moment while no other connection needs a worker
        pfd.events = (short)((want_read ? POLLIN : 0) | (want_write ? POLLOUT : 0));
        pfd.revents = 0;
        int ready = poll(&pfd, 1, blocked_since ? HTTP2_POLL_INTERVAL_MS : idle_linger_ms());
        if (ready < 0)
        {
            if (errno == EINTR)
                continue;
            break;
        }
        if (ready > 0)
        {
            if (pfd.revents & (POLLERR | POLLHUP | POLLNVAL))
                break;
            blocked_since = 0;
            continue;
        }

        if (idle_park(c, TASK_HTTP2, IDLE_READ | (want_write ? IDLE_WRITE : 0), 0, h2_session, http2_session_free))
        {
            return true;
        }

        // The poller is full: wait here, as long as the idle timeout allows
        time_t now = time(NULL);
        if (!blocked_since)
        {
            blocked_since = now;
        }
        else if (now - blocked_since >= HTTP2_IDLE_TIMEOUT_SEC)
        {
            send_goaway(session);
            break;
        }
    }

finish:
    http2_session_free(h2_session);
    return false;
}

bool http2_resume(conn_t* c, void* state, bool timed_out)
{
    return http2_serve(c, state, timed_out);
}
