#include <stdio.h>
#include <stdlib.h>
#include <openssl/ssl.h>
#include <openssl/err.h>

#include "tls.h"
#include "server_config.h"
#include "http2.h"
#include "logging.h"

static SSL_CTX* ssl_ctx = NULL;

static void initialize_openssl(void)
{
#if OPENSSL_VERSION_NUMBER < 0x10100000L
    SSL_library_init();
    SSL_load_error_strings();
    OpenSSL_add_all_algorithms();
#else
    OPENSSL_init_ssl(OPENSSL_INIT_LOAD_SSL_STRINGS | OPENSSL_INIT_LOAD_CRYPTO_STRINGS, NULL);
#endif
}

void tls_cleanup(void)
{
    if (ssl_ctx)
    {
        SSL_CTX_free(ssl_ctx);
        ssl_ctx = NULL;
    }
#if OPENSSL_VERSION_NUMBER < 0x10100000L
    EVP_cleanup();
#endif
}

static SSL_CTX* create_ssl_context(void)
{
    SSL_CTX* ctx = SSL_CTX_new(TLS_server_method());
    if (!ctx)
    {
        ERR_print_errors_fp(stderr);
        fprintf(stderr, "Unable to create SSL context\n");
        exit(EXIT_FAILURE);
    }
    return ctx;
}

static void configure_ssl_context(SSL_CTX* ctx)
{
    if (SSL_CTX_use_certificate_chain_file(ctx, config.ssl_cert_path) <= 0)
    {
        ERR_print_errors_fp(stderr);
        fprintf(stderr, "Failed to load certificate %s\n", config.ssl_cert_path);
        exit(EXIT_FAILURE);
    }
    if (SSL_CTX_use_PrivateKey_file(ctx, config.ssl_key_path, SSL_FILETYPE_PEM) <= 0)
    {
        ERR_print_errors_fp(stderr);
        fprintf(stderr, "Failed to load private key %s\n", config.ssl_key_path);
        exit(EXIT_FAILURE);
    }
    if (SSL_CTX_check_private_key(ctx) != 1)
    {
        LOG_ERROR(LOG_CAT_SSL, "Private key does not match certificate");
        ERR_print_errors_fp(stderr);
        exit(EXIT_FAILURE);
    }

    // Security hardening - enforce TLS 1.2 minimum (TLS 1.3 preferred)
    SSL_CTX_set_min_proto_version(ctx, TLS1_2_VERSION);

    SSL_CTX_set_options(ctx,
                        SSL_OP_NO_SSLv2 | SSL_OP_NO_SSLv3 | SSL_OP_NO_TLSv1 | SSL_OP_NO_TLSv1_1 |
                        SSL_OP_NO_COMPRESSION |                      // CRIME
                        SSL_OP_NO_SESSION_RESUMPTION_ON_RENEGOTIATION |
                        SSL_OP_NO_RENEGOTIATION |
                        SSL_OP_NO_TICKET |                           // Forward secrecy
                        SSL_OP_CIPHER_SERVER_PREFERENCE |
                        SSL_OP_SINGLE_DH_USE | SSL_OP_SINGLE_ECDH_USE);

    // Partial writes let the HTTP/2 send callback report exactly what was written
    SSL_CTX_set_mode(ctx, SSL_MODE_ENABLE_PARTIAL_WRITE | SSL_MODE_ACCEPT_MOVING_WRITE_BUFFER |
                              SSL_MODE_AUTO_RETRY);

    // TLS 1.3 suites plus strong TLS 1.2 AEAD suites only
    const char* cipher_list =
        "ECDHE-ECDSA-AES256-GCM-SHA384:"
        "ECDHE-RSA-AES256-GCM-SHA384:"
        "ECDHE-ECDSA-CHACHA20-POLY1305:"
        "ECDHE-RSA-CHACHA20-POLY1305:"
        "ECDHE-ECDSA-AES128-GCM-SHA256:"
        "ECDHE-RSA-AES128-GCM-SHA256:"
        "!aNULL:!eNULL:!EXPORT:!DES:!3DES:!RC4:!MD5:!PSK:!SRP:!DSS:!CBC";

    if (SSL_CTX_set_cipher_list(ctx, cipher_list) != 1)
    {
        ERR_print_errors_fp(stderr);
        exit(EXIT_FAILURE);
    }
#if OPENSSL_VERSION_NUMBER >= 0x10101000L
    SSL_CTX_set_ciphersuites(ctx, "TLS_AES_256_GCM_SHA384:TLS_CHACHA20_POLY1305_SHA256:TLS_AES_128_GCM_SHA256");
    if (SSL_CTX_set1_groups_list(ctx, "X25519:P-256:P-384") != 1)
    {
        LOG_WARN(LOG_CAT_SSL, "Failed to set ECDH groups, using defaults");
    }
#endif

    if (config.enable_http2)
    {
        SSL_CTX_set_alpn_select_cb(ctx, alpn_select_proto_cb, NULL);
        LOG_INFO(LOG_CAT_SSL, "HTTP/2 ALPN enabled");
    }

    LOG_INFO(LOG_CAT_SSL, "SSL/TLS context configured with secure settings");
}

void tls_init(void)
{
    initialize_openssl();
    ssl_ctx = create_ssl_context();
    configure_ssl_context(ssl_ctx);
}

SSL* tls_new_session(int fd)
{
    SSL* ssl = SSL_new(ssl_ctx);
    if (!ssl)
        return NULL;
    if (SSL_set_fd(ssl, fd) != 1)
    {
        SSL_free(ssl);
        return NULL;
    }
    return ssl;
}
