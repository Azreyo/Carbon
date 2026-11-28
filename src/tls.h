#ifndef TLS_H
#define TLS_H

#include <openssl/ssl.h>

// Initialises OpenSSL and builds the server context from the certificate and
// key in the configuration. Exits the process if either cannot be loaded.
void tls_init(void);

// Returns a new TLS session bound to fd, or NULL.
SSL* tls_new_session(int fd);

void tls_cleanup(void);

#endif
