/*
 * A small mod in C: greets the caller and echoes the method and path.
 *
 *   mod = hello_c mods/c/hello_c.wasm
 *   mod_route = /c hello_c
 */
#include "../../sdk/c/carbon_mod.h"

/* Writes a request value to the body, using scratch memory of the request. */
static void write_value(int32_t (*copy)(char *buf, size_t cap))
{
    /* With no room the kernel copies nothing and returns the length. */
    int32_t len = copy(NULL, 0);
    if (len <= 0)
    {
        return;
    }
    /* Request scope: the kernel frees this block when the request ends. */
    char *text = carbon_mem_alloc((size_t)len, CARBON_SCOPE_REQUEST);
    if (text == NULL)
    {
        return;
    }
    if (copy(text, (size_t)len) == len)
    {
        carbon_resp_body(text, (size_t)len);
    }
}

CARBON_EXPORT("carbon_abi_version") int32_t abi_version(void)
{
    return CARBON_ABI_VERSION;
}

CARBON_EXPORT("carbon_on_request") int32_t on_request(void)
{
    carbon_set_header("Content-Type", "text/plain; charset=utf-8");
    carbon_write_str("Hello from C!\nYou asked for ");
    write_value(carbon_req_method);
    carbon_write_str(" ");
    write_value(carbon_req_path);
    carbon_write_str(".\n");
    return CARBON_DONE;
}
