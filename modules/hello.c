/***************************************************************************
 *                                                                         *
 *   ____ ___  _ ____ ___  _ ________  _                                   *
 *  / ___\\  \///_   \\  \///  __/\  \//                                   *
 *  |    \ \  /  /   / \  / | |  _ \  /                                    *
 *  \___ | / /  /   /_ / /  | |_// / /                                     *
 *  \____//_/   \____//_/   \____\/_/                                      *
 *                                                                         *
 *  Syzygy                                                                 *
 *                                                                         *
 *  Created by Hamza Bensliman <benslimanh> for 2026                       *
 *                                                                         *
 *  This software is licensed under the terms of the MIT license.          *
 *  You may use, copy, modify, merge, publish, distribute and/or sell      *
 *  copies of the Software, and permit persons to whom the Software is     *
 *  furnished to do so, under the terms of the MIT license.                *
 *                                                                         *
 *  This software is distributed on an "AS IS" basis, WITHOUT WARRANTY OF  *
 *  ANY KIND, either express or implied.                                   *
 *                                                                         *
 ***************************************************************************/

/*
 * hello.c - Sample dynamic module exposing /_hello returning JSON.
 *
 * Implements the frozen v1 Stable Module ABI (-M modules/hello.so[:greeting])
 * via include/syzygy_hooks.h, and also exports the legacy (-m modules/hello.so)
 * symbols for backwards compatibility.
 */
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <stdint.h>
#include "../include/syzygy_hooks.h"
#include "../include/common.h"
#include "../include/response.h"
#include "../include/conn.h"
#include "../include/module.h"

/* ---------- v1 Stable Module ABI (-M modules/hello.so[:greeting]) ---------- */

typedef struct {
    const syzygy_host_v1_t *host;
    uint32_t                id;
    char                    greeting[128];
} hello_ctx_t;

static int hello_v1_init(void **ctxp, const char *cfg, size_t cfglen,
                         const syzygy_host_v1_t *host, uint32_t module_id)
{
    if (!host || host->host_abi < SYZYGY_ABI_V1) return -1;
    hello_ctx_t *ctx = calloc(1, sizeof *ctx);
    if (!ctx) return -1;
    ctx->host = host;
    ctx->id   = module_id;
    if (cfg && cfglen > 0) {
        size_t copy = cfglen < sizeof ctx->greeting - 1 ? cfglen : sizeof ctx->greeting - 1;
        memcpy(ctx->greeting, cfg, copy);
        ctx->greeting[copy] = '\0';
    } else {
        snprintf(ctx->greeting, sizeof ctx->greeting, "hello");
    }
    *ctxp = ctx;
    host->log(SYZYGY_LOG_INFO, "hello v1 module initialised (greeting=%s)", ctx->greeting);
    return 0;
}

static int hello_v1_reload(void *vctx, const char *cfg, size_t cfglen)
{
    hello_ctx_t *ctx = vctx;
    if (!ctx) return -1;
    if (cfg && cfglen > 0) {
        size_t copy = cfglen < sizeof ctx->greeting - 1 ? cfglen : sizeof ctx->greeting - 1;
        memcpy(ctx->greeting, cfg, copy);
        ctx->greeting[copy] = '\0';
    }
    return 0;
}

static void hello_v1_shutdown(void *vctx)
{
    free(vctx);
}

static int hello_v1_on_request_headers(void *vctx, syzygy_req_t *r)
{
    hello_ctx_t *ctx = vctx;
    if (!ctx || !ctx->host) return SYZYGY_PASS;
    const char *path = NULL;
    size_t plen = 0;
    if (ctx->host->path(r, &path, &plen) < 0 || !path) return SYZYGY_PASS;
    if (plen != 7 || memcmp(path, "/_hello", 7) != 0) return SYZYGY_PASS;

    char body[256];
    int bl = snprintf(body, sizeof body,
                      "{\"module\":\"%s\",\"ok\":true}\n", ctx->greeting);
    if (bl < 0) bl = 0;
    if ((size_t)bl >= sizeof body) bl = (int)sizeof body - 1;

    syzygy_resp_t *rs = ctx->host->resp_begin(r, 200);
    ctx->host->resp_set_header(rs, "Content-Type", "application/json; charset=utf-8");
    ctx->host->resp_set_header(rs, "X-Syzygy-Module", "hello/v1");
    ctx->host->resp_send(rs, body, (size_t)bl);
    return SYZYGY_HANDLED;
}

static const syzygy_module_v1_t hello_v1_desc = {
    .magic               = SYZYGY_MODULE_MAGIC,
    .abi_version         = SYZYGY_ABI_V1,
    .ctx_size            = sizeof(hello_ctx_t),
    .name                = "hello",
    .init                = hello_v1_init,
    .shutdown            = hello_v1_shutdown,
    .reload              = hello_v1_reload,
    .on_request_headers  = hello_v1_on_request_headers,
    .on_request_body     = NULL,
    .on_response_headers = NULL,
    .on_response_body    = NULL,
    .on_log              = NULL,
    .on_wakeup           = NULL,
};

const syzygy_module_v1_t *syzygy_module_register_v1(void)
{
    return &hello_v1_desc;
}

/* ---------- Legacy ABI exports (-m modules/hello.so) ---------- */

const char *syzygy_module_name(void) { return "hello"; }

int syzygy_module_init(void **ctx) { *ctx = NULL; return 0; }

int syzygy_module_handle(void *ctx, struct conn *c, http_response_t *r)
{
    (void)ctx;
    if (!c || !r) return -1;
    if (c->req.path_len != 7) return -1;
    if (memcmp(c->req.path, "/_hello", 7) != 0) return -1;
    static const char body[] = "{\"module\":\"hello\",\"ok\":true}\n";
    response_set_status(r, HTTP_200);
    response_set_content_type(r, "application/json; charset=utf-8");
    if (!r->head_only) response_add_cstr(r, body);
    r->total_len = sizeof body - 1;
    r->has_body = true;
    return 0;
}

void syzygy_module_fini(void *ctx) { (void)ctx; }
