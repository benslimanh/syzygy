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
 * proxy.h - Reverse proxy with advanced load balancing (weighted RR,
 * least-connections, sticky-cookie/IP-hash), active health checks,
 * per-upstream circuit breaker, and runtime-reconfigurable upstreams
 * (add/remove via admin API without restart).
 */
#ifndef SYZYGY_PROXY_H
#define SYZYGY_PROXY_H

#include "common.h"
#include "arena.h"
#include <stdatomic.h>

#define SYZYGY_PROXY_MAX_UPS 64

typedef enum { CB_CLOSED = 0, CB_OPEN, CB_HALF_OPEN } cb_state_t;
typedef enum {
    LB_RR = 0,       /* round-robin (weighted) */
    LB_LEASTCONN,    /* fewest in-flight requests */
    LB_STICKY_COOKIE,/* consistent hash / affinity on configurable cookie */
    LB_STICKY_IP,    /* hash on client IP */
} lb_algo_t;

typedef struct upstream {
    char               host[256];
    uint16_t           port;
    atomic_int         failures;
    atomic_int         successes;
    atomic_int         state;            /* cb_state_t */
    atomic_long        opened_at_ms;
    atomic_int         in_flight;        /* for least-conn */
    atomic_int         weight;           /* default 1 */
    atomic_int         healthy;          /* 1=healthy (active HC) */
    atomic_long        last_hc_ns;
    atomic_long        last_rtt_us;
    int                threshold;
    int                recovery_ms;
    int                hc_interval_ms;
    char               hc_path[128];     /* /healthz by default */
} upstream_t;

typedef struct proxy_shm {
    pthread_mutex_t    mtx;   /* PTHREAD_PROCESS_SHARED across pre-fork workers */
    size_t             nups;
    atomic_size_t      rr_idx;
    lb_algo_t          algo;
    char               sticky_cookie[64];
    atomic_long        reconfig_gen;
    upstream_t         ups[SYZYGY_PROXY_MAX_UPS];
} proxy_shm_t;

typedef struct proxy {
    proxy_shm_t       *shm;
    upstream_t        *ups;
    size_t             cap;
    pthread_t          hc_thread;
    bool               hc_running;
    atomic_int         hc_stop;
} proxy_t;

extern proxy_t g_proxy;

int    proxy_init(proxy_t *p, const char *spec, int cb_threshold, int cb_recovery_ms);
int    proxy_reconfigure(proxy_t *p, const char *spec);   /* admin API */
int    proxy_set_lb(proxy_t *p, lb_algo_t algo, const char *cookie);
void   proxy_get_lb(proxy_t *p, lb_algo_t *algo_out, char *cookie_out, size_t cookie_cap);
void   proxy_destroy(proxy_t *p);

int    proxy_do(proxy_t *p, arena_t *a, const char *path,
                const char *peer_ip, const char *cookie,
                char **body_out, size_t *bodylen_out,
                char content_type[static 64],
                uint16_t *status_out);

int    proxy_do_ex(proxy_t *p, arena_t *a, const char *path,
                   const char *peer_ip, const char *cookie,
                   char **body_out, size_t *bodylen_out,
                   char content_type[static 64],
                   char *set_cookie_out, size_t set_cookie_cap,
                   uint16_t *status_out);

/* Start/stop active health-check thread */
int    proxy_start_hc(proxy_t *p);
void   proxy_stop_hc(proxy_t *p);

#endif
