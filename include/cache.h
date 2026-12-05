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
 * cache.h - Bounded L1 LRU memory cache + optional L2 disk-backed tier,
 * Cache-Control policy evaluation, prefix purge, and cross-worker purge sync.
 */
#ifndef SYZYGY_CACHE_H
#define SYZYGY_CACHE_H

#include "common.h"
#include "arena.h"

typedef struct cache_entry {
    char            key[SYZYGY_MAX_URI + 64];
    uint8_t        *body;
    size_t          body_len;
    char            content_type[64];
    char            etag[64];
    char            cache_control[128];
    bool            gzipped;
    int             status;
    time_t          expires_at;
    struct cache_entry *chain;    /* hash bucket chain */
    struct cache_entry *lru_prev;
    struct cache_entry *lru_next;
} cache_entry_t;

typedef struct {
    bool     has_header;
    bool     no_store;
    bool     no_cache;
    bool     is_private;
    bool     has_max_age;
    uint32_t max_age_sec;
    char     header_val[128];
} cache_policy_t;

typedef struct {
    const uint8_t *body;          /* copied into caller's arena */
    size_t         body_len;
    char           content_type[64];
    char           etag[64];
    char           cache_control[128];
    bool           gzipped;
    int            status;
} cache_hit_t;

struct cache_shm;

typedef struct {
    bool              initialized;
    cache_entry_t   **buckets;
    size_t            nbuckets;
    size_t            count;
    size_t            max_entries;
    size_t            max_bytes;
    size_t            total_bytes;
    cache_entry_t    *lru_head;
    cache_entry_t    *lru_tail;
    pthread_mutex_t   mtx;
    char              disk_dir[SYZYGY_PATH_MAX];
    bool              disk_enabled;
    uint64_t          local_purge_seq;
    struct cache_shm *shm;
} cache_t;

int    cache_init(cache_t *c, size_t max_entries, size_t max_bytes);
int    cache_set_disk_dir(cache_t *c, const char *dir);
void   cache_destroy(cache_t *c);

/* Returns cached entry pointer (for single-threaded callers/tests) */
const cache_entry_t *cache_get(cache_t *c, const char *key);

/* Arena-safe lookup (copies body + metadata under lock; promotes L2 disk hits) */
bool   cache_lookup_arena(cache_t *c, const char *key, arena_t *a, cache_hit_t *out);

void   cache_put(cache_t *c, const char *key, int status, const char *ct,
                 const char *etag, bool gzipped,
                 const uint8_t *body, size_t blen, uint32_t ttl_sec);

void   cache_put_ex(cache_t *c, const char *key, int status, const char *ct,
                    const char *etag, const char *cache_control, bool gzipped,
                    const uint8_t *body, size_t blen, uint32_t ttl_sec);

void   cache_purge(cache_t *c);
int    cache_purge_key(cache_t *c, const char *key);
size_t cache_purge_prefix(cache_t *c, const char *uri_prefix);
void   cache_stats(cache_t *c, size_t *entries_out, size_t *bytes_out);

/* Helpers to build a cache key */
size_t cache_make_key(char *dst, size_t dstcap, const char *method,
                      const char *path, const char *ae);

/* Cache-Control evaluation from header value and on-disk metadata */
void   cache_parse_control(const char *cc_val, cache_policy_t *out);
void   cache_read_disk_policy(const char *www_root, const char *uri_path,
                              size_t uri_plen, const char *fs_path,
                              cache_policy_t *out);
bool   cache_request_bypasses(const http_request_t *req, bool *req_no_store);

#endif
