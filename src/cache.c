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
 * cache.c - Bounded L1 hash + LRU memory cache, optional L2 disk-backed
 * cache tier, on-disk Cache-Control policy parsing (.headers sidecar and
 * root _headers rules), prefix purge, and cross-worker shared purge log.
 */
#include "cache.h"
#include <stdatomic.h>

#define SYZC_MAGIC      UINT32_C(0x53595A43) /* "SYZC" */
#define SYZC_VERSION    UINT32_C(1)
#define PURGE_RING_CAP  32

typedef enum {
    PURGE_OP_FULL   = 1,
    PURGE_OP_KEY    = 2,
    PURGE_OP_PREFIX = 3
} purge_op_t;

typedef struct {
    uint64_t seq;
    int      op;
    char     arg[512];
} purge_event_t;

struct cache_shm {
    pthread_mutex_t      mtx;
    atomic_uint_fast64_t seq;
    atomic_uint_fast64_t tmp_id;
    purge_event_t        ring[PURGE_RING_CAP];
};

typedef struct {
    uint32_t magic;
    uint32_t version;
    int64_t  expires_at;
    int32_t  status;
    uint8_t  gzipped;
    uint8_t  pad[3];
    uint16_t key_len;
    uint16_t pad2;
    uint32_t body_len;
    uint64_t checksum;
    char     content_type[64];
    char     etag[64];
    char     cache_control[128];
} syzc_disk_hdr_t;

static inline uint64_t fnv1a_bytes(uint64_t h, const void *buf, size_t len)
{
    const unsigned char *p = (const unsigned char *)buf;
    for (size_t i = 0; i < len; i++) {
        h ^= p[i];
        h *= 1099511628211ULL;
    }
    return h;
}

static inline size_t hash_key(const char *s)
{
    uint64_t h = 1469598103934665603ULL;
    while (*s) { h ^= (unsigned char)*s++; h *= 1099511628211ULL; }
    return (size_t)h;
}

static void lru_detach(cache_t *c, cache_entry_t *e)
{
    if (e->lru_prev) e->lru_prev->lru_next = e->lru_next;
    else c->lru_head = e->lru_next;
    if (e->lru_next) e->lru_next->lru_prev = e->lru_prev;
    else c->lru_tail = e->lru_prev;
    e->lru_prev = e->lru_next = NULL;
}

static void lru_push_front(cache_t *c, cache_entry_t *e)
{
    e->lru_prev = NULL;
    e->lru_next = c->lru_head;
    if (c->lru_head) c->lru_head->lru_prev = e;
    c->lru_head = e;
    if (!c->lru_tail) c->lru_tail = e;
}

static void free_entry(cache_entry_t *e)
{
    if (!e) return;
    free(e->body);
    free(e);
}

static bool key_matches_prefix(const char *key, const char *prefix)
{
    if (!key || !prefix || !prefix[0]) return false;
    size_t plen = strlen(prefix);
    const char *sep1 = strchr(key, '\x1f');
    if (sep1) {
        const char *path = sep1 + 1;
        const char *sep2 = strchr(path, '\x1f');
        size_t path_len = sep2 ? (size_t)(sep2 - path) : strlen(path);
        return path_len >= plen && memcmp(path, prefix, plen) == 0;
    }
    return strncmp(key, prefix, plen) == 0;
}

/* ---------- Disk tier helpers ---------- */

static void disk_entry_path(const cache_t *c, const char *key,
                            char *out, size_t outcap)
{
    uint64_t h = fnv1a_bytes(1469598103934665603ULL, key, strlen(key));
    snprintf(out, outcap, "%s/%016llx.syzc",
             c->disk_dir, (unsigned long long)h);
}

static uint64_t disk_checksum(const syzc_disk_hdr_t *hdr,
                              const char *key, const uint8_t *body)
{
    syzc_disk_hdr_t copy = *hdr;
    copy.checksum = 0;
    uint64_t h = 1469598103934665603ULL;
    h = fnv1a_bytes(h, &copy, sizeof copy);
    h = fnv1a_bytes(h, key, hdr->key_len);
    h = fnv1a_bytes(h, body, hdr->body_len);
    return h;
}

static bool write_all(int fd, const void *buf, size_t len)
{
    const uint8_t *p = (const uint8_t *)buf;
    size_t off = 0;
    while (off < len) {
        ssize_t w = write(fd, p + off, len - off);
        if (w < 0) {
            if (errno == EINTR) continue;
            return false;
        }
        off += (size_t)w;
    }
    return true;
}

static bool read_all(int fd, void *buf, size_t len)
{
    uint8_t *p = (uint8_t *)buf;
    size_t off = 0;
    while (off < len) {
        ssize_t r = read(fd, p + off, len - off);
        if (r < 0) {
            if (errno == EINTR) continue;
            return false;
        }
        if (r == 0) return false;
        off += (size_t)r;
    }
    return true;
}

static void disk_put_entry(cache_t *c, const cache_entry_t *e)
{
    if (!c->disk_enabled || !c->disk_dir[0]) return;
    size_t kl = strlen(e->key);
    if (kl == 0 || kl > UINT16_MAX || e->body_len > SYZYGY_CACHE_MAX_BODY)
        return;

    syzc_disk_hdr_t hdr;
    memset(&hdr, 0, sizeof hdr);
    hdr.magic      = SYZC_MAGIC;
    hdr.version    = SYZC_VERSION;
    hdr.expires_at = (int64_t)e->expires_at;
    hdr.status     = e->status;
    hdr.gzipped    = e->gzipped ? 1u : 0u;
    hdr.key_len    = (uint16_t)kl;
    hdr.body_len   = (uint32_t)e->body_len;
    snprintf(hdr.content_type, sizeof hdr.content_type, "%s", e->content_type);
    snprintf(hdr.etag, sizeof hdr.etag, "%s", e->etag);
    snprintf(hdr.cache_control, sizeof hdr.cache_control, "%s", e->cache_control);
    hdr.checksum   = disk_checksum(&hdr, e->key, e->body);

    uint64_t tid = c->shm
        ? atomic_fetch_add_explicit(&c->shm->tmp_id, 1, memory_order_relaxed)
        : (uint64_t)rand();
    char tmppath[SYZYGY_PATH_MAX + 64];
    char finalpath[SYZYGY_PATH_MAX + 64];
    snprintf(tmppath, sizeof tmppath, "%s/.tmp.%d.%llu.syzc",
             c->disk_dir, (int)getpid(), (unsigned long long)tid);
    disk_entry_path(c, e->key, finalpath, sizeof finalpath);

    int fd = open(tmppath, O_WRONLY | O_CREAT | O_TRUNC | O_NOFOLLOW | O_CLOEXEC, 0600);
    if (fd < 0) return;
    bool ok = write_all(fd, &hdr, sizeof hdr) &&
              write_all(fd, e->key, kl) &&
              (e->body_len == 0 || write_all(fd, e->body, e->body_len));
    close(fd);
    if (!ok || rename(tmppath, finalpath) < 0) {
        unlink(tmppath);
    }
}

static cache_entry_t *disk_load_entry(cache_t *c, const char *key, time_t now)
{
    if (!c->disk_enabled || !c->disk_dir[0]) return NULL;
    char path[SYZYGY_PATH_MAX + 64];
    disk_entry_path(c, key, path, sizeof path);

    int fd = open(path, O_RDONLY | O_NOFOLLOW | O_CLOEXEC);
    if (fd < 0) return NULL;

    syzc_disk_hdr_t hdr;
    if (!read_all(fd, &hdr, sizeof hdr) ||
        hdr.magic != SYZC_MAGIC || hdr.version != SYZC_VERSION ||
        hdr.key_len == 0 || hdr.key_len >= sizeof(((cache_entry_t *)0)->key) ||
        hdr.body_len > SYZYGY_CACHE_MAX_BODY) {
        close(fd);
        unlink(path);
        return NULL;
    }

    if ((time_t)hdr.expires_at <= now) {
        close(fd);
        unlink(path);
        return NULL;
    }

    /* Honor Cache-Control stored in the disk tier as well */
    if (hdr.cache_control[0]) {
        cache_policy_t pol;
        cache_parse_control(hdr.cache_control, &pol);
        if (pol.no_store || pol.is_private || pol.no_cache ||
            (pol.has_max_age && pol.max_age_sec == 0)) {
            close(fd);
            unlink(path);
            return NULL;
        }
    }

    cache_entry_t *e = calloc(1, sizeof *e);
    if (!e) { close(fd); return NULL; }
    if (!read_all(fd, e->key, hdr.key_len)) {
        close(fd); free(e); return NULL;
    }
    e->key[hdr.key_len] = '\0';
    if (strcmp(e->key, key) != 0) {
        /* Hash collision with a different key: leave disk file intact */
        close(fd); free(e); return NULL;
    }

    e->body = malloc(hdr.body_len ? hdr.body_len : 1);
    if (!e->body) { close(fd); free(e); return NULL; }
    if (hdr.body_len > 0 && !read_all(fd, e->body, hdr.body_len)) {
        close(fd); free_entry(e); unlink(path); return NULL;
    }
    close(fd);

    if (disk_checksum(&hdr, e->key, e->body) != hdr.checksum) {
        free_entry(e);
        unlink(path);
        return NULL;
    }

    e->body_len   = hdr.body_len;
    e->status     = hdr.status;
    e->gzipped    = hdr.gzipped != 0;
    e->expires_at = (time_t)hdr.expires_at;
    snprintf(e->content_type, sizeof e->content_type, "%s", hdr.content_type);
    snprintf(e->etag, sizeof e->etag, "%s", hdr.etag);
    snprintf(e->cache_control, sizeof e->cache_control, "%s", hdr.cache_control);
    return e;
}

static void disk_purge_all(const cache_t *c)
{
    if (!c->disk_enabled || !c->disk_dir[0]) return;
    DIR *d = opendir(c->disk_dir);
    if (!d) return;
    struct dirent *de;
    while ((de = readdir(d)) != NULL) {
        size_t nl = strlen(de->d_name);
        if (nl > 5 && strcmp(de->d_name + nl - 5, ".syzc") == 0) {
            char p[SYZYGY_PATH_MAX + 300];
            snprintf(p, sizeof p, "%s/%s", c->disk_dir, de->d_name);
            unlink(p);
        }
    }
    closedir(d);
}

static size_t disk_purge_prefix(const cache_t *c, const char *prefix)
{
    if (!c->disk_enabled || !c->disk_dir[0]) return 0;
    DIR *d = opendir(c->disk_dir);
    if (!d) return 0;
    size_t removed = 0;
    struct dirent *de;
    while ((de = readdir(d)) != NULL) {
        if (de->d_name[0] == '.') continue;
        size_t nl = strlen(de->d_name);
        if (nl <= 5 || strcmp(de->d_name + nl - 5, ".syzc") != 0) continue;
        char p[SYZYGY_PATH_MAX + 300];
        snprintf(p, sizeof p, "%s/%s", c->disk_dir, de->d_name);
        int fd = open(p, O_RDONLY | O_NOFOLLOW | O_CLOEXEC);
        if (fd < 0) continue;
        syzc_disk_hdr_t hdr;
        char kbuf[SYZYGY_MAX_URI + 64];
        bool match = false;
        if (read_all(fd, &hdr, sizeof hdr) &&
            hdr.magic == SYZC_MAGIC && hdr.key_len > 0 &&
            hdr.key_len < sizeof kbuf &&
            read_all(fd, kbuf, hdr.key_len)) {
            kbuf[hdr.key_len] = '\0';
            match = key_matches_prefix(kbuf, prefix);
        }
        close(fd);
        if (match && unlink(p) == 0) removed++;
    }
    closedir(d);
    return removed;
}

/* ---------- Internal unlocked L1 mutations ---------- */

static void evict_one_locked(cache_t *c)
{
    cache_entry_t *e = c->lru_tail;
    if (!e) return;
    lru_detach(c, e);
    size_t b = hash_key(e->key) % c->nbuckets;
    cache_entry_t **pp = &c->buckets[b];
    while (*pp && *pp != e) pp = &(*pp)->chain;
    if (*pp) *pp = e->chain;
    c->total_bytes -= e->body_len;
    c->count--;
    free_entry(e);
}

static void remove_existing_key_locked(cache_t *c, const char *key)
{
    size_t b = hash_key(key) % c->nbuckets;
    cache_entry_t **pp = &c->buckets[b];
    while (*pp) {
        if (strcmp((*pp)->key, key) == 0) {
            cache_entry_t *d = *pp;
            *pp = d->chain;
            lru_detach(c, d);
            c->total_bytes -= d->body_len;
            c->count--;
            free_entry(d);
            return;
        }
        pp = &(*pp)->chain;
    }
}

static void purge_all_locked(cache_t *c)
{
    cache_entry_t *e = c->lru_head;
    while (e) {
        cache_entry_t *n = e->lru_next;
        free_entry(e);
        e = n;
    }
    memset(c->buckets, 0, c->nbuckets * sizeof(cache_entry_t *));
    c->lru_head = c->lru_tail = NULL;
    c->count = 0;
    c->total_bytes = 0;
}

static size_t purge_prefix_locked(cache_t *c, const char *prefix)
{
    size_t removed = 0;
    cache_entry_t *e = c->lru_head;
    while (e) {
        cache_entry_t *next = e->lru_next;
        if (key_matches_prefix(e->key, prefix)) {
            size_t b = hash_key(e->key) % c->nbuckets;
            cache_entry_t **pp = &c->buckets[b];
            while (*pp && *pp != e) pp = &(*pp)->chain;
            if (*pp) *pp = e->chain;
            lru_detach(c, e);
            c->total_bytes -= e->body_len;
            c->count--;
            free_entry(e);
            removed++;
        }
        e = next;
    }
    return removed;
}

/* ---------- Cross-worker purge synchronization ---------- */

static void sync_shared_purges_locked(cache_t *c)
{
    if (!c->shm) return;
    uint64_t target = atomic_load_explicit(&c->shm->seq, memory_order_acquire);
    if (c->local_purge_seq >= target) return;

    pthread_mutex_lock(&c->shm->mtx);
    target = atomic_load_explicit(&c->shm->seq, memory_order_relaxed);
    if (target - c->local_purge_seq > PURGE_RING_CAP) {
        /* Fell behind ring window -> conservative full L1 flush */
        purge_all_locked(c);
        c->local_purge_seq = target;
        pthread_mutex_unlock(&c->shm->mtx);
        return;
    }
    for (uint64_t s = c->local_purge_seq + 1; s <= target; s++) {
        const purge_event_t *ev = &c->shm->ring[s % PURGE_RING_CAP];
        if (ev->seq != s) {
            purge_all_locked(c);
            break;
        }
        if (ev->op == PURGE_OP_FULL) {
            purge_all_locked(c);
        } else if (ev->op == PURGE_OP_KEY) {
            remove_existing_key_locked(c, ev->arg);
        } else if (ev->op == PURGE_OP_PREFIX) {
            purge_prefix_locked(c, ev->arg);
        }
    }
    c->local_purge_seq = target;
    pthread_mutex_unlock(&c->shm->mtx);
}

static void record_shared_purge_locked(cache_t *c, int op, const char *arg)
{
    if (!c->shm) return;
    pthread_mutex_lock(&c->shm->mtx);
    uint64_t next = atomic_load_explicit(&c->shm->seq, memory_order_relaxed) + 1;
    purge_event_t *ev = &c->shm->ring[next % PURGE_RING_CAP];
    ev->seq = next;
    ev->op  = op;
    snprintf(ev->arg, sizeof ev->arg, "%s", arg ? arg : "");
    atomic_store_explicit(&c->shm->seq, next, memory_order_release);
    c->local_purge_seq = next;
    pthread_mutex_unlock(&c->shm->mtx);
}

/* ---------- Public lifecycle & operations ---------- */

int cache_init(cache_t *c, size_t max_entries, size_t max_bytes)
{
    memset(c, 0, sizeof *c);
    c->nbuckets = 4096;
    c->buckets = calloc(c->nbuckets, sizeof(cache_entry_t *));
    if (!c->buckets) return -1;
    c->max_entries = max_entries ? max_entries : SYZYGY_CACHE_ENTRIES;
    c->max_bytes   = max_bytes   ? max_bytes   : (256u << 20);
    pthread_mutex_init(&c->mtx, NULL);

    c->shm = mmap(NULL, sizeof *c->shm, PROT_READ | PROT_WRITE,
                  MAP_SHARED | MAP_ANONYMOUS, -1, 0);
    if (c->shm != MAP_FAILED) {
        memset(c->shm, 0, sizeof *c->shm);
        pthread_mutexattr_t ma;
        pthread_mutexattr_init(&ma);
        pthread_mutexattr_setpshared(&ma, PTHREAD_PROCESS_SHARED);
        pthread_mutex_init(&c->shm->mtx, &ma);
        pthread_mutexattr_destroy(&ma);
        atomic_init(&c->shm->seq, 0);
        atomic_init(&c->shm->tmp_id, 1);
    } else {
        c->shm = NULL;
    }

    c->initialized = true;
    return 0;
}

int cache_set_disk_dir(cache_t *c, const char *dir)
{
    if (!c || !c->initialized) return -1;
    if (!dir || !dir[0]) {
        c->disk_enabled = false;
        c->disk_dir[0] = '\0';
        return 0;
    }
    if (mkdir(dir, 0700) < 0 && errno != EEXIST) return -1;
    struct stat st;
    if (stat(dir, &st) < 0 || !S_ISDIR(st.st_mode)) return -1;
    pthread_mutex_lock(&c->mtx);
    snprintf(c->disk_dir, sizeof c->disk_dir, "%s", dir);
    c->disk_enabled = true;
    pthread_mutex_unlock(&c->mtx);
    return 0;
}

void cache_destroy(cache_t *c)
{
    if (!c || !c->initialized) return;
    purge_all_locked(c);
    free(c->buckets);
    c->buckets = NULL;
    pthread_mutex_destroy(&c->mtx);
    if (c->shm) {
        pthread_mutex_destroy(&c->shm->mtx);
        munmap(c->shm, sizeof *c->shm);
        c->shm = NULL;
    }
    c->initialized = false;
}

static cache_entry_t *find_or_promote_locked(cache_t *c, const char *key)
{
    sync_shared_purges_locked(c);
    size_t b = hash_key(key) % c->nbuckets;
    cache_entry_t *e = c->buckets[b];
    time_t now = time(NULL);
    while (e) {
        if (strcmp(e->key, key) == 0) {
            if (now >= e->expires_at) {
                remove_existing_key_locked(c, key);
                break;
            }
            lru_detach(c, e);
            lru_push_front(c, e);
            return e;
        }
        e = e->chain;
    }

    /* L1 miss -> check L2 disk tier if enabled */
    cache_entry_t *de = disk_load_entry(c, key, now);
    if (!de) return NULL;

    while (c->count >= c->max_entries || c->total_bytes + de->body_len > c->max_bytes) {
        if (!c->lru_tail) break;
        evict_one_locked(c);
    }
    de->chain = c->buckets[b];
    c->buckets[b] = de;
    lru_push_front(c, de);
    c->count++;
    c->total_bytes += de->body_len;
    return de;
}

const cache_entry_t *cache_get(cache_t *c, const char *key)
{
    if (!c || !c->initialized || !key) return NULL;
    pthread_mutex_lock(&c->mtx);
    cache_entry_t *e = find_or_promote_locked(c, key);
    pthread_mutex_unlock(&c->mtx);
    return e;
}

bool cache_lookup_arena(cache_t *c, const char *key, arena_t *a, cache_hit_t *out)
{
    if (!c || !c->initialized || !key || !a || !out) return false;
    pthread_mutex_lock(&c->mtx);
    cache_entry_t *e = find_or_promote_locked(c, key);
    if (!e) {
        pthread_mutex_unlock(&c->mtx);
        return false;
    }
    uint8_t *copy = arena_alloc(a, e->body_len ? e->body_len : 1);
    if (!copy) {
        pthread_mutex_unlock(&c->mtx);
        return false;
    }
    if (e->body_len > 0) memcpy(copy, e->body, e->body_len);
    out->body     = copy;
    out->body_len = e->body_len;
    out->status   = e->status;
    out->gzipped  = e->gzipped;
    snprintf(out->content_type, sizeof out->content_type, "%s", e->content_type);
    snprintf(out->etag, sizeof out->etag, "%s", e->etag);
    snprintf(out->cache_control, sizeof out->cache_control, "%s", e->cache_control);
    pthread_mutex_unlock(&c->mtx);
    return true;
}

void cache_put_ex(cache_t *c, const char *key, int status, const char *ct,
                  const char *etag, const char *cache_control, bool gzipped,
                  const uint8_t *body, size_t blen, uint32_t ttl_sec)
{
    if (!c || !c->initialized || !key || ttl_sec == 0) return;
    if (blen > SYZYGY_CACHE_MAX_BODY) return;

    if (cache_control && cache_control[0]) {
        cache_policy_t pol;
        cache_parse_control(cache_control, &pol);
        if (pol.no_store || pol.is_private || pol.no_cache ||
            (pol.has_max_age && pol.max_age_sec == 0)) {
            return;
        }
        if (pol.has_max_age) ttl_sec = pol.max_age_sec;
    }

    pthread_mutex_lock(&c->mtx);
    sync_shared_purges_locked(c);
    remove_existing_key_locked(c, key);

    while (c->count >= c->max_entries || c->total_bytes + blen > c->max_bytes) {
        if (!c->lru_tail) break;
        evict_one_locked(c);
    }

    cache_entry_t *e = calloc(1, sizeof *e);
    if (!e) { pthread_mutex_unlock(&c->mtx); return; }
    size_t kl = strlen(key);
    if (kl >= sizeof e->key) { free(e); pthread_mutex_unlock(&c->mtx); return; }
    memcpy(e->key, key, kl);
    e->key[kl] = '\0';
    e->body = malloc(blen ? blen : 1);
    if (!e->body) { free(e); pthread_mutex_unlock(&c->mtx); return; }
    if (blen > 0 && body) memcpy(e->body, body, blen);
    e->body_len   = blen;
    e->status     = status;
    e->gzipped    = gzipped;
    e->expires_at = time(NULL) + (time_t)ttl_sec;
    snprintf(e->content_type, sizeof e->content_type, "%s", ct ? ct : "");
    snprintf(e->etag, sizeof e->etag, "%s", etag ? etag : "");
    snprintf(e->cache_control, sizeof e->cache_control, "%s",
             cache_control ? cache_control : "");

    size_t b = hash_key(key) % c->nbuckets;
    e->chain = c->buckets[b];
    c->buckets[b] = e;
    lru_push_front(c, e);
    c->count++;
    c->total_bytes += blen;

    disk_put_entry(c, e);
    pthread_mutex_unlock(&c->mtx);
}

void cache_put(cache_t *c, const char *key, int status, const char *ct,
               const char *etag, bool gzipped,
               const uint8_t *body, size_t blen, uint32_t ttl_sec)
{
    cache_put_ex(c, key, status, ct, etag, NULL, gzipped, body, blen, ttl_sec);
}

size_t cache_make_key(char *dst, size_t dstcap, const char *method,
                      const char *path, const char *ae)
{
    return (size_t)snprintf(dst, dstcap, "%s\x1f%s\x1f%s",
                            method ? method : "GET",
                            path   ? path   : "/",
                            ae     ? ae     : "");
}

void cache_purge(cache_t *c)
{
    if (!c || !c->initialized) return;
    pthread_mutex_lock(&c->mtx);
    sync_shared_purges_locked(c);
    purge_all_locked(c);
    disk_purge_all(c);
    record_shared_purge_locked(c, PURGE_OP_FULL, "");
    pthread_mutex_unlock(&c->mtx);
}

int cache_purge_key(cache_t *c, const char *key)
{
    if (!c || !c->initialized || !key) return 0;
    pthread_mutex_lock(&c->mtx);
    sync_shared_purges_locked(c);
    size_t before = c->count;
    remove_existing_key_locked(c, key);
    int removed = (c->count < before) ? 1 : 0;
    if (c->disk_enabled && c->disk_dir[0]) {
        char p[SYZYGY_PATH_MAX + 64];
        disk_entry_path(c, key, p, sizeof p);
        if (unlink(p) == 0) removed = 1;
    }
    record_shared_purge_locked(c, PURGE_OP_KEY, key);
    pthread_mutex_unlock(&c->mtx);
    return removed;
}

size_t cache_purge_prefix(cache_t *c, const char *uri_prefix)
{
    if (!c || !c->initialized || !uri_prefix || !uri_prefix[0]) return 0;
    pthread_mutex_lock(&c->mtx);
    sync_shared_purges_locked(c);
    size_t mem_removed  = purge_prefix_locked(c, uri_prefix);
    size_t disk_removed = disk_purge_prefix(c, uri_prefix);
    record_shared_purge_locked(c, PURGE_OP_PREFIX, uri_prefix);
    pthread_mutex_unlock(&c->mtx);
    return MAX(mem_removed, disk_removed);
}

void cache_stats(cache_t *c, size_t *entries_out, size_t *bytes_out)
{
    if (!c || !c->initialized) {
        if (entries_out) *entries_out = 0;
        if (bytes_out)   *bytes_out   = 0;
        return;
    }
    pthread_mutex_lock(&c->mtx);
    sync_shared_purges_locked(c);
    if (entries_out) *entries_out = c->count;
    if (bytes_out)   *bytes_out   = c->total_bytes;
    pthread_mutex_unlock(&c->mtx);
}

/* ---------- Cache-Control parsing & on-disk discovery ---------- */

void cache_parse_control(const char *cc_val, cache_policy_t *out)
{
    memset(out, 0, sizeof *out);
    if (!cc_val || !cc_val[0]) return;

    out->has_header = true;
    snprintf(out->header_val, sizeof out->header_val, "%s", cc_val);

    bool saw_s_maxage = false;
    const char *p = cc_val;
    while (*p) {
        while (*p == ' ' || *p == '\t' || *p == ',') p++;
        if (!*p) break;
        const char *end = p;
        while (*end && *end != ',') end++;
        size_t len = (size_t)(end - p);
        while (len > 0 && (p[len - 1] == ' ' || p[len - 1] == '\t')) len--;

        if (len == 8 && !strncasecmp(p, "no-store", 8)) {
            out->no_store = true;
        } else if (len == 8 && !strncasecmp(p, "no-cache", 8)) {
            out->no_cache = true;
        } else if (len == 7 && !strncasecmp(p, "private", 7)) {
            out->is_private = true;
        } else if (len > 9 && !strncasecmp(p, "s-maxage=", 9)) {
            const char *vp = p + 9;
            if (*vp == '"') vp++;
            char *ep = NULL;
            unsigned long v = strtoul(vp, &ep, 10);
            if (ep != vp) {
                out->has_max_age = true;
                out->max_age_sec = v > 31536000UL ? 31536000U : (uint32_t)v;
                saw_s_maxage = true;
            }
        } else if (!saw_s_maxage && len > 8 && !strncasecmp(p, "max-age=", 8)) {
            const char *vp = p + 8;
            if (*vp == '"') vp++;
            char *ep = NULL;
            unsigned long v = strtoul(vp, &ep, 10);
            if (ep != vp) {
                out->has_max_age = true;
                out->max_age_sec = v > 31536000UL ? 31536000U : (uint32_t)v;
            }
        }
        p = (*end == ',') ? end + 1 : end;
    }
}

static bool extract_cc_from_headers_text(const char *buf, char *cc_out, size_t cap)
{
    const char *cur = buf;
    while (*cur) {
        const char *eol = strchrnul(cur, '\n');
        size_t len = (size_t)(eol - cur);
        if (len > 0 && cur[len - 1] == '\r') len--;
        const char *p = cur;
        size_t rem = len;
        while (rem > 0 && (*p == ' ' || *p == '\t')) { p++; rem--; }
        if (rem > 14 && !strncasecmp(p, "Cache-Control:", 14)) {
            p += 14;
            rem -= 14;
            while (rem > 0 && (*p == ' ' || *p == '\t')) { p++; rem--; }
            size_t copy = MIN(rem, cap - 1);
            memcpy(cc_out, p, copy);
            cc_out[copy] = '\0';
            return copy > 0;
        }
        cur = (*eol == '\n') ? eol + 1 : eol;
    }
    return false;
}

static bool pattern_matches_uri(const char *pat, size_t pat_len,
                                const char *uri, size_t uri_len)
{
    if (pat_len > 0 && pat[pat_len - 1] == '*') {
        size_t pfx = pat_len - 1;
        return uri_len >= pfx && memcmp(uri, pat, pfx) == 0;
    }
    return uri_len == pat_len && memcmp(uri, pat, pat_len) == 0;
}

static bool match_root_headers_file(const char *www_root,
                                    const char *uri_path, size_t uri_plen,
                                    char *cc_out, size_t cap)
{
    char hpath[SYZYGY_PATH_MAX + 32];
    snprintf(hpath, sizeof hpath, "%s/_headers", www_root);
    int fd = open(hpath, O_RDONLY | O_NOFOLLOW | O_CLOEXEC);
    if (fd < 0) return false;
    struct stat st;
    if (fstat(fd, &st) < 0 || !S_ISREG(st.st_mode) || st.st_size <= 0 ||
        st.st_size > 65536) {
        close(fd);
        return false;
    }
    char *buf = malloc((size_t)st.st_size + 1);
    if (!buf) { close(fd); return false; }
    ssize_t rd = read(fd, buf, (size_t)st.st_size);
    close(fd);
    if (rd <= 0) { free(buf); return false; }
    buf[rd] = '\0';

    bool in_matching_section = false;
    bool found = false;
    const char *cur = buf;
    while (*cur) {
        const char *eol = strchrnul(cur, '\n');
        size_t len = (size_t)(eol - cur);
        if (len > 0 && cur[len - 1] == '\r') len--;

        if (len > 0 && cur[0] != '#' && cur[0] != ' ' && cur[0] != '\t') {
            /* New path pattern section */
            size_t pl = len;
            while (pl > 0 && (cur[pl - 1] == ' ' || cur[pl - 1] == '\t')) pl--;
            in_matching_section = pattern_matches_uri(cur, pl, uri_path, uri_plen);
        } else if (in_matching_section && len > 0 && (cur[0] == ' ' || cur[0] == '\t')) {
            const char *p = cur;
            size_t rem = len;
            while (rem > 0 && (*p == ' ' || *p == '\t')) { p++; rem--; }
            if (rem > 14 && !strncasecmp(p, "Cache-Control:", 14)) {
                p += 14;
                rem -= 14;
                while (rem > 0 && (*p == ' ' || *p == '\t')) { p++; rem--; }
                size_t copy = MIN(rem, cap - 1);
                memcpy(cc_out, p, copy);
                cc_out[copy] = '\0';
                found = (copy > 0);
            }
        }
        cur = (*eol == '\n') ? eol + 1 : eol;
    }
    free(buf);
    return found;
}

void cache_read_disk_policy(const char *www_root, const char *uri_path,
                            size_t uri_plen, const char *fs_path,
                            cache_policy_t *out)
{
    memset(out, 0, sizeof *out);
    char cc[128] = {0};

    /* 1. Per-file sidecar `<fs_path>.headers` (highest specificity) */
    if (fs_path && fs_path[0]) {
        char sidecar[SYZYGY_PATH_MAX + 16];
        int n = snprintf(sidecar, sizeof sidecar, "%s.headers", fs_path);
        if (n > 0 && (size_t)n < sizeof sidecar) {
            int fd = open(sidecar, O_RDONLY | O_NOFOLLOW | O_CLOEXEC);
            if (fd >= 0) {
                struct stat st;
                if (fstat(fd, &st) == 0 && S_ISREG(st.st_mode) &&
                    st.st_size > 0 && st.st_size <= 8192) {
                    char buf[8193];
                    ssize_t rd = read(fd, buf, (size_t)st.st_size);
                    if (rd > 0) {
                        buf[rd] = '\0';
                        if (extract_cc_from_headers_text(buf, cc, sizeof cc)) {
                            close(fd);
                            cache_parse_control(cc, out);
                            return;
                        }
                    }
                }
                close(fd);
            }
        }
    }

    /* 2. Document-root `_headers` rules file */
    if (www_root && www_root[0] && uri_path && uri_plen > 0) {
        if (match_root_headers_file(www_root, uri_path, uri_plen, cc, sizeof cc)) {
            cache_parse_control(cc, out);
        }
    }
}

bool cache_request_bypasses(const http_request_t *req, bool *req_no_store)
{
    if (req_no_store) *req_no_store = false;
    if (!req) return false;
    for (size_t i = 0; i < req->nheaders; i++) {
        if (req->headers[i].name_len == 13 &&
            !strncasecmp(req->headers[i].name, "Cache-Control", 13)) {
            char val[128];
            size_t vl = MIN(req->headers[i].value_len, sizeof val - 1);
            memcpy(val, req->headers[i].value, vl);
            val[vl] = '\0';
            cache_policy_t pol;
            cache_parse_control(val, &pol);
            if (req_no_store && pol.no_store) *req_no_store = true;
            if (pol.no_cache || pol.no_store || (pol.has_max_age && pol.max_age_sec == 0))
                return true;
        }
    }
    return false;
}
