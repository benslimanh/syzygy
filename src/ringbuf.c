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
 * ringbuf.c - Thread-safe MPSC/MPMC byte ring buffer.
 * Separate producer and consumer mutexes allow producers and consumers to
 * proceed concurrently without contention while serialising concurrent
 * writers (e.g. worker epoll thread + healthcheck/subrequester threads).
 */
#include "ringbuf.h"

int ringbuf_init(ringbuf_t *r, size_t cap)
{
    size_t target = cap ? cap : (size_t)SYZYGY_RING_SZ;
    size_t c = 1;
    while (c < target) c <<= 1;
    r->buf = mmap(NULL, c, PROT_READ|PROT_WRITE, MAP_PRIVATE|MAP_ANONYMOUS, -1, 0);
    if (r->buf == MAP_FAILED) {
        r->buf = NULL;
        return -1;
    }
    r->cap = c;
    atomic_init(&r->head, 0);
    atomic_init(&r->tail, 0);
    pthread_mutex_init(&r->write_mtx, NULL);
    pthread_mutex_init(&r->read_mtx, NULL);
    return 0;
}

void ringbuf_destroy(ringbuf_t *r)
{
    if (r->buf) {
        munmap(r->buf, r->cap);
        r->buf = NULL;
        pthread_mutex_destroy(&r->write_mtx);
        pthread_mutex_destroy(&r->read_mtx);
    }
    r->cap = 0;
}

static inline size_t _mask(ringbuf_t *r, size_t v) { return v & (r->cap - 1); }

size_t ringbuf_write(ringbuf_t *r, const void *src, size_t n)
{
    if (!r || !r->buf || n == 0) return 0;
    pthread_mutex_lock(&r->write_mtx);
    size_t h = atomic_load_explicit(&r->head, memory_order_relaxed);
    size_t t = atomic_load_explicit(&r->tail, memory_order_acquire);
    size_t used = h - t;
    size_t free_ = r->cap - used - 1;
    if (n > free_) n = free_;
    if (n > 0) {
        size_t c1 = r->cap - _mask(r, h);
        size_t f = MIN(n, c1);
        memcpy(r->buf + _mask(r, h), src, f);
        if (n > f) memcpy(r->buf, (const char *)src + f, n - f);
        atomic_store_explicit(&r->head, h + n, memory_order_release);
    }
    pthread_mutex_unlock(&r->write_mtx);
    return n;
}

size_t ringbuf_read(ringbuf_t *r, void *dst, size_t n)
{
    if (!r || !r->buf || n == 0) return 0;
    pthread_mutex_lock(&r->read_mtx);
    size_t t = atomic_load_explicit(&r->tail, memory_order_relaxed);
    size_t h = atomic_load_explicit(&r->head, memory_order_acquire);
    size_t used = h - t;
    if (n > used) n = used;
    if (n > 0) {
        size_t c1 = r->cap - _mask(r, t);
        size_t f = MIN(n, c1);
        memcpy(dst, r->buf + _mask(r, t), f);
        if (n > f) memcpy((char *)dst + f, r->buf, n - f);
        atomic_store_explicit(&r->tail, t + n, memory_order_release);
    }
    pthread_mutex_unlock(&r->read_mtx);
    return n;
}

bool ringbuf_empty(ringbuf_t *r)
{
    return atomic_load_explicit(&r->head, memory_order_acquire) ==
           atomic_load_explicit(&r->tail, memory_order_acquire);
}
