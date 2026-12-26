/* Copyright 2026 Moritz Angermann <moritz@zw3rk.com>, zw3rk pte. ltd.
 * SPDX-License-Identifier: Apache-2.0 */
#ifndef I686_DARWIN_FUTEX_H
#define I686_DARWIN_FUTEX_H
#ifdef __APPLE__
#include "os/backend.h"
#include "i686rt.h"

/* A guest comparison may require a temporary sub-page access window.
 * Do it under the same queue lock as admission, never across sleep. */
typedef struct {
    i686_ctx_t *ctx;
    uint32_t va;
    int (*load)(i686_ctx_t *, uint32_t, uint32_t *);
} i686_futex_guest_t;

long i686_shared_wait(_Atomic uint32_t *addr, const i686_futex_guest_t *guest,
                      const rt_futex_key_t *key, uint32_t value, uint32_t mask,
                      clockid_t clock, const struct timespec *end,
                      rt_worker_sync_t *ws, uint32_t seq);
long i686_shared_wake(_Atomic uint32_t *addr, const i686_futex_guest_t *guest,
                      const rt_futex_key_t *from, uint32_t mask, int wakes,
                      const rt_futex_key_t *to, int moves, const uint32_t *cmp);
#endif
#endif
