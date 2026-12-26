/* Host interrupt shared by the guest signal sender and blocking waits.
 * Copyright 2026 Moritz Angermann <moritz@zw3rk.com>, zw3rk pte. ltd.
 * SPDX-License-Identifier: Apache-2.0 */
#ifndef I686RT_WAKE_SIGNAL_H
#define I686RT_WAKE_SIGNAL_H

#include <signal.h>
#include "i686rt.h"

#define I686RT_HOST_WAKE_SIG SIGUSR1

/* SI_TKILL carries the positive process ID and real UID at send time.
 * UINT64_MAX therefore remains available for a kernel-origin alarm.
 * Claim the origin before publishing the pending bit. A duplicate that
 * races dequeue coalesces until the consumer releases this slot. */
static inline void i686_queue_signal(i686_ctx_t *ctx, int sig, uint64_t sender)
{
    uint64_t empty = 0;
    if (__atomic_compare_exchange_n(&ctx->sig_sender[sig - 1], &empty, sender,
                                    false, __ATOMIC_SEQ_CST, __ATOMIC_SEQ_CST))
        __atomic_fetch_or(&ctx->pending_signals, UINT64_C(1) << (sig - 1),
                          __ATOMIC_SEQ_CST);
}

static inline bool i686_wait_interrupted(const i686_ctx_t *ctx)
{
    uint64_t mask = __atomic_load_n(&ctx->sig_mask, __ATOMIC_SEQ_CST);
    mask &= ~((UINT64_C(1) << 8) | (UINT64_C(1) << 18));
    return __atomic_load_n(&ctx->exec_retire, __ATOMIC_ACQUIRE) ||
           (__atomic_load_n(&ctx->pending_signals, __ATOMIC_SEQ_CST) & ~mask);
}

void i686_alarm_wake(i686_ctx_t *target, void *uc);
#ifdef __linux__
#include <time.h>
void i686_interrupt_native_futex(void *uc);
long i686_native_wait_once(i686_ctx_t *ctx, void *addr, uint32_t op,
                           uint32_t val, const struct timespec *timeout,
                           uint32_t bitset);
#endif
#endif
