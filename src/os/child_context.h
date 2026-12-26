/* Copyright 2026 Moritz Angermann <moritz@zw3rk.com>, zw3rk pte. ltd.
 * SPDX-License-Identifier: Apache-2.0 */
#ifndef I686_CHILD_CONTEXT_H
#define I686_CHILD_CONTEXT_H
#include "i686rt.h"
#include <stddef.h>
#include <string.h>

/* Senders and exec can update these words during the snapshot. Copy the
 * owner-only runs separately. Only the blocked mask is inherited. */
static inline void i686_child_context(i686_ctx_t *child, const i686_ctx_t *parent)
{
    const size_t next = offsetof(i686_ctx_t, trace_enabled);
    memcpy(child, parent, offsetof(i686_ctx_t, sig_mask));
    memcpy((unsigned char *)child + next, (const unsigned char *)parent + next,
           offsetof(i686_ctx_t, exec_retire) - next);
    __atomic_store_n(&child->sig_mask, __atomic_load_n(&parent->sig_mask,
                     __ATOMIC_SEQ_CST), __ATOMIC_SEQ_CST);
    __atomic_store_n(&child->pending_signals, 0, __ATOMIC_SEQ_CST);
    __atomic_store_n(&child->exec_retire, 0, __ATOMIC_RELEASE);
    memcpy(child->comm, parent->comm, sizeof child->comm);
    memset(child->rt_pending, 0, sizeof child->rt_pending);
    memset(child->sig_sender, 0, sizeof child->sig_sender);
}
#endif
