/* Copyright 2026 Moritz Angermann <moritz@zw3rk.com>, zw3rk pte. ltd.
 * SPDX-License-Identifier: Apache-2.0 */
#ifndef I686RT_SIGNAL_STATE_H
#define I686RT_SIGNAL_STATE_H

#include "i686rt.h"

struct i686_gsigaction {
    uint32_t handler, flags, restorer, mask[2];
};

/* Ordering: registry (pins CPUs and their queues), then dispositions
 * (which may also be shared by separate host processes). */
void i686_signal_registry_lock(void);
void i686_signal_registry_unlock(void);
void i686_signal_discard_locked(i686_ctx_t *caller, int sig);
void i686_pending_drop_locked(i686_ctx_t *ctx, int sig);
int i686_pending_add_locked(i686_ctx_t *ctx, int sig, uint64_t sender);
void i686_signal_pipe(i686_ctx_t *ctx);
bool i686_pending_take(i686_ctx_t *ctx, int sig, uint64_t *sender,
                       struct i686_gsigaction *out);
void i686_gsig_install(i686_ctx_t *ctx, int sig, struct i686_gsigaction a);
int i686_gsig_snapshot(int sig, struct i686_gsigaction *out);
int i686_gsig_consume_oneshot(int sig, struct i686_gsigaction *out);
uint32_t i686_gsig_handler_raw(int sig);

int i686_gsig_clone_prepare(uint32_t flags);
void i686_gsig_clone_done(void);
void i686_gsig_fork_prepare(void);
void i686_gsig_fork_child(void);
void i686_gsig_exec_reset(void);

#endif
