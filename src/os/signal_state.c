/* Signal dispositions and thread-directed signal queues.
 * Copyright 2026 Moritz Angermann <moritz@zw3rk.com>, zw3rk pte. ltd.
 * SPDX-License-Identifier: Apache-2.0 */
#define _GNU_SOURCE
#include "os/signal_state.h"
#include "os/host_errno.h"
#include "os/threads.h"
#include "os/wake_signal.h"
#include <errno.h>
#include <sched.h>
#include <stdatomic.h>
#include <stdlib.h>
#include <string.h>
#include <sys/mman.h>
#include <unistd.h>

/* The registry serializes local threads. Waitable CLONE_SIGHAND children
 * inherit a single shared mapping, independent of the guest VM mappings.
 * Each replacement fills the inactive slot before publishing it. If a
 * writer dies, the last committed action remains usable. */
struct action_table {
    _Atomic pid_t owner;
    struct {
        _Atomic unsigned index;
        struct i686_gsigaction slot[2];
    } entries[65];
};
static struct action_table local;
static _Atomic(struct action_table *) actions = &local;
static _Thread_local bool share_on_fork;

static void acquire(struct action_table *t)
{
    if (t == &local) return;
    pid_t me = getpid();
    for (;;) {
        pid_t owner = 0;
        if (atomic_compare_exchange_strong(&t->owner, &owner, me)) return;
        if (kill(owner, 0) < 0 && errno == ESRCH &&
            atomic_compare_exchange_strong(&t->owner, &owner, me)) return;
        (void)sched_yield();
    }
}

static void release(struct action_table *t)
{
    if (t != &local) atomic_store(&t->owner, 0);
}

static struct i686_gsigaction current(struct action_table *t, int sig)
{
    unsigned n = atomic_load(&t->entries[sig].index);
    return t->entries[sig].slot[n];
}

static void publish(struct action_table *t, int sig, struct i686_gsigaction a)
{
    unsigned n = atomic_load(&t->entries[sig].index) ^ 1U;
    struct i686_gsigaction *dst = &t->entries[sig].slot[n];
    /* The async alarm bridge reads the handler without either lock. */
    __atomic_store_n(&dst->handler, a.handler, __ATOMIC_RELEASE);
    dst->flags = a.flags;
    dst->restorer = a.restorer;
    memcpy(dst->mask, a.mask, sizeof dst->mask);
    atomic_store(&t->entries[sig].index, n);
}

uint32_t i686_gsig_handler_raw(int sig)
{
    if (sig < 1 || sig > 64) return 0;
    struct action_table *t = atomic_load(&actions);
    unsigned n = atomic_load(&t->entries[sig].index);
    return __atomic_load_n(&t->entries[sig].slot[n].handler, __ATOMIC_ACQUIRE);
}

static bool ignored(int sig, uint32_t h)
{
    return h == 1 || (!h && (sig == 17 || sig == 18 || sig == 23 || sig == 28));
}

int i686_gsig_clone_prepare(uint32_t flags)
{
    if (!(flags & I686_CLONE_SIGHAND)) return 0;
    i686_signal_registry_lock();
    if (atomic_load(&actions) == &local) {
        struct action_table *t = mmap(NULL, sizeof *t, PROT_READ | PROT_WRITE,
                                      MAP_SHARED | MAP_ANONYMOUS, -1, 0);
        if (t == MAP_FAILED) {
            int err = i686_host_error(errno);
            i686_signal_registry_unlock();
            return err;
        }
        atomic_init(&t->owner, 0);
        for (int sig = 1; sig <= 64; ++sig) {
            atomic_init(&t->entries[sig].index, 0);
            t->entries[sig].slot[0] = current(&local, sig);
        }
        atomic_store(&actions, t);
    }
    share_on_fork = true;
    i686_signal_registry_unlock();
    return 0;
}

void i686_gsig_clone_done(void)
{
    share_on_fork = false;
}

/* atfork runs under the registry lock. Snapshot for a private child
 * before fork, then switch only the child to that copy. */
void i686_gsig_fork_prepare(void)
{
    struct action_table *t = atomic_load(&actions);
    if (t == &local || share_on_fork) return;
    acquire(t);
    for (int sig = 1; sig <= 64; ++sig) publish(&local, sig, current(t, sig));
    release(t);
}

static void detach(void)
{
    struct action_table *old = atomic_exchange(&actions, &local);
    if (old != &local) (void)munmap(old, sizeof *old);
}

void i686_gsig_fork_child(void)
{
    if (!share_on_fork) detach();
}

void i686_gsig_exec_reset(void)
{
    /* Exec quiesces peers before resetting the image. Retain only
     * explicitly ignored actions, leaving sharing processes untouched. */
    i686_signal_registry_lock();
    struct action_table *t = atomic_load(&actions);
    acquire(t);
    for (int sig = 1; sig <= 64; ++sig) {
        struct i686_gsigaction a = current(t, sig);
        if (a.handler != 1) a = (struct i686_gsigaction){0};
        publish(&local, sig, a);
    }
    release(t);
    detach();
    i686_signal_registry_unlock();
}

void i686_gsig_install(i686_ctx_t *ctx, int sig, struct i686_gsigaction a)
{
    i686_signal_registry_lock();
    struct action_table *t = atomic_load(&actions);
    acquire(t);
    publish(t, sig, a);
    release(t);
    if (ignored(sig, a.handler)) i686_signal_discard_locked(ctx, sig);
    i686_signal_registry_unlock();
}

static struct i686_gsigaction snapshot_locked(int sig, bool consume)
{
    struct action_table *t = atomic_load(&actions);
    acquire(t);
    struct i686_gsigaction a = current(t, sig);
    if (consume && a.handler > 1 && (a.flags & 0x80000000U)) {
        struct i686_gsigaction reset = a;
        reset.handler = 0;
        publish(t, sig, reset);
    }
    release(t);
    return a;
}

static int snapshot(int sig, struct i686_gsigaction *out, bool consume)
{
    if (sig < 1 || sig > 64 || !out) return -1;
    i686_signal_registry_lock();
    *out = snapshot_locked(sig, consume);
    i686_signal_registry_unlock();
    return 0;
}

int i686_gsig_snapshot(int sig, struct i686_gsigaction *out)
{
    return snapshot(sig, out, false);
}

int i686_gsig_consume_oneshot(int sig, struct i686_gsigaction *out)
{
    return snapshot(sig, out, true);
}

/* Real-time queues use a circular list per signum. The pending bit
 * represents the entire FIFO, so the engine still polls one word. */
struct i686_rt_pending {
    struct i686_rt_pending *next;
    uint64_t sender;
};

int i686_pending_add_locked(i686_ctx_t *ctx, int sig, uint64_t sender)
{
    uint64_t bit = UINT64_C(1) << (sig - 1);
    if (!(__atomic_load_n(&ctx->sig_mask, __ATOMIC_SEQ_CST) & bit) &&
        ignored(sig, i686_gsig_handler_raw(sig))) return 0;
    if (sig < 32) {
        i686_queue_signal(ctx, sig, sender);
        return 0;
    }
    struct i686_rt_pending *node = malloc(sizeof *node);
    if (!node) return -11; /* Linux EAGAIN */
    struct i686_rt_pending *tail = ctx->rt_pending[sig - 32];
    node->sender = sender;
    node->next = tail ? tail->next : node;
    if (tail) tail->next = node;
    ctx->rt_pending[sig - 32] = node;
    __atomic_fetch_or(&ctx->pending_signals, bit, __ATOMIC_SEQ_CST);
    return 0;
}

void i686_signal_pipe(i686_ctx_t *ctx)
{
    i686_signal_registry_lock();
    (void)i686_pending_add_locked(ctx, 13, UINT64_MAX);
    i686_signal_registry_unlock();
}

static uint64_t pop(i686_ctx_t *ctx, int sig)
{
    struct i686_rt_pending *tail = sig < 32 ? NULL : ctx->rt_pending[sig - 32];
    uint64_t bit = UINT64_C(1) << (sig - 1);
    if (!tail) {
        __atomic_fetch_and(&ctx->pending_signals, ~bit, __ATOMIC_SEQ_CST);
        return __atomic_exchange_n(&ctx->sig_sender[sig - 1], 0, __ATOMIC_SEQ_CST);
    }
    struct i686_rt_pending *head = tail->next;
    uint64_t sender = head->sender;
    if (head == tail) {
        ctx->rt_pending[sig - 32] = NULL;
        __atomic_fetch_and(&ctx->pending_signals, ~bit, __ATOMIC_SEQ_CST);
    } else tail->next = head->next;
    free(head);
    return sender;
}

void i686_pending_drop_locked(i686_ctx_t *ctx, int sig)
{
    for (int s = sig ? sig : 1; s <= (sig ? sig : 64); ++s) {
        do {
            (void)pop(ctx, s);
        } while (s >= 32 && ctx->rt_pending[s - 32]);
    }
}

bool i686_pending_take(i686_ctx_t *ctx, int sig, uint64_t *sender,
                       struct i686_gsigaction *out)
{
    i686_signal_registry_lock();
    uint64_t bit = UINT64_C(1) << (sig - 1);
    bool found = (__atomic_load_n(&ctx->pending_signals, __ATOMIC_SEQ_CST) & bit) != 0;
    if (found) {
        *sender = pop(ctx, sig);
        *out = snapshot_locked(sig, true);
    }
    i686_signal_registry_unlock();
    return found;
}
