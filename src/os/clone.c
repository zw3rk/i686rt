/*
 * src/os/clone.c — guest thread creation (SPEC §3.6)
 *
 * Copyright 2026 Moritz Angermann <moritz@zw3rk.com>, zw3rk pte. ltd.
 * SPDX-License-Identifier: Apache-2.0
 *
 * CLONE_VM|CLONE_THREAD uses a host pthread with a private CPU context.
 * Non-thread clones use a waitable process, sharing storage for CLONE_VM.
 */

#include "os/host_errno.h"
#include "os/child_context.h"
#include <errno.h>
#include <pthread.h>
#include "os/wake_signal.h"
#include "os/signal_state.h"
#include <stdatomic.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#ifdef __linux__
#include <sys/syscall.h>
long syscall(long, ...);
#endif
#include <unistd.h>

#include "i686rt.h"
#include "vm/vm32.h"
#include "os/marshal.h"
#include "os/threads.h"
#include "os/vfork.h"
#include "os/clone_vm.h"
#include "os/clone_tls.h"
#include "os/clone_resources.h"
#include <time.h>

static uint32_t clone_host_gettid(void)
{
#ifdef __linux__
    return (uint32_t)syscall(SYS_gettid);
#elif defined(__APPLE__)
    uint64_t tid = 0;
    (void)pthread_threadid_np(NULL, &tid);
    return (uint32_t)tid;
#else
    return (uint32_t)getpid();
#endif
}

/* The registry mutex protects all cross-thread context access. Emitting a
 * signal or copying a robust-list snapshot completes under the lock; no
 * borrowed worker pointer escapes it. Teardown removes the entry before
 * the owning pthread frees its context. */
#define I686_THREAD_REGISTRY_MAX 65U /* leader + 64 workers */
struct i686_thread_entry {
    uint32_t tid;
    pthread_t thread;
    i686_ctx_t *ctx;
};
static struct i686_thread_entry s_registry[I686_THREAD_REGISTRY_MAX];
static size_t s_registry_n;
static size_t s_registry_reserved;
static int s_group_status;
static pthread_mutex_t s_registry_lock = PTHREAD_MUTEX_INITIALIZER;
static pthread_cond_t s_empty = PTHREAD_COND_INITIALIZER;
static _Thread_local _Atomic(i686_ctx_t *) s_thread_ctx;
static _Atomic(i686_ctx_t *) s_signal_leader;

i686_ctx_t *i686_current_ctx(void)
{
    return s_thread_ctx;
}

/* SIGALRM cannot take the registry lock. Only publish the process-lifetime
 * main stack here. Following its exit or a fork from a worker use the
 * interrupted thread's own CPU, never another worker's heap allocation. */
i686_ctx_t *i686_thread_registry_main_ctx(void)
{
    i686_ctx_t *leader = atomic_load(&s_signal_leader);
    return leader ? leader : s_thread_ctx;
}

static void register_leader_locked(i686_ctx_t *ctx)
{
    ctx->host_tid = (int)getpid();
    ctx->is_thread_clone = false;
    s_registry[0] = (struct i686_thread_entry){
        (uint32_t)ctx->host_tid, pthread_self(), ctx
    };
    s_registry_n = 1;
}

static void robust_exit_walk(i686_ctx_t *ctx, uint32_t tid);
static i686_ctx_t *s_retire_owner;
static bool s_group_exiting;
static void interrupt_peers(i686_ctx_t *owner);

static void retire_peers_locked(i686_ctx_t *ctx)
{
    /* Reservations can still turn into children. No new ones are granted
     * until commit. Reissue interrupts for a peer which crossed from a
     * syscall boundary into a blocking host call after the first wake. */
    while (s_retire_owner == ctx && (s_registry_n > 1 || s_registry_reserved)) {
        struct timespec until;
        interrupt_peers(ctx);
        (void)clock_gettime(CLOCK_REALTIME, &until);
        until.tv_nsec += 20000000;
        if (until.tv_nsec >= 1000000000) {
            ++until.tv_sec;
            until.tv_nsec -= 1000000000;
        }
        (void)pthread_cond_timedwait(&s_empty, &s_registry_lock, &until);
    }
}

int i686_thread_exec_begin(i686_ctx_t *ctx)
{
    if (!ctx) return -EINVAL;
    (void)pthread_mutex_lock(&s_registry_lock);
    uint32_t tid = 0;
    for (size_t i = 0; i < s_registry_n; ++i)
        if (s_registry[i].ctx == ctx) tid = s_registry[i].tid;
    if (s_retire_owner || (s_registry_n && !tid)) {
        (void)pthread_mutex_unlock(&s_registry_lock);
        return -EINTR;
    }
    s_retire_owner = ctx;
    retire_peers_locked(ctx);
    if (s_retire_owner != ctx) { /* exit_group supersedes a waiting exec */
        (void)pthread_mutex_unlock(&s_registry_lock);
        return -EINTR;
    }
    (void)pthread_mutex_unlock(&s_registry_lock);
    /* This is the point of no return. Peers have left, the caller still
     * owns its old tid, and its list is in the still-live guest window. */
    if (tid) robust_exit_walk(ctx, tid);
    return 0;
}

int i686_thread_retire(i686_ctx_t *ctx)
{
    ctx->exit_arg = (uint32_t)i686_thread_exit(ctx, 0, false);
    return I686_EXIT_SYSCALL;
}

void i686_thread_exec_commit(i686_ctx_t *ctx)
{
    (void)pthread_mutex_lock(&s_registry_lock);
    /* Neither the old image's robust list nor its TID word is valid in
     * the replacement address space. */
    ctx->robust_list_head = 0;
    ctx->robust_list_len = 12;
    ctx->clear_child_tid = 0;
    register_leader_locked(ctx);
    s_retire_owner = NULL;
    (void)pthread_mutex_unlock(&s_registry_lock);
}

static int thread_registry_reserve(void)
{
    (void)pthread_mutex_lock(&s_registry_lock);
    int ok = !s_retire_owner && s_registry_n + s_registry_reserved < I686_THREAD_REGISTRY_MAX;
    if (ok) ++s_registry_reserved;
    (void)pthread_mutex_unlock(&s_registry_lock);
    return ok;
}

static void thread_registry_unreserve(void)
{
    (void)pthread_mutex_lock(&s_registry_lock);
    --s_registry_reserved;
    (void)pthread_cond_broadcast(&s_empty);
    (void)pthread_mutex_unlock(&s_registry_lock);
}

static void thread_registry_commit(i686_ctx_t *ctx, uint32_t tid, pthread_t th)
{
    (void)pthread_mutex_lock(&s_registry_lock);
    --s_registry_reserved;
    (void)pthread_cond_broadcast(&s_empty);
    s_registry[s_registry_n++] = (struct i686_thread_entry){tid, th, ctx};
    (void)pthread_mutex_unlock(&s_registry_lock);
}

static struct i686_thread_entry *find_locked(uint32_t tid)
{
    if (tid != 0) {
        for (size_t i = 0; i < s_registry_n; ++i)
            if (s_registry[i].tid == tid) return &s_registry[i];
    }
    return NULL;
}

uint32_t i686_thread_registry_self_tid(const i686_ctx_t *ctx)
{
    uint32_t tid = 0;
    (void)pthread_mutex_lock(&s_registry_lock);
    for (size_t i = 0; i < s_registry_n; ++i) {
        if (s_registry[i].ctx == ctx) {
            tid = s_registry[i].tid;
            break;
        }
    }
    (void)pthread_mutex_unlock(&s_registry_lock);
    return tid;
}

void i686_thread_set_robust(i686_ctx_t *ctx, uint32_t head, uint32_t len)
{
    (void)pthread_mutex_lock(&s_registry_lock);
    ctx->robust_list_head = head;
    ctx->robust_list_len = len;
    (void)pthread_mutex_unlock(&s_registry_lock);
}

int i686_thread_get_robust(uint32_t tid, uint32_t *head, uint32_t *len)
{
    int result = -ESRCH;
    (void)pthread_mutex_lock(&s_registry_lock);
    struct i686_thread_entry *entry = find_locked(tid);
    if (entry) {
        *head = entry->ctx->robust_list_head;
        *len = entry->ctx->robust_list_len;
        result = 0;
    }
    (void)pthread_mutex_unlock(&s_registry_lock);
    return result;
}

struct clone_arg {
    struct clone_resources resources;
    i686_ctx_t *ctx;          /* child's private ctx copy (heap) */
    uint32_t parent_tid_va;   /* PARENT_SETTID word (musl's self->tid) */
    uint32_t child_tid_va;    /* CHILD_SETTID word (glibc's tid slot) */
    pthread_mutex_t mtx;      /* startup handshake: child publishes host tid */
    pthread_cond_t cond;      /* parent registers it before clone returns */
    uint32_t host_tid;        /* child's host tid (guest tid namespace) */
    int ready;                /* child published host_tid */
    int registered;           /* parent registered host_tid */
};

/* The initial host thread remains alive until the last worker leaves.
 * Publish its handle before s_signal_leader so a process-wide alarm
 * received by a worker can interrupt the leader without taking a lock. */
static _Atomic(pthread_t) s_alarm_thread;
static pthread_once_t s_wake_once = PTHREAD_ONCE_INIT;

static void wake_sig_handler(int sig, siginfo_t *si, void *uc)
{
    (void)sig; (void)si; (void)uc;
#ifdef __linux__
    i686_interrupt_native_futex(uc);
#endif
}

void i686_alarm_wake(i686_ctx_t *target, void *uc)
{
    (void)uc;
    if (target != s_thread_ctx) {
        (void)pthread_kill(atomic_load(&s_alarm_thread), I686RT_HOST_WAKE_SIG);
    }
#ifdef __linux__
    else i686_interrupt_native_futex(uc);
#endif
}

static void wake_sig_install(void)
{
    struct sigaction sa;
    memset(&sa, 0, sizeof(sa));
    sa.sa_sigaction = wake_sig_handler;
    (void)sigemptyset(&sa.sa_mask);
    (void)sigaddset(&sa.sa_mask, SIGALRM);
    sa.sa_flags = SA_SIGINFO; /* NO SA_RESTART: the EINTR is the point */
    (void)sigaction(I686RT_HOST_WAKE_SIG, &sa, NULL);
}

static void interrupt_peers(i686_ctx_t *owner)
{
    (void)pthread_once(&s_wake_once, wake_sig_install);
    for (size_t i = 0; i < s_registry_n; ++i) {
        struct i686_thread_entry *peer = &s_registry[i];
        if (peer->ctx == owner || !peer->tid) continue;
        __atomic_store_n(&peer->ctx->exec_retire, 1U, __ATOMIC_RELEASE);
        (void)pthread_kill(peer->thread, I686RT_HOST_WAKE_SIG);
    }
}

void i686_signal_registry_lock(void)
{
    (void)pthread_mutex_lock(&s_registry_lock);
}

void i686_signal_registry_unlock(void)
{
    (void)pthread_mutex_unlock(&s_registry_lock);
}

void i686_signal_discard_locked(i686_ctx_t *caller, int sig)
{
    i686_pending_drop_locked(caller, sig);
    for (size_t i = 0; i < s_registry_n; ++i)
        if (s_registry[i].ctx != caller)
            i686_pending_drop_locked(s_registry[i].ctx, sig);
}

/* A masked signal remains pending without interrupting the target's
 * host wait. Keep the thread handle pinned through pthread_kill. */
int i686_thread_signal(uint32_t tid, int32_t sig)
{
    int result = -ESRCH;
    (void)pthread_mutex_lock(&s_registry_lock);
    struct i686_thread_entry *entry = find_locked(tid);
    if (entry != NULL) {
        result = 0;
        if (sig > 0 && sig <= 64) {
            i686_ctx_t *target = entry->ctx;
            uint64_t bit = UINT64_C(1) << (sig - 1);
            uint64_t sender = (uint32_t)getpid() | ((uint64_t)getuid() << 32);
            result = i686_pending_add_locked(target, sig, sender);
            if (!result && target != s_thread_ctx &&
                (__atomic_load_n(&target->pending_signals, __ATOMIC_SEQ_CST) & bit) &&
                !(__atomic_load_n(&target->sig_mask, __ATOMIC_SEQ_CST) & bit)) {
                (void)pthread_once(&s_wake_once, wake_sig_install);
                (void)pthread_kill(entry->thread, I686RT_HOST_WAKE_SIG);
            }
        }
    }
    (void)pthread_mutex_unlock(&s_registry_lock);
    return result;
}

/* ---- robust-list walk at thread exit (fix-campaign C2) ----------------
 * The kernel walks the dying thread's robust list (exit_robust_list)
 * when the guest never got to release its robust mutexes: every word
 * still owned by this tid gains FUTEX_OWNER_DIED and, when the
 * WAITERS bit shows a queued waiter, one waiter is futex-woken (it
 * then observes EOWNERDEAD).  The translator walks the list itself:
 * the guest head holds 32-bit guest pointers the host kernel cannot
 * dereference.  musl sets the mutex word tid to the guest tid handed
 * out by set_tid_address/gettid, so the ownership check uses the same
 * registry tid that r_clone allocated. */

#define FUTEX_WAITERS_BIT_      0x80000000u
#define FUTEX_OWNER_DIED_BIT_   0x40000000u
#define FUTEX_TID_MASK_         0x3fffffffu
#define ROBUST_WALK_LIMIT_      2048u

static int robust_fetch_u32(i686_ctx_t *ctx, uint32_t va, uint32_t *out)
{
    return i686_copy_from_guest(ctx, out, va, 4U);
}

/* Robust-list heads do not encode the private flag. Linux pthreads can
 * use either futex key. Probe the shared key first and wake at most one
 * waiter overall. A2 and Darwin route waits through vm32. */
static void wake_tid_word(i686_ctx_t *ctx, uint32_t va)
{
#ifdef __linux__
    if (ctx->vm_regime != I686_VM_REGIME_A2 || ctx->vm_host_page <= 4096u) {
        void *hp = i686_guest_ptr(ctx, va);
        if (syscall(SYS_futex, hp, 1 /* WAKE */, 1, NULL, NULL, 0) == 0)
            (void)syscall(SYS_futex, hp, 129 /* WAKE_PRIVATE */, 1, NULL, NULL, 0);
        return;
    }
#endif
    (void)i686_vm32_futex_wake(ctx, va, 1u, UINT32_MAX);
}

static void robust_handle_death(i686_ctx_t *ctx, uint32_t va,
                                uint32_t tid, bool pending, bool pi)
{
    extern int i686_subpage_range_ok(const i686_ctx_t *, uint32_t, uint64_t, uint8_t);
    extern int i686_fault_region_prot(const i686_ctx_t *, uint32_t, uint32_t *, uint32_t *);
    uint32_t prot, old;
    uint32_t hps = ctx->vm_host_page;
    int subpage = ctx->vm_regime == I686_VM_REGIME_A2 && hps > 4096u;
    uint32_t base = va & ~(hps - 1u);
    const uint64_t end = (uint64_t)base + hps;
    int wake = 0;

    if ((va & 3u) || !i686_fault_region_prot(ctx, va, &prot, NULL) ||
        (prot & 3u) != 3u) return;
    if (subpage) {
        if (!i686_subpage_range_ok(ctx, va, 4u, 3u)) return;
        i686_vm32_subpage_lock();
        if (i686_vm32_union_prot(ctx, base, end) != 0) {
            i686_vm32_subpage_unlock();
            return;
        }
    }
    _Atomic uint32_t *word = i686_guest_ptr(ctx, va);
    old = atomic_load(word);
    for (;;) {
        if (pending && !pi && (old & FUTEX_TID_MASK_) == 0) {
            /* The owner may have cleared the word just before dying,
             * without yet issuing the wake for this pending unlock. */
            wake = 1;
            break;
        }
        if ((old & FUTEX_TID_MASK_) != tid) break;
        uint32_t next = (old & FUTEX_WAITERS_BIT_) | FUTEX_OWNER_DIED_BIT_;
        if (atomic_compare_exchange_strong(word, &old, next)) {
            wake = (next & FUTEX_WAITERS_BIT_) != 0;
            break;
        }
        /* On failure old is refreshed. Recheck ownership before retry. */
    }
    if (subpage) {
        (void)i686_vm32_widen_prot(ctx, base, end);
        i686_vm32_subpage_unlock();
    }
    /* Never acquire the futex lock while holding the subpage lock. */
    /* The kernel hands PI ownership over on task exit. A normal wake
     * is only valid for non-PI wait queues. */
    if (wake && !pi) wake_tid_word(ctx, va);
}

static void robust_exit_walk(i686_ctx_t *ctx, uint32_t tid)
{
    struct {
        uint32_t list;        /* struct robust_list __user *next */
        int32_t  futex_offset;
        uint32_t list_op_pending;
    } head;
    uint32_t link, pending;
    size_t n;

    if (ctx->robust_list_head == 0U) {
        return;
    }
    if (i686_copy_from_guest(ctx, &head, ctx->robust_list_head,
                             sizeof(head)) != 0) {
        return;
    }
    /* Each link tags the entry it points at, including an operation
     * pending outside the list. Compare and dereference untagged VAs. */
    pending = head.list_op_pending & ~1U;
    link = head.list;
    for (n = 0; n < ROBUST_WALK_LIMIT_; n++) {
        uint32_t entry = link & ~1U;
        bool pi = (link & 1U) != 0;
        if (entry == 0U || entry == ctx->robust_list_head) {
            break; /* empty or end of the circular list */
        }
        if (robust_fetch_u32(ctx, entry, &link) != 0) {
            break; /* faulted next pointer: stop the walk */
        }
        if (entry != pending)
            robust_handle_death(ctx, entry + (uint32_t)head.futex_offset,
                                tid, false, pi);
    }
    if (pending != 0U) {
        robust_handle_death(ctx, pending + (uint32_t)head.futex_offset,
                            tid, true, (head.list_op_pending & 1U) != 0);
    }
}

static void *thread_entry(void *arg)
{
    struct clone_arg *ca = arg;
    i686_ctx_t *ctx = ca->ctx;
    struct clone_resources resources = ca->resources;
    i686_resources_enter(resources);
    uint32_t child_tid_va = ca->child_tid_va;
    uint32_t tid;

    s_thread_ctx = ctx;
    (void)pthread_once(&s_wake_once, wake_sig_install);

    /* I686-R3-1: the guest tid namespace is the host one throughout.
     * Publish this thread's host tid to the parent, wait until the
     * parent has registered it (so clone's return value, gettid,
     * tkill/tgkill, and both SETTID words agree), then publish the
     * CHILD_SETTID word before any guest code runs. The parent writes
     * the PARENT_SETTID word itself before clone returns, so it is
     * visible on return. musl's self->tid is the PARENT_SETTID word
     * (shared TLS); glibc's is CHILD_SETTID. */
    tid = clone_host_gettid();
    (void)pthread_mutex_lock(&ca->mtx);
    ca->host_tid = tid;
    ca->ready = 1;
    (void)pthread_cond_signal(&ca->cond);
    while (ca->registered == 0) {
        (void)pthread_cond_wait(&ca->cond, &ca->mtx);
    }
    (void)pthread_mutex_unlock(&ca->mtx);
    (void)pthread_mutex_destroy(&ca->mtx);
    (void)pthread_cond_destroy(&ca->cond);
    free(ca);
    if (child_tid_va != 0U) {
        (void)i686_copy_to_guest(ctx, child_tid_va, &tid, 4U);
    }

    int rc;
    extern int i686_interp_run(i686_ctx_t *);
#ifndef I686RT_NO_DBT
    extern int i686_dbt_run(i686_ctx_t *);
    if (ctx->engine == I686_ENGINE_DBT) rc = i686_dbt_run(ctx);
    else
#endif
        rc = i686_interp_run(ctx);

    /* An engine fault can bypass SYS_exit. Also cover a worker that
     * became the group leader through exec or fork. */
    int status = rc == I686_EXIT_SYSCALL ? (int)(ctx->exit_arg & 255u) : 1;
    bool leader = !ctx->is_thread_clone;
    if (i686_thread_registry_self_tid(ctx))
        status = i686_thread_exit(ctx, status, false);
    s_thread_ctx = NULL;
    i686_resources_release(resources);
    free(ctx);
    if (leader) _exit(status);
    return NULL;
}

/* The registry retains the dying entry until the last guest write is
 * complete, but tid zero hides it from lookups before cleartid wakes
 * a joiner. This also excludes exec from racing that write. */
int i686_thread_exit(i686_ctx_t *ctx, int status, bool group)
{
    static _Thread_local int robust_done;
    uint32_t tid = i686_thread_registry_self_tid(ctx);

    i686_vfork_release(ctx);
    if (!tid) return status;
    i686_vm32_exec_leave();
#ifndef I686RT_NO_DBT
    extern void dbt_tcache_fini(void);
    dbt_tcache_fini();
#endif
    if (!robust_done) {
        robust_done = 1;
        robust_exit_walk(ctx, tid);
    }
    (void)pthread_mutex_lock(&s_registry_lock);
    for (size_t i = 0; i < s_registry_n; ++i) {
        if (s_registry[i].ctx == ctx) {
            s_registry[i].tid = 0;
            i686_pending_drop_locked(ctx, 0);
            break;
        }
    }
    if (!ctx->is_thread_clone && (s_registry_n > 1 || s_registry_reserved)) {
        /* A parked leader must not consume the replacement image's alarms. */
        sigset_t mask;
        sigemptyset(&mask);
        sigaddset(&mask, SIGALRM);
        (void)pthread_sigmask(SIG_BLOCK, &mask, NULL);
    }
    if (ctx == atomic_load(&s_signal_leader)) atomic_store(&s_signal_leader, NULL);
    (void)pthread_mutex_unlock(&s_registry_lock);

    uint32_t va = ctx->clear_child_tid;
    if (va) {
        uint32_t zero = 0;
        if (i686_copy_to_guest(ctx, va, &zero, sizeof(zero)) == 0)
            wake_tid_word(ctx, va);
        ctx->clear_child_tid = 0;
    }

    (void)pthread_mutex_lock(&s_registry_lock);
    /* Keep one group owner registered until peers finish their robust
     * walks and clear_child_tid writes. Concurrent callers retire as peers.
     * A sole leader can still return via main for statistics. */
    if (group && !s_group_exiting &&
        (ctx->is_thread_clone || s_registry_n > 1 || s_registry_reserved)) {
        s_group_exiting = true;
        s_retire_owner = ctx;
        retire_peers_locked(ctx);
        _exit(status & 255);
    }
    for (size_t i = 0; i < s_registry_n; ++i) {
        if (s_registry[i].ctx == ctx) {
            s_registry[i] = s_registry[--s_registry_n];
            s_registry[s_registry_n].ctx = NULL;
            break;
        }
    }
    (void)pthread_cond_broadcast(&s_empty);
    if (!ctx->is_thread_clone) {
        /* Raw leader exit releases its guest tid immediately. Keep the
         * host main stack alive until the last peer exits. A subsequent
         * successful exec promotes a new leader with its own status. */
        s_group_status = status;
        while (s_registry_n || s_registry_reserved)
            (void)pthread_cond_wait(&s_empty, &s_registry_lock);
        status = s_group_status;
    }
    (void)pthread_mutex_unlock(&s_registry_lock);
    return status;
}

static void reset_clone_altstack(i686_ctx_t *ctx, uint32_t flags)
{
    if (!(flags & I686_CLONE_VFORK)) {
        ctx->altstack_sp = 0;
        ctx->altstack_size = 0;
        ctx->altstack_flags = 2; /* SS_DISABLE */
    }
}

/* CLONE_SETTLS: kernel copy_thread semantics — the descriptor lives in
 * src/os/ldt.c (i686_ldt_clone_settls, per-thread tls_desc[3] from RC7b
 * triage-6).  The desc's entry_number (6..8, glibc passes the parent's
 * GS entry) is honored verbatim: no -1 auto-alloc, no write-back, no
 * slot recycling.  Returns 0 or a negative errno; the caller must fail
 * the clone on error, like the kernel does. */
int i686_tls_install(i686_ctx_t *ctx, uint32_t ud_va)
{
    extern long i686_ldt_clone_settls(i686_ctx_t *ctx, uint32_t ua);

    return (int)i686_ldt_clone_settls(ctx, ud_va);
}

static int64_t r_clone(i686_ctx_t *ctx)
{
    uint32_t flags = ctx->gpr[I686_REG_EBX];
    uint32_t newsp = ctx->gpr[I686_REG_ECX];
    uint32_t parent_tid = ctx->gpr[I686_REG_EDX];
    uint32_t tls_va = ctx->gpr[I686_REG_ESI];
    uint32_t child_tid = ctx->gpr[I686_REG_EDI];
    i686_ctx_t *child;
    struct clone_arg *ca;
    pthread_t th;
    uint32_t r_val = 0U;
    uint32_t child_eip = ctx->eip; /* engine sets exit_dest at clone */

    /* Linux clone(2) sharing dependencies apply before allocating any
     * thread or process, even for namespace flags we otherwise ignore. */
    const uint32_t newns = 0x00020000u, newuser = 0x10000000u, newpid = 0x20000000u;
    if (((flags & I686_CLONE_THREAD) &&
         (!(flags & I686_CLONE_SIGHAND) || (flags & (newuser | newpid)))) ||
        ((flags & I686_CLONE_SIGHAND) && !(flags & I686_CLONE_VM)) ||
        ((flags & I686_CLONE_FS) && (flags & (newns | newuser))))
        return -EINVAL;

    struct clone_tls tls;
    if (flags & I686_CLONE_SETTLS) {
        int rc = i686_clone_tls_read(ctx, tls_va, &tls);
        if (rc) return rc;
    }
    if (!(flags & I686_CLONE_THREAD)) {
        pid_t pid;
        int rc = i686_resources_prepare(flags);
        if (rc) return rc;
        int err = i686_gsig_clone_prepare(flags);
        if (err) {
            i686_resources_parent();
            return err;
        }
        if (flags & I686_CLONE_VFORK)
            pid = i686_vfork_start(ctx, (flags & I686_CLONE_VM) != 0);
        else if (flags & I686_CLONE_VM)
            pid = i686_clone_vm(ctx);
        else
            pid = fork();
        i686_resources_parent();
        i686_gsig_clone_done();
        if (pid < 0) return i686_host_error(errno);
        if (pid == 0) {
            ctx->host_tid = (int)getpid();
            if (flags & I686_CLONE_SETTLS) i686_clone_tls_apply(ctx, &tls);
            if (flags & I686_CLONE_VM) reset_clone_altstack(ctx, flags);
            if (newsp) ctx->gpr[I686_REG_ESP] = newsp;
            /* fork_child reset the inherited registration. Install only
             * the explicitly requested addresses in the new process. */
            if (flags & I686_CLONE_CHILD_CLEARTID)
                ctx->clear_child_tid = child_tid;
            if (flags & I686_CLONE_CHILD_SETTID) {
                uint32_t tid = (uint32_t)ctx->host_tid;
                (void)i686_copy_to_guest(ctx, child_tid, &tid, sizeof(tid));
            }
            return 0;
        }
        if (flags & I686_CLONE_PARENT_SETTID) {
            uint32_t tid = (uint32_t)pid;
            (void)i686_copy_to_guest(ctx, parent_tid, &tid, sizeof(tid));
        }
        return (int64_t)pid;
    }

    child = malloc(sizeof(*child));
    ca = malloc(sizeof(*ca));
    if (child == NULL || ca == NULL) {
        free(child); free(ca);
        return -ENOMEM;
    }
    i686_child_context(child, ctx);
    reset_clone_altstack(child, flags);
    /* A copied ctx must not inherit the parent's exit coordination: the
     * child starts with no pending signals, no robust list, and a
     * clear_child_tid only when CLONE_CHILD_CLEARTID was passed (else
     * the child would clear the parent's TID word on exit). */
    child->robust_list_head = 0U;
    child->robust_list_len = 12U;
    child->clear_child_tid =
        ((flags & I686_CLONE_CHILD_CLEARTID) != 0U) ? child_tid : 0U;
    /* C2-2: the parent's IBTC/RAS cache host pointers must not leak into
     * the child.  The child owns a separate __thread translation cache
     * and IBTC epoch space; an inherited {key, host_code, entry} tuple
     * would dispatch the child into a parent block that a later parent
     * eviction munmaps (and the host address may be reused for an
     * unrelated block).  Start the child with cold predictor state. */
    memset(child->ibtc, 0, sizeof(child->ibtc));
    memset(child->ras, 0, sizeof(child->ras));
    child->ras_top = 0U;
    child->is_thread_clone = true;
    if (newsp) child->gpr[I686_REG_ESP] = newsp;
    child->gpr[I686_REG_EAX] = 0U;
    child->eip = child_eip;
    /* Threads share the thread group: getpid() reports the tgid (the
     * process's live pid), not the thread's tid. */
    child->host_tid = (int)getpid();
    ca->ctx = child;
    ca->parent_tid_va = 0U;
    ca->child_tid_va = 0U;
    ca->host_tid = 0U;
    ca->ready = 0;
    ca->registered = 0;
    if (pthread_mutex_init(&ca->mtx, NULL) != 0) {
        free(child);
        free(ca);
        return -ENOMEM;
    }
    if (pthread_cond_init(&ca->cond, NULL) != 0) {
        (void)pthread_mutex_destroy(&ca->mtx);
        free(child);
        free(ca);
        return -ENOMEM;
    }

    if (flags & I686_CLONE_SETTLS) i686_clone_tls_apply(child, &tls);
    if ((flags & I686_CLONE_PARENT_SETTID) != 0U && parent_tid != 0U) {
        ca->parent_tid_va = parent_tid;
    }
    if ((flags & I686_CLONE_CHILD_SETTID) != 0U && child_tid != 0U) {
        ca->child_tid_va = child_tid;
    }
    /* child->clear_child_tid was reset right after the memcpy above:
     * present only when CLONE_CHILD_CLEARTID was passed. */

    if (!thread_registry_reserve()) {
        (void)pthread_mutex_destroy(&ca->mtx);
        (void)pthread_cond_destroy(&ca->cond);
        free(child); free(ca);
        return -11; /* Linux EAGAIN */
    }

#ifndef I686RT_NO_DBT
    {
        extern void i686_dbt_enable_tso(void);
        i686_dbt_enable_tso();
    }
#endif
    {
        int crc = i686_resources_thread(&ca->resources, flags);
        if (!crc && pthread_create(&th, NULL, thread_entry, ca)) {
            i686_resources_release(ca->resources);
            crc = -ENOMEM;
        }
        if (crc != 0) {
            thread_registry_unreserve();
            (void)pthread_mutex_destroy(&ca->mtx);
            (void)pthread_cond_destroy(&ca->cond);
            free(child); free(ca);
            return crc;
        }
    }
    (void)pthread_mutex_lock(&ca->mtx);
    while (ca->ready == 0) {
        (void)pthread_cond_wait(&ca->cond, &ca->mtx);
    }
    r_val = ca->host_tid;
    thread_registry_commit(child, r_val, th);
    if (ca->parent_tid_va != 0U) {
        (void)i686_copy_to_guest(ctx, ca->parent_tid_va, &r_val, 4U);
    }
    ca->registered = 1;
    (void)pthread_cond_signal(&ca->cond);
    (void)pthread_mutex_unlock(&ca->mtx);
    pthread_detach(th);
    return (int64_t)r_val; /* parent sees the child's host tid */
}

#if defined(__APPLE__) && !defined(I686RT_NO_DBT)
extern void i686_dbt_fork_prepare(void);
extern void i686_dbt_fork_finish(void);
#endif

/* Global fork lock order (I686-R4-1): VM spinlock > registry >
 * futex > subpage > Darwin JIT. fork_prepare nests in that order; the futex and
 * subpage pair inside i686_vm32_fork_prepare nests futex-outer to match
 * FUTEX_WAIT/FUTEX_CMP_REQUEUE (futex held across the subpage healing
 * window). Truncate/pwrite paths nest VM-outer/subpage-inner and never
 * take the futex lock, so no cycle exists. */
static void fork_prepare(void)
{
    extern void i686_vm32_fork_prepare(void);
    i686_clone_vm_fork_prepare();
    (void)pthread_mutex_lock(&s_registry_lock);
    i686_gsig_fork_prepare();
    i686_vm32_fork_prepare();
#if defined(__APPLE__) && !defined(I686RT_NO_DBT)
    i686_dbt_fork_prepare();
#endif
}

static void fork_parent(void)
{
    extern void rt32_vm_fork_parent(void);
    extern void i686_vm32_fork_parent(void);
#if defined(__APPLE__) && !defined(I686RT_NO_DBT)
    i686_dbt_fork_finish();
#endif
    i686_vm32_fork_parent();
    (void)pthread_mutex_unlock(&s_registry_lock);
    i686_clone_vm_fork_finish(NULL, false);
    rt32_vm_fork_parent();
}

static void fork_child(void)
{
    extern void rt32_vm_fork_child(void);
    extern void i686_vm32_fork_child(void);
    extern void i686_aot_fork_child(void);
#if defined(__APPLE__) && !defined(I686RT_NO_DBT)
    i686_dbt_fork_finish();
#endif
    i686_ctx_t *surviving;
    i686_clone_vm_fork_finish(i686_current_ctx(), true);
    rt32_vm_fork_child();
    i686_vm32_fork_child();
    i686_resources_child();
    i686_gsig_fork_child();
    i686_aot_fork_child();
    /* fork_prepare holds the registry lock in the surviving thread; unlock
     * before destroy/init (I686-R9-9). The lock is retaken below. */
    (void)pthread_mutex_unlock(&s_registry_lock);
    (void)pthread_mutex_destroy(&s_registry_lock);
    (void)pthread_mutex_init(&s_registry_lock, NULL);
    surviving = i686_current_ctx();
    (void)pthread_mutex_lock(&s_registry_lock);
    for (size_t i = 0; i < s_registry_n; ++i)
        i686_pending_drop_locked(s_registry[i].ctx, 0);
    s_registry_n = 0;
    s_registry_reserved = 0;
    s_retire_owner = NULL;
    s_group_exiting = false;
    s_empty = (pthread_cond_t)PTHREAD_COND_INITIALIZER;
    if (surviving != NULL) {
        if (atomic_load(&s_signal_leader) != surviving)
            atomic_store(&s_signal_leader, NULL);
        surviving->exec_retire = 0;
        register_leader_locked(surviving);
        surviving->clear_child_tid = 0U;
        surviving->robust_list_head = 0;
        surviving->robust_list_len = 12;
        i686_pending_drop_locked(surviving, 0);
    }
    (void)pthread_mutex_unlock(&s_registry_lock);
}

static pthread_once_t s_fork_once = PTHREAD_ONCE_INIT;

static void fork_register(void)
{
    (void)pthread_atfork(fork_prepare, fork_parent, fork_child);
}

void i686_threads_main_init(i686_ctx_t *ctx)
{
    extern void i686_sys_register(long, int64_t (*)(i686_ctx_t *));
    (void)pthread_once(&s_fork_once, fork_register);
    s_thread_ctx = ctx;
    ctx->robust_list_len = 12;
    (void)pthread_once(&s_wake_once, wake_sig_install);
    atomic_store(&s_alarm_thread, pthread_self());
    atomic_store(&s_signal_leader, ctx);
    (void)pthread_mutex_lock(&s_registry_lock);
    register_leader_locked(ctx);
    (void)pthread_mutex_unlock(&s_registry_lock);
    i686_sys_register(120 /* clone */, r_clone);
}
