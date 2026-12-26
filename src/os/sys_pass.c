/*
 * src/os/sys_pass.c — process syscalls + layout-neutral passthroughs (L2f)
 *
 * Copyright 2026 Moritz Angermann <moritz@zw3rk.com>, zw3rk pte. ltd.
 * SPDX-License-Identifier: Apache-2.0
 */

#include "os/host_errno.h"
#include "sys_pass_internal.h"
#include "syscalls_i386_nr.h"
#include "os/wake_signal.h"
#include "os/backend_futex_time.h"
#ifdef __linux__
#include <setjmp.h>
#include <stdatomic.h>
#endif

#include <pthread.h>

/* rt_sigaction store: guest kernel sigaction (20 B, structs_i386.h
 * i686_sigaction_t) per signum 1..64.
 *
 * I686-R4-6: concurrent delivery threads retained pointers to one static
 * scratch action while another thread's delivery overwrote it, and
 * rt_sigaction raced delivery's unsynchronized reads. Every consumer now
 * takes a snapshot into caller-owned storage under s_sigact_mtx; the
 * async-signal host bridge (host_sigalrm_handler) reads only the handler
 * word via lock-free atomics. The child side of fork() reinitializes the
 * mutex (i686_gsig_fork_child, called from clone.c) since a dead thread
 * may hold it. */
static struct {
    uint32_t handler;
    uint32_t flags;
    uint32_t restorer;
    uint64_t mask;
} s_sigact[65];

static pthread_mutex_t s_sigact_mtx = PTHREAD_MUTEX_INITIALIZER;

uint64_t i686_sigmask_get(void);

struct i686_gsigaction {
    uint32_t handler;
    uint32_t flags;
    uint32_t restorer;
    uint32_t mask[2];
};

/* Snapshot one action into caller-owned storage. Returns 0 on success,
 * -1 for a bad signum or NULL out. */
int i686_gsig_snapshot(int signum, struct i686_gsigaction *out)
{
    if (signum < 1 || signum > 64 || out == NULL) {
        return -1;
    }
    (void)pthread_mutex_lock(&s_sigact_mtx);
    out->handler = s_sigact[signum].handler;
    out->flags = s_sigact[signum].flags;
    out->restorer = s_sigact[signum].restorer;
    memcpy(out->mask, &s_sigact[signum].mask, sizeof(out->mask));
    (void)pthread_mutex_unlock(&s_sigact_mtx);
    return 0;
}

/* Snapshot one action for delivery, applying SA_RESETHAND one-shot reset
 * (handler back to SIG_DFL) BEFORE the frame is built so a nested
 * delivery for the same signal sees the reset disposition. The returned
 * snapshot carries the pre-reset handler the frame must install.
 * SIG_IGN dispositions are never reset. Returns 0 on success, -1 for a
 * bad signum or NULL out. */
int i686_gsig_consume_oneshot(int signum, struct i686_gsigaction *out)
{
    if (signum < 1 || signum > 64 || out == NULL) {
        return -1;
    }
    (void)pthread_mutex_lock(&s_sigact_mtx);
    out->handler = s_sigact[signum].handler;
    out->flags = s_sigact[signum].flags;
    out->restorer = s_sigact[signum].restorer;
    memcpy(out->mask, &s_sigact[signum].mask, sizeof(out->mask));
    if (out->handler != 0U && out->handler != 1U &&
        (out->flags & 0x80000000U) != 0U) {
        __atomic_store_n(&s_sigact[signum].handler, 0U, __ATOMIC_RELEASE);
    }
    (void)pthread_mutex_unlock(&s_sigact_mtx);
    return 0;
}

void i686_gsig_fork_child(void);
void i686_gsig_fork_child(void)
{
    (void)pthread_mutex_destroy(&s_sigact_mtx);
    (void)pthread_mutex_init(&s_sigact_mtx, NULL);
}

int i686_gsig_is_ignored(int signum);
int i686_gsig_is_ignored(int signum)
{
    uint32_t h;
    if (signum < 1 || signum > 64) {
        return 0;
    }
    h = __atomic_load_n(&s_sigact[signum].handler, __ATOMIC_ACQUIRE);
    return (h == 1U);
}

uint32_t i686_gsig_handler_raw(int signum);
uint32_t i686_gsig_handler_raw(int signum)
{
    if (signum < 1 || signum > 64) {
        return 0U;
    }
    return __atomic_load_n(&s_sigact[signum].handler, __ATOMIC_ACQUIRE);
}

void i686_gsig_exec_reset(void);
void i686_gsig_exec_reset(void)
{
    int s;
    (void)pthread_mutex_lock(&s_sigact_mtx);
    for (s = 1; s <= 64; s++) {
        uint32_t h = __atomic_load_n(&s_sigact[s].handler, __ATOMIC_RELAXED);
        if (h == 1U) {
            continue;
        }
        __atomic_store_n(&s_sigact[s].handler, 0U, __ATOMIC_RELAXED);
        s_sigact[s].flags = 0U;
        s_sigact[s].restorer = 0U;
        s_sigact[s].mask = 0ULL;
    }
    (void)pthread_mutex_unlock(&s_sigact_mtx);
}

/* prctl PR_{GET,SET}_NAME: TASK_COMM_LEN = 16 NUL-padded bytes. */
static char s_comm[16];

static long sys_rt_sigaction(i686_ctx_t *ctx, uint32_t sig, uint32_t act_va,
                             uint32_t oldact_va, uint32_t sigsetsize)
{
    uint8_t staged[20];
    int have_staged = 0;
    if (sigsetsize != 8U || sig == 0U || sig > 64U) {
        return -EINVAL;
    }
    if (act_va != 0U && (sig == 9U || sig == 19U)) {
        return -EINVAL; /* SIGKILL/SIGSTOP dispositions are immutable */
    }
    if (act_va != 0U) {
        if (guest_ptr_bad(act_va) ||
            i686_copy_from_guest(ctx, staged, act_va, sizeof staged) != 0) {
            return -EFAULT;
        }
        have_staged = 1;
    }
    if (oldact_va != 0U) {
        uint8_t old[20];
        uint32_t h;
        (void)pthread_mutex_lock(&s_sigact_mtx);
        h = __atomic_load_n(&s_sigact[sig].handler, __ATOMIC_ACQUIRE);
        wr_le32(old + 0U, h);
        wr_le32(old + 4U, s_sigact[sig].flags);
        wr_le32(old + 8U, s_sigact[sig].restorer);
        memcpy(old + 12U, &s_sigact[sig].mask, 8U);
        (void)pthread_mutex_unlock(&s_sigact_mtx);
        if (guest_ptr_bad(oldact_va) ||
            i686_copy_to_guest(ctx, oldact_va, old, sizeof old) != 0) {
            return -EFAULT;
        }
    }
    if (have_staged) {
        /* The handler word is read lock-free elsewhere, so every write
         * uses an atomic store (I686-R4-6). */
        uint32_t h = rd_le32(staged + 0U);
        (void)pthread_mutex_lock(&s_sigact_mtx);
        __atomic_store_n(&s_sigact[sig].handler, h, __ATOMIC_RELEASE);
        s_sigact[sig].flags    = rd_le32(staged + 4U);
        s_sigact[sig].restorer = rd_le32(staged + 8U);
        memcpy(&s_sigact[sig].mask, staged + 12U, 8U);
        (void)pthread_mutex_unlock(&s_sigact_mtx);
    }
    return 0;
}

static long sys_rt_sigprocmask(i686_ctx_t *ctx, uint32_t how, uint32_t set_va,
                               uint32_t oldset_va, uint32_t sigsetsize)
{
    uint8_t staged[8];
    int have_staged = 0;
    if (sigsetsize != 8U) {
        return -EINVAL;
    }
    if (set_va != 0U) {
        if (guest_ptr_bad(set_va) ||
            i686_copy_from_guest(ctx, staged, set_va, sizeof staged) != 0) {
            return -EFAULT;
        }
        have_staged = 1;
    }
    if (oldset_va != 0U) {
        uint8_t old[8];
        uint64_t cur =
            __atomic_load_n(&ctx->sig_mask, __ATOMIC_SEQ_CST);
        memcpy(old, &cur, 8U);
        if (guest_ptr_bad(oldset_va) ||
            i686_copy_to_guest(ctx, oldset_va, old, sizeof old) != 0) {
            return -EFAULT;
        }
    }
    if (have_staged) {
        uint64_t m;
        memcpy(&m, staged, 8U);
        m &= ~((1ULL << 8) | (1ULL << 18)); /* SIGKILL/SIGSTOP not blockable */
        switch (how) {
        case 0U: /* SIG_BLOCK */
            (void)__atomic_fetch_or(&ctx->sig_mask, m,
                                    __ATOMIC_SEQ_CST);
            break;
        case 1U: /* SIG_UNBLOCK */
            (void)__atomic_fetch_and(&ctx->sig_mask, ~m,
                                     __ATOMIC_SEQ_CST);
            break;
        case 2U: /* SIG_SETMASK */
            __atomic_store_n(&ctx->sig_mask, m, __ATOMIC_SEQ_CST);
            break;
        default:
            return -EINVAL;
        }
    }
    return 0;
}

static long sys_rt_sigpending(i686_ctx_t *ctx, uint32_t set_va, uint32_t sigsetsize)
{
    uint8_t out[8];

    if (sigsetsize != 8U) {
        return -EINVAL;
    }
    {
        uint64_t pend =
            __atomic_load_n(&ctx->pending_signals, __ATOMIC_SEQ_CST) &
            ctx->sig_mask;
        memcpy(out, &pend, sizeof out);
    }
    if (guest_ptr_bad(set_va) ||
        i686_copy_to_guest(ctx, set_va, out, sizeof out) != 0) {
        return -EFAULT;
    }
    return 0;
}

static long sys_sigaltstack(i686_ctx_t *ctx, uint32_t ss_va, uint32_t old_ss_va)
{
    uint8_t staged[SS_];
    int have_staged = 0;
    /* Snapshot the old stack first: the cross-sibling rule is old-before-
     * overwrite, so overlapping ss/old_ss guest pointers cannot corrupt
     * the reported state. Nothing below mutates ctx until commit. */
    uint32_t old_sp = ctx->altstack_sp;
    uint32_t old_size = ctx->altstack_size;
    uint32_t old_flags = ctx->altstack_flags;
    if (ctx->altstack_onstack != 0U) {
        old_flags |= 0x1U;
    }
    if (ss_va != 0U) {
        uint32_t flags;
        uint32_t size;
        if (guest_ptr_bad(ss_va) ||
            i686_copy_from_guest(ctx, staged, ss_va, sizeof staged) != 0) {
            return -EFAULT;
        }
        if (((ctx->altstack_flags & 1U) != 0U) ||
            ctx->altstack_onstack != 0U) {
            return -EPERM; /* already executing on the alternate stack */
        }
        flags = rd_le32(staged + 4U);
        size = rd_le32(staged + 8U);
        if ((flags & ~(2U | 0x80000000U)) != 0U) {
            return -EINVAL; /* unknown ss_flags (incl. SS_ONSTACK input) */
        }
        if ((flags & 2U) == 0U && size < 2048U) {
            return -ENOMEM; /* ss_size < MINSIGSTKSZ */
        }
        have_staged = 1;
    }
    if (old_ss_va != 0U) {
        uint8_t old[SS_];
        wr_le32(old + 0U, old_sp);
        wr_le32(old + 4U, old_flags);
        wr_le32(old + 8U, old_size);
        if (guest_ptr_bad(old_ss_va) ||
            i686_copy_to_guest(ctx, old_ss_va, old, sizeof old) != 0) {
            return -EFAULT;
        }
    }
    if (have_staged) {
        uint32_t flags = rd_le32(staged + 4U);
        if ((flags & 2U) != 0U) {
            ctx->altstack_sp    = 0U;
            ctx->altstack_flags = 2U;
            ctx->altstack_size  = 0U;
        } else {
            ctx->altstack_sp    = rd_le32(staged + 0U);
            ctx->altstack_flags = flags;
            ctx->altstack_size  = rd_le32(staged + 8U);
        }
    }
    return 0;
}

static long sys_prctl(i686_ctx_t *ctx, uint32_t option, uint32_t arg2)
{
    if (option == (uint32_t)PR_SET_NAME_) {
        if (guest_ptr_bad(arg2) ||
            i686_copy_from_guest(ctx, s_comm, arg2, sizeof s_comm) != 0) {
            return -EFAULT;
        }
        return 0;
    }
    if (option == (uint32_t)PR_GET_NAME_) {
        char name[16];
        memcpy(name, s_comm, sizeof name);
        if (guest_ptr_bad(arg2) ||
            i686_copy_to_guest(ctx, arg2, name, sizeof name) != 0) {
            return -EFAULT;
        }
        return 0;
    }
    return -EINVAL;
}

static long sys_set_tid_address(i686_ctx_t *ctx, uint32_t tidptr_va)
{
    uint32_t prev = ctx->clear_child_tid;
    ctx->clear_child_tid = tidptr_va;
    return (long)prev;
}

static long sys_personality(i686_ctx_t *ctx, uint32_t persona)
{
    uint32_t old = ctx->linux_personality;
    if (persona == UINT32_MAX) return old;
    if (persona & ~I686_PERSONA_3GB) return -EINVAL;
    ctx->linux_personality = persona;
    return old;
}

#ifdef __linux__
/* There is no futex equivalent of pselect's atomic mask swap. Arm a
 * checkpoint before checking the pending bit. While armed, execute
 * only lock-free loads and the raw wait syscall. A wake in the gap
 * between those loads and kernel entry takes the same path as EINTR.
 * Never jump over a VM lock, queue registration or libc cleanup. */
static _Thread_local _Atomic(sigjmp_buf *) s_wait_env;

void i686_interrupt_native_futex(void)
{
    sigjmp_buf *env = atomic_exchange(&s_wait_env, NULL);
    if (env) siglongjmp(*env, 1);
}

static long native_wait_once(i686_ctx_t *ctx, void *addr, uint32_t op,
                             uint32_t val, const struct timespec *timeout,
                             uint32_t bitset)
{
    sigjmp_buf env;
    if (sigsetjmp(env, 1)) return -EINTR;
    atomic_store(&s_wait_env, &env);
    if (i686_wait_interrupted(ctx)) {
        atomic_store(&s_wait_env, NULL);
        return -EINTR;
    }
    long result = syscall(SYS_futex, addr, op, val, timeout, NULL, bitset);
    atomic_store(&s_wait_env, NULL);
    return result < 0 ? i686_host_error(errno) : result;
}

static long native_wait(i686_ctx_t *ctx, uint32_t va, uint32_t op,
                        uint32_t val, const struct timespec *timeout,
                        uint32_t bitset)
{
    /* A masked or ignored host alarm may also interrupt this thread.
     * Convert relative waits once so retries preserve the original end. */
    struct timespec deadline;
    if ((op & FUTEX_CMD_MASK_) == FUTEX_WAIT_) {
        if (op & FUTEX_CLOCK_REALTIME_) return -38;
        if (timeout) {
            int err = futex_deadline(timeout, 0, CLOCK_MONOTONIC, &deadline);
            if (err) return err;
            timeout = &deadline;
            op |= FUTEX_WAIT_BITSET_;
            bitset = UINT32_MAX;
        }
    } else if (!bitset) return -EINVAL;
    long rc;
    do {
        rc = native_wait_once(ctx, i686_guest_ptr(ctx, va), op, val, timeout, bitset);
    } while (rc == -EINTR && !i686_wait_interrupted(ctx));
    return rc;
}
#endif

static long sys_futex(i686_ctx_t *ctx, uint32_t uaddr, uint32_t op, uint32_t val, bool time64)
{
    extern int i686_subpage_range_ok(const i686_ctx_t *, uint32_t, uint64_t, uint8_t);
    extern long i686_vm32_futex(i686_ctx_t *, uint32_t, uint32_t, uint32_t,
                                const struct timespec *, uint32_t, uint32_t,
                                uint32_t);
    static const uint32_t timeout_cmds =
        (1u << FUTEX_WAIT_) | (1u << FUTEX_LOCK_PI_) |
        (1u << FUTEX_WAIT_BITSET_) | (1u << FUTEX_WAIT_REQUEUE_PI_) |
        (1u << FUTEX_LOCK_PI2_);
    static const uint32_t uaddr2_cmds =
        (1u << FUTEX_REQUEUE_) | (1u << FUTEX_CMP_REQUEUE_) |
        (1u << FUTEX_WAKE_OP_) | (1u << FUTEX_WAIT_REQUEUE_PI_) |
        (1u << FUTEX_CMP_REQUEUE_PI_);
    static const uint32_t val2_cmds =
        (1u << FUTEX_REQUEUE_) | (1u << FUTEX_CMP_REQUEUE_) |
        (1u << FUTEX_WAKE_OP_) | (1u << FUTEX_CMP_REQUEUE_PI_);
    uint32_t cmd = op & FUTEX_CMD_MASK_;
    uint32_t utime_va = ctx->gpr[I686_REG_ESI];
    uint32_t uaddr2_va = ctx->gpr[I686_REG_EDI];
    uint32_t val3 = ctx->gpr[I686_REG_EBP];
    struct timespec ts;
    void *arg4;
    void *huaddr2 = NULL;
    long rc;

    if (guest_ptr_bad(uaddr)) {
        return -EFAULT;
    }
    if (ctx->vm_regime == I686_VM_REGIME_A2 && ctx->vm_host_page > 4096u &&
        i686_subpage_range_ok(ctx, uaddr, 4u, 0x01u) == 0) {
        return -EFAULT;
    }
    arg4 = NULL;
    if (cmd < 32u && ((timeout_cmds >> cmd) & 1u) != 0u && utime_va != 0U) {
        if (time64) {
            /* Linux __kernel_timespec: two 64-bit fields on i386. */
            int64_t gts[2];
            if (i686_copy_from_guest(ctx, gts, utime_va, sizeof gts)) return -EFAULT;
            ts.tv_sec = (time_t)gts[0];
            ts.tv_nsec = (long)(uint32_t)gts[1]; /* compat ignores upper pad */
        } else {
            int32_t gts[2];
            if (i686_copy_from_guest(ctx, gts, utime_va, sizeof gts)) return -EFAULT;
            ts.tv_sec = (time_t)gts[0];
            ts.tv_nsec = (long)gts[1];
        }
        arg4 = &ts;
    } else if (cmd < 32u && ((val2_cmds >> cmd) & 1u) != 0u) {
        arg4 = (void *)(uintptr_t)ctx->gpr[I686_REG_ESI];
    }
    if (cmd < 32u && ((uaddr2_cmds >> cmd) & 1u)) {
        if (guest_ptr_bad(uaddr2_va)) {
            return -EFAULT;
        }
        if (ctx->vm_regime == I686_VM_REGIME_A2 && ctx->vm_host_page > 4096u &&
            i686_subpage_range_ok(ctx, uaddr2_va, 4u, 0x01u) == 0) {
            return -EFAULT;
        }
        huaddr2 = i686_guest_ptr(ctx, uaddr2_va);
    }
#ifdef __linux__
    if (ctx->vm_regime == I686_VM_REGIME_A2 && ctx->vm_host_page > 4096u) {
        const struct timespec *tp =
            (cmd < 32u && ((timeout_cmds >> cmd) & 1u) != 0u && utime_va != 0U)
                ? &ts
                : NULL;
        rc = i686_vm32_futex(ctx, uaddr, op, val, tp,
                             ctx->gpr[I686_REG_ESI], uaddr2_va, val3);
    } else if (cmd == FUTEX_WAIT_ || cmd == FUTEX_WAIT_BITSET_) {
        rc = native_wait(ctx, uaddr, op, val, arg4, val3);
    } else {
        rc = (long)syscall(SYS_futex, i686_guest_ptr(ctx, uaddr),
                           (unsigned int)op, (unsigned int)val, arg4,
                           huaddr2, (unsigned int)val3);
        if (rc < 0) {
            rc = i686_host_error(errno);
        }
    }
#else
    (void)huaddr2;
    (void)arg4; /* timeout/val2 words are consumed via ts/ESI above */
    {
        const struct timespec *tp =
            (cmd < 32u && ((timeout_cmds >> cmd) & 1u) != 0u && utime_va != 0U)
                ? &ts
                : NULL;
        rc = i686_vm32_futex(ctx, uaddr, op, val, tp,
                             ctx->gpr[I686_REG_ESI], uaddr2_va, val3);
    }
#endif
    return rc;
}

static int64_t r_rt_sigaction(i686_ctx_t *ctx)
{
    return sys_rt_sigaction(ctx, ctx->gpr[I686_REG_EBX], ctx->gpr[I686_REG_ECX],
                            ctx->gpr[I686_REG_EDX], ctx->gpr[I686_REG_ESI]);
}

static int64_t r_rt_sigprocmask(i686_ctx_t *ctx)
{
    return sys_rt_sigprocmask(ctx, ctx->gpr[I686_REG_EBX], ctx->gpr[I686_REG_ECX],
                              ctx->gpr[I686_REG_EDX], ctx->gpr[I686_REG_ESI]);
}

static int64_t r_rt_sigpending(i686_ctx_t *ctx)
{
    return sys_rt_sigpending(ctx, ctx->gpr[I686_REG_EBX], ctx->gpr[I686_REG_ECX]);
}

static int64_t r_sigaltstack(i686_ctx_t *ctx)
{
    return sys_sigaltstack(ctx, ctx->gpr[I686_REG_EBX], ctx->gpr[I686_REG_ECX]);
}

static int64_t r_prctl(i686_ctx_t *ctx)
{
    return sys_prctl(ctx, ctx->gpr[I686_REG_EBX], ctx->gpr[I686_REG_ECX]);
}

static int64_t r_set_tid_address(i686_ctx_t *ctx)
{
    return sys_set_tid_address(ctx, ctx->gpr[I686_REG_EBX]);
}

static int64_t r_personality(i686_ctx_t *ctx)
{
    return sys_personality(ctx, ctx->gpr[I686_REG_EBX]);
}

static int64_t r_futex(i686_ctx_t *ctx)
{
    return sys_futex(ctx, ctx->gpr[I686_REG_EBX], ctx->gpr[I686_REG_ECX],
                     ctx->gpr[I686_REG_EDX], false);
}

static int64_t r_futex_time64(i686_ctx_t *ctx)
{
    return sys_futex(ctx, ctx->gpr[I686_REG_EBX], ctx->gpr[I686_REG_ECX],
                     ctx->gpr[I686_REG_EDX], true);
}

void i686_syscalls_pass_init(void)
{
    i686_sys_register(NR_open, i686_pass_r_open);
    i686_sys_register(NR_openat, i686_pass_r_openat);
    i686_sys_register(NR_writev, i686_pass_r_writev);
    i686_sys_register(NR_readv, i686_pass_r_readv);
    i686_sys_register(NR_close, i686_pass_r_close);
    i686_sys_register(NR_readlink, i686_pass_r_readlink);
    i686_sys_register(NR_lseek, i686_pass_r_lseek);
    i686_sys_register(NR__llseek, i686_pass_r_llseek);
    i686_sys_register(NR_unlink, i686_pass_r_unlink);
    i686_sys_register(NR_rmdir, i686_pass_r_rmdir);
    i686_sys_register(NR_mkdir, i686_pass_r_mkdir);
    i686_sys_register(NR_rename, i686_pass_r_rename);
    i686_sys_register(NR_link, i686_pass_r_link);
    i686_sys_register(NR_symlink, i686_pass_r_symlink);
    i686_sys_register(NR_chmod, i686_pass_r_chmod);
    i686_sys_register(NR_fchmod, i686_pass_r_fchmod);
    i686_sys_register(NR_lchown, i686_pass_r_lchown);
    i686_sys_register(NR_chown, i686_pass_r_chown);
    i686_sys_register(NR_fchown, i686_pass_r_fchown);
    i686_sys_register(NR_lchown32, i686_pass_r_lchown32);
    i686_sys_register(NR_chown32, i686_pass_r_chown32);
    i686_sys_register(NR_fchown32, i686_pass_r_fchown32);
    i686_sys_register(NR_fchmodat, i686_pass_r_fchmodat);
    i686_sys_register(NR_fchownat, i686_pass_r_fchownat);
    i686_sys_register(NR_access, i686_pass_r_access);
    i686_sys_register(NR_faccessat, i686_pass_r_faccessat);
    i686_sys_register(NR_chdir, i686_pass_r_chdir);
    i686_sys_register(NR_fchdir, i686_pass_r_fchdir);
    i686_sys_register(NR_getcwd, i686_pass_r_getcwd);
    i686_sys_register(NR_getppid, i686_pass_r_getppid);
    i686_sys_register(NR_getuid, i686_pass_r_getuid);
    i686_sys_register(NR_getuid32, i686_pass_r_getuid32);
    i686_sys_register(NR_getgid, i686_pass_r_getgid);
    i686_sys_register(NR_getgid32, i686_pass_r_getgid32);
    i686_sys_register(NR_geteuid, i686_pass_r_geteuid);
    i686_sys_register(NR_geteuid32, i686_pass_r_geteuid32);
    i686_sys_register(NR_getegid, i686_pass_r_getegid);
    i686_sys_register(NR_getegid32, i686_pass_r_getegid32);
    i686_sys_register(NR_setuid, i686_pass_r_setuid);
    i686_sys_register(NR_setuid32, i686_pass_r_setuid32);
    i686_sys_register(NR_setgid, i686_pass_r_setgid);
    i686_sys_register(NR_setgid32, i686_pass_r_setgid32);
    i686_sys_register(NR_setgroups, i686_pass_r_setgroups16);
    i686_sys_register(NR_setgroups32, i686_pass_r_setgroups32);
    i686_sys_register(NR_getgroups, i686_pass_r_getgroups16);
    i686_sys_register(NR_getgroups32, i686_pass_r_getgroups32);
    i686_sys_register(NR_umask, i686_pass_r_umask);
    i686_sys_register(NR_dup, i686_pass_r_dup);
    i686_sys_register(NR_dup2, i686_pass_r_dup2);
    i686_sys_register(NR_dup3, i686_pass_r_dup3);
    i686_sys_register(NR_pipe, i686_pass_r_pipe);
    i686_sys_register(NR_pipe2, i686_pass_r_pipe2);
    i686_sys_register(NR_pread64, i686_pass_r_pread64);
    i686_sys_register(NR_pwrite64, i686_pass_r_pwrite64);
    i686_sys_register(NR_ftruncate64, i686_pass_r_ftruncate64);
    i686_sys_register(NR_ioctl, i686_pass_r_ioctl);
    i686_sys_register(NR_munmap, i686_pass_r_munmap);
    i686_sys_register(NR_mprotect, i686_pass_r_mprotect);
    i686_sys_register(NR_mremap, i686_pass_r_mremap);
    i686_sys_register(NR_msync, i686_pass_r_msync);
    i686_sys_register(NR_rt_sigaction, r_rt_sigaction);
    i686_sys_register(NR_rt_sigprocmask, r_rt_sigprocmask);
    i686_sys_register(NR_rt_sigpending, r_rt_sigpending);
    i686_sys_register(NR_sigaltstack, r_sigaltstack);
    i686_sys_register(NR_prctl, r_prctl);
    i686_sys_register(NR_set_tid_address, r_set_tid_address);
    i686_sys_register(NR_personality, r_personality);
    i686_sys_register(NR_futex, r_futex);
    i686_sys_register(I686__NR_futex_time64, r_futex_time64);
    /* Registered last so the *at()/extra tables win on any overlap;
     * verified disjoint from the handlers above (no shared NR). */
    i686_syscalls_at_init();
    i686_syscalls_extra_init();
}

uint64_t i686_sigmask_get(void)
{
    i686_ctx_t *ctx = i686_current_ctx();
    if (ctx == NULL) {
        return 0ULL;
    }
    return __atomic_load_n(&ctx->sig_mask, __ATOMIC_SEQ_CST);
}
