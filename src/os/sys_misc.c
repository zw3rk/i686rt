/*
 * src/os/sys_misc.c — Phase 2 lane L2e syscall marshalling module
 *
 * Copyright 2026 Moritz Angermann <moritz@zw3rk.com>, zw3rk pte. ltd.
 * SPDX-License-Identifier: Apache-2.0
 *
 * Owns the misc set: select(82)/_newselect(142), epoll_create(254)/
 * epoll_ctl(255)/epoll_wait(256)/epoll_pwait(319), flock(143),
 * fcntl(55)/fcntl64(221), getrlimit(76)/setrlimit(75)/ugetrlimit(191)/
 * prlimit64(340), sysinfo(116), old mmap(90) and madvise(219).
 */

#include "os/host_errno.h"
#include "sys_misc_internal.h"
#include "rt32/rt32_vm_internal.h"
#include "os/wake_signal.h"
#include <pthread.h>

/* Guest MAP_* -> host MAP_*: identical bits; x86-only hints stripped.
 * File-local for now (shared export deferred per the lane card). */
static uint32_t mmap_flags_to_host(uint32_t flags)
{
    return flags & ~(uint32_t)(I686_GM_32BIT_X86 | I686_GM_ABOVE4G_X86);
}

/* ------------------------------------------------------------------ */
/* Host call shims.  The Linux-only set (epoll, sysinfo, prlimit64) has */
/* macOS stand-ins so the module links into the host-native unit test;  */
/* those paths are never exercised by the test driver.                 */
/* ------------------------------------------------------------------ */

#ifdef __linux__

static int64_t host_epoll_create(int size)
{
    return fixup((int64_t)epoll_create(size));
}

static int64_t host_epoll_ctl(int epfd, int op, int fd, i686_host_epoll_event_t *events)
{
    return fixup((int64_t)epoll_ctl(epfd, op, fd, events));
}

static int64_t host_sysinfo(uint8_t *out112)
{
    struct sysinfo si;
    if (sysinfo(&si) != 0) {
        return i686_host_error(errno);
    }
    memcpy(out112, &si, I686_HOST_SYSINFO_SZ);
    return 0;
}

static int64_t host_prlimit64(int64_t pid, int resource, const uint8_t *new16,
                              uint8_t *old16)
{
    return fixup((int64_t)prlimit((pid_t)pid, resource,
                                  (const struct rlimit *)(const void *)new16,
                                  (struct rlimit *)(void *)old16));
}

#else /* !__linux__ (unit-test build host) */

static int64_t host_epoll_create(int size)
{
    (void)size;
    return i686_epoll_open(0);
}

static int64_t host_epoll_ctl(int epfd, int op, int fd, i686_host_epoll_event_t *events)
{
    int64_t handle = i686_epoll_acquire(epfd);
    if (handle < 0) return handle;
    int64_t rc = fd == epfd ? -EINVAL : rt_host_epoll_ctl(handle, op, fd, events);
    i686_epoll_release(handle);
    return rc;
}

static int64_t host_sysinfo(uint8_t *out112)
{
    (void)out112;
    return i686_host_error(ENOSYS);
}

static int64_t host_prlimit64(int64_t pid, int resource, const uint8_t *new16,
                              uint8_t *old16)
{
    if (pid && pid != getpid()) return i686_host_error(ENOSYS);
    struct rlimit r;
    if (old16) {
        if (getrlimit(resource, &r)) return i686_host_error(errno);
        wr_le64(old16, r.rlim_cur == RLIM_INFINITY ? UINT64_MAX : r.rlim_cur);
        wr_le64(old16 + 8, r.rlim_max == RLIM_INFINITY ? UINT64_MAX : r.rlim_max);
    }
    if (new16) {
        uint64_t cur = rd_le64(new16), max = rd_le64(new16 + 8);
        r.rlim_cur = cur == UINT64_MAX ? RLIM_INFINITY : cur;
        r.rlim_max = max == UINT64_MAX ? RLIM_INFINITY : max;
        if (setrlimit(resource, &r)) return i686_host_error(errno);
    }
    return 0;
}

#endif /* __linux__ */

/* ------------------------------------------------------------------ */
/* select / _newselect                                                  */
/* ------------------------------------------------------------------ */

/* Timeout layouts: select = timeval{i32,i32}; pselect6 = timespec
 * {i32,i32}; pselect6_time64 = timespec{i64,i64}. */
enum { SEL_TIMEVAL = 0, SEL_TS32 = 1, SEL_TS64 = 2 };

static int64_t do_select(i686_ctx_t *ctx, uint32_t n, uint32_t in_va,
                         uint32_t out_va, uint32_t exc_va, uint32_t tv_va,
                         int tmode, const sigset_t *waitmask)
{
    uint8_t gin[I686_FD_BYTES], gout[I686_FD_BYTES], gexc[I686_FD_BYTES];
    uint64_t hin[16], hout[16], hexc[16];
    struct timespec ts = {0, 0}, start = {0, 0};
    uint32_t orig_sec = 0u, orig_usec = 0u;
    int have_tv = (tv_va != 0u);
    int rc;
    int64_t ret;

    if ((int32_t)n < 0) {
        return -EINVAL;
    }
    if (n > I686_FD_SETSIZE) {
        n = I686_FD_SETSIZE; /* kernel clamps n to files->max_fds */
    }
    uint32_t nbytes = ((n + 31u) / 32u) * 4u; /* guest words covering n */

    if (in_va != 0u) {
        int e = i686_copy_from_guest(ctx, gin, in_va, nbytes);
        if (e != 0) return e;
    }
    if (out_va != 0u) {
        int e = i686_copy_from_guest(ctx, gout, out_va, nbytes);
        if (e != 0) return e;
    }
    if (exc_va != 0u) {
        int e = i686_copy_from_guest(ctx, gexc, exc_va, nbytes);
        if (e != 0) return e;
    }

    if (have_tv) {
        int64_t gsec, gfrac;
        int64_t fmax = (tmode == SEL_TIMEVAL) ? 999999 : 999999999;
        int e;

        if (tmode == SEL_TS64) {
            /* i386 64-bit-time struct timespec is {s64 sec; s32 nsec;
             * s32 pad}: +12..+15 is uninitialized padding, and the
             * kernel get_timespec64 compat path sign-extends tv_nsec
             * from the low 32-bit word, ignoring the padding. */
            int64_t w[2];

            e = i686_copy_from_guest(ctx, w, tv_va, sizeof(w));
            if (e != 0) return e;
            gsec = w[0];
            gfrac = (int64_t)(int32_t)(uint32_t)w[1];
        } else {
            int32_t w[2];

            e = i686_copy_from_guest(ctx, w, tv_va, sizeof(w));
            if (e != 0) return e;
            gsec = w[0];
            gfrac = w[1];
        }
        if (gsec < 0 || gfrac < 0 || gfrac > fmax) {
            return -EINVAL;
        }
        if (tmode != SEL_TIMEVAL) {
            gfrac /= 1000; /* keep the microsecond bookkeeping below */
        }
        if (gsec > 0x7fffffffLL) {
            gsec = 0x7fffffffLL; /* bookkeeping is 32-bit seconds */
        }
        orig_sec = (uint32_t)gsec;
        orig_usec = (uint32_t)gfrac;
        ts.tv_sec = (time_t)gsec;
        ts.tv_nsec = (long)gfrac * 1000L;
    }

    if (in_va != 0u) i686_fdset_g2h((uint8_t *)hin, gin, n);
    if (out_va != 0u) i686_fdset_g2h((uint8_t *)hout, gout, n);
    if (exc_va != 0u) i686_fdset_g2h((uint8_t *)hexc, gexc, n);

    if (have_tv && (orig_sec != 0u || orig_usec != 0u)) {
        (void)clock_gettime(CLOCK_MONOTONIC, &start);
    }
    rc = pselect((int)n,
                 (in_va != 0u) ? (fd_set *)(void *)hin : NULL,
                 (out_va != 0u) ? (fd_set *)(void *)hout : NULL,
                 (exc_va != 0u) ? (fd_set *)(void *)hexc : NULL,
                 have_tv ? &ts : NULL, waitmask);
    ret = (rc < 0) ? i686_host_error(errno) : (int64_t)rc;

    /* fd_set writeback: only on success (kernel skips it on error).
     * A failed copy-out must not report success with stale guest sets. */
    if (ret >= 0) {
        if (in_va != 0u) {
            i686_fdset_h2g(gin, (const uint8_t *)hin, n);
            if (i686_copy_to_guest(ctx, in_va, gin, nbytes) != 0) {
                return -(int64_t)EFAULT;
            }
        }
        if (out_va != 0u) {
            i686_fdset_h2g(gout, (const uint8_t *)hout, n);
            if (i686_copy_to_guest(ctx, out_va, gout, nbytes) != 0) {
                return -(int64_t)EFAULT;
            }
        }
        if (exc_va != 0u) {
            i686_fdset_h2g(gexc, (const uint8_t *)hexc, n);
            if (i686_copy_to_guest(ctx, exc_va, gexc, nbytes) != 0) {
                return -(int64_t)EFAULT;
            }
        }
    }

    /* Timeout writeback: remaining time, skipped for a zero timeout,
     * EFAULT-tolerant (kernel poll_select_finish). */
    if (have_tv && (orig_sec != 0u || orig_usec != 0u) &&
        (ret >= 0 || ret == -(int64_t)EINTR)) {
        struct timespec now;
        if (clock_gettime(CLOCK_MONOTONIC, &now) == 0) {
            int64_t elapsed_us = (int64_t)(now.tv_sec - start.tv_sec) * 1000000 +
                                 (int64_t)(now.tv_nsec - start.tv_nsec) / 1000;
            int64_t orig_us = (int64_t)orig_sec * 1000000 + (int64_t)orig_usec;
            int64_t rem = orig_us - elapsed_us;
            int64_t rs, rf;

            if (rem < 0) {
                rem = 0;
            }
            rs = rem / 1000000;
            rf = rem % 1000000;
            if (tmode != SEL_TIMEVAL) {
                rf *= 1000;
            }
            if (tmode == SEL_TS64) {
                int64_t w[2];

                w[0] = rs;
                w[1] = rf; /* rf in [0, 999999999): high word is zero,
                            * so the +12..+15 pad reads back zeroed */
                (void)i686_copy_to_guest(ctx, tv_va, w, sizeof(w));
            } else {
                int32_t w[2];

                w[0] = (int32_t)rs;
                w[1] = (int32_t)rf;
                (void)i686_copy_to_guest(ctx, tv_va, w, sizeof(w));
            }
        }
    }
    return ret;
}

static int64_t r_old_select(i686_ctx_t *ctx)
{
    i686_sel_args_t a;
    int e = i686_copy_from_guest(ctx, &a, ctx->gpr[I686_REG_EBX], sizeof(a));
    if (e != 0) return e;
    return do_select(ctx, a.n, a.inp, a.outp, a.exp, a.tvp, SEL_TIMEVAL, NULL);
}

static int64_t r_newselect(i686_ctx_t *ctx)
{
    return do_select(ctx, ctx->gpr[I686_REG_EBX], ctx->gpr[I686_REG_ECX],
                     ctx->gpr[I686_REG_EDX], ctx->gpr[I686_REG_ESI],
                     ctx->gpr[I686_REG_EDI], SEL_TIMEVAL, NULL);
}

/* pselect6 / pselect6_time64: EBX=n ECX=in EDX=out ESI=exc EDI=timespec,
 * EBP -> {sigmask_ptr, sigsetsize}. The temporary mask replaces the
 * guest mask for the wait. Host wake signals are blocked only during
 * preparation and restored atomically by pselect. */
#define PSEL_UNBLOCKABLE ((UINT64_C(1) << 8) | (UINT64_C(1) << 18))

/* True when a signal delivery round could consume a pending bit under
 * the given live mask (mirrors i686_deliver_pending's unblock check;
 * SIGKILL/SIGSTOP deliver regardless of mask). */
static int pselect_deliverable(const i686_ctx_t *ctx, uint64_t live_mask)
{
    uint64_t pend =
        __atomic_load_n(&ctx->pending_signals, __ATOMIC_SEQ_CST);

    if ((pend & PSEL_UNBLOCKABLE) != 0ULL) {
        return 1;
    }
    return (pend & ~live_mask) != 0ULL;
}

/* Stash the pre-swap mask for the sigframe and keep the temporary mask
 * live: the delivery check must see the signal unblocked (restoring old
 * first would re-block it and the handler would never run), while the
 * frame must save old so sigreturn restores it. */
static void pselect_stash_old(i686_ctx_t *ctx, uint64_t old)
{
    __atomic_store_n(&ctx->sig_pselect_oldmask, old, __ATOMIC_SEQ_CST);
    __atomic_store_n(&ctx->sig_pselect_oldmask_valid, 1U,
                     __ATOMIC_SEQ_CST);
}

/* pselect6 and epoll_pwait share guest-only signal handling. A host
 * sigset would block the translator's own wake and fault signals. */
static int wait_mask_begin(i686_ctx_t *ctx, uint32_t va, uint32_t size,
                           uint64_t *old)
{
    uint64_t set;
    if (!va) return 0;
    if (size != sizeof(set)) return -EINVAL;
    int e = i686_copy_from_guest(ctx, &set, va, sizeof(set));
    if (e != 0) return e;
    set &= ~PSEL_UNBLOCKABLE;
    *old = __atomic_exchange_n(&ctx->sig_mask, set, __ATOMIC_SEQ_CST);
    if (pselect_deliverable(ctx, set)) {
        pselect_stash_old(ctx, *old);
        return -EINTR;
    }
    return 0;
}

static void wait_mask_end(i686_ctx_t *ctx, uint64_t old, int64_t result)
{
    uint64_t live = __atomic_load_n(&ctx->sig_mask, __ATOMIC_SEQ_CST);
    if ((result == -EINTR || result >= 0) && pselect_deliverable(ctx, live))
        pselect_stash_old(ctx, old);
    else
        __atomic_store_n(&ctx->sig_mask, old, __ATOMIC_SEQ_CST);
}

static int64_t pselect_common(i686_ctx_t *ctx, int tmode)
{
    uint32_t sm_va = ctx->gpr[I686_REG_EBP];
    uint32_t pair[2] = {0};
    uint64_t old = 0;

    if (sm_va != 0u) {
        int e = i686_copy_from_guest(ctx, pair, sm_va, sizeof(pair));
        if (e != 0) return e;
    }
    sigset_t wake, saved;
    if (sigemptyset(&wake) || sigaddset(&wake, I686RT_HOST_WAKE_SIG) ||
        sigaddset(&wake, SIGALRM)) return i686_host_error(errno);
    int rc = pthread_sigmask(SIG_BLOCK, &wake, &saved);
    if (rc) return i686_host_error(rc);
    int64_t r = wait_mask_begin(ctx, pair[0], pair[1], &old);
    if (r == 0) {
        if (i686_wait_interrupted(ctx)) r = -EINTR;
        else r = do_select(ctx, ctx->gpr[I686_REG_EBX], ctx->gpr[I686_REG_ECX],
                           ctx->gpr[I686_REG_EDX], ctx->gpr[I686_REG_ESI],
                           ctx->gpr[I686_REG_EDI], tmode, &saved);
        if (pair[0]) wait_mask_end(ctx, old, r);
    }
    rc = pthread_sigmask(SIG_SETMASK, &saved, NULL);
    return rc ? i686_host_error(rc) : r;
}

static int64_t r_pselect6(i686_ctx_t *ctx)
{
    return pselect_common(ctx, SEL_TS32);
}

static int64_t r_pselect6_time64(i686_ctx_t *ctx)
{
    return pselect_common(ctx, SEL_TS64);
}

/* ------------------------------------------------------------------ */
/* poll                                                                 */
/* ------------------------------------------------------------------ */

static int64_t r_poll(i686_ctx_t *ctx)
{
    uint32_t fds_va = ctx->gpr[I686_REG_EBX];
    uint32_t nfds = ctx->gpr[I686_REG_ECX];
    int32_t timeout = (int32_t)ctx->gpr[I686_REG_EDX];
    int r;

    if (nfds > 0U && fds_va < 0x1000U) {
        return -EFAULT;
    }
    if ((uint64_t)fds_va + (uint64_t)nfds * 8U > 0x100000000ULL) {
        return -EFAULT;
    }
    r = poll((struct pollfd *)(void *)i686_guest_ptr(ctx, fds_va),
             (nfds_t)nfds, (int)timeout);
    return (r < 0) ? i686_host_error(errno) : (int64_t)r;
}

/* ------------------------------------------------------------------ */
/* epoll                                                                */
/* ------------------------------------------------------------------ */

static int64_t r_epoll_create(i686_ctx_t *ctx)
{
    int32_t size = (int32_t)ctx->gpr[I686_REG_EBX];
    if (size <= 0) {
        return -EINVAL; /* kernel SYSCALL_DEFINE1(epoll_create, size) */
    }
    return host_epoll_create((int)size);
}

static int64_t r_epoll_create1(i686_ctx_t *ctx)
{
    uint32_t flags = ctx->gpr[I686_REG_EBX];
    if (flags & ~0x80000U) return -EINVAL;
#ifdef __linux__
    return fixup(epoll_create1(flags ? EPOLL_CLOEXEC : 0));
#else
    return i686_epoll_open((int)flags);
#endif
}

static int64_t r_epoll_ctl(i686_ctx_t *ctx)
{
    uint32_t op = ctx->gpr[I686_REG_ECX];
    uint32_t ev_va = ctx->gpr[I686_REG_ESI];
    i686_host_epoll_event_t host_ev = {0};
    uint8_t guest_ev[12];
    int opv;

    switch (op) {
    case (uint32_t)I686_EPOLL_CTL_ADD:
        opv = I686_EPOLL_CTL_ADD;
        break;
    case (uint32_t)I686_EPOLL_CTL_DEL:
        opv = I686_EPOLL_CTL_DEL;
        break;
    case (uint32_t)I686_EPOLL_CTL_MOD:
        opv = I686_EPOLL_CTL_MOD;
        break;
    default:
        return -EINVAL;
    }

    /* The kernel copies the event only for ADD/MOD (ep_op_has_event). */
    if (opv != I686_EPOLL_CTL_DEL) {
        int e = i686_copy_from_guest(ctx, guest_ev, ev_va, sizeof(guest_ev));
        if (e != 0) return e;
        i686_epoll_unpack_guest((uint8_t *)&host_ev, guest_ev, 1);
    }
    return host_epoll_ctl((int)ctx->gpr[I686_REG_EBX], opv,
                          (int)ctx->gpr[I686_REG_EDX], &host_ev);
}

/* A sender publishes the guest bit before sending the wake signal.
 * Block that signal across the guest mask swap and pending check, then
 * atomically restore the original host mask as the kernel starts waiting.
 * The guest mask must never be installed as the host mask. */
static int64_t epoll_wait_masked(i686_ctx_t *ctx, int epfd,
                                 i686_host_epoll_event_t *events, int count,
                                 int timeout_ms, uint32_t mask_va, uint32_t size)
{
    sigset_t wake, saved;
    if (sigemptyset(&wake) || sigaddset(&wake, I686RT_HOST_WAKE_SIG) ||
        sigaddset(&wake, SIGALRM))
        return i686_host_error(errno);
    int rc = pthread_sigmask(SIG_BLOCK, &wake, &saved);
    if (rc) return i686_host_error(rc);
    uint64_t old = 0;
    int64_t r = wait_mask_begin(ctx, mask_va, size, &old);
    if (r == 0) {
#ifdef __linux__
        if (!mask_va && pselect_deliverable(ctx, __atomic_load_n(&ctx->sig_mask,
                                                                  __ATOMIC_SEQ_CST)))
            r = -EINTR;
        else
            r = fixup(epoll_pwait(epfd, events, count, timeout_ms, &saved));
#else
        int64_t handle = i686_epoll_acquire(epfd);
        if (handle < 0) r = handle;
        else {
            r = i686_wait_interrupted(ctx) ? -EINTR :
                i686_darwin_epoll_wait(handle, events, count, timeout_ms, &saved);
            i686_epoll_release(handle);
        }
#endif
        if (mask_va) wait_mask_end(ctx, old, r);
    }
    rc = pthread_sigmask(SIG_SETMASK, &saved, NULL);
    if (rc) return i686_host_error(rc);
    return r;
}

static int64_t do_epoll_wait(i686_ctx_t *ctx, uint32_t epfd, uint32_t ev_va,
                             uint32_t maxevents, int32_t timeout_ms,
                             uint32_t mask_va, uint32_t sigsetsize)
{
    i686_host_epoll_event_t *host_arr = NULL;
    uint8_t *guest_arr = NULL;

    if ((int32_t)maxevents <= 0 || maxevents > (INT32_MAX / I686_HOST_EPOLL_SZ)) {
        return -EINVAL;
    }
    host_arr = malloc((size_t)maxevents * I686_HOST_EPOLL_SZ);
    if (host_arr == NULL) return -ENOMEM;
    int64_t r = epoll_wait_masked(ctx, (int)epfd, host_arr, (int)maxevents,
                                  timeout_ms, mask_va, sigsetsize);
    if (r > 0) {
        guest_arr = (uint8_t *)malloc((size_t)r * 12u);
        if (guest_arr == NULL) {
            free(host_arr);
            return -ENOMEM;
        }
        i686_epoll_pack_guest(guest_arr, (const uint8_t *)host_arr, (int)r);
        {
            int e = i686_copy_to_guest(ctx, ev_va, guest_arr, (size_t)r * 12u);
            if (e != 0) {
                r = e;
            }
        }
    }
    free(guest_arr);
    free(host_arr);
    return r;
}

static int64_t r_epoll_wait(i686_ctx_t *ctx)
{
    return do_epoll_wait(ctx, ctx->gpr[I686_REG_EBX], ctx->gpr[I686_REG_ECX],
                         ctx->gpr[I686_REG_EDX],
                         (int32_t)ctx->gpr[I686_REG_ESI], 0u, 0u);
}

static int64_t r_epoll_pwait(i686_ctx_t *ctx)
{
    return do_epoll_wait(ctx, ctx->gpr[I686_REG_EBX], ctx->gpr[I686_REG_ECX],
                         ctx->gpr[I686_REG_EDX],
                         (int32_t)ctx->gpr[I686_REG_ESI],
                         ctx->gpr[I686_REG_EDI], ctx->gpr[I686_REG_EBP]);
}

/* ------------------------------------------------------------------ */
/* flock / fcntl / fcntl64                                              */
/* ------------------------------------------------------------------ */

static int64_t r_flock(i686_ctx_t *ctx)
{
    return fixup((int64_t)flock((int)ctx->gpr[I686_REG_EBX],
                                (int)ctx->gpr[I686_REG_ECX]));
}

static int64_t do_fcntl(i686_ctx_t *ctx, int fcntl64_entry)
{
    uint32_t fd = ctx->gpr[I686_REG_EBX];
    uint32_t cmd = ctx->gpr[I686_REG_ECX];
    uint32_t arg = ctx->gpr[I686_REG_EDX];
    int flock_bytes;
    int hcmd = i686_fcntl_cmd_to_host(cmd, fcntl64_entry, &flock_bytes);
    int64_t r;

    if (hcmd < 0) {
        return -EINVAL;
    }

    if (flock_bytes != 0) {
        _Alignas(struct flock) uint8_t host_fl[I686_HOST_FLOCK_SZ];
        uint8_t guest_fl[24];
        int e = i686_copy_from_guest(ctx, guest_fl, arg, (size_t)flock_bytes);
        if (e != 0) return e;
        if (rd_le16(guest_fl) > 2) return -EINVAL;
        if (flock_bytes == 16) {
            i686_flock32_to_host(host_fl, guest_fl);
        } else {
            i686_flock64_to_host(host_fl, (const i686_flock64_t *)(const void *)guest_fl);
        }
        r = fixup((int64_t)fcntl((int)fd, hcmd, host_fl));
        if (r >= 0 && (cmd == I686_FC_GETLK || cmd == I686_FC_GETLK64 ||
                       cmd == I686_FC_OFD_GETLK)) {
            if (flock_bytes == 16) {
                i686_flock32_from_host(guest_fl, host_fl);
            } else {
                i686_flock64_from_host((i686_flock64_t *)(void *)guest_fl, host_fl);
            }
            return i686_copy_to_guest(ctx, arg, guest_fl, (size_t)flock_bytes);
        }
        return r;
    }

    switch (cmd) {
#ifdef __APPLE__
    case I686_FC_DUPFD:
    case I686_FC_DUPFD_CLOEXEC:
        return i686_fd_dup((int)fd, (int)arg, cmd == I686_FC_DUPFD ? F_DUPFD : F_DUPFD_CLOEXEC);
#endif
    case I686_FC_GETFL:
        r = fixup((int64_t)fcntl((int)fd, hcmd, 0));
        return (r >= 0) ? (int64_t)i686_oflags_h2g((uint32_t)r) : r;
    case I686_FC_SETFL:
        return fixup((int64_t)fcntl((int)fd, hcmd, i686_setfl_to_host(arg)));
    case I686_FC_SETOWN:
        return fixup((int64_t)fcntl((int)fd, hcmd, (int)(int32_t)arg));
    case I686_FC_GETOWN_EX:
    case I686_FC_GETOWNER_UIDS: {
        uint8_t out8[8];
        r = fixup((int64_t)fcntl((int)fd, hcmd, out8));
        if (r >= 0) {
            (void)i686_copy_to_guest(ctx, arg, out8, sizeof(out8));
        }
        return r;
    }
    case I686_FC_SETOWN_EX: {
        uint8_t in8[8];
        int e = i686_copy_from_guest(ctx, in8, arg, sizeof(in8));
        if (e != 0) return e;
        return fixup((int64_t)fcntl((int)fd, hcmd, in8));
    }
    default:
        return fixup((int64_t)fcntl((int)fd, hcmd, arg));
    }
}

static int64_t r_fcntl(i686_ctx_t *ctx)
{
    return do_fcntl(ctx, 0);
}

static int64_t r_fcntl64(i686_ctx_t *ctx)
{
    return do_fcntl(ctx, 1);
}

/* ------------------------------------------------------------------ */
/* rlimits                                                              */
/* ------------------------------------------------------------------ */

static int host_resource(uint32_t resource)
{
#ifdef __APPLE__
    static const int ids[] = { RLIMIT_CPU, RLIMIT_FSIZE, RLIMIT_DATA, RLIMIT_STACK,
        RLIMIT_CORE, RLIMIT_RSS, RLIMIT_NPROC, RLIMIT_NOFILE, RLIMIT_MEMLOCK, RLIMIT_AS };
    return resource < sizeof ids / sizeof *ids ? ids[resource] : -1;
#else
    return resource < I686_RLIM_NLIMITS ? (int)resource : -1;
#endif
}

static int64_t do_getrlimit(i686_ctx_t *ctx, bool legacy)
{
    int resource = host_resource(ctx->gpr[I686_REG_EBX]);
    uint32_t rlim_va = ctx->gpr[I686_REG_ECX];
    struct rlimit hr;
    i686_rlimit_t gr;

    if (resource < 0) {
        return -EINVAL;
    }
    if (getrlimit((int)resource, &hr) != 0) {
        return i686_host_error(errno);
    }
    i686_rlimit_h2g(&gr, (uint64_t)hr.rlim_cur, (uint64_t)hr.rlim_max);
    if (legacy) {
        if (gr.rlim_cur > INT32_MAX) gr.rlim_cur = INT32_MAX;
        if (gr.rlim_max > INT32_MAX) gr.rlim_max = INT32_MAX;
    }
    return i686_copy_to_guest(ctx, rlim_va, &gr, sizeof(gr));
}

static int64_t r_getrlimit(i686_ctx_t *ctx)
{
    return do_getrlimit(ctx, true);
}

static int64_t r_ugetrlimit(i686_ctx_t *ctx)
{
    return do_getrlimit(ctx, false);
}

static int64_t r_setrlimit(i686_ctx_t *ctx)
{
    int resource = host_resource(ctx->gpr[I686_REG_EBX]);
    uint32_t rlim_va = ctx->gpr[I686_REG_ECX];
    i686_rlimit_t gr;
    struct rlimit hr;
    uint64_t cur, max;

    if (resource < 0) {
        return -EINVAL;
    }
    {
        int e = i686_copy_from_guest(ctx, &gr, rlim_va, sizeof(gr));
        if (e != 0) return e;
    }
    i686_rlimit_g2h(&gr, &cur, &max);
    hr.rlim_cur = (rlim_t)cur;
    hr.rlim_max = (rlim_t)max;
    if (setrlimit((int)resource, &hr) != 0) {
        return i686_host_error(errno);
    }
    return 0;
}

static int64_t r_prlimit64(i686_ctx_t *ctx)
{
    int resource = host_resource(ctx->gpr[I686_REG_ECX]);
    uint32_t new_va = ctx->gpr[I686_REG_EDX];
    uint32_t old_va = ctx->gpr[I686_REG_ESI];
    uint8_t new16[16], old16[16];

    if (resource < 0) {
        return -EINVAL;
    }
    if (new_va != 0u) {
        int e = i686_copy_from_guest(ctx, new16, new_va, sizeof(new16));
        if (e != 0) return e;
    }
    {
        int64_t r = host_prlimit64((int64_t)(int32_t)ctx->gpr[I686_REG_EBX],
                                   (int)resource, new_va != 0u ? new16 : NULL,
                                   old_va != 0u ? old16 : NULL);
        if (r < 0) {
            return r;
        }
    }
    if (old_va != 0u) {
        return i686_copy_to_guest(ctx, old_va, old16, sizeof(old16));
    }
    return 0;
}

/* ------------------------------------------------------------------ */
/* sysinfo / old mmap / madvise                                         */
/* ------------------------------------------------------------------ */

static int64_t r_sysinfo(i686_ctx_t *ctx)
{
    uint8_t host112[I686_HOST_SYSINFO_SZ];
    i686_sysinfo_t g;
    int64_t r = host_sysinfo(host112);
    if (r < 0) {
        return r;
    }
    i686_sysinfo_to_guest(&g, host112);
    return i686_copy_to_guest(ctx, ctx->gpr[I686_REG_EBX], &g, sizeof(g));
}

static int64_t r_old_mmap(i686_ctx_t *ctx)
{
    i686_mmap_arg_struct_t a;
    int e = i686_copy_from_guest(ctx, &a, ctx->gpr[I686_REG_EBX], sizeof(a));
    if (e != 0) return e;

    if ((a.offset & (uint32_t)(I686_PAGE_SIZE - 1u)) != 0u) {
        return -EINVAL;
    }
    {
        uint32_t r = rt32_vm_mmap2(ctx, a.addr, a.len, a.prot,
                                   mmap_flags_to_host(a.flags), (int)a.fd,
                                   a.offset >> 12);
        return (int64_t)(int32_t)r;
    }
}

#ifdef __APPLE__
/* Darwin MADV_DONTNEED is only a hint. Linux discards private bytes
 * immediately. Restore one guest page at a time, including staged file
 * images, without disturbing other 4 KiB pages in the host cover. */
static int discard_private(i686_ctx_t *ctx, uint32_t start, uint64_t end)
{
    uint32_t h = ctx->vm_host_page;
    for (uint32_t va = start; va < end; va += I686_PAGE_SIZE) {
        uint32_t flags;
        if (!rt32_vm_check_mapped_range_locked(va, va + I686_PAGE_SIZE,
                                                NULL, &flags, NULL, 0)) return -ENOMEM;
        if ((flags & 1u) || (i686_vm_file_flags(va) & I686_PAGE_EOF)) continue;
        uint8_t *image = NULL;
        int fd;
        uint64_t off;
        if (!i686_vm_file_lookup_map(va, &fd, &off, NULL, NULL)) {
            int rc = i686_vm_file_stage(&image, I686_PAGE_SIZE, fd, off);
            if (rc) return rc;
        }
        int rc = 0;
        i686_vm32_subpage_lock();
        if (mprotect(i686_guest_ptr(ctx, va & ~(h - 1u)), h, PROT_READ | PROT_WRITE))
            rc = i686_host_error(errno);
        else {
            void *page = i686_guest_ptr(ctx, va);
            if (image) memcpy(page, image, I686_PAGE_SIZE);
            else memset(page, 0, I686_PAGE_SIZE);
            i686_vm_file_set_state(va, I686_PAGE_SIZE,
                                   image ? I686_PAGE_COW_CLEAN : I686_PAGE_ANON);
            rc = i686_vm32_widen_prot(ctx, va, va + I686_PAGE_SIZE);
        }
        i686_vm32_subpage_unlock();
        free(image);
        if (rc) return rc;
    }
    return 0;
}

static int64_t darwin_madvise(i686_ctx_t *ctx, uint32_t va, uint64_t end, int behavior)
{
    int advice;
    switch (behavior) {
    case 0: advice = MADV_NORMAL; break;
    case 1: advice = MADV_RANDOM; break;
    case 2: advice = MADV_SEQUENTIAL; break;
    case 3: advice = MADV_WILLNEED; break;
    case 4: return discard_private(ctx, va, end);
    case 8: advice = MADV_FREE; break;
    default: return -EINVAL;
    }
    /* Hints can be ignored for partial host pages. Never free a neighbour. */
    uint64_t mask = ctx->vm_host_page - 1u;
    uint64_t first = (va + mask) & ~mask, last = end & ~mask;
    if (last <= first) return 0;
    return fixup(madvise(i686_guest_ptr(ctx, (uint32_t)first), last - first, advice));
}
#endif

static int64_t r_madvise(i686_ctx_t *ctx)
{
    /* Validated madvise (I686-R9-3): reject wrap/escape past the 4 GiB
     * window, require page alignment and a fully mapped range, and drop
     * stale translations when discarding executable pages. */
    uint32_t addr = ctx->gpr[I686_REG_EBX];
    uint32_t len = ctx->gpr[I686_REG_ECX];
    int32_t behavior = (int32_t)ctx->gpr[I686_REG_EDX];
    uint64_t end64;
    bool mapped;
    int64_t r;

    if ((addr & (uint32_t)(I686_PAGE_SIZE - 1U)) != 0U) {
        return -EINVAL;
    }
    if (len == 0U) {
        return 0;
    }
    end64 = (uint64_t)addr + rt32_page_align_up((uint64_t)len);
    if (addr < I686_LOW_GUARD_SIZE || end64 > (uint64_t)I686_TASK_SIZE_TOP) {
        return -ENOMEM;
    }
    rt32_vm_lock_acquire();
    rt32_vm_notify(ctx, VM_BEGIN, 0, 0);
    rt32_vm_sync_from_ctx(ctx);
    mapped = rt32_vm_check_mapped_range_locked(addr, (uint32_t)end64,
                                              NULL, NULL, NULL, 0U);
    rt32_vm_sync_to_ctx(ctx);
    if (!mapped) r = -ENOMEM;
#ifdef __APPLE__
    else r = darwin_madvise(ctx, addr, end64, behavior);
#else
    else r = fixup(madvise(i686_guest_ptr(ctx, addr), len, behavior));
#endif
    rt32_vm_lock_release();
    if (r == 0 && (behavior == 4U || behavior == 8U || behavior == 9U)) {
        rt32_vm_invalidate_jit(ctx, addr, (uint32_t)end64);
    }
    return r;
}

/* ------------------------------------------------------------------ */
/* registration                                                         */
/* ------------------------------------------------------------------ */

void i686_syscalls_misc_init(void)
{
    i686_sys_register((long)L2E_NR_fcntl, r_fcntl);
    i686_sys_register((long)L2E_NR_setrlimit, r_setrlimit);
    i686_sys_register((long)L2E_NR_getrlimit, r_getrlimit);
    i686_sys_register((long)L2E_NR_ugetrlimit, r_ugetrlimit);
    i686_sys_register((long)L2E_NR_select, r_old_select);
    i686_sys_register((long)L2E_NR_poll, r_poll);
    i686_sys_register((long)L2E_NR_mmap, r_old_mmap);
    i686_sys_register((long)L2E_NR_sysinfo, r_sysinfo);
    i686_sys_register((long)L2E_NR_newselect, r_newselect);
    i686_sys_register((long)L2E_NR_pselect6, r_pselect6);
    i686_sys_register((long)L2E_NR_pselect6_time64, r_pselect6_time64);
    i686_sys_register((long)L2E_NR_flock, r_flock);
    i686_sys_register((long)L2E_NR_madvise, r_madvise);
    i686_sys_register((long)L2E_NR_fcntl64, r_fcntl64);
    i686_sys_register(329, r_epoll_create1);
    i686_sys_register((long)L2E_NR_epoll_create, r_epoll_create);
    i686_sys_register((long)L2E_NR_epoll_ctl, r_epoll_ctl);
    i686_sys_register((long)L2E_NR_epoll_wait, r_epoll_wait);
    i686_sys_register((long)L2E_NR_epoll_pwait, r_epoll_pwait);
    i686_sys_register((long)L2E_NR_prlimit64, r_prlimit64);
}
