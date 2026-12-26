/* Waitable CLONE_VM processes use a host fork. Only guest storage may
 * be shared. The interpreter stacks, libc TLS and translator locks still
 * need ordinary fork semantics.
 * Copyright 2026 Moritz Angermann <moritz@zw3rk.com>, zw3rk pte. ltd.
 * SPDX-License-Identifier: Apache-2.0 */
#define _GNU_SOURCE
#include "os/clone_vm.h"
#include "os/threads.h"
#include "rt32/rt32_vm_internal.h"

#include <errno.h>
#include <unistd.h>
#ifdef __APPLE__
#include <mach/mach.h>
#include <mach/mach_vm.h>
#else
#include <sys/mman.h>
#include <sys/uio.h>
#endif

/* Non-null only in the thread which already acquired the VM lock for
 * a shared clone. A simultaneous ordinary fork takes the normal lock. */
static _Thread_local i686_ctx_t *sharing;

#ifdef __APPLE__
/* Protected by the VM lock. If a reset fails, retry before another
 * ordinary fork. A child must never run with accidental shared pages. */
static bool copy_pending;

static int inherit(i686_ctx_t *ctx, vm_inherit_t mode)
{
    const uint64_t mask = (uint64_t)ctx->vm_host_page - 1;
    for (size_t i = 0; i < ctx->region_count; ++i) {
        const i686_region_t *r = &ctx->regions[i];
        if (r->flags & 1u) continue; /* already MAP_SHARED */
        uint64_t lo = r->start & ~mask;
        uint64_t hi = (r->end + mask) & ~mask;
        if (mach_vm_inherit(mach_task_self(), ctx->guest_base + lo,
                            hi - lo, mode) != KERN_SUCCESS)
            return -1;
    }
    return 0;
}
#else
/* Linux anonymous mappings cannot change between PRIVATE and SHARED
 * in place. Build the complete replacement off-window and move it over
 * the old span in a single operation. No descriptor survives the clone.
 * A checked self-read also handles inaccessible file pages past EOF. */
static int rebind(i686_ctx_t *ctx, uint32_t va, size_t len, int prot, bool share)
{
    void *old = i686_guest_ptr(ctx, va);
    void *tmp = mmap(NULL, len, PROT_READ | PROT_WRITE,
                     MAP_ANONYMOUS | (share ? MAP_SHARED : MAP_PRIVATE), -1, 0);
    if (tmp == MAP_FAILED) return -1;
    if (!(prot & PROT_READ) && mprotect(old, len, prot | PROT_READ)) goto fail;
    struct iovec dst = {tmp, len}, src = {old, len};
    ssize_t got = process_vm_readv(getpid(), &dst, 1, &src, 1, 0);
    int error = got < 0 ? errno : EFAULT;
    if (!(prot & PROT_READ) && mprotect(old, len, prot)) goto fail;
    if (got != (ssize_t)len) {
        errno = error;
        goto fail;
    }
    if (mprotect(tmp, len, prot)) goto fail;
    if (mremap(tmp, len, len, MREMAP_MAYMOVE | MREMAP_FIXED, old) == MAP_FAILED)
        goto fail;
    if (share) i686_vm_file_flags_add(va, len, I686_PAGE_HOST_SHARED_ANON);
    else i686_vm_file_flags_clear(va, len, I686_PAGE_HOST_SHARED_ANON);
    return 0;
fail:
    error = errno;
    (void)munmap(tmp, len);
    errno = error;
    return -1;
}

/* Repeated CLONE_VM children join the existing backing. Ordinary fork
 * children detach just the promoted guest-private pages. */
static int rebind_private(i686_ctx_t *ctx, bool share)
{
    for (size_t i = 0; i < ctx->region_count; ++i) {
        const i686_region_t *r = &ctx->regions[i];
        if (r->flags & 1u) continue;
        uint64_t lo = r->start;
        while (lo < r->end) {
            bool shared = (i686_vm_file_flags((uint32_t)lo) &
                           I686_PAGE_HOST_SHARED_ANON) != 0;
            uint64_t hi = lo + I686_PAGE_SIZE;
            while (hi < r->end && shared ==
                   ((i686_vm_file_flags((uint32_t)hi) & I686_PAGE_HOST_SHARED_ANON) != 0))
                hi += I686_PAGE_SIZE;
            if (shared != share && rebind(ctx, (uint32_t)lo, hi - lo,
                                         i686_host_prot(ctx, r->prot), share))
                return -1;
            lo = hi;
        }
    }
    return 0;
}
#endif

void i686_clone_vm_fork_prepare(void)
{
    if (sharing) return;
    if (i686_current_ctx()) i686_clone_vm_sync(i686_current_ctx());
    rt32_vm_fork_prepare();
#ifdef __APPLE__
    if (copy_pending && i686_current_ctx())
        copy_pending = inherit(i686_current_ctx(), VM_INHERIT_COPY) != 0;
#endif
}

void i686_clone_vm_fork_finish(i686_ctx_t *ctx, bool child)
{
#ifdef __APPLE__
    (void)ctx;
    /* COPY governs the next fork. It leaves existing shared pages live. */
    if (sharing) copy_pending = inherit(sharing, VM_INHERIT_COPY) != 0;
    else if (child && copy_pending) _exit(127);
#else
    if (child && !sharing && ctx && ctx->vm_reserved[0]) {
        rt32_vm_sync_to_ctx(ctx);
        if (rebind_private(ctx, false)) _exit(127);
    }
#endif
    if (!sharing && child) i686_clone_vm_detach();
    sharing = NULL;
}

pid_t i686_clone_vm(i686_ctx_t *ctx)
{
    i686_clone_vm_sync(ctx);
    rt32_vm_lock_acquire();
    if (i686_clone_vm_attach()) {
        rt32_vm_lock_release();
        return -1;
    }
    if (ctx->vm_reserved[0]) rt32_vm_sync_to_ctx(ctx);
#ifdef __APPLE__
    if (inherit(ctx, VM_INHERIT_SHARE)) {
        copy_pending = inherit(ctx, VM_INHERIT_COPY) != 0;
        rt32_vm_lock_release();
        errno = ENOMEM;
        return -1;
    }
#else
    i686_vm32_subpage_lock();
    int rc = rebind_private(ctx, true);
    i686_vm32_subpage_unlock();
    if (rc) {
        rt32_vm_lock_release();
        return -1;
    }
#endif
    sharing = ctx;
#ifndef I686RT_NO_DBT
    extern void i686_dbt_enable_tso(void);
    i686_dbt_enable_tso();
#endif
    /* The common atfork handlers restore inheritance and unlock in
     * both processes, including the parent on failure. */
    return fork();
}
