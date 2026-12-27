/*
 * src/vm/vm32.c — Two-regime Class-A 32-bit VM (Wave U3, lane u3-i686)
 *
 * Copyright 2026 Moritz Angermann <moritz@zw3rk.com>, zw3rk pte. ltd.
 * SPDX-License-Identifier: Apache-2.0
 *
 * UNIFICATION-PLAN.md Rev 4, section 4.6.
 *
 * Regime A1 (H == 4096, native 4 KiB Linux kernels and every hyper-linux
 * run, where Stage-1 EL1 page tables are 4 KiB): the rt32 4 GiB window
 * [G, G + 4 GiB) maps 1:1, x20 = G, and the DBT emits the 1-instruction
 * [x20, wAddr, uxtw] form. Guest fork() is native kernel MAP_PRIVATE COW.
 *
 * Regime A2 (H > 4096: 16 KiB Standalone macOS Mach-O backend_darwin.c,
 * 16K/64K Linux without /dev/a32host): the same 4 GiB window is kept as a
 * single MAP_PRIVATE | MAP_ANONYMOUS arena with x20 = G. Per-4 KiB sub-page
 * protections are tracked in i686_vm_file; host pages with mixed sub-page
 * permissions carry the intersection (AND) of their sub-page protections via
 * i686_vm32_widen_prot (never PROT_EXEC), and accesses to accessible
 * neighbour sub-pages on a restricted host page are verified per-4 KiB
 * sub-page and single-stepped under the subpage lock before re-widening.
 * HVA stays G + gva on both regimes, so DBT, interp_step, futex, and syscall
 * copyin/copyout share one coherent address per page.
 *
 * Curated C11, no VLAs, no x18 (pure C11 file).
 */

#define _POSIX_C_SOURCE 200809L

#include "os/host_errno.h"
#include "vm/vm32.h"
#include "vm/vm_shared.h"

#include <errno.h>
#include <pthread.h>
#include <sched.h>
#include <stdatomic.h>
#include <stdlib.h>
#include <string.h>
#include <sys/mman.h>
#include <time.h>

#ifdef __APPLE__
#include "os/darwin_futex.h"
#include "rt32/rt32_vm_internal.h"
#include <mach/mach.h>
#include <mach/mach_vm.h>
#endif
#include "os/backend.h"
#include "os/backend_futex_time.h"
#include "os/wake_signal.h"
#include "rt32.h"
#include "vm/vm_file.h"

#define I686_VM32_FUTEX_SLOTS 64u

struct vm32_futex_slot {
    uint32_t gva;
    uint32_t bitset;
    _Atomic uint32_t woken;
    int in_use;
};

static pthread_mutex_t s_subpage_mtx = PTHREAD_MUTEX_INITIALIZER;
static _Atomic uint32_t s_subpage_writers;
static _Atomic uint32_t s_exec_readers;
static __thread volatile int s_in_guest_exec;
static __thread volatile int s_holds_subpage_lock;
static __thread volatile int s_subpage_dropped_exec;

static pthread_mutex_t s_futex_mtx = PTHREAD_MUTEX_INITIALIZER;
static struct vm32_futex_slot s_futex_slots[I686_VM32_FUTEX_SLOTS];

/* Child-state reset for the coordinated fork handlers in src/os/clone.c
 * (I686-R3-8): fork_prepare locks the runtime-owned mutexes in the
 * parent, fork_parent releases them, and fork_child reaches this reset
 * via i686_vm32_fork_child. There is deliberately no standalone
 * pthread_atfork registration here; a child-only handler would run
 * outside that coordination (and twice, alongside fork_child). */
static void vm32_atfork_child(void)
{
    unsigned i;
    /* fork_prepare locked both mutexes in the forking (surviving) thread;
     * release them before reinitializing: destroying a locked mutex is
     * undefined behaviour (I686-R9-9). Unlock order is inner-first. */
    (void)pthread_mutex_unlock(&s_subpage_mtx);
    (void)pthread_mutex_unlock(&s_futex_mtx);
    (void)pthread_mutex_destroy(&s_subpage_mtx);
    (void)pthread_mutex_destroy(&s_futex_mtx);
    (void)pthread_mutex_init(&s_subpage_mtx, NULL);
    (void)pthread_mutex_init(&s_futex_mtx, NULL);
    atomic_store_explicit(&s_subpage_writers, 0u, memory_order_relaxed);
    atomic_store_explicit(&s_exec_readers, 0u, memory_order_relaxed);
    s_in_guest_exec = 0;
    s_holds_subpage_lock = 0;
    s_subpage_dropped_exec = 0;
    for (i = 0u; i < I686_VM32_FUTEX_SLOTS; i++) {
        s_futex_slots[i].in_use = 0;
        s_futex_slots[i].gva = 0u;
        atomic_store_explicit(&s_futex_slots[i].woken, 0u, memory_order_relaxed);
    }
}

/* Lock order (I686-R4-1): the futex mutex is OUTER, the subpage mutex
 * INNER (VM spinlock > registry > futex > subpage globally).  FUTEX_WAIT
 * and FUTEX_CMP_REQUEUE hold s_futex_mtx across vm32_futex_load_u32(),
 * which takes the subpage lock for its A2 healing window; fork_prepare
 * must nest the same way or a concurrent waiter deadlocks the fork. */
void i686_vm32_fork_prepare(void)
{
    (void)pthread_mutex_lock(&s_futex_mtx);
    (void)pthread_mutex_lock(&s_subpage_mtx);
}

void i686_vm32_fork_parent(void)
{
    (void)pthread_mutex_unlock(&s_subpage_mtx);
    (void)pthread_mutex_unlock(&s_futex_mtx);
}

void i686_vm32_fork_child(void)
{
    vm32_atfork_child();
#if defined(__APPLE__)
    i686_darwin_futex_fork_child();
#endif
}

/* I686-R10-2: the execve success path drops orphaned FUTEX_WAIT slots so
 * the new image starts with an empty table. */
void i686_vm32_futex_reset(void);
void i686_vm32_futex_reset(void)
{
    unsigned i;
    (void)pthread_mutex_lock(&s_futex_mtx);
    for (i = 0u; i < I686_VM32_FUTEX_SLOTS; i++) {
        s_futex_slots[i].in_use = 0;
        s_futex_slots[i].gva = 0u;
        atomic_store_explicit(&s_futex_slots[i].woken, 0u,
                              memory_order_relaxed);
    }
    (void)pthread_mutex_unlock(&s_futex_mtx);
}

static void vm32_register_reader(void)
{
    for (;;) {
        while (atomic_load_explicit(&s_subpage_writers,
                                    memory_order_acquire) != 0u) {
            (void)pthread_mutex_lock(&s_subpage_mtx);
            (void)pthread_mutex_unlock(&s_subpage_mtx);
        }
        atomic_fetch_add_explicit(&s_exec_readers, 1u, memory_order_seq_cst);
        if (atomic_load_explicit(&s_subpage_writers,
                                 memory_order_seq_cst) == 0u) {
            s_in_guest_exec = 1;
            return;
        }
        atomic_fetch_sub_explicit(&s_exec_readers, 1u, memory_order_seq_cst);
    }
}

void i686_vm32_exec_enter(const i686_ctx_t *ctx)
{
    /* Linux A1 also quiesces readers when promoting a private mapping
     * to a shared backing for CLONE_VM. */
    if (ctx == NULL || s_in_guest_exec != 0 ||
        s_holds_subpage_lock != 0) {
        return;
    }
    vm32_register_reader();
}

void i686_vm32_exec_leave(void)
{
    if (s_in_guest_exec != 0) {
        s_in_guest_exec = 0;
        atomic_fetch_sub_explicit(&s_exec_readers, 1u, memory_order_release);
    }
}

/* A translation lookup can synchronize stale VM metadata while
 * registered as an execution reader. Drop that registration before
 * waiting for the VM lock, whose owner may be quiescing all readers. */
static _Thread_local bool paused_reader;
void i686_vm32_pause_reader(void)
{
    paused_reader = s_in_guest_exec != 0;
    if (paused_reader) i686_vm32_exec_leave();
}

void i686_vm32_resume_reader(void)
{
    if (!paused_reader) return;
    paused_reader = false;
    vm32_register_reader();
}

void i686_vm32_subpage_lock(void)
{
    /* I686-R2-1 follow-up: remember whether this thread dropped its own
     * exec-reader registration so unlock can restore it. Without the
     * restore, the first execution of every freshly compiled A2 block
     * runs unregistered and a sibling's transient union_prot window is
     * visible to it. */
    s_subpage_dropped_exec = (s_in_guest_exec != 0) ? 1 : 0;
    if (s_in_guest_exec != 0) {
        s_in_guest_exec = 0;
        atomic_fetch_sub_explicit(&s_exec_readers, 1u, memory_order_release);
    }
    atomic_fetch_add_explicit(&s_subpage_writers, 1u, memory_order_seq_cst);
    (void)pthread_mutex_lock(&s_subpage_mtx);
    s_holds_subpage_lock = 1;
    while (atomic_load_explicit(&s_exec_readers, memory_order_acquire) != 0u) {
        (void)sched_yield();
    }
}

void i686_vm32_subpage_unlock(void)
{
    int dropped = s_subpage_dropped_exec;
    s_subpage_dropped_exec = 0;
    s_holds_subpage_lock = 0;
    (void)pthread_mutex_unlock(&s_subpage_mtx);
    atomic_fetch_sub_explicit(&s_subpage_writers, 1u, memory_order_release);
    if (dropped != 0) {
        vm32_register_reader();
    }
}

int i686_vm32_init(i686_ctx_t *ctx, uint64_t requested_window)
{
    size_t host_page;
    if (ctx == NULL) {
        return -1;
    }
    if (rt32_vm_init(ctx, requested_window) != 0) {
        return -1;
    }
    host_page = rt_host_page_size();
    ctx->vm_host_page = (uint32_t)host_page;
    ctx->vm_regime = i686_vm_regime_for_host_page(host_page);
    ctx->vm_tlb = NULL;
    ctx->dbt_fault_nzcv = 0u;
    ctx->dbt_fault_w21 = 0u;
    if (i686_vm_file_init(ctx->guest_base) != 0) {
        return -1;
    }
    return 0;
}

void i686_vm32_fini(i686_ctx_t *ctx)
{
    unsigned i;
    if (ctx == NULL) {
        return;
    }
    i686_vm32_exec_leave();
    for (i = 0u; i < I686_VM32_FUTEX_SLOTS; i++) {
        s_futex_slots[i].in_use = 0;
        s_futex_slots[i].gva = 0u;
        atomic_store_explicit(&s_futex_slots[i].woken, 0u, memory_order_relaxed);
    }
    ctx->vm_tlb = NULL;
    ctx->vm_regime = 0u;
    i686_shared_commit(NULL, 0, UINT64_C(1) << 32);
    i686_vm_file_fini();
}

int i686_vm32_union_prot(i686_ctx_t *ctx, uint32_t start, uint64_t end)
{
    uint64_t host_page;
    uint64_t hva_start;
    uint64_t hva_end;
    uint64_t page;
    int prot;
    uint32_t a;
    if (ctx == NULL || end <= start || end > (1ULL << 32)) {
        return -1;
    }
    host_page = (ctx->vm_host_page != 0u) ? (uint64_t)ctx->vm_host_page : 4096u;
    hva_start = ctx->guest_base + (uint64_t)(start & ~(uint32_t)(host_page - 1u));
    hva_end = ctx->guest_base + (((uint64_t)end + host_page - 1u) & ~(host_page - 1u));
    for (page = hva_start; page < hva_end; page += host_page) {
        prot = 0;
        for (a = 0u; (uint64_t)a < host_page; a += 0x1000u) {
            uint32_t gva = (uint32_t)((page + (uint64_t)a) - ctx->guest_base);
            prot |= (int)(i686_vm_file_prot(gva) & 0x03u);
        }
        /* An alias needs a writable local view even for a read, so
         * populate before installing the requested union protection. */
        bool alias = false;
        for (a = 0; a < host_page; a += I686_PAGE_SIZE) {
            uint32_t va = (uint32_t)(page + a - ctx->guest_base);
            if (!(i686_vm_file_flags(va) & I686_PAGE_ALIAS)) continue;
            if (!alias && rt_host_protect((void *)(uintptr_t)page, host_page, 3)) return -1;
            alias = true;
            i686_shared_open(va, (uint8_t *)(uintptr_t)(page + a));
        }
        /* Union of sub-page protections; EXEC is never mapped (W^X). */
        if (rt_host_protect((void *)(uintptr_t)page, (size_t)host_page, prot) != 0) {
            return -1;
        }
    }
    return 0;
}

#ifndef I686RT_NO_DBT
extern int i686_dbt_smc_page_marked(uint32_t guest_page);
#endif

/* Most-restrictive cover: the host page denies whatever any sub-page
 * denies.  Untracked (never-mapped) sub-pages read prot 0 and therefore
 * restrict, which keeps munmap-created holes trapping (C2-2). */
int i686_vm32_cover(i686_ctx_t *ctx, uint32_t start, uint64_t end,
                    int proposed)
{
    uint64_t host_page;
    uint64_t hva_start;
    uint64_t hva_end;
    uint64_t page;
    if (ctx == NULL || end <= start || end > (1ULL << 32)) {
        return -1;
    }
    host_page = (ctx->vm_host_page != 0u) ? (uint64_t)ctx->vm_host_page : 4096u;
    hva_start = ctx->guest_base + (uint64_t)(start & ~(uint32_t)(host_page - 1u));
    hva_end = ctx->guest_base + (((uint64_t)end + host_page - 1u) & ~(host_page - 1u));
    for (page = hva_start; page < hva_end; page += host_page) {
        int prot = 0x03;
        int smc_code = 0;
        uint32_t a;
        for (a = 0u; (uint64_t)a < host_page; a += 0x1000u) {
            uint32_t gva = (uint32_t)((page + (uint64_t)a) - ctx->guest_base);
            uint8_t flags = i686_vm_file_flags(gva);
            if (flags & (I686_PAGE_ALIAS | I686_PAGE_EOF)) prot = PROT_NONE;
            if ((flags & I686_PAGE_ALIAS) && s_holds_subpage_lock)
                i686_shared_close(gva, (const uint8_t *)(uintptr_t)(page + a));
            prot &= (proposed >= 0 && gva >= start && gva < end) ?
                    proposed & 3 : (int)(i686_vm_file_prot(gva) & 3u);
#ifndef I686RT_NO_DBT
            if (i686_dbt_smc_page_marked(gva)) {
                smc_code = 1;
            }
#endif
        }
        if (smc_code) {
            prot &= ~0x02;
        }
        /* Strict AND of sub-page protections; EXEC is never mapped (W^X). */
        int rc = rt_host_protect((void *)(uintptr_t)page, (size_t)host_page, prot);
        if (rc != 0) {
            /* The mirror still describes the old protections. Restore the
             * prefix if a later host page refused the proposed cover. */
            if (proposed >= 0 && page > hva_start &&
                i686_vm32_cover(ctx, start, (uint32_t)(page - ctx->guest_base), -1))
                return -EIO;
            return rc;
        }
    }
    return 0;
}

int i686_vm32_widen_prot(i686_ctx_t *ctx, uint32_t start, uint64_t end)
{
    return i686_vm32_cover(ctx, start, end, -1);
}

static int vm32_futex_load_u32(i686_ctx_t *ctx, uint32_t gva, uint32_t *out)
{
    if (ctx == NULL || out == NULL || (gva & 3u) != 0u) {
        return -1;
    }
    if (ctx->vm_regime == I686_VM_REGIME_A2 && ctx->vm_host_page > 4096u) {
        uint32_t hps = ctx->vm_host_page;
        uint32_t gbase = gva & ~(hps - 1u);
        const uint64_t end = (uint64_t)gbase + hps;
        if ((i686_vm_file_flags(gva) & 0x80u) == 0u ||
            (i686_vm_file_prot(gva) & 0x01u) == 0u) {
            return -1;
        }
        i686_vm32_subpage_lock();
        if (i686_vm32_union_prot(ctx, gbase, end) != 0) {
            i686_vm32_subpage_unlock();
            return -1;
        }
        *out = atomic_load((const _Atomic uint32_t *)i686_guest_ptr(ctx, gva));
        if (i686_vm32_widen_prot(ctx, gbase, end) != 0) {
            i686_vm32_subpage_unlock();
            return -1;
        }
        i686_vm32_subpage_unlock();
        return 0;
    }
    *out = atomic_load((const _Atomic uint32_t *)i686_guest_ptr(ctx, gva));
    return 0;
}

#ifdef __APPLE__
/* A shared file can have multiple guest mappings. Anonymous mappings
 * retain the same Mach object and byte offset across fork and remap. */
static int shared_key(i686_ctx_t *ctx, uint32_t va, rt_futex_key_t *key)
{
    if (!ctx || !ctx->vm_host_page) return 0;
    *key = (rt_futex_key_t){.kind = RT_FUTEX_KEY_SHARED_FILE};
    rt32_vm_lock_acquire();
    int shared = i686_vm32_shared_file(va, &key->mount_id, &key->owner_id,
                                        &key->offset);
    if (!shared) {
        i686_vm32_subpage_lock();
        uintptr_t word = (uintptr_t)i686_vm32_shared_word(ctx, va);
        if (word) {
            mach_vm_address_t start = word;
            mach_vm_size_t size;
            natural_t depth = 0;
            vm_region_submap_info_data_64_t info;
            mach_msg_type_number_t n = VM_REGION_SUBMAP_INFO_COUNT_64;
            kern_return_t rc = mach_vm_region_recurse(mach_task_self(), &start,
                &size, &depth, (vm_region_recurse_info_t)&info, &n);
            if (rc == KERN_SUCCESS && start <= word && !info.is_submap) {
                key->kind = RT_FUTEX_KEY_SHARED_ANON;
                key->owner_id = info.object_id;
                key->offset = info.offset + word - start;
                shared = 1;
            } else shared = -EFAULT;
        }
        i686_vm32_subpage_unlock();
    }
    rt32_vm_lock_release();
    return shared;
}

static long shared_futex(i686_ctx_t *ctx, uint32_t va, uint32_t op,
                         uint32_t val, const struct timespec *timeout,
                         uint32_t val2, uint32_t va2, uint32_t val3,
                         const rt_futex_key_t *key)
{
    i686_futex_guest_t guest = {ctx, va, vm32_futex_load_u32};
    uint32_t cmd = op & 127U;
    if (cmd == 0 || cmd == 9) {
        clockid_t clk = op & 256U ? CLOCK_REALTIME : CLOCK_MONOTONIC;
        struct timespec end;
        if (timeout) {
            int rc = futex_deadline(timeout, cmd == 9, clk, &end);
            if (rc) return rc;
        }
        return i686_shared_wait(NULL, &guest, key, val, cmd == 9 ? val3 : UINT32_MAX,
                                clk, timeout ? &end : NULL, NULL, 0);
    }
    if (cmd == 1 || cmd == 10)
        return i686_shared_wake(NULL, &guest, key, cmd == 10 ? val3 : UINT32_MAX,
                                (int)val, NULL, 0, NULL);
    if (cmd == 3 || cmd == 4) {
        rt_futex_key_t to;
        if (shared_key(ctx, va2, &to) <= 0) return -EINVAL;
        return i686_shared_wake(NULL, &guest, key, UINT32_MAX, (int)val, &to,
                                (int)val2, cmd == 4 ? &val3 : NULL);
    }
    return i686_host_error(ENOSYS);
}
#endif

static long local_wake(i686_ctx_t *ctx, uint32_t uaddr, uint32_t max_wake,
                          uint32_t bitset)
{
    unsigned i;
    long woken = 0;
    uint32_t limit = max_wake;
    (void)ctx;
    if (bitset == 0u) {
        return -EINVAL;
    }
    (void)pthread_mutex_lock(&s_futex_mtx);
    for (i = 0u; i < I686_VM32_FUTEX_SLOTS && (uint32_t)woken < limit; i++) {
        if (s_futex_slots[i].in_use != 0 &&
            s_futex_slots[i].gva == uaddr &&
            (s_futex_slots[i].bitset & bitset) != 0u) {
            atomic_store(&s_futex_slots[i].woken, 1u);
            s_futex_slots[i].gva = 0u;
            (void)rt_host_futex_wake_bitset(&s_futex_slots[i].woken, NULL, 1,
                                            0xFFFFFFFFu);
            woken++;
        }
    }
    (void)pthread_mutex_unlock(&s_futex_mtx);
    return woken;
}

/* Robust lists do not say whether FUTEX_PRIVATE_FLAG was used. */
long i686_vm32_futex_wake(i686_ctx_t *ctx, uint32_t va, uint32_t count, uint32_t mask)
{
#ifdef __APPLE__
    rt_futex_key_t key;
    if (shared_key(ctx, va, &key) > 0) {
        long rc = i686_shared_wake(NULL, NULL, &key, mask, (int)count, NULL, 0, NULL);
        if (rc) return rc;
    }
#endif
    return local_wake(ctx, va, count, mask);
}

/* The backend can own locks and private waiter records. Retain one
 * guest slot across short host sleeps, including requeues, and recheck
 * pending signals even if a wake landed just before backend admission. */
static long wait_slot(i686_ctx_t *ctx, struct vm32_futex_slot *slot,
                      const struct timespec *timeout, int absolute, int realtime)
{
    clockid_t clk = realtime ? CLOCK_REALTIME : CLOCK_MONOTONIC;
    struct timespec end = {INT64_MAX, 999999999L};
    if (timeout) {
        int err = futex_deadline(timeout, absolute, clk, &end);
        if (err) return err;
    }
    while (!atomic_load(&slot->woken)) {
        if (i686_wait_interrupted(ctx)) return -EINTR;
        struct timespec slice;
        const struct timespec interval = {0, 20000000L};
        int err = futex_deadline(&interval, 0, clk, &slice);
        if (err) return err;
        bool last = end.tv_sec < slice.tv_sec ||
                    (end.tv_sec == slice.tv_sec && end.tv_nsec <= slice.tv_nsec);
        long rc = (long)rt_host_futex_wait_bitset(&slot->woken, NULL, 0,
                      last ? &end : &slice, 1, realtime, UINT32_MAX, NULL, 0);
        if (rc == -EINTR || (rc == i686_host_error(ETIMEDOUT) && !last)) continue;
        return rc;
    }
    return 0;
}

long i686_vm32_futex(i686_ctx_t *ctx, uint32_t uaddr, uint32_t op,
                     uint32_t val, const struct timespec *timeout,
                     uint32_t val2, uint32_t uaddr2, uint32_t val3)
{
    uint32_t cmd = op & 0x7Fu;
#ifdef __APPLE__
    if (uaddr & 3U) return -EINVAL;
    if (!(op & 128U)) {
        rt_futex_key_t key;
        int shared = shared_key(ctx, uaddr, &key);
        if (shared < 0) return shared;
        if (shared) return shared_futex(ctx, uaddr, op, val, timeout,
                                        val2, uaddr2, val3, &key);
    }
#endif
    switch (cmd) {
    case 0u:   /* FUTEX_WAIT */
    case 9u: { /* FUTEX_WAIT_BITSET */
        uint32_t bitset = (cmd == 9u) ? val3 : 0xFFFFFFFFu;
        int abs_time = (cmd == 9u) ? 1 : 0;
        int clk_rt = ((op & 256u) != 0u) ? 1 : 0;
        uint32_t cur = 0u;
        unsigned i;
        int slot = -1;
        long rc;
        uint32_t was_woken;
        if (bitset == 0u) {
            return -EINVAL;
        }
        if (timeout != NULL &&
            (timeout->tv_sec < 0 || timeout->tv_nsec < 0 ||
             timeout->tv_nsec >= 1000000000L)) {
            return -EINVAL;
        }
        (void)pthread_mutex_lock(&s_futex_mtx);
        if (vm32_futex_load_u32(ctx, uaddr, &cur) != 0) {
            (void)pthread_mutex_unlock(&s_futex_mtx);
            return -EFAULT;
        }
        if (cur != val) {
            (void)pthread_mutex_unlock(&s_futex_mtx);
            return i686_host_error(EAGAIN);
        }
        for (i = 0u; i < I686_VM32_FUTEX_SLOTS; i++) {
            if (s_futex_slots[i].in_use == 0) {
                slot = (int)i;
                break;
            }
        }
        if (slot < 0) {
            (void)pthread_mutex_unlock(&s_futex_mtx);
            return -ENOMEM;
        }
        s_futex_slots[(unsigned)slot].gva = uaddr;
        s_futex_slots[(unsigned)slot].bitset = bitset;
        atomic_store(&s_futex_slots[(unsigned)slot].woken, 0u);
        s_futex_slots[(unsigned)slot].in_use = 1;
        (void)pthread_mutex_unlock(&s_futex_mtx);

        rc = wait_slot(ctx, &s_futex_slots[(unsigned)slot], timeout, abs_time, clk_rt);

        (void)pthread_mutex_lock(&s_futex_mtx);
        was_woken = atomic_load(&s_futex_slots[(unsigned)slot].woken);
        s_futex_slots[(unsigned)slot].in_use = 0;
        s_futex_slots[(unsigned)slot].gva = 0u;
        (void)pthread_mutex_unlock(&s_futex_mtx);
        return (was_woken != 0u) ? 0 : rc;
    }
    case 1u:  /* FUTEX_WAKE */
    case 10u: /* FUTEX_WAKE_BITSET */
        return local_wake(ctx, uaddr, val,
                                    (cmd == 10u) ? val3 : 0xFFFFFFFFu);
    case 3u:   /* FUTEX_REQUEUE */
    case 4u: { /* FUTEX_CMP_REQUEUE */
        unsigned i;
        long woken = 0;
        long requeued = 0;
        (void)pthread_mutex_lock(&s_futex_mtx);
        if (cmd == 4u) {
            uint32_t cur = 0u;
            if (vm32_futex_load_u32(ctx, uaddr, &cur) != 0) {
                (void)pthread_mutex_unlock(&s_futex_mtx);
                return -EFAULT;
            }
            if (cur != val3) {
                (void)pthread_mutex_unlock(&s_futex_mtx);
                return i686_host_error(EAGAIN);
            }
        }
        for (i = 0u; i < I686_VM32_FUTEX_SLOTS; i++) {
            if (s_futex_slots[i].in_use == 0 ||
                s_futex_slots[i].gva != uaddr) {
                continue;
            }
            if ((uint32_t)woken < val) {
                atomic_store(&s_futex_slots[i].woken, 1u);
                s_futex_slots[i].gva = 0u;
                (void)rt_host_futex_wake_bitset(&s_futex_slots[i].woken, NULL,
                                                1, 0xFFFFFFFFu);
                woken++;
            } else if ((uint32_t)requeued < val2) {
                s_futex_slots[i].gva = uaddr2;
                requeued++;
            }
        }
        (void)pthread_mutex_unlock(&s_futex_mtx);
        return woken + requeued;
    }
    default:
        return i686_host_error(ENOSYS);
    }
}
