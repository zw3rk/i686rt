/* Address-space changes for waitable CLONE_VM processes.
 * Copyright 2026 Moritz Angermann <moritz@zw3rk.com>, zw3rk pte. ltd.
 * SPDX-License-Identifier: Apache-2.0
 *
 * The guest image stays at G + va. Reserve a sparse, shared alias range
 * before fork so new anonymous storage can be mapped into every peer at
 * the same offset without a hidden guest-accessible file descriptor.
 * Changes are coalesced per page. A parked process can miss any number of
 * changes without filling a queue or blocking the other participants. */
#define _GNU_SOURCE
#include "os/clone_vm.h"
#include "rt32/rt32_vm_internal.h"
#include "vm/vm_shared.h"

#include <errno.h>
#include <signal.h>
#include <stdatomic.h>
#include <string.h>
#include <sys/mman.h>
#include <unistd.h>
#ifdef __APPLE__
#include <mach/mach.h>
#include <mach/mach_vm.h>
#endif

enum { CHUNKS = 1024, PAGES = 1024 };
struct change {
    uint64_t version;
    uint8_t event, prot, shared;
};
struct topology {
    _Atomic uint32_t owner;
    _Atomic uint64_t version;
    uint32_t brk_base, brk_curr, cursor;
    size_t count;
    i686_region_t regions[I686_MAX_REGIONS];
    uint64_t chunks[CHUNKS];
    struct change pages[CHUNKS * PAGES];
};

/* The VM lock serializes local updates. Only the generation comparison
 * is lock-free, immediately before registering a guest execution reader. */
static _Atomic(struct topology *) group;
static _Atomic uint64_t seen;
static uint8_t *storage;
static _Thread_local bool locked;

static void acquire(struct topology *g)
{
    uint32_t me = (uint32_t)getpid();
    for (;;) {
        uint32_t owner = 0;
        if (atomic_compare_exchange_strong(&g->owner, &owner, me)) break;
        /* A process killed in the middle of a topology update cannot
         * safely be allowed to strand its peers on this lock. */
        if (kill((pid_t)owner, 0) && errno == ESRCH) _exit(127);
        (void)sched_yield();
    }
    locked = true;
}

static void release(struct topology *g)
{
    locked = false;
    atomic_store(&g->owner, 0);
}

static void alias(i686_ctx_t *ctx, uint32_t start, uint64_t end, bool publish)
{
    uint64_t mask = ctx->vm_host_page - 1u;
    uint32_t lo = start & ~(uint32_t)mask;
    uint64_t hi = (end + mask) & ~mask;
    size_t len = hi - lo;
    void *target = i686_guest_ptr(ctx, lo);
    if (publish) {
        /* New anonymous and heap pages start zeroed. Only migrate a
         * neighbour the first time its host page joins this backing.
         * An existing alias must never be copied onto itself. */
        struct topology *g = atomic_load(&group);
        for (uint64_t a = lo; a < hi; a += I686_PAGE_SIZE) {
            if (a == start) { a = end - I686_PAGE_SIZE; continue; }
            uint32_t va = (uint32_t)a;
            uint8_t flags = i686_vm_file_flags(va);
            if ((flags & (0x80u | I686_PAGE_ALIAS | I686_PAGE_EOF)) != 0x80u ||
                g->pages[va / I686_PAGE_SIZE].event == VM_MAP) continue;
            void *edge = i686_guest_ptr(ctx, va & ~(uint32_t)mask);
            if (mprotect(edge, ctx->vm_host_page, PROT_READ)) _exit(127);
            memcpy(storage + va, i686_guest_ptr(ctx, va), I686_PAGE_SIZE);
            g->pages[va / I686_PAGE_SIZE].event = VM_MAP;
        }
        memset(storage + start, 0, end - start);
    }
#ifdef __APPLE__
    mach_vm_address_t dst = (uintptr_t)target;
    vm_prot_t cur, max;
    vm_inherit_t inherit = (i686_vm_file_flags(start) & I686_PAGE_HOST_SHARED_ANON)
                              ? VM_INHERIT_SHARE : VM_INHERIT_COPY;
    if (mach_vm_remap(mach_task_self(), &dst, len, 0, VM_FLAGS_OVERWRITE,
                      mach_task_self(), (uintptr_t)(storage + lo), FALSE,
                      &cur, &max, inherit) != KERN_SUCCESS) _exit(127);
#else
    if (mremap(storage + lo, 0, len, MREMAP_MAYMOVE | MREMAP_FIXED, target)
        == MAP_FAILED) _exit(127);
    i686_vm_file_flags_add(lo, len, I686_PAGE_HOST_SHARED_ANON);
#endif
    if (i686_vm32_widen_prot(ctx, lo, hi)) _exit(127);
}

static void refresh(i686_ctx_t *ctx, struct topology *g)
{
    uint64_t local = atomic_load(&seen);
    uint64_t version = atomic_load(&g->version);
    if (local == version) return;
    i686_vm32_subpage_lock();
    for (unsigned i = 0; i < CHUNKS; ++i) {
        if (g->chunks[i] <= local) continue;
        unsigned last = (i + 1) * PAGES;
        for (unsigned j = i * PAGES; j < last;) {
            const struct change *c = &g->pages[j];
            if (c->version <= local) { ++j; continue; }
            unsigned k = j + 1;
            while (k < last && g->pages[k].version == c->version &&
                   g->pages[k].event == c->event && g->pages[k].prot == c->prot &&
                   g->pages[k].shared == c->shared) ++k;
            uint32_t va = j * I686_PAGE_SIZE;
            size_t len = (k - j) * I686_PAGE_SIZE;
            uint64_t end = va + len;
            if (c->event != VM_PROTECT) {
                /* Retain neighbouring shared objects before replacing
                 * a mixed A2 cover, just as a local MAP_FIXED does. */
                if (c->event == VM_MAP && ctx->vm_host_page > I686_PAGE_SIZE &&
                    ((va | len) & (ctx->vm_host_page - 1u))) {
                    struct i686_shared_alias *pending = NULL;
                    if (i686_shared_prepare(&pending, ctx, va, end, false, -1, 0))
                        _exit(127);
                    i686_shared_commit(pending, va, end);
                }
                if (i686_vm_file_untrack_map(va, len)) _exit(127);
                i686_shared_commit(NULL, va, end);
                i686_vm_file_flags_clear(va, len, UINT8_MAX);
                i686_vm_file_set_state(va, len, I686_PAGE_ANON);
                if (c->event == VM_MAP)
                    i686_vm_file_flags_add(va, len, 0x80u | c->shared);
                else if (rt32_vm_reserve_prot_none(ctx, va, (uint32_t)len))
                    _exit(127);
            }
            i686_vm_file_set_prot(va, len, c->prot);
            if (c->event == VM_MAP) alias(ctx, va, end, false);
            else if (i686_vm32_widen_prot(ctx, va, end)) _exit(127);
            j = k;
        }
    }
    ctx->brk_curr = g->brk_curr;
    ctx->brk_base = g->brk_base;
    ctx->mmap_cursor = g->cursor;
    ctx->region_count = g->count;
    memcpy(ctx->regions, g->regions, g->count * sizeof *g->regions);
    rt32_vm_import_locked(ctx);
    i686_vm32_subpage_unlock();
#ifndef I686RT_NO_DBT
    extern void i686_dbt_flush_all(void);
    i686_dbt_flush_all();
#endif
    atomic_store(&seen, version);
}

static void observe(i686_ctx_t *ctx, enum vm_event event, uint32_t start, uint64_t end)
{
    struct topology *g = atomic_load(&group);
    if (event == VM_END) {
        if (locked) release(g);
        return;
    }
    if (event == VM_BEGIN) {
        acquire(g);
        refresh(ctx, g);
        return;
    }
    uint64_t version = atomic_load(&g->version) + 1;
    for (uint64_t va = start; va < end; va += I686_PAGE_SIZE) {
        unsigned page = (unsigned)(va / I686_PAGE_SIZE);
        struct change *c = &g->pages[page];
        c->version = g->chunks[page / PAGES] = version;
        if (event != VM_PROTECT || !c->event) c->event = event;
        c->prot = i686_vm_file_prot((uint32_t)va);
        c->shared = i686_vm_file_flags((uint32_t)va) & I686_PAGE_HOST_SHARED_ANON;
    }
    if (event == VM_MAP && end > start) {
        i686_vm32_subpage_lock();
        i686_shared_commit(NULL, start, end);
        alias(ctx, start, end, true);
        i686_vm32_subpage_unlock();
    }
    g->brk_curr = ctx->brk_curr;
    g->brk_base = ctx->brk_base;
    g->cursor = ctx->mmap_cursor;
    g->count = ctx->region_count;
    memcpy(g->regions, ctx->regions, g->count * sizeof *g->regions);
    atomic_store(&seen, version);
    atomic_store(&g->version, version);
}

void i686_clone_vm_sync(i686_ctx_t *ctx)
{
    struct topology *g = atomic_load(&group);
    if (!g || atomic_load(&g->version) == atomic_load(&seen)) return;
    rt32_vm_lock_acquire();
    acquire(g);
    refresh(ctx, g);
    release(g);
    rt32_vm_lock_release();
}

int i686_clone_vm_attach(void)
{
    if (atomic_load(&group)) return 0;
    int flags = MAP_SHARED | MAP_ANONYMOUS;
    struct topology *g = mmap(NULL, sizeof *g, PROT_READ | PROT_WRITE, flags, -1, 0);
    if (g == MAP_FAILED) return -1;
    storage = mmap(NULL, RT32_WINDOW_SIZE, PROT_READ | PROT_WRITE, flags, -1, 0);
    if (storage == MAP_FAILED) {
        (void)munmap(g, sizeof *g);
        return -1;
    }
    atomic_init(&g->owner, 0);
    atomic_init(&g->version, 0);
    atomic_store(&seen, 0);
    atomic_store(&group, g);
    atomic_store(&rt32_vm_observer, observe);
    return 0;
}

/* Only the surviving context can reach this after fork or exec. */
void i686_clone_vm_detach(void)
{
    struct topology *g = atomic_exchange(&group, NULL);
    if (!g) return;
    atomic_store(&rt32_vm_observer, NULL);
    (void)munmap(storage, RT32_WINDOW_SIZE);
    (void)munmap(g, sizeof *g);
}
