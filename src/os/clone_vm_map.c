/* Address-space changes for waitable CLONE_VM processes.
 * Copyright 2026 Moritz Angermann <moritz@zw3rk.com>, zw3rk pte. ltd.
 * SPDX-License-Identifier: Apache-2.0
 *
 * The guest image stays at G + va. Reserve a sparse, shared alias range
 * before fork so new anonymous storage can be mapped into every peer at
 * the same offset. A bounded snapshot of file descriptors keeps file
 * mappings live independently of their creating process. Changes are
 * coalesced per page, including while a peer is parked. */
#define _GNU_SOURCE
#include "os/clone_vm.h"
#include "rt32/rt32_vm_internal.h"
#include "vm/vm_shared.h"

#include <errno.h>
#include <fcntl.h>
#include <sys/socket.h>
#include <sys/stat.h>
#include <sys/uio.h>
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
    uint32_t mapping, source;
    uint8_t event, prot, shared;
};
struct topology {
    _Atomic uint32_t owner;
    _Atomic uint64_t version;
    uint32_t brk_base, brk_curr, cursor;
    size_t count;
    size_t nfiles, links;
    uint64_t file_version;
    struct i686_vm_file_view files[I686_FILE_MAX_MAPS];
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
static _Thread_local uint32_t source;
static int rights[2];

/* Both ends survive a sharing fork. Keep exactly one bounded snapshot
 * queued, never a stream of changes. The group lock serializes consuming
 * and restoring it, even after the publisher has closed or unlinked its
 * files and exited. A descriptor number alone has no cross-fork meaning. */
enum { FD_BATCH = 32 };

static void transfer(int *fds, size_t count, bool send)
{
    while (count) {
        size_t batch = count > FD_BATCH ? FD_BATCH : count;
        size_t bytes = batch * sizeof(int);
        union {
            struct cmsghdr align;
            unsigned char data[CMSG_SPACE(FD_BATCH * sizeof(int))];
        } control = {0};
        unsigned char marker = 1;
        struct iovec io = {&marker, 1};
        struct msghdr msg = {.msg_iov = &io, .msg_iovlen = 1,
                             .msg_control = control.data, .msg_controllen = CMSG_SPACE(bytes)};
        struct cmsghdr *cm = CMSG_FIRSTHDR(&msg);
        if (send) {
            cm->cmsg_level = SOL_SOCKET;
            cm->cmsg_type = SCM_RIGHTS;
            cm->cmsg_len = CMSG_LEN(bytes);
            memcpy(CMSG_DATA(cm), fds, bytes);
        }
        ssize_t n;
        do {
            n = send ? sendmsg(rights[0], &msg, MSG_DONTWAIT)
                     : recvmsg(rights[1], &msg, MSG_DONTWAIT);
        } while (n < 0 && errno == EINTR);
        if (n != 1) _exit(127);
        if (!send) {
            cm = CMSG_FIRSTHDR(&msg);
            if (!cm || (msg.msg_flags & MSG_CTRUNC) || cm->cmsg_level != SOL_SOCKET ||
                cm->cmsg_type != SCM_RIGHTS || cm->cmsg_len != CMSG_LEN(bytes)) _exit(127);
            memcpy(fds, CMSG_DATA(cm), bytes);
        }
        count -= batch;
        fds += batch;
    }
}

static void publish_files(struct topology *g, uint64_t version)
{
    int fds[I686_FILE_MAX_MAPS];
    transfer(fds, g->nfiles, false);
    for (size_t i = 0; i < g->nfiles; ++i) (void)close(fds[i]);
    g->nfiles = i686_vm_file_snapshot(g->files, fds);
    transfer(fds, g->nfiles, true);
    g->file_version = version;
}

static void import_files(struct topology *g)
{
    int fds[I686_FILE_MAX_MAPS];
    if (i686_vm_file_untrack_map(0, RT32_WINDOW_SIZE)) _exit(127);
    transfer(fds, g->nfiles, false);
    transfer(fds, g->nfiles, true);
    for (size_t i = 0; i < g->nfiles; ++i) {
        const struct i686_vm_file_view *f = &g->files[i];
        if (i686_vm_file_track_map(fds[i], f->va, f->len, f->offset,
                                   f->kind, f->staged)) _exit(127);
        (void)close(fds[i]);
    }
}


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
        /* Moved pages and private file images can contain dirty data.
         * Migrate live bytes once and never read wholly beyond EOF. */
        struct topology *g = atomic_load(&group);
        for (uint64_t a = lo; a < hi; a += I686_PAGE_SIZE) {
            bool changed = a >= start && a < end;
            uint32_t va = (uint32_t)a;
            uint8_t flags = i686_vm_file_flags(va);
            if ((flags & (0x80u | I686_PAGE_ALIAS | I686_PAGE_EOF)) != 0x80u ||
                (!changed && g->pages[va / I686_PAGE_SIZE].event == VM_MAP)) continue;
            void *edge = i686_guest_ptr(ctx, va & ~(uint32_t)mask);
            if (mprotect(edge, ctx->vm_host_page, PROT_READ)) _exit(127);
            memmove(storage + va, i686_guest_ptr(ctx, va), I686_PAGE_SIZE);
            g->pages[va / I686_PAGE_SIZE].event = VM_MAP;
        }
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

/* Recreate shared file mappings directly. Private images instead use the
 * clone group's writable storage, including bytes dirtied before a move. */
static void install(i686_ctx_t *ctx, uint32_t va, uint64_t end, bool publish)
{
    int fd;
    uint64_t offset;
    uint8_t kind;
    size_t len = end - va;
    if (!i686_vm_file_lookup_map(va, &fd, &offset, &kind, NULL)) {
        struct stat st;
        if (fstat(fd, &st)) _exit(127);
        if (S_ISREG(st.st_mode) && st.st_size >= 0 &&
            (kind == I686_BACKING_PRIVATE_FILE || ctx->vm_host_page > I686_PAGE_SIZE))
            i686_vm_file_set_extent(va, len, offset, (uint64_t)st.st_size);
        if (kind == I686_BACKING_SHARED_FILE) {
            if (publish) return;
            if (rt32_vm_a2_staged_needed(ctx, va, len, 1, offset)) {
                struct i686_shared_alias *pending = NULL;
                if (i686_shared_prepare(&pending, ctx, va, end, true, fd, offset))
                    _exit(127);
                i686_shared_commit(pending, va, end);
                alias(ctx, va, end, false);
            } else {
                int prot = i686_host_prot(ctx, i686_vm_file_prot(va));
                if (mmap(i686_guest_ptr(ctx, va), len, prot, MAP_FIXED | MAP_SHARED,
                         fd, (off_t)offset) == MAP_FAILED) _exit(127);
                i686_vm_file_flags_add(va, len, I686_PAGE_HOST_SHARED_FILE);
                if (i686_vm32_widen_prot(ctx, va, end)) _exit(127);
            }
            return;
        }
        i686_vm_file_flags_add(va, len, I686_PAGE_DETACHED);
    }
    alias(ctx, va, end, publish);
}

static void refresh(i686_ctx_t *ctx, struct topology *g)
{
    uint64_t local = atomic_load(&seen);
    uint64_t version = atomic_load(&g->version);
    if (local == version) return;
    i686_vm32_subpage_lock();
    if (g->file_version > local) import_files(g);
    for (unsigned i = 0; i < CHUNKS; ++i) {
        if (g->chunks[i] <= local) continue;
        unsigned last = (i + 1) * PAGES;
        for (unsigned j = i * PAGES; j < last;) {
            const struct change *c = &g->pages[j];
            if (c->version <= local || c->event == VM_ALIAS) { ++j; continue; }
            unsigned k = j + 1;
            while (k < last && g->pages[k].version == c->version &&
                   g->pages[k].mapping == c->mapping &&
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
                i686_shared_commit(NULL, va, end);
                i686_vm_file_flags_clear(va, len, UINT8_MAX);
                i686_vm_file_set_state(va, len, I686_PAGE_ANON);
                if (c->event == VM_MAP)
                    i686_vm_file_flags_add(va, len, 0x80u | c->shared);
                else if (rt32_vm_reserve_prot_none(ctx, va, (uint32_t)len))
                    _exit(127);
            }
            i686_vm_file_set_prot(va, len, c->prot);
            if (c->event == VM_MAP) install(ctx, va, end, false);
            else if (i686_vm32_widen_prot(ctx, va, end)) _exit(127);
            j = k;
        }
    }
    /* Materialize links after their sources, irrespective of VA order.
     * Each link names its canonical page, so no recursion is necessary. */
    if (g->links) {
        for (unsigned i = 0; i < CHUNKS; ++i) {
            if (g->chunks[i] <= local) continue;
            unsigned last = (i + 1) * PAGES;
            for (unsigned j = i * PAGES; j < last;) {
                const struct change *c = &g->pages[j];
                if (c->version <= local || c->event != VM_ALIAS) { ++j; continue; }
                unsigned k = j + 1;
                while (k < last && g->pages[k].version == c->version &&
                       g->pages[k].event == VM_ALIAS && g->pages[k].prot == c->prot &&
                       g->pages[k].source == c->source + (k - j) * I686_PAGE_SIZE) ++k;
                uint32_t va = j * I686_PAGE_SIZE;
                size_t len = (k - j) * I686_PAGE_SIZE;
                i686_shared_commit(NULL, va, va + len);
                i686_vm_file_flags_clear(va, len, UINT8_MAX);
                i686_vm_file_flags_add(va, len, 0x80u | I686_PAGE_HOST_SHARED_ANON);
                i686_vm_file_set_state(va, len, I686_PAGE_ANON);
                i686_vm_file_set_prot(va, len, c->prot);
                if (i686_shared_remap(ctx, c->source, 0, va, len) ||
                    i686_vm32_widen_prot(ctx, va, va + len)) _exit(127);
                j = k;
            }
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

/* If an anonymous object's canonical VA is reused, migrate one surviving
 * view to group storage and redirect any other links to that view. */
static void unlink_sources(i686_ctx_t *ctx, struct topology *g,
                           uint32_t start, uint64_t end, uint64_t version)
{
    i686_vm32_subpage_lock();
    for (unsigned i = 0; i < CHUNKS * PAGES; ++i) {
        struct change *c = &g->pages[i];
        uint32_t va = i * I686_PAGE_SIZE;
        if (c->event != VM_ALIAS || (va >= start && va < end) ||
            c->source < start || c->source >= end) continue;
        struct change *old = &g->pages[c->source / I686_PAGE_SIZE];
        if (!old->source) {
            uint8_t *word = i686_vm32_shared_word(ctx, va);
            if (!word) _exit(127);
            if (!(i686_vm_file_flags(va) & I686_PAGE_ALIAS) &&
                mprotect(i686_guest_ptr(ctx, va & ~(ctx->vm_host_page - 1u)),
                         ctx->vm_host_page, PROT_READ)) _exit(127);
            memmove(storage + va, word, I686_PAGE_SIZE);
            old->source = va;
            c->event = VM_MAP;
            c->shared = I686_PAGE_HOST_SHARED_ANON;
            c->source = 0;
            --g->links;
        } else {
            c->source = old->source;
        }
        c->version = g->chunks[i / PAGES] = version;
    }
    /* Snapshot every affected page before replacing any host cover.
     * A single 16 KiB remap may otherwise destroy three unread pages. */
    for (unsigned i = 0; i < CHUNKS * PAGES; ++i) {
        const struct change *c = &g->pages[i];
        if (c->version != version) continue;
        uint32_t va = i * I686_PAGE_SIZE;
        if (c->event == VM_ALIAS) {
            if (i686_shared_remap(ctx, c->source, 0, va, I686_PAGE_SIZE)) _exit(127);
        } else {
            i686_shared_commit(NULL, va, va + I686_PAGE_SIZE);
            i686_vm_file_flags_add(va, I686_PAGE_SIZE, I686_PAGE_HOST_SHARED_ANON);
            alias(ctx, va, va + I686_PAGE_SIZE, false);
        }
    }
    i686_vm32_subpage_unlock();
}

static void observe(i686_ctx_t *ctx, enum vm_event event, uint32_t start, uint64_t end)
{
    struct topology *g = atomic_load(&group);
    if (event == VM_END) {
        if (locked) release(g);
        return;
    }
    if (event == VM_BEGIN) {
        source = start;
        acquire(g);
        refresh(ctx, g);
        return;
    }
    uint64_t version = atomic_load(&g->version) + 1;
    if (g->links && event != VM_PROTECT && end > start)
        unlink_sources(ctx, g, start, end, version);
    for (uint64_t va = start; va < end; va += I686_PAGE_SIZE) {
        unsigned page = (unsigned)(va / I686_PAGE_SIZE);
        struct change *c = &g->pages[page];
        c->version = g->chunks[page / PAGES] = version;
        /* Later mprotect calls may span consecutive views with unrelated
         * offsets. They change permissions, never the mapping boundary. */
        if (event != VM_PROTECT || !c->event) {
            if (c->event == VM_ALIAS) --g->links;
            c->event = event;
            c->mapping = start;
            c->source = 0;
            if (event == VM_ALIAS) {
                ++g->links;
                uint32_t src = source + (uint32_t)(va - start);
                const struct change *origin = &g->pages[src / I686_PAGE_SIZE];
                c->source = origin->event == VM_ALIAS ? origin->source : src;
            }
        }
        uint8_t flags = i686_vm_file_flags((uint32_t)va);
        uint32_t prot = i686_vm_file_prot((uint32_t)va);
        if (flags & I686_PAGE_EOF)
            (void)rt32_vm_check_mapped_range_locked((uint32_t)va, va + I686_PAGE_SIZE,
                                                     &prot, NULL, NULL, 0);
        c->prot = (uint8_t)prot;
        c->shared = flags & I686_PAGE_HOST_SHARED_ANON;
    }
    if (event != VM_PROTECT && end > start) publish_files(g, version);
    if (event == VM_MAP && end > start) {
        i686_vm32_subpage_lock();
        if (i686_vm_file_lookup_map(start, NULL, NULL, NULL, NULL)) {
            bool shared = (i686_vm_file_flags(start) & I686_PAGE_ALIAS) != 0;
            i686_shared_commit(NULL, start, end);
            if (shared) i686_vm_file_flags_add(start, end - start, I686_PAGE_HOST_SHARED_ANON);
        }
        install(ctx, start, end, true);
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
    if (socketpair(AF_UNIX, SOCK_STREAM, 0, rights)) {
        (void)munmap(storage, RT32_WINDOW_SIZE);
        (void)munmap(g, sizeof *g);
        return -1;
    }
    for (unsigned i = 0; i < 2; ++i) {
        int high = fcntl(rights[i], F_DUPFD_CLOEXEC, 512);
        if (high >= 0) {
            (void)close(rights[i]);
            rights[i] = high;
        } else if (fcntl(rights[i], F_SETFD, FD_CLOEXEC)) {
            (void)close(rights[0]);
            (void)close(rights[1]);
            (void)munmap(storage, RT32_WINDOW_SIZE);
            (void)munmap(g, sizeof *g);
            return -1;
        }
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
    (void)close(rights[0]);
    (void)close(rights[1]);
    (void)munmap(storage, RT32_WINDOW_SIZE);
    (void)munmap(g, sizeof *g);
}
