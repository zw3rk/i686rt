/* The host must retain separate translator stacks, locks, and descriptor
 * tables. Use fork and publish private guest writes at the vfork barrier.
 * Copyright 2026 Moritz Angermann <moritz@zw3rk.com>, zw3rk pte. ltd.
 * SPDX-License-Identifier: Apache-2.0 */
#define _GNU_SOURCE
#include "os/vfork.h"
#include "os/marshal.h"
#include "rt32/rt32_vm_internal.h"
#include <errno.h>
#include <stdatomic.h>
#include <stdlib.h>
#include <string.h>
#include <sys/mman.h>
#include <sys/wait.h>
#include <time.h>
#include <unistd.h>

struct span { uint32_t va; size_t len; };
struct barrier {
    _Atomic int released;
    size_t size, count, bytes;
    struct span spans[I686_MAX_REGIONS];
    unsigned char data[];
};

/* Only the vfork child publishes to this barrier, never a descendant
 * produced by a subsequent ordinary fork. */
static _Thread_local struct barrier *child_barrier;
static _Thread_local pid_t child_pid;

static void capture(i686_ctx_t *ctx, struct barrier *b, bool final)
{
    size_t off = 0;
    for (size_t i = 0; i < b->count; ++i) {
        struct span span = b->spans[i];
        for (size_t j = 0; j < span.len; j += I686_PAGE_SIZE) {
            size_t n = span.len - j;
            if (n > I686_PAGE_SIZE) n = I686_PAGE_SIZE;
            uint32_t va = span.va + (uint32_t)j;
            unsigned char *before = b->data + off;
            unsigned char *out = final ? before + b->bytes : before;
            if (i686_copy_from_guest(ctx, out, va, n) && final)
                memcpy(out, before, n);
            off += n;
        }
    }
}

void i686_vfork_release(i686_ctx_t *ctx)
{
    struct barrier *b = child_barrier;
    if (!b || child_pid != getpid()) return;
    child_barrier = NULL;
    capture(ctx, b, true);
    atomic_store_explicit(&b->released, 1, memory_order_release);
    (void)munmap(b, b->size);
}

/* Only apply changed runs. A different thread in the parent may have
 * written adjacent data while the calling thread was suspended. */
static void publish(i686_ctx_t *ctx, const struct barrier *b)
{
    size_t off = 0;
    for (size_t i = 0; i < b->count; ++i) {
        struct span span = b->spans[i];
        const unsigned char *old = b->data + off, *now = old + b->bytes;
        for (size_t j = 0; j < span.len;) {
            if (old[j] == now[j]) {
                ++j;
                continue;
            }
            size_t first = j;
            while (j < span.len && old[j] != now[j]) ++j;
            (void)i686_copy_to_guest(ctx, span.va + (uint32_t)first, now + first,
                                     j - first);
        }
        off += span.len;
    }
}

pid_t i686_vfork_start(i686_ctx_t *ctx, bool share_vm)
{
    struct span spans[I686_MAX_REGIONS];
    size_t count = 0, bytes = 0;
    if (share_vm) {
        extern void rt32_vm_sync_ctx_if_stale(i686_ctx_t *);
        rt32_vm_sync_ctx_if_stale(ctx);
        rt32_vm_lock_acquire();
        for (size_t i = 0; i < ctx->region_count; ++i) {
            const i686_region_t *r = &ctx->regions[i];
            if (!(r->prot & 2) || (r->flags & 1)) continue; /* already shared */
            spans[count++] = (struct span){r->start, r->end - r->start};
            bytes += r->end - r->start;
        }
        rt32_vm_lock_release();
    }
    size_t size = sizeof(struct barrier) + 2 * bytes;
    struct barrier *b = mmap(NULL, size, PROT_READ | PROT_WRITE,
                             MAP_ANONYMOUS | MAP_SHARED, -1, 0);
    if (b == MAP_FAILED) return -1;
    atomic_init(&b->released, 0);
    b->size = size;
    b->bytes = bytes;
    b->count = count;
    memcpy(b->spans, spans, count * sizeof *spans);
    pid_t pid = fork();
    if (!pid) {
        child_barrier = b;
        child_pid = getpid();
        capture(ctx, b, false);
        return 0;
    }
    int saved = errno;
    if (pid > 0) {
        /* Guest close/dup2/close_range cannot disable the barrier. WNOWAIT
         * handles a killed child without consuming its wait4 status. */
        while (!__atomic_load_n(&ctx->exec_retire, __ATOMIC_ACQUIRE) &&
               !atomic_load_explicit(&b->released, memory_order_acquire)) {
            siginfo_t info = {0};
            int rc = waitid(P_PID, (id_t)pid, &info, WEXITED | WNOHANG | WNOWAIT);
            if ((rc == 0 && info.si_pid) || (rc < 0 && errno == ECHILD)) break;
            struct timespec delay = {0, 1000000};
            (void)nanosleep(&delay, NULL);
        }
        if (atomic_load_explicit(&b->released, memory_order_acquire)) publish(ctx, b);
    }
    (void)munmap(b, size);
    errno = saved;
    return pid;
}
