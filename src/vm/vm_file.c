/* src/vm/vm_file.c — Provider A in-place arena file backing (Wave U3).
 * Copyright 2026 Moritz Angermann <moritz@zw3rk.com>, zw3rk pte. ltd.
 * SPDX-License-Identifier: Apache-2.0
 * Guest pages live at HVA = arena_base + gva for life: MAP_PRIVATE bytes
 * are pread at mmap time, first-write promotion flips CLEAN -> DIRTY in
 * place, MAP_SHARED uses a family-shared object (no mremap/relocation).
 * Sub-page tables are MAP_PRIVATE|MAP_ANONYMOUS (fork-private, I686-R4-2).
 * Curated C11, no VLAs. */

#define _POSIX_C_SOURCE 200809L
#if defined(__linux__) && !defined(_GNU_SOURCE)
#define _GNU_SOURCE 1
#endif
#if defined(__APPLE__) && !defined(_DARWIN_C_SOURCE)
#define _DARWIN_C_SOURCE 1
#endif

#include "os/host_errno.h"
#include "vm/vm_file.h"
#include "vm/vm32.h"
#include "vm/vm_shared.h"
#include "i686rt.h"

#include <errno.h>
#include <fcntl.h>
#include <stdint.h>
#include <stdlib.h>
#include <string.h>
#include <sys/mman.h>
#include <sys/stat.h>
#include <sys/types.h>
#include <unistd.h>

extern void rt32_vm_lock_acquire(void);
extern void rt32_vm_lock_release(void);
#ifndef I686RT_NO_DBT
extern void i686_dbt_invalidate_range(i686_ctx_t *ctx, uint32_t start,
                                      uint32_t end);
#endif

/* 4 GiB arena at 4 KiB granule: 2^20 sub-pages. */
#define I686_FILE_NPAGES (1u << 20)

static uint8_t *s_prot;   /* guest PROT_READ/WRITE/EXEC per sub-page */
static uint8_t *s_state;  /* i686_page_state_t per sub-page */
static uint8_t *s_flags;  /* I686_PAGE_HAS_* per sub-page */
static int s_ready;
static uint64_t s_arena_base; /* canonical HVA base (arena_base + gva) */

/* Tracked file-backed mappings for the pwrite/ftruncate/mremap hooks. */

typedef struct {
    int used;
    int fd;
    int owned_fd;
    dev_t dev;
    ino_t ino;
    uint8_t has_ino;
    uint32_t gva;
    size_t len;
    uint64_t file_offset;
    uint8_t kind;
    /* I686-R4-3: 1 = runtime-staged bytes (managed), 0 = host mapping. */
    uint8_t staged;
} file_map_t;

static file_map_t s_maps[I686_FILE_MAX_MAPS];

size_t i686_vm_file_snapshot(struct i686_vm_file_view *views, int *fds)
{
    size_t n = 0;
    for (unsigned i = 0; i < I686_FILE_MAX_MAPS; ++i) {
        const file_map_t *m = &s_maps[i];
        if (!m->used || m->owned_fd < 0) continue;
        views[n] = (struct i686_vm_file_view){m->gva, m->len, m->file_offset, m->kind, m->staged};
        fds[n++] = m->owned_fd;
    }
    return n;
}

static int dup_map_fd(int fd)
{
    int dfd;
    if (fd < 0) {
        return -1;
    }
#ifdef F_DUPFD_CLOEXEC
    dfd = fcntl(fd, F_DUPFD_CLOEXEC, 512);
    if (dfd >= 0) {
        return dfd;
    }
#endif
    return dup(fd);
}

static void close_map_slot(file_map_t *m)
{
    if (m->owned_fd >= 0) {
        (void)close(m->owned_fd);
        m->owned_fd = -1;
    }
    m->used = 0;
}

static uint32_t page_index(uint32_t gva)
{
    return gva >> I686_FILE_SUBPAGE_BITS;
}

static void touch_span(uint32_t gva, size_t len, uint32_t *first, uint32_t *count)
{
    uint64_t end = (uint64_t)gva + (uint64_t)len;
    uint32_t lo = page_index(gva);
    uint32_t hi = page_index((uint32_t)(end - 1u));
    if (len == 0u || end > UINT64_C(0x100000000)) {
        *first = 0u;
        *count = 0u;
        return;
    }
    *first = lo;
    *count = hi - lo + 1u;
}

int i686_vm_file_init(uint64_t arena_base)
{
    if (s_ready != 0) {
        s_arena_base = arena_base;
        return 0;
    }
    s_arena_base = arena_base;
    s_prot = mmap(NULL, I686_FILE_NPAGES, PROT_READ | PROT_WRITE,
                  MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
    if (s_prot == MAP_FAILED) {
        s_prot = NULL;
        return -1;
    }
    s_state = mmap(NULL, I686_FILE_NPAGES, PROT_READ | PROT_WRITE,
                   MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
    if (s_state == MAP_FAILED) {
        munmap(s_prot, I686_FILE_NPAGES);
        s_prot = NULL;
        s_state = NULL;
        return -1;
    }
    s_flags = mmap(NULL, I686_FILE_NPAGES, PROT_READ | PROT_WRITE,
                   MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
    if (s_flags == MAP_FAILED) {
        munmap(s_prot, I686_FILE_NPAGES);
        munmap(s_state, I686_FILE_NPAGES);
        s_prot = NULL;
        s_state = NULL;
        s_flags = NULL;
        return -1;
    }
    s_ready = 1;
    return 0;
}

void i686_vm_file_fini(void)
{
    uint32_t i;
    for (i = 0u; i < I686_FILE_MAX_MAPS; i++) {
        if (s_maps[i].used != 0) {
            close_map_slot(&s_maps[i]);
        }
    }
    if (s_ready == 0) {
        return;
    }
    munmap(s_prot, I686_FILE_NPAGES);
    munmap(s_state, I686_FILE_NPAGES);
    munmap(s_flags, I686_FILE_NPAGES);
    s_prot = NULL;
    s_state = NULL;
    s_flags = NULL;
    s_ready = 0;
}

void i686_vm_file_set_prot(uint32_t gva, size_t len, uint8_t prot)
{
    uint32_t first, count;
    uint8_t masked = (uint8_t)(prot & 0x07u);
    if (s_ready == 0) {
        return;
    }
    touch_span(gva, len, &first, &count);
    for (uint32_t i = 0u; i < count; i++) {
        __atomic_store_n(&s_prot[first + i], masked, __ATOMIC_RELEASE);
    }
}
uint8_t i686_vm_file_prot(uint32_t gva)
{
    if (s_ready == 0) {
        return 0u;
    }
    if (i686_vm_file_flags(gva) & I686_PAGE_EOF) return 0;
    return __atomic_load_n(&s_prot[page_index(gva)], __ATOMIC_ACQUIRE);
}

void i686_vm_file_set_state(uint32_t gva, size_t len, uint8_t state)
{
    uint32_t first, count;
    if (s_ready == 0) {
        return;
    }
    touch_span(gva, len, &first, &count);
    for (uint32_t i = 0u; i < count; i++) {
        __atomic_store_n(&s_state[first + i], state, __ATOMIC_RELEASE);
    }
}
uint8_t i686_vm_file_state(uint32_t gva)
{
    if (s_ready == 0) {
        return 0u;
    }
    return __atomic_load_n(&s_state[page_index(gva)], __ATOMIC_ACQUIRE);
}

void i686_vm_file_flags_add(uint32_t gva, size_t len, uint8_t flags)
{
    uint32_t first, count;
    if (s_ready == 0) {
        return;
    }
    touch_span(gva, len, &first, &count);
    for (uint32_t i = 0u; i < count; i++) {
        (void)__atomic_fetch_or(&s_flags[first + i], flags, __ATOMIC_RELEASE);
    }
}
void i686_vm_file_flags_clear(uint32_t gva, size_t len, uint8_t flags)
{
    uint32_t first, count;
    uint8_t mask = (uint8_t)~flags;
    if (s_ready == 0) {
        return;
    }
    touch_span(gva, len, &first, &count);
    for (uint32_t i = 0u; i < count; i++) {
        (void)__atomic_fetch_and(&s_flags[first + i], mask, __ATOMIC_RELEASE);
    }
}
uint8_t i686_vm_file_flags(uint32_t gva)
{
    if (s_ready == 0) {
        return 0u;
    }
    return __atomic_load_n(&s_flags[page_index(gva)], __ATOMIC_ACQUIRE);
}

size_t i686_vm_file_promote_cow(uint32_t gva, size_t len)
{
    uint32_t first, count;
    size_t promoted = 0u;
    if (s_ready == 0) {
        return 0u;
    }
    touch_span(gva, len, &first, &count);
    /* In-place promotion: only the state byte flips. */
    for (uint32_t i = 0u; i < count; i++) {
        if (s_state[first + i] == 1u) { /* I686_PAGE_COW_CLEAN */
            s_state[first + i] = 2u;    /* I686_PAGE_COW_DIRTY */
            promoted++;
        }
    }
    return promoted;
}

int i686_vm_file_stage(uint8_t **dst, size_t len, int fd, uint64_t file_offset)
{
    if (!dst || !len || file_offset > INT64_MAX || len > INT64_MAX - file_offset)
        return -EINVAL;
    /* MAP_FIXED may be replacing live bytes. A short read followed by an
     * error must leave the entire old mapping and its page state intact. */
    uint8_t *tmp = calloc(1, len);
    if (!tmp) return -ENOMEM;
    size_t got = 0;
    while (got < len) {
        ssize_t n = pread(fd, tmp + got, len - got, (off_t)(file_offset + got));
        if (n < 0) {
            if (errno == EINTR) continue;
            int rc = i686_host_error(errno);
            free(tmp);
            return rc;
        }
        if (!n) break; /* calloc supplied the zero tail at EOF */
        got += (size_t)n;
    }
    *dst = tmp;
    return 0;
}

int i686_vm_file_map_private(uint64_t arena_base, uint32_t gva, size_t len,
                             int fd, uint64_t file_offset)
{
    if (!s_ready) return -EINVAL;
    uint8_t *tmp;
    int rc = i686_vm_file_stage(&tmp, len, fd, file_offset);
    if (rc) return rc;
    memcpy((void *)(uintptr_t)(arena_base + gva), tmp, len);
    free(tmp);
    i686_vm_file_set_state(gva, len, I686_PAGE_COW_CLEAN);
    return 0;
}

/* VM lock held. fstat also covers growth from a pwrite past EOF.
 * Use the actual file size even when a staging hook models a short read. */
static void update_extent(i686_ctx_t *ctx, const file_map_t *m, const struct stat *st)
{
    if (!ctx || (ctx->vm_regime != I686_VM_REGIME_A2 &&
                 !(i686_vm_file_flags(m->gva) & I686_PAGE_DETACHED)) ||
        !S_ISREG(st->st_mode) || st->st_size < 0) return;
    i686_vm32_subpage_lock();
    i686_vm_file_set_extent(m->gva, m->len, m->file_offset, (uint64_t)st->st_size);
    (void)i686_vm32_widen_prot(ctx, m->gva, (uint64_t)m->gva + m->len);
    i686_vm32_subpage_unlock();
}

/* Invalidate one 4 KiB page's translations when it carried EXEC. */
static void vm_file_shrink_invalidate(i686_ctx_t *ctx, uint32_t gva)
{
#ifndef I686RT_NO_DBT
    if ((i686_vm_file_prot(gva) & 0x04u) != 0u) {
        i686_dbt_invalidate_range(ctx, gva & ~0xFFFu, (gva & ~0xFFFu) + 0x1000u);
    }
#else
    (void)ctx;
    (void)gva;
#endif
}

/* Shrink worker: caller holds the VM lock (I686-R4-3). Native mappings
 * keep host EOF behaviour (never touched); staged mappings zero the tail
 * and EOF-trap + invalidate wholly-beyond pages (PROT_NONE / COW-clean
 * so access faults; regrow restores them for reread from the file). */
static void vm_file_shrink_locked(i686_ctx_t *ctx, uint32_t map_start,
                                  size_t map_len, uint64_t map_file_offset,
                                  uint64_t shrink_size)
{
    uint64_t map_end;
    uint32_t cut;
    uint64_t tail_gva;
    uint64_t base;
    int a2;
    if (s_ready == 0 || map_len == 0u) {
        return;
    }
    map_end = (uint64_t)map_start + (uint64_t)map_len;
    if (map_end > UINT64_C(0x100000000)) {
        return;
    }
    cut = i686_vm_file_shrink_cut(map_start, map_len, map_file_offset,
                                  shrink_size);
    base = (ctx != NULL) ? ctx->guest_base : s_arena_base;
    a2 = (ctx != NULL && ctx->vm_regime == I686_VM_REGIME_A2 &&
          ctx->vm_host_page > 4096u) ? 1 : 0;
    if (a2 != 0) {
        /* Host-aligned prefix restore (I686-R9-8): per-4K mprotect is not
         * host-aligned on 16K A2 hosts (EINVAL); widen aligns internally. */
        if (cut > map_start) {
            (void)i686_vm32_widen_prot(ctx, map_start, cut);
        }
    } else {
        for (uint64_t a = (uint64_t)map_start; a < (uint64_t)cut; a += 0x1000ULL) {
            if (s_state[page_index((uint32_t)a)] == 1u) {
                s_state[page_index((uint32_t)a)] = 1u;
                (void)mprotect((void *)(uintptr_t)(base + a), 0x1000u, i686_host_prot(ctx, i686_vm_file_prot((uint32_t)a & ~0xFFFu)));
            }
        }
    }
    if ((uint64_t)cut >= map_end) {
        return; /* shrink at/past the map EOF: prefix restored above */
    }
    tail_gva = (shrink_size <= map_file_offset)
                   ? (uint64_t)map_start
                   : (uint64_t)map_start + (shrink_size - map_file_offset);
    if (a2 != 0) {
        /* One host-aligned RW cover over [tail_gva, map_end), widened back
         * on success and failure (VM lock outer, subpage lock inner). */
        uint64_t h = (uint64_t)ctx->vm_host_page;
        uint64_t lo = tail_gva & ~(h - 1u);
        uint64_t hi = (map_end + h - 1u) & ~(h - 1u);
        void *cover = (void *)(uintptr_t)(base + lo);
        size_t cover_len = (size_t)(hi - lo);
        uint64_t a;
        int opened;
        i686_vm32_subpage_lock();
        opened = (mprotect(cover, cover_len, PROT_READ | PROT_WRITE) == 0);
        if (opened == 0) {
            i686_vm32_subpage_unlock();
            return;
        }
        if (tail_gva < (uint64_t)cut) {
            memset((void *)(uintptr_t)(base + tail_gva), 0,
                   (size_t)((uint64_t)cut - tail_gva));
        }
        for (a = (uint64_t)cut; a < map_end; a += 0x1000ULL) {
            uint32_t gva = (uint32_t)a;
            memset((void *)(uintptr_t)(base + a), 0, 0x1000u);
            s_state[page_index(gva)] = 1u; /* COW-clean EOF-trapped */
            vm_file_shrink_invalidate(ctx, gva);
        }
        /* Clamp the widen end into u32 range (0xFFFFFFFF -> window end). */
        (void)i686_vm32_widen_prot(ctx, (uint32_t)tail_gva,
                                   (map_end > UINT64_C(0xFFFFFFFF))
                                       ? 0xFFFFFFFFu
                                       : (uint32_t)map_end);
        i686_vm32_subpage_unlock();
        return;
    }
    /* 4 KiB host: open each touched page RW (checked), then restore. */
    if (tail_gva < (uint64_t)cut) {
        uint32_t pg = (uint32_t)tail_gva & ~0xFFFu;
        void *page = (void *)(uintptr_t)(base + (uint64_t)pg);
        int restore = i686_host_prot(ctx, i686_vm_file_prot(pg));
        if (mprotect(page, 0x1000u, PROT_READ | PROT_WRITE) == 0) {
            memset((void *)(uintptr_t)(base + tail_gva), 0,
                   (size_t)((uint64_t)cut - tail_gva));
            (void)mprotect(page, 0x1000u, restore);
        }
    }
    for (uint64_t a = (uint64_t)cut; a < map_end; a += 0x1000ULL) {
        uint32_t gva = (uint32_t)a;
        uint32_t pg = gva & ~0xFFFu;
        void *page = (void *)(uintptr_t)(base + (uint64_t)pg);
        if (mprotect(page, 0x1000u, PROT_READ | PROT_WRITE) != 0) {
            continue;
        }
        memset(page, 0, 0x1000u);
        s_state[page_index(gva)] = 1u; /* COW-clean EOF-trapped */
        (void)mprotect(page, 0x1000u, PROT_NONE);
        vm_file_shrink_invalidate(ctx, gva);
    }
}

int i686_vm_file_track_map(int fd, uint32_t gva, size_t len,
                           uint64_t file_offset, uint8_t kind,
                           uint8_t staged)
{
    uint32_t i;
    for (i = 0u; i < I686_FILE_MAX_MAPS; i++) {
        if (s_maps[i].used == 0) {
            struct stat st;
            int owned = (fd >= 0) ? dup_map_fd(fd) : -1;
            if (fd >= 0 && owned < 0) {
                return -1;
            }
            s_maps[i].used = 1;
            s_maps[i].fd = fd;
            s_maps[i].owned_fd = owned;
            if (fd >= 0 && fstat(fd, &st) == 0) {
                s_maps[i].dev = st.st_dev;
                s_maps[i].ino = st.st_ino;
                s_maps[i].has_ino = 1u;
            } else {
                s_maps[i].dev = 0;
                s_maps[i].ino = 0;
                s_maps[i].has_ino = 0u;
            }
            s_maps[i].gva = gva;
            s_maps[i].len = len;
            s_maps[i].file_offset = file_offset;
            s_maps[i].kind = kind;
            s_maps[i].staged = (staged != 0u) ? 1u : 0u;
            return 0;
        }
    }
    return -1;
}

/* Replacement planner (I686-R4-11): validates the span, counts free slots
 * and interior splits. Shared by preflight and commits (no drift). */
typedef struct {
    uint32_t splits;
    uint32_t free_slots;
} vm_file_replace_plan_t;

static int vm_file_plan_replace(uint32_t gva, size_t len, int want_track,
                                vm_file_replace_plan_t *out)
{
    uint64_t end = (uint64_t)gva + (uint64_t)len;
    vm_file_replace_plan_t plan = { 0u, 0u };
    uint32_t i;
    if (len == 0u || end > UINT64_C(0x100000000)) {
        return -1;
    }
    for (i = 0u; i < I686_FILE_MAX_MAPS; i++) {
        uint64_t m_start;
        uint64_t m_end;
        if (s_maps[i].used == 0) {
            plan.free_slots++;
            continue;
        }
        m_start = (uint64_t)s_maps[i].gva;
        m_end = m_start + (uint64_t)s_maps[i].len;
        if (m_start < (uint64_t)gva && m_end > end) {
            plan.splits++;
        } else if (m_start >= (uint64_t)gva && m_end <= end) {
            plan.free_slots++;
        }
    }
    if (plan.splits > plan.free_slots) {
        return -1;
    }
    if (want_track != 0 && plan.free_slots <= plan.splits) {
        return -1;
    }
    if (out != NULL) {
        *out = plan;
    }
    return 0;
}

int i686_vm_file_can_replace(uint32_t gva, size_t len, int want_track)
{
    return vm_file_plan_replace(gva, len, want_track, NULL);
}

/* Duplicate interior-split tail descriptors up front (-1 = none). All
 * fallible work precedes mutation, so failure leaves records untouched. */
static int vm_file_prepare_tails(uint32_t gva, uint64_t end,
                                 int tail_fd[I686_FILE_MAX_MAPS])
{
    uint32_t i;
    for (i = 0u; i < I686_FILE_MAX_MAPS; i++) {
        tail_fd[i] = -1;
    }
    for (i = 0u; i < I686_FILE_MAX_MAPS; i++) {
        uint64_t m_start;
        uint64_t m_end;
        int src_fd;
        int new_fd;
        if (s_maps[i].used == 0) {
            continue;
        }
        m_start = (uint64_t)s_maps[i].gva;
        m_end = m_start + (uint64_t)s_maps[i].len;
        if (m_start >= (uint64_t)gva || m_end <= end) {
            continue;
        }
        src_fd = (s_maps[i].owned_fd >= 0) ? s_maps[i].owned_fd
                                           : s_maps[i].fd;
        if (src_fd < 0) {
            continue;
        }
        new_fd = dup_map_fd(src_fd);
        if (new_fd < 0) {
            uint32_t j;
            for (j = 0u; j < i; j++) {
                if (tail_fd[j] >= 0) {
                    (void)close(tail_fd[j]);
                    tail_fd[j] = -1;
                }
            }
            return -1;
        }
        tail_fd[i] = new_fd;
    }
    return 0;
}

/* Commit a planned untrack: pass 1 frees fully-covered entries so pass 2
 * splits can reuse a counted slot (I686-R2-7). Infallible after plan. */
static void vm_file_untrack_commit(uint32_t gva, uint64_t end,
                                   int tail_fd[I686_FILE_MAX_MAPS])
{
    uint32_t i;
    for (i = 0u; i < I686_FILE_MAX_MAPS; i++) {
        uint64_t m_start;
        uint64_t m_end;
        if (s_maps[i].used == 0) {
            continue;
        }
        m_start = (uint64_t)s_maps[i].gva;
        m_end = m_start + (uint64_t)s_maps[i].len;
        if (m_start >= end || m_end <= (uint64_t)gva) {
            continue;
        }
        if (m_start >= (uint64_t)gva && m_end <= end) {
            close_map_slot(&s_maps[i]);
        }
    }
    for (i = 0u; i < I686_FILE_MAX_MAPS; i++) {
        uint64_t m_start;
        uint64_t m_end;
        if (s_maps[i].used == 0) {
            continue;
        }
        m_start = (uint64_t)s_maps[i].gva;
        m_end = m_start + (uint64_t)s_maps[i].len;
        if (m_start >= end || m_end <= (uint64_t)gva) {
            continue;
        }
        if (m_start < (uint64_t)gva && m_end <= end) {
            s_maps[i].len = (size_t)((uint64_t)gva - m_start);
        } else if (m_start >= (uint64_t)gva && m_end > end) {
            uint64_t delta = end - m_start;
            s_maps[i].gva = (uint32_t)end;
            s_maps[i].len = (size_t)(m_end - end);
            s_maps[i].file_offset += delta;
        } else {
            /* Interior hole: split into [m_start, gva) and [end, m_end). */
            uint64_t tail_delta = end - m_start;
            size_t tail_len = (size_t)(m_end - end);
            uint32_t j;
            uint32_t free_slot = I686_FILE_MAX_MAPS;
            for (j = 0u; j < I686_FILE_MAX_MAPS; j++) {
                if (s_maps[j].used == 0) {
                    free_slot = j;
                    break;
                }
            }
            /* Guaranteed by the plan (pass 1 freed the slots). */
            if (free_slot >= I686_FILE_MAX_MAPS) {
                continue;
            }
            s_maps[i].len = (size_t)((uint64_t)gva - m_start);
            s_maps[free_slot].used = 1;
            s_maps[free_slot].fd = s_maps[i].fd;
            s_maps[free_slot].owned_fd = tail_fd[i];
            s_maps[free_slot].dev = s_maps[i].dev;
            s_maps[free_slot].ino = s_maps[i].ino;
            s_maps[free_slot].has_ino = s_maps[i].has_ino;
            s_maps[free_slot].gva = (uint32_t)end;
            s_maps[free_slot].len = tail_len;
            s_maps[free_slot].file_offset = s_maps[i].file_offset +
                                            tail_delta;
            s_maps[free_slot].kind = s_maps[i].kind;
            s_maps[free_slot].staged = s_maps[i].staged;
        }
    }
}

int i686_vm_file_prepare(struct i686_vm_file_change *change, uint32_t va,
                         size_t len, int fd)
{
    if (vm_file_plan_replace(va, len, fd >= 0, NULL)) return -1;
    change->va = va;
    change->len = len;
    change->fd = fd;
    change->owned = fd >= 0 ? dup_map_fd(fd) : -1;
    if (fd >= 0 && change->owned < 0) return -1;
    if (vm_file_prepare_tails(va, va + len, change->tails)) {
        if (change->owned >= 0) (void)close(change->owned);
        return -1;
    }
    return 0;
}

void i686_vm_file_cancel(struct i686_vm_file_change *change)
{
    if (change->owned >= 0) (void)close(change->owned);
    for (unsigned i = 0; i < I686_FILE_MAX_MAPS; ++i)
        if (change->tails[i] >= 0) (void)close(change->tails[i]);
}

void i686_vm_file_commit(struct i686_vm_file_change *change, uint64_t offset,
                         uint8_t kind, uint8_t staged)
{
    vm_file_untrack_commit(change->va, change->va + change->len, change->tails);
    if (change->owned < 0) return;
    /* prepare reserved a slot and owns the descriptor, even if replacing
     * a mapping whose original descriptor was closed by untrack. */
    for (unsigned i = 0; i < I686_FILE_MAX_MAPS; ++i) {
        if (s_maps[i].used) continue;
        file_map_t *m = &s_maps[i];
        *m = (file_map_t){.used = 1, .fd = change->fd, .owned_fd = change->owned,
                          .gva = change->va, .len = change->len,
                          .file_offset = offset, .kind = kind, .staged = staged};
        struct stat st;
        if (!fstat(m->owned_fd, &st)) {
            m->dev = st.st_dev;
            m->ino = st.st_ino;
            m->has_ino = 1;
        }
        return;
    }
}

int i686_vm_file_untrack_map(uint32_t gva, size_t len)
{
    struct i686_vm_file_change change;
    if (i686_vm_file_prepare(&change, gva, len, -1)) return -1;
    i686_vm_file_commit(&change, 0, 0, 0);
    return 0;
}

int i686_vm_file_replace_map(int fd, uint32_t gva, size_t len,
                             uint64_t file_offset, uint8_t kind,
                             uint8_t staged)
{
    struct i686_vm_file_change change;
    if (fd < 0 || i686_vm_file_prepare(&change, gva, len, fd)) return -1;
    i686_vm_file_commit(&change, file_offset, kind, staged);
    return 0;
}

int i686_vm_file_lookup_map(uint32_t gva, int *out_fd,
                            uint64_t *out_file_offset, uint8_t *out_kind,
                            uint8_t *out_staged)
{
    uint32_t i;
    for (i = 0u; i < I686_FILE_MAX_MAPS; i++) {
        uint64_t m_start;
        uint64_t m_end;
        if (s_maps[i].used == 0) {
            continue;
        }
        m_start = (uint64_t)s_maps[i].gva;
        m_end = m_start + (uint64_t)s_maps[i].len;
        if ((uint64_t)gva >= m_start && (uint64_t)gva < m_end) {
            uint64_t delta = (uint64_t)gva - m_start;
            if (out_fd != NULL) {
                *out_fd = (s_maps[i].owned_fd >= 0) ? s_maps[i].owned_fd
                                                    : s_maps[i].fd;
            }
            if (out_file_offset != NULL) {
                *out_file_offset = s_maps[i].file_offset + delta;
            }
            if (out_kind != NULL) {
                *out_kind = s_maps[i].kind;
            }
            if (out_staged != NULL) {
                *out_staged = s_maps[i].staged ||
                              (i686_vm_file_flags(gva) & I686_PAGE_DETACHED);
            }
            return 0;
        }
    }
    return -1;
}

static int map_matches_fd(const file_map_t *m, int fd, int have_st,
                          const struct stat *st)
{
    if (have_st && m->has_ino != 0u) {
        return (m->dev == st->st_dev && m->ino == st->st_ino) ? 1 : 0;
    }
    return (m->fd == fd || m->owned_fd == fd) ? 1 : 0;
}

size_t i686_vm_file_note_pwrite(i686_ctx_t *ctx, int fd,
                                uint64_t file_offset, size_t len)
{
    uint64_t w_end = file_offset + (uint64_t)len;
    size_t refreshed = 0u;
    struct stat st;
    int have_st;
    uint32_t i;
    if (s_ready == 0 || len == 0u || ctx == NULL) {
        return 0u;
    }
    have_st = (fd >= 0 && fstat(fd, &st) == 0) ? 1 : 0;
    rt32_vm_lock_acquire();
    for (i = 0u; i < I686_FILE_MAX_MAPS; i++) {
        uint64_t m_start;
        uint64_t m_end;
        uint64_t o_start;
        uint64_t o_end;
        uint64_t f;
        int rfd;
        if (s_maps[i].used == 0 ||
            !map_matches_fd(&s_maps[i], fd, have_st, &st) ||
            (s_maps[i].kind != 1u &&
                s_maps[i].kind != 2u)) { /* file image only */
            continue;
        }
        if (have_st) update_extent(ctx, &s_maps[i], &st);
        rfd = (s_maps[i].owned_fd >= 0) ? s_maps[i].owned_fd : fd;
        m_start = s_maps[i].file_offset;
        m_end = m_start + (uint64_t)s_maps[i].len;
        o_start = (file_offset > m_start) ? file_offset : m_start;
        o_end = (w_end < m_end) ? w_end : m_end;
        if (o_end <= o_start) {
            continue;
        }
        /* Re-read overlapped CLEAN pages; DIRTY pages already diverged. */
        for (f = o_start & ~0xFFFULL; f < o_end; f += 0x1000ULL) {
            uint32_t gva = s_maps[i].gva + (uint32_t)(f - m_start);
            uint32_t idx = page_index(gva);
            uint64_t r_start = (f > o_start) ? f : o_start;
            uint64_t r_end = (f + 0x1000ULL < o_end) ? f + 0x1000ULL : o_end;
            uint8_t tmp[4096];
            size_t want;
            size_t got = 0u;
            int a2;
            /* CLEAN pages refresh; kind-2 staged mirrors refresh at state 0. */
            if (s_state[idx] != 1u &&
                (s_maps[i].kind != 2u || s_state[idx] != 0u)) {
                continue;
            }
            want = (size_t)(r_end - r_start);
            if (want == 0u || want > sizeof(tmp)) {
                continue;
            }
            while (got < want) {
                ssize_t n = pread(rfd, tmp + got, want - got,
                                  (off_t)(r_start + (uint64_t)got));
                if (n < 0) {
                    if (errno == EINTR) {
                        continue;
                    }
                    break;
                }
                if (n == 0) {
                    break;
                }
                got += (size_t)n;
            }
            if (got != want) {
                continue;
            }
            a2 = (ctx->vm_regime == I686_VM_REGIME_A2 &&
                  ctx->vm_host_page > 4096u) ? 1 : 0;
            if (a2) {
                uint32_t hps = ctx->vm_host_page;
                uint32_t gbase = gva & ~(hps - 1u);
                uint64_t cover = ctx->guest_base + (uint64_t)gbase;
                i686_vm32_subpage_lock();
                (void)mprotect((void *)(uintptr_t)cover, (size_t)hps,
                               PROT_READ | PROT_WRITE);
                memcpy((void *)(uintptr_t)(ctx->guest_base + (uint64_t)gva +
                                           (r_start - (f & ~0xFFFULL))),
                       tmp, want);
                (void)i686_vm32_widen_prot(ctx, gbase, gbase + hps);
                i686_vm32_subpage_unlock();
            } else {
                uint32_t pg = gva & ~0xFFFu;
                uint64_t dst_off =
                    (uint64_t)gva + (r_start - (f & ~0xFFFULL));
                void *dst =
                    (void *)(uintptr_t)(ctx->guest_base + dst_off);
                void *page =
                    (void *)(uintptr_t)(ctx->guest_base + (uint64_t)pg);
                int restore =
                    i686_host_prot(ctx, i686_vm_file_prot(gva));
                if (mprotect(page, 0x1000u, PROT_READ | PROT_WRITE) != 0) {
                    continue;
                }
                memcpy(dst, tmp, want);
                (void)mprotect(page, 0x1000u, restore);
                __builtin___clear_cache((char *)dst, (char *)dst + want);
            }
            refreshed++;
#ifndef I686RT_NO_DBT
            if ((i686_vm_file_prot(gva) & 0x04u) != 0u) {
                uint32_t pg = gva & ~0xFFFu;
                i686_dbt_invalidate_range(ctx, pg, pg + 0x1000u);
            }
#else
            (void)gva;
#endif
        }
    }
    rt32_vm_lock_release();
    return refreshed;
}

size_t i686_vm_file_note_ftruncate(i686_ctx_t *ctx, int fd,
                                   uint64_t new_size)
{
    size_t shrunk = 0u;
    struct stat st;
    int have_st;
    if (!s_ready) return 0;
    rt32_vm_lock_acquire();
    have_st = fd >= 0 && fstat(fd, &st) == 0;
    for (uint32_t i = 0; i < I686_FILE_MAX_MAPS; ++i) {
        file_map_t *m = &s_maps[i];
        if (!m->used || !map_matches_fd(m, fd, have_st, &st) ||
            (m->kind != I686_BACKING_PRIVATE_FILE && m->kind != I686_BACKING_SHARED_FILE)) continue;
        if (have_st) update_extent(ctx, m, &st);
        if (new_size >= m->file_offset + m->len) continue;
        /* A split can leave a staged edge on a much larger native VMA.
         * Never zero the native part through its old shared binding. */
        if (m->staged) {
            vm_file_shrink_locked(ctx, m->gva, m->len, m->file_offset, new_size);
            ++shrunk;
            continue;
        }
        int changed = 0;
        for (size_t off = 0; off < m->len; off += I686_FILE_SUBPAGE_SIZE) {
            uint32_t va = m->gva + (uint32_t)off;
            if (!(i686_vm_file_flags(va) & I686_PAGE_DETACHED)) continue;
            vm_file_shrink_locked(ctx, va, I686_FILE_SUBPAGE_SIZE,
                                  m->file_offset + off, new_size);
            changed = 1;
        }
        shrunk += (size_t)changed;
    }
    rt32_vm_lock_release();
    return shrunk;
}
