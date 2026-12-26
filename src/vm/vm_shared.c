/* MAP_SHARED neighbours on a mixed-backing A2 host page.
 * Copyright 2026 Moritz Angermann <moritz@zw3rk.com>, zw3rk pte. ltd.
 * SPDX-License-Identifier: Apache-2.0
 *
 * Replacing one guest page cannot replace a fraction of a host mapping.
 * Retain a second, shared view of the original object for each surviving
 * subpage. The private G + gva cover stays inaccessible outside the same
 * single-step/copy window used for mixed guest permissions. */
#define _GNU_SOURCE
#include "vm/vm_shared.h"
#include "vm/vm_file.h"

#include "os/host_errno.h"
#include <errno.h>
#include <fcntl.h>
#include <sys/stat.h>
#include <stdlib.h>
#include <string.h>
#include <sys/mman.h>
#ifdef __APPLE__
#include <mach/mach.h>
#include <mach/mach_vm.h>
#endif

struct i686_shared_alias {
    struct i686_shared_alias *next;
    uint8_t *mapping;
    size_t len;
    uint32_t va;
    size_t offset;
    bool open;
    uint8_t before[I686_PAGE_SIZE];
};

static struct i686_shared_alias *aliases;

static uint8_t *alias_ptr(struct i686_shared_alias *alias, uint32_t va)
{
    return alias->mapping + alias->offset + (va - alias->va);
}

static struct i686_shared_alias *lookup(uint32_t va)
{
    for (struct i686_shared_alias *a = aliases; a; a = a->next)
        if (a->va == i686_page_down(va)) return a;
    return NULL;
}

void *i686_vm32_shared_word(i686_ctx_t *ctx, uint32_t va)
{
    uint8_t flags = i686_vm_file_flags(va);
    if (!(flags & 0x80u)) return NULL;
    if (flags & I686_PAGE_HOST_SHARED)
        return i686_guest_ptr(ctx, va);
    if (!(flags & I686_PAGE_ALIAS)) return NULL;
    struct i686_shared_alias *a = lookup(va);
    return a ? alias_ptr(a, va) : NULL;
}

int i686_vm32_shared_file(uint32_t va, uint64_t *device, uint64_t *inode,
                          uint64_t *offset)
{
    int fd;
    uint8_t kind;
    struct stat st;
    if (i686_vm_file_lookup_map(va, &fd, offset, &kind, NULL) ||
        kind != I686_BACKING_SHARED_FILE || fstat(fd, &st)) return 0;
    *device = (uint64_t)st.st_dev;
    *inode = (uint64_t)st.st_ino;
    return 1;
}

static void *duplicate_shared(void *base, size_t len)
{
#ifdef __APPLE__
    mach_vm_address_t dest = 0;
    vm_prot_t cur, max;
    kern_return_t rc = mach_vm_remap(mach_task_self(), &dest, len, 0,
        VM_FLAGS_ANYWHERE, mach_task_self(), (mach_vm_address_t)(uintptr_t)base,
        FALSE, &cur, &max, VM_INHERIT_SHARE);
    return rc == KERN_SUCCESS ? (void *)(uintptr_t)dest : MAP_FAILED;
#else
    /* old_size == 0 duplicates a shareable mapping without moving it. */
    return mremap(base, 0, len, MREMAP_MAYMOVE);
#endif
}

void i686_shared_cancel(struct i686_shared_alias *pending)
{
    while (pending) {
        struct i686_shared_alias *next = pending->next;
        (void)munmap(pending->mapping, pending->len);
        free(pending);
        pending = next;
    }
}

int i686_shared_prepare(struct i686_shared_alias **pending, i686_ctx_t *ctx,
                        uint32_t start, uint64_t end, bool add_shared,
                        int fd, uint64_t file_off)
{
    size_t h = ctx->vm_host_page;
    int rc = -ENOMEM;
    int prot = PROT_READ | PROT_WRITE;
    if (add_shared && fd >= 0) {
        int mode = fcntl(fd, F_GETFL);
        if (mode < 0) return i686_host_error(errno);
        if ((mode & O_ACCMODE) == O_RDONLY) prot = PROT_READ;
    }
    uint64_t top = (end + h - 1) & ~(h - 1);
    for (uint64_t p = start & ~(h - 1); p < top; p += I686_PAGE_SIZE) {
        bool target = p >= start && p < end;
        if (target) {
            if (!add_shared) {
                p = end - I686_PAGE_SIZE;
                continue;
            }
        } else {
            uint8_t flags = i686_vm_file_flags((uint32_t)p);
            if (!(flags & I686_PAGE_HOST_SHARED_ANON) || !(flags & 0x80u))
                continue;
        }
        struct i686_shared_alias *a = calloc(1, sizeof *a);
        if (!a) goto fail;
        a->va = (uint32_t)p;
        a->len = h;
        a->offset = p & (h - 1);
        if (!target) {
            a->mapping = duplicate_shared(i686_guest_ptr(ctx, a->va - (uint32_t)a->offset), h);
        } else if (fd < 0) {
            a->mapping = mmap(NULL, h, prot, MAP_ANONYMOUS | MAP_SHARED, -1, 0);
        } else {
            uint64_t off = file_off + (p - start);
            a->offset = off & (h - 1);
            a->mapping = mmap(NULL, h, prot, MAP_SHARED, fd, (off_t)(off - a->offset));
            if (a->mapping == MAP_FAILED) rc = i686_host_error(errno);
        }
        if (a->mapping == MAP_FAILED) {
            free(a);
            goto fail;
        }
        a->next = *pending;
        *pending = a;
    }
    return 0;
fail:
    i686_shared_cancel(*pending);
    *pending = NULL;
    return rc;
}

void i686_shared_commit(struct i686_shared_alias *pending,
                        uint32_t start, uint64_t end)
{
    struct i686_shared_alias **link = &aliases;
    while (*link) {
        struct i686_shared_alias *a = *link;
        if (a->va >= start && a->va < end) {
            *link = a->next;
            a->next = NULL;
            i686_vm_file_flags_clear(a->va, I686_PAGE_SIZE, I686_PAGE_ALIAS);
            i686_shared_cancel(a);
        } else {
            link = &a->next;
        }
    }
    while (pending) {
        struct i686_shared_alias *next = pending->next;
        i686_vm_file_flags_add(pending->va, I686_PAGE_SIZE, I686_PAGE_ALIAS);
        pending->next = aliases;
        aliases = pending;
        pending = next;
    }
}

/* Preserve the anonymous shared object across both moves and aliases.
 * The destination has already been provisioned, including any extension. */
int i686_shared_remap(i686_ctx_t *ctx, uint32_t src, size_t old_len,
                      uint32_t dst, size_t len)
{
    size_t keep = old_len && old_len < len ? old_len : len;
    size_t h = ctx->vm_host_page;
    if (h <= I686_PAGE_SIZE || !((src | dst | keep) & (h - 1u))) {
#ifdef __APPLE__
        mach_vm_address_t target = (uintptr_t)i686_guest_ptr(ctx, dst);
        vm_prot_t cur, max;
        kern_return_t rc = mach_vm_remap(mach_task_self(), &target, keep, 0,
            VM_FLAGS_OVERWRITE, mach_task_self(), (uintptr_t)i686_guest_ptr(ctx, src),
            FALSE, &cur, &max, VM_INHERIT_SHARE);
        if (rc != KERN_SUCCESS) return -ENOMEM;
        return i686_vm32_widen_prot(ctx, dst, dst + len);
#else
        if (mremap(i686_guest_ptr(ctx, src), old_len, len,
                   MREMAP_MAYMOVE | MREMAP_FIXED, i686_guest_ptr(ctx, dst)) == MAP_FAILED)
            return i686_host_error(errno);
        return 0;
#endif
    }
    /* Mixed A2 covers require one retained view per source subpage. */
    struct i686_shared_alias *pending = NULL;
    int rc = -ENOMEM;
    i686_vm32_subpage_lock();
    for (size_t i = 0; i < keep; i += I686_PAGE_SIZE) {
        uint8_t *word = i686_vm32_shared_word(ctx, src + (uint32_t)i);
        if (!word) { rc = -EFAULT; goto done; }
        struct i686_shared_alias *a = calloc(1, sizeof *a);
        if (!a) goto done;
        a->va = dst + (uint32_t)i;
        a->offset = (uintptr_t)word & (h - 1);
        a->len = h;
        a->mapping = duplicate_shared(word - a->offset, h);
        if (a->mapping == MAP_FAILED) {
            free(a);
            goto done;
        }
        a->next = pending;
        pending = a;
    }
    i686_shared_commit(pending, dst, dst + keep);
    pending = NULL;
    i686_vm_file_flags_clear(dst, keep, I686_PAGE_HOST_SHARED);
    rc = i686_vm32_widen_prot(ctx, dst, dst + keep);
done:
    i686_shared_cancel(pending);
    i686_vm32_subpage_unlock();
    return rc;
}

void i686_shared_open(uint32_t va, uint8_t *page)
{
    struct i686_shared_alias *a = lookup(va);
    if (!a || a->open || (i686_vm_file_flags(va) & I686_PAGE_EOF)) return;
    memcpy(a->before, alias_ptr(a, va), I686_PAGE_SIZE);
    memcpy(page, a->before, I686_PAGE_SIZE);
    a->open = true;
}

void i686_shared_close(uint32_t va, const uint8_t *page)
{
    struct i686_shared_alias *a = lookup(va);
    if (!a || !a->open) return;
    /* Only publish the bytes this access changed. A peer can modify
     * unrelated bytes between opening and closing the host cover. */
    uint8_t *shared = alias_ptr(a, va);
    for (size_t i = 0; i < I686_PAGE_SIZE; i++)
        if (page[i] != a->before[i]) shared[i] = page[i];
    a->open = false;
}

uint32_t i686_vm_file_shrink_cut(uint32_t map_start, size_t map_len,
                                 uint64_t map_file_offset,
                                 uint64_t shrink_size)
{
    uint64_t map_end = (uint64_t)map_start + (uint64_t)map_len;
    uint64_t cut;
    if (map_len == 0u) {
        return map_start;
    }
    if (shrink_size >= map_file_offset + (uint64_t)map_len) {
        return (uint32_t)map_end; /* shrink at/past EOF of the map */
    }
    if (shrink_size <= map_file_offset) {
        return map_start; /* whole map beyond EOF */
    }
    cut = (uint64_t)map_start + (((shrink_size - map_file_offset) +
                                  0xFFFULL) & ~0xFFFULL);
    if (cut > map_end) {
        cut = map_end;
    }
    return (uint32_t)cut;
}

void i686_vm_file_set_extent(uint32_t va, size_t len, uint64_t off, uint64_t size)
{
    uint32_t cut = i686_vm_file_shrink_cut(va, len, off, size);
    if (cut > va) i686_vm_file_flags_clear(va, cut - va, I686_PAGE_EOF);
    if (cut < va + len) i686_vm_file_flags_add(cut, va + len - cut, I686_PAGE_EOF);
}
