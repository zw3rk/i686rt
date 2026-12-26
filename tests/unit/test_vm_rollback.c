/* VM failure paths with deterministic failures after the mremap copy.
 * Copyright 2026 Moritz Angermann <moritz@zw3rk.com>, zw3rk pte. ltd.
 * SPDX-License-Identifier: Apache-2.0 */
#define _GNU_SOURCE
#include "rt32/rt32_vm_internal.h"
#include <errno.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/mman.h>
#include <unistd.h>

enum { SOURCE = 0x1000000, DEST = 0x2000000, SIZE = 16384 };
static i686_ctx_t cpu;
static int fail_protect, fail_record, fail_restore, source_prot, failures;

static int protect(void *addr, size_t len, int prot)
{
    if (addr == i686_guest_ptr(&cpu, DEST) && prot == PROT_NONE && fail_protect) {
        fail_protect = 0;
        errno = EACCES;
        return -1;
    }
    if (addr == i686_guest_ptr(&cpu, SOURCE) && prot == PROT_NONE && fail_restore) {
        fail_restore = 0;
        errno = EACCES;
        return -1;
    }
    int rc = mprotect(addr, len, prot);
    if (!rc && addr == i686_guest_ptr(&cpu, SOURCE)) source_prot = prot;
    return rc;
}

static int record(uint32_t start, uint32_t end, uint32_t prot, uint32_t flags,
                  const char *name)
{
    if (start == DEST && !prot && fail_record) {
        fail_record = 0;
        return -ENOMEM;
    }
    return rt32_vm_record_region_locked(start, end, prot, flags, name);
}

#define mprotect protect
#define rt32_vm_record_region_locked record
#include "rt32/rt32_vm_mmap.c"
#undef rt32_vm_record_region_locked
#undef mprotect

#define CHECK(x) do { if (!(x)) { fprintf(stderr, "VM rollback: %s\n", #x); ++failures; } } while (0)

int main(void)
{
    if (i686_vm32_init(&cpu, UINT64_MAX)) return 2;
    /* Use host-aligned spans to exercise the direct copy path even on Darwin. */
    cpu.vm_regime = I686_VM_REGIME_A1;
    for (int i = 0; i < 3; ++i) {
        if (rt32_vm_mmap2(&cpu, SOURCE, SIZE, 0, 0x32, -1, 0) != SOURCE) return 2;
        source_prot = -1;
        fail_protect = !i;
        fail_record = i == 1;
        fail_restore = i == 2;
        CHECK(rt32_vm_mremap(&cpu, SOURCE, SIZE, SIZE, 3, DEST) ==
              (uint32_t)(i == 2 ? -EACCES : -ENOMEM));
        CHECK(!fail_protect && !fail_record && !fail_restore);
        CHECK(source_prot == PROT_NONE);
        CHECK(i686_vm_file_prot(SOURCE) == 0);
    }
    cpu.vm_regime = I686_VM_REGIME_A2;
    cpu.vm_host_page = SIZE;
    if (rt32_vm_mmap2(&cpu, SOURCE, SIZE, 3, 0x32, -1, 0) != SOURCE) return 2;
    uint8_t *p = i686_guest_ptr(&cpu, SOURCE);
    int fds[2];
    if (pipe(fds)) return 2;
    for (unsigned kind = 1; kind <= 2; ++kind) {
        memset(p, 0x5a, SIZE);
        uint32_t va = SOURCE + 4096;
        i686_vm_file_set_state(va, 4096, I686_PAGE_COW_DIRTY);
        CHECK((int32_t)rt32_vm_mmap2(&cpu, va, 4096, 1, 0x10 | kind, fds[0], 0) < 0);
        CHECK(i686_vm_file_prot(va) == 3 && i686_vm_file_state(va) == I686_PAGE_COW_DIRTY);
        size_t i = 0;
        while (i < SIZE && p[i] == 0x5a) ++i;
        CHECK(i == SIZE);
    }
    close(fds[0]);
    close(fds[1]);
    if (!failures) puts("VM-ROLLBACK OK");
    return failures != 0;
}
