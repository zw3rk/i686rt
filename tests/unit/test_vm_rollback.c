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
    /* A2 sub-page replacement of a writable MAP_SHARED file page must
     * detach the host cover first: zeroing the replaced sub-page must
     * not write through to the file, and neighbours keep their bytes. */
    {
        char tmpl[] = "_build/i686rt_vmrb_XXXXXX";
        int tfd = mkstemp(tmpl);
        if (tfd < 0) return 2;
        (void)unlink(tmpl);
        uint8_t want[SIZE];
        for (size_t k = 0; k < SIZE; ++k) want[k] = (uint8_t)(0xa0u + (k >> 12));
        size_t done = 0;
        while (done < SIZE) {
            ssize_t w = pwrite(tfd, want + done, SIZE - done, (off_t)done);
            if (w <= 0) return 2;
            done += (size_t)w;
        }
        cpu.vm_regime = I686_VM_REGIME_A1;
        if (rt32_vm_mmap2(&cpu, DEST, SIZE, 3, 0x11, tfd, 0) != DEST) return 2;
        uint8_t *g = i686_guest_ptr(&cpu, DEST);
        CHECK(memcmp(g, want, SIZE) == 0);
        cpu.vm_regime = I686_VM_REGIME_A2;
        cpu.vm_host_page = SIZE;
        /* Failed staged file replacement leaves file and pages intact. */
        if (pipe(fds)) return 2;
        CHECK((int32_t)rt32_vm_mmap2(&cpu, DEST + 8192, 4096, 3, 0x12, fds[0], 0) < 0);
        close(fds[0]);
        close(fds[1]);
        CHECK(memcmp(g, want, SIZE) == 0);
        CHECK(rt32_vm_mmap2(&cpu, DEST + 4096, 4096, 3, 0x32, -1, 0) == DEST + 4096);
        uint8_t got[4096];
        CHECK(pread(tfd, got, sizeof got, 4096) == (ssize_t)sizeof got &&
              memcmp(got, want + 4096, sizeof got) == 0);
        size_t z = 0;
        while (z < 4096 && g[4096 + z] == 0) ++z;
        CHECK(z == 4096);
        CHECK(memcmp(g, want, 4096) == 0 &&
              memcmp(g + 8192, want + 8192, SIZE - 8192) == 0);
        CHECK(i686_vm_file_prot(DEST) == 3 && i686_vm_file_prot(DEST + 8192) == 3);
        uint8_t staged = 0;
        CHECK(!i686_vm_file_lookup_map(DEST, NULL, NULL, NULL, &staged) && staged);
        CHECK(!i686_vm_file_lookup_map(DEST + 8192, NULL, NULL, NULL, &staged) && staged);
        CHECK(i686_vm_file_note_ftruncate(&cpu, tfd, 8192) == 1);
        CHECK(g[8192] == 0 && g[0] == want[0]);
        /* An A2 unmap can leave the physical file binding underneath a hole. */
        CHECK(rt32_vm_mmap2(&cpu, DEST, SIZE, 3, 0x11, tfd, 0) == DEST);
        CHECK(rt32_vm_munmap(&cpu, DEST, SIZE) == 0);
        CHECK(rt32_vm_mmap2(&cpu, DEST + 4096, 4096, 3, 0x32, -1, 0) == DEST + 4096);
        CHECK(pread(tfd, got, sizeof got, 4096) == (ssize_t)sizeof got &&
              memcmp(got, want + 4096, sizeof got) == 0);
        close(tfd);
    }
    if (!failures) puts("VM-ROLLBACK OK");
    return failures != 0;
}
