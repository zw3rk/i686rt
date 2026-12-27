/* Round 8 i386 descriptor, ELF relocation and initial stack regressions.
 * Copyright 2026 Moritz Angermann <moritz@zw3rk.com>, zw3rk pte. ltd.
 * SPDX-License-Identifier: Apache-2.0 */
#define _GNU_SOURCE
#include "os/backend.h"
#include "os/marshal.h"
#include "os/proc.h"
#include "rt32/rt32.h"

#include <errno.h>
#include <fcntl.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/mman.h>

#define REQUIRE(expr) do { if (!(expr)) { \
    fprintf(stderr, "%s:%d: %s\n", __func__, __LINE__, #expr); exit(1); \
} } while (0)

/* Match exec's staging window so each image has independent mappings. */
#define WINDOW_SIZE (UINT64_C(1) << 32)
static i686_ctx_t *new_image(void)
{
    i686_ctx_t *c = calloc(1, sizeof *c);
    REQUIRE(c != NULL);
    void *arena = mmap(NULL, WINDOW_SIZE, PROT_NONE, MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
    REQUIRE(arena != MAP_FAILED);
    c->guest_base = (uintptr_t)arena;
    c->vm_host_page = (uint32_t)rt_host_page_size();
    c->staging_image = true;
    return c;
}

static void release_image(i686_ctx_t *c)
{
    REQUIRE(munmap((void *)(uintptr_t)c->guest_base, WINDOW_SIZE) == 0);
    free(c);
}

static void fstat64_order(void)
{
    i686_ctx_t *c = new_image();
    i686_syscalls_stat_init();
    int fd = open("/dev/null", O_RDONLY);
    REQUIRE(fd >= 0);
    REQUIRE(mprotect(i686_guest_ptr(c, 0x10000), c->vm_host_page,
                     PROT_READ | PROT_WRITE) == 0);
    c->gpr[I686_REG_EBX] = (uint32_t)fd;
    c->gpr[I686_REG_ECX] = 0x10000;
    REQUIRE(i686_sys_dispatch(c, 197) == 0);
    c->gpr[I686_REG_ECX] = 0;
    REQUIRE(i686_sys_dispatch(c, 197) == -EFAULT);
    c->gpr[I686_REG_EBX] = UINT32_MAX;
    REQUIRE(i686_sys_dispatch(c, 197) == -EBADF);
    c->gpr[I686_REG_ECX] = 0x10000;
    REQUIRE(i686_sys_dispatch(c, 197) == -EBADF);
    REQUIRE(close(fd) == 0);
    release_image(c);
}

/* ELF32 with one executable PT_LOAD and optional PT_INTERP. */
enum { EXEC = 2, DYN = 3, SPAN = 0x4000, ENTRY = 256, BIAS = 0x3f000000 };
static void write_elf(int fd, uint32_t type, uint32_t va, const char *interp)
{
    uint32_t w[SPAN / 4] = {
        0x464c457f, 0x10101, 0, 0, 0x30000 | type, 1, va + ENTRY,
        52, 0, 0, 0x200034, 1, 0,
        1, 0, va, va, SPAN, SPAN, 5, 4096
    };
    if (interp) {
        size_t len = strlen(interp) + 1;
        REQUIRE(len <= ENTRY - 128);
        w[11] = 2;
        w[21] = 3;
        w[22] = 128;
        w[25] = (uint32_t)len;
        memcpy(w + 32, interp, len);
    }
    w[ENTRY / 4] = 0xc3;
    REQUIRE(pwrite(fd, w, sizeof w, 0) == (ssize_t)sizeof w);
}

/* argc=1, argv[0], NULL, empty envp, then the guest's auxv. */
static uint32_t aux(const i686_ctx_t *c, uint32_t sp, uint32_t key)
{
    const uint32_t *w = i686_guest_ptr(c, sp);
    REQUIRE(w[0] == 1 && w[2] == 0 && w[3] == 0);
    for (size_t i = 4; i < 4 + I686_AUXV_I386_MAX_WORDS; i += 2) {
        REQUIRE(w[i] != I686_AT_NULL);
        if (w[i] == key) return w[i + 1];
    }
    exit(1);
}

static void interp_bias(uint32_t type, uint32_t va, uint32_t expected)
{
    char exe[] = "_build/r8-exe-XXXXXX";
    char ld[] = "_build/r8-ld-XXXXXX";
    int fd = mkstemp(exe);
    REQUIRE(fd >= 0 && unlink(exe) == 0);
    if (type) {
        int ifd = mkstemp(ld);
        REQUIRE(ifd >= 0);
        write_elf(ifd, type, va, NULL);
        REQUIRE(close(ifd) == 0);
    }
    /* End the main image exactly at the preferred interpreter bias. */
    write_elf(fd, EXEC, BIAS - SPAN, type ? ld : NULL);
    i686_ctx_t *c = new_image();
    rt32_elf_info_t info;
    int rc = rt32_elf_load(c, fd, exe, &info);
    REQUIRE(close(fd) == 0);
    if (type) REQUIRE(unlink(ld) == 0);
    REQUIRE(rc == 0);
    REQUIRE(c->elf_base == BIAS - SPAN && info.load_bias == 0);
    REQUIRE(c->elf_entry == (type ? expected + va + ENTRY : info.entry));
    REQUIRE(c->brk_base == (type && expected + va == BIAS ? BIAS + SPAN : BIAS));
    char *argv[] = {exe, NULL};
    uint32_t sp;
    REQUIRE(rt32_stack_setup(c, &info, 1, argv, NULL, &sp) == 0);
    REQUIRE(aux(c, sp, I686_AT_BASE) == expected);
    REQUIRE(aux(c, sp, I686_AT_ENTRY) == BIAS - SPAN + ENTRY);
    uint32_t random_va = aux(c, sp, I686_AT_RANDOM);
    REQUIRE(random_va >= sp && random_va <= c->stack_top - 16);
    release_image(c);
}

/* The second build of the stack builder interposes only the entropy call.
 * Limit real backend reads and record their bytes for exact comparison. */
int r8_stack_setup(i686_ctx_t *, const rt32_elf_info_t *, int, char **,
                   char **, uint32_t *);
enum random_mode { FULL_READ, INTERRUPTED, FAILED, EARLY_EOF };
static struct {
    enum random_mode mode;
    size_t calls, filled;
    uint8_t bytes[16];
} entropy;

int64_t r8_getrandom(void *buf, size_t len, unsigned flags)
{
    REQUIRE(flags == 0 && len == sizeof entropy.bytes - entropy.filled);
    REQUIRE(++entropy.calls <= 17);
    size_t chunk = len;
    if (entropy.mode != FULL_READ) {
        if (entropy.calls == 2) {
            if (entropy.mode == INTERRUPTED) return -EINTR;
            if (entropy.mode == FAILED) return -EIO;
            return 0;
        }
        if (chunk > 5) chunk = 5;
    }
    int64_t n = rt_host_getrandom(buf, chunk, flags);
    REQUIRE(n > 0 && (uint64_t)n <= len);
    memcpy(entropy.bytes + entropy.filled, buf, (size_t)n);
    entropy.filled += (size_t)n;
    return n;
}

static void random_result(enum random_mode mode)
{
    i686_ctx_t *c = new_image();
    rt32_elf_info_t info = {0};
    char *argv[] = {"r8", NULL};
    uint32_t sp = UINT32_MAX;
    memset(&entropy, 0, sizeof entropy);
    entropy.mode = mode;
    int rc = r8_stack_setup(c, &info, 1, argv, NULL, &sp);
    if (mode == INTERRUPTED || mode == FULL_READ) {
        REQUIRE(rc == 0 && entropy.filled == 16);
        uint32_t va = aux(c, sp, I686_AT_RANDOM);
        REQUIRE(va >= sp && va <= c->stack_top - 16);
        REQUIRE(memcmp(i686_guest_ptr(c, va), entropy.bytes, 16) == 0);
    } else {
        REQUIRE(rc < 0 && entropy.calls == 2 && sp == UINT32_MAX);
        REQUIRE(c->region_count == 0 && c->auxv_bytes == 0);
    }
    release_image(c);
}

int main(void)
{
    fstat64_order();
    interp_bias(DYN, 0, BIAS);
    interp_bias(0, 0, 0);
    interp_bias(DYN, SPAN, BIAS);
    interp_bias(EXEC, 0x50000000, 0);
    random_result(FULL_READ);
    random_result(INTERRUPTED);
    random_result(FAILED);
    random_result(EARLY_EOF);
    puts("R8 fstat64, AT_BASE and AT_RANDOM OK");
    return 0;
}
