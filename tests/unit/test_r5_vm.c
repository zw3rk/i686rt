/* Guest VM operations which change the identity of a mapped page.
 * Copyright 2026 Moritz Angermann <moritz@zw3rk.com>, zw3rk pte. ltd.
 * SPDX-License-Identifier: Apache-2.0 */
#define _GNU_SOURCE
#include "rt32/rt32_vm_internal.h"
#include "os/clone_vm.h"
#include "os/marshal.h"
#include "os/threads.h"
#include <errno.h>
#include <fcntl.h>
#include <signal.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/resource.h>
#include <sys/wait.h>
#include <unistd.h>

static i686_ctx_t cpu;
enum { A = 0x1000000, B = 0x2000000, C = 0x3000000, P = 4096, H = 16384 };
#define CHECK(x) do { if (!(x)) { fprintf(stderr, "%s:%d: %s\n", __func__, __LINE__, #x); _exit(1); } } while (0)

static int backing(size_t len, int readonly)
{
    char name[] = "_build/remap-XXXXXX";
    int fd = mkstemp(name);
    CHECK(fd >= 0 && ftruncate(fd, (off_t)len) == 0);
    CHECK(pwrite(fd, "X", 1, 0) == 1);
    if (readonly) {
        close(fd);
        fd = open(name, O_RDONLY);
    }
    CHECK(!unlink(name) && fd >= 0);
    return fd;
}

static uint8_t byte(uint32_t va)
{
    uint8_t value;
    CHECK(!i686_copy_from_guest(&cpu, &value, va, 1));
    return value;
}

static void put(uint32_t va, uint8_t v)
{
    CHECK(!i686_copy_to_guest(&cpu, va, &v, 1));
}

static void readonly_move(void)
{
    int fd = backing(H, 1);
    CHECK(rt32_vm_mmap2(&cpu, A, H, 1, 0x11, fd, 0) == A);
    close(fd);
    CHECK(rt32_vm_mremap(&cpu, A, H, H, 3, B) == B);
    CHECK(byte(B) == 'X' && !i686_vm_file_prot(A) && i686_vm_file_prot(B) == 1);
}

static void private_eof(void)
{
    /* Mounted filesystems may reject extending an unlinked file. Keep
     * the name until after the growth, including the EOF fault probe. */
    char name[] = "_build/grow-XXXXXX";
    int fd = mkstemp(name);
    CHECK(fd >= 0 && ftruncate(fd, H) == 0 && pwrite(fd, "X", 1, 0) == 1);
    CHECK(rt32_vm_mmap2(&cpu, A, 2*H, 3, 0x12, fd, 0) == A);
    put(A + 1, 'Y');
    CHECK(rt32_vm_mremap(&cpu, A, 2*H, 2*H, 3, B) == B);
    CHECK(byte(B) == 'X' && byte(B + 1) == 'Y');
    uint8_t v;
    CHECK(i686_copy_from_guest(&cpu, &v, B + H, 1) == -EFAULT);
    int grown = ftruncate(fd, 2*H);
    CHECK(!unlink(name) && grown == 0);
    (void)i686_vm_file_note_ftruncate(&cpu, fd, 2*H);
    CHECK(byte(B + H) == 0);
}

static void split_failure(void)
{
    int fd = backing(3*H, 0);
    cpu.vm_regime = I686_VM_REGIME_A1;
    CHECK(rt32_vm_mmap2(&cpu, A, 3*H, 3, 0x12, fd, 0) == A);
    put(A + H, 'T');
    struct rlimit lim;
    CHECK(!getrlimit(RLIMIT_NOFILE, &lim));
    lim.rlim_cur = 32;
    CHECK(!setrlimit(RLIMIT_NOFILE, &lim));
    while (dup(fd) >= 0) {}
    CHECK(errno == EMFILE);
    CHECK(rt32_vm_munmap(&cpu, A + H, H) == -ENOMEM);
    CHECK(byte(A + H) == 'T');
}

static void file_alias(void)
{
    int fd = backing(H, 0);
    CHECK(rt32_vm_mmap2(&cpu, A, H, 3, 0x11, fd, 0) == A);
    uint32_t dest = rt32_vm_mremap(&cpu, A, 0, H, 1, 0);
    CHECK(dest <= 0xfffff000u && dest != A && byte(dest) == 'X');
    put(dest, 'Z');
    CHECK(byte(A) == 'Z');
    CHECK(rt32_vm_mmap2(&cpu, B, H, 3, 0x32, -1, 0) == B);
    CHECK((int32_t)rt32_vm_mremap(&cpu, B, 0, H, 1, 0) == -EINVAL);
}

static void anon_alias(void)
{
    for (unsigned len = P; len <= H; len *= 4) {
        CHECK(rt32_vm_mmap2(&cpu, A, len, 3, 0x31, -1, 0) == A);
        put(A, 'A');
        CHECK(rt32_vm_mremap(&cpu, A, 0, len, 3, B) == B);
        CHECK(byte(B) == 'A');
        put(B, 'B');
        CHECK(byte(A) == 'B');
        CHECK(!rt32_vm_munmap(&cpu, B, len));
    }
}

static void heap_reuse(void)
{
    int fd = backing(P, 0);
    cpu.vm_regime = I686_VM_REGIME_A2;
    cpu.vm_host_page = H;
    cpu.brk_base = cpu.brk_curr = A;
    CHECK(rt32_vm_mmap2(&cpu, A, P, 3, 0x12, fd, 1) == A);
    CHECK(i686_vm_file_flags(A) & I686_PAGE_EOF);
    CHECK(!rt32_vm_munmap(&cpu, A, P));
    CHECK(rt32_vm_brk(&cpu, A + P) == A + P);
    CHECK(i686_vm_file_prot(A) == 3 && i686_vm_file_state(A) == I686_PAGE_ANON);
    CHECK(!byte(A));
}

static void discard(void)
{
    CHECK(rt32_vm_mmap2(&cpu, A, H, 3, 0x32, -1, 0) == A);
    memset(i686_guest_ptr(&cpu, A), 5, H);
    cpu.gpr[I686_REG_EBX] = A + P;
    cpu.gpr[I686_REG_ECX] = 1;
    cpu.gpr[I686_REG_EDX] = 4;
    CHECK(!i686_sys_dispatch(&cpu, 219));
    CHECK(byte(A) == 5 && !byte(A + P) && !byte(A + P*2 - 1) && byte(A + P*2) == 5);
    int fd = backing(H, 0);
    CHECK(rt32_vm_mmap2(&cpu, A + P, P, 3, 0x12, fd, 0) == A + P);
    put(A + P, 'Y');
    CHECK(!i686_sys_dispatch(&cpu, 219));
    CHECK(byte(A + P) == 'X' && byte(A) == 5);
}

static void file_peer(void)
{
    pid_t pid = i686_clone_vm(&cpu);
    CHECK(pid >= 0);
    if (!pid) {
        int fd = backing(2*H, 0);
        CHECK(rt32_vm_mmap2(&cpu, A, H, 3, 0x11, fd, 0) == A);
        CHECK(rt32_vm_mmap2(&cpu, A + H, H, 3, 0x11, fd, 0) == A + H);
        CHECK(!rt32_vm_mprotect(&cpu, A, 2*H, 1));
        CHECK(!rt32_vm_mprotect(&cpu, A, 2*H, 3));
        CHECK(rt32_vm_mmap2(&cpu, B, P, 3, 0x12, fd, 0) == B);
        put(B, 'Y');
        CHECK(rt32_vm_mmap2(&cpu, C, P, 3, 0x11, fd, 0) == C);
        close(fd);
        _exit(0);
    }
    int status;
    CHECK(waitpid(pid, &status, 0) == pid && !status);
    i686_clone_vm_sync(&cpu);
    CHECK(i686_vm_file_prot(A) == 3 && byte(A) == 'X' && byte(B) == 'Y');
    put(A, 'Z');
    CHECK(byte(C) == 'Z' && byte(B) == 'Y' && byte(A + H) == 'Z');
    uint64_t dev, ino, off;
    CHECK(i686_vm32_shared_file(C, &dev, &ino, &off) && off == 0);
}

static void alias_peer(void)
{
    CHECK(rt32_vm_mmap2(&cpu, A, H, 3, 0x31, -1, 0) == A);
    put(A, 'X');
    pid_t pid = i686_clone_vm(&cpu);
    CHECK(pid >= 0);
    if (!pid) {
        CHECK(rt32_vm_mremap(&cpu, A, 0, H, 3, B) == B);
        put(B, 'Y');
        CHECK(byte(A) == 'Y');
        _exit(0);
    }
    int status;
    CHECK(waitpid(pid, &status, 0) == pid && !status);
    i686_clone_vm_sync(&cpu);
    CHECK(byte(A) == 'Y' && byte(B) == 'Y');
    put(A, 'Z');
    CHECK(byte(B) == 'Z');
    put(A + P, 'Q');
    CHECK(!rt32_vm_munmap(&cpu, A, H));
    CHECK(byte(B) == 'Z' && byte(B + P) == 'Q');
}

static void remap_peer(void)
{
    CHECK(rt32_vm_mmap2(&cpu, A, H, 3, 0x32, -1, 0) == A);
    put(A, 'R');
    pid_t pid = i686_clone_vm(&cpu);
    CHECK(pid >= 0);
    if (!pid) {
        CHECK(rt32_vm_mremap(&cpu, A, H, 2*H, 3, B) == B);
        CHECK(rt32_vm_mremap(&cpu, B, 2*H, H, 0, 0) == B);
        CHECK(rt32_vm_mremap(&cpu, B, H, H + P, 0, 0) == B);
        put(B + H, 'S');
        _exit(0);
    }
    int status;
    CHECK(waitpid(pid, &status, 0) == pid && !status);
    i686_clone_vm_sync(&cpu);
    CHECK(i686_vm_file_prot(A) == 0 && i686_vm_file_prot(B) == 3);
    CHECK(byte(B) == 'R' && byte(B + H) == 'S' && !i686_vm_file_prot(B + H + P));
}

int main(void)
{
    void (*const cases[])(void) = {readonly_move, private_eof, split_failure, file_alias,
                                    anon_alias, heap_reuse, discard, file_peer, remap_peer, alias_peer};
    int failures = 0;
    for (size_t i = 0; i < sizeof cases / sizeof cases[0]; ++i) {
        pid_t pid = fork();
        if (pid < 0) return 2;
        if (!pid) {
            alarm(5);
            CHECK(!i686_vm32_init(&cpu, UINT64_MAX));
            i686_syscalls_init_once();
            i686_threads_main_init(&cpu);
            cases[i]();
            _exit(0);
        }
        int status;
        if (waitpid(pid, &status, 0) != pid || status) {
            fprintf(stderr, "VM case %zu failed, status %#x\n", i, status);
            ++failures;
        }
    }
    if (!failures) puts("R5-VM OK");
    return failures != 0;
}
