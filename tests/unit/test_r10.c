/* Round 10 guest VM, execve and proc regressions.
 * Copyright 2026 Moritz Angermann <moritz@zw3rk.com>, zw3rk pte. ltd.
 * SPDX-License-Identifier: Apache-2.0 */
#define _GNU_SOURCE
#include "os/marshal.h"
#include "os/proc.h"
#include "os/threads.h"
#include "rt32/rt32_vm_internal.h"

#include <errno.h>
#include <pthread.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/resource.h>
#include <sys/wait.h>
#include <unistd.h>

#define CHECK(x) do { if (!(x)) { \
    fprintf(stderr, "%s:%d: %s\n", __func__, __LINE__, #x); exit(1); \
} } while (0)

enum { A = 0x1000000, B = 0x2000000, H = 16384, P = 4096 };
static i686_ctx_t cpu;

static void map_rw(uint32_t addr, uint32_t len)
{
    CHECK(rt32_vm_mmap2(&cpu, addr, len, 3, 0x32, -1, 0) == addr);
}

static void maps_positive(void)
{
    i686_ctx_t *peer = malloc(sizeof *peer);
    CHECK(peer);
    memcpy(peer, &cpu, sizeof cpu);
    map_rw(A, H);
    char buf[256];
    CHECK(i686_proc_render_maps(peer, buf, sizeof buf) > 0);
    CHECK(strstr(buf, "01000000-01004000 rw-p"));
    free(peer);
}

static void maps_negative(void)
{
    char tiny[2] = {'a', 'b'};
    CHECK(!i686_proc_render_maps(&cpu, tiny, 1));
    CHECK(!tiny[0] && tiny[1] == 'b');
    CHECK(!i686_proc_render_maps(NULL, tiny, sizeof tiny));
}

/* Count VM lock exits on the reader thread. A stress-only test might
 * pass even if a writer never interrupted the unlocked formatter. */
static _Thread_local unsigned exits;
static void observe(i686_ctx_t *ctx, enum vm_event event, uint32_t va, uint64_t end)
{
    (void)ctx;
    (void)va;
    (void)end;
    if (event == VM_END) ++exits;
}

static void *writer(void *arg)
{
    i686_ctx_t *peer = arg;
    for (unsigned i = 0; i < 500; ++i)
        CHECK(!rt32_vm_mprotect(peer, A, H, (i & 1U) ? 3 : 1));
    return NULL;
}

static void maps_regression(void)
{
    i686_ctx_t *peer = malloc(sizeof *peer);
    CHECK(peer);
    memcpy(peer, &cpu, sizeof cpu);
    atomic_store(&rt32_vm_observer, observe);
    pthread_t tid;
    CHECK(!pthread_create(&tid, NULL, writer, peer));
    for (unsigned i = 0; i < 500; ++i) {
        char buf[256];
        unsigned before = exits;
        CHECK(i686_proc_render_maps(&cpu, buf, sizeof buf) > 0);
        CHECK(exits > before);
        CHECK(strstr(buf, "01000000-01004000 rw-p") ||
              strstr(buf, "01000000-01004000 r--p"));
    }
    CHECK(!pthread_join(tid, NULL));
    atomic_store(&rt32_vm_observer, NULL);
    free(peer);
    CHECK(!rt32_vm_munmap(&cpu, A, H));
}

static void brk_positive(void)
{
    cpu.brk_base = cpu.brk_curr = A;
    CHECK(rt32_vm_brk(&cpu, A + 2*H) == A + 2*H);
    CHECK(rt32_vm_brk(&cpu, A + H) == A + H);
    CHECK(i686_vm_file_prot(A) == 3 && !i686_vm_file_prot(A + H));
}

static void brk_negative(void)
{
    CHECK(rt32_vm_brk(&cpu, A - 1) == A + H);
    CHECK(cpu.brk_curr == A + H && i686_vm_file_prot(A) == 3);
}

static void brk_regression(void)
{
    /* Force the host MAP_FIXED reservation to fail with an unaligned
     * address. The aligned mapping stays live throughout. */
    uint8_t *data = i686_guest_ptr(&cpu, A);
    data[H - 1] = 42;
    uint32_t regime = cpu.vm_regime;
    cpu.vm_regime = I686_VM_REGIME_A1;
    cpu.guest_base++;
    uint32_t result = rt32_vm_brk(&cpu, A);
    cpu.guest_base--;
    cpu.vm_regime = regime;
    CHECK(result == A + H && cpu.brk_curr == A + H);
    CHECK(rt32_vm_brk(&cpu, 0) == A + H);
    CHECK(cpu.region_count == 1 && cpu.regions[0].start == A && cpu.regions[0].end == A + H);
    CHECK(i686_vm_file_prot(A) == 3 && data[H - 1] == 42);
    CHECK(rt32_vm_brk(&cpu, A) == A);
}

static void shrink_positive(void)
{
    map_rw(A, 2*H);
    CHECK(rt32_vm_mremap(&cpu, A, 2*H, H - 1, 0, 0) == A);
    CHECK(i686_vm_file_prot(A) == 3 && !i686_vm_file_prot(A + H));
    CHECK(!rt32_vm_munmap(&cpu, A, H));
}

static void shrink_negative(void)
{
    map_rw(A, 3*H);
    CHECK(!rt32_vm_mprotect(&cpu, A + H, H, 1));
    CHECK((int32_t)rt32_vm_mremap(&cpu, A, 3*H, H, RT32_MREMAP_FIXED, B) == -EINVAL);
    CHECK((int32_t)rt32_vm_mremap(&cpu, A, 3*H, 4*H, 0, 0) == -EFAULT);
    CHECK(i686_vm_file_prot(A + 2*H) == 3);
}

static void shrink_regression(void)
{
    uint8_t *data = i686_guest_ptr(&cpu, A);
    data[0] = 37;
    CHECK(rt32_vm_mremap(&cpu, A, 3*H, 2*H, RT32_MREMAP_MAYMOVE, 0) == A);
    CHECK(data[0] == 37 && i686_vm_file_prot(A) == 3);
    CHECK(i686_vm_file_prot(A + H) == 1 && !i686_vm_file_prot(A + 2*H));
    CHECK(rt32_vm_mremap(&cpu, A, 2*H, H, 0, 0) == A);
    CHECK(!i686_vm_file_prot(A + H));
    CHECK(!rt32_vm_munmap(&cpu, A, H));
}

static int64_t exec_call(uint32_t argv, uint32_t envp)
{
    cpu.gpr[I686_REG_EBX] = A;
    cpu.gpr[I686_REG_ECX] = argv;
    cpu.gpr[I686_REG_EDX] = envp;
    return i686_sys_dispatch(&cpu, 11);
}

static void exec_positive(void)
{
    /* Valid vectors must reach the file lookup. */
    map_rw(A, 2*H);
    static const char path[] = "/no-such-i686rt-r10-program";
    memcpy(i686_guest_ptr(&cpu, A), path, sizeof path);
    uint32_t *v = i686_guest_ptr(&cpu, A + H);
    v[0] = A;
    CHECK(exec_call(A + H, A + H) == -ENOENT);
    CHECK(exec_call(0, 0) == -ENOENT);
}

static void exec_negative(void)
{
    uint32_t *v = i686_guest_ptr(&cpu, A + H);
    for (unsigned i = 0; i < H / sizeof *v; ++i) v[i] = A;
    CHECK(exec_call(A + H, 0) == -E2BIG);
    memset(i686_guest_ptr(&cpu, A + P), 'a', P);
    v[0] = A + P;
    v[1] = 0;
    CHECK(exec_call(0, A + H) == -E2BIG);
#ifdef __linux__
    /* Exhaust the allocator in an isolated process. */
    char *arg = i686_guest_ptr(&cpu, A + P);
    arg[P - 1] = 0;
    for (unsigned i = 0; i < 4095; ++i) v[i] = A + P;
    v[4095] = 0;
    pid_t pid = fork();
    CHECK(pid >= 0);
    if (!pid) {
        struct rlimit lim = {0, 0};
        if (setrlimit(RLIMIT_AS, &lim)) _exit(2);
        _exit(exec_call(A + H, 0) == -ENOMEM ? 0 : 1);
    }
    int status;
    CHECK(waitpid(pid, &status, 0) == pid && !status);
#endif
}

static void exec_regression(void)
{
    uint32_t *v = i686_guest_ptr(&cpu, A + H);
    v[0] = A;
    v[1] = 0;
    CHECK(exec_call(B, 0) == -EFAULT);
    CHECK(exec_call(A + H, B) == -EFAULT);
    v[1] = B;
    v[2] = 0;
    CHECK(exec_call(A + H, 0) == -EFAULT);
    CHECK(exec_call(0, A + H) == -EFAULT);
    v[H / sizeof *v - 1] = A;
    CHECK(exec_call(A + 2*H - 4, 0) == -EFAULT);
    CHECK(!rt32_vm_munmap(&cpu, A, 2*H));
}

static void check_cmdline(char **args, int argc, const char *expected, size_t n)
{
    cpu.guest_argv = args;
    cpu.guest_argc = argc;
    int fd = i686_proc_open_at(&cpu, "/proc/self/cmdline");
    CHECK(fd >= 0);
    char buf[2*P + 1];
    CHECK(n < sizeof buf && read(fd, buf, sizeof buf) == (ssize_t)n);
    CHECK(!memcmp(buf, expected, n) && !read(fd, buf, 1));
    CHECK(!close(fd));
    cpu.guest_argv = NULL;
    cpu.guest_argc = 0;
}

static void cmdline_positive(void)
{
    char *args[] = {"one", "", "two", NULL};
    check_cmdline(args, 3, "one\0\0two", 9);
}

static void cmdline_negative(void)
{
    check_cmdline(NULL, 0, "", 0);
    char *args[] = {"abc", NULL};
    cpu.guest_argv = args;
    cpu.guest_argc = 1;
    char tiny[4] = {'a', 'b', 'c', 'd'};
    CHECK(!i686_proc_render_cmdline(&cpu, tiny, 3));
    CHECK(!tiny[0] && tiny[3] == 'd');
    CHECK(i686_proc_render_cmdline(&cpu, tiny, 4) == 4 && !memcmp(tiny, "abc", 4));
    cpu.guest_argv = NULL;
    cpu.guest_argc = 0;
}

static void cmdline_regression(void)
{
    char payload[2*P];
    memset(payload, 'k', sizeof payload);
    payload[P - 1] = 0;
    payload[2*P - 1] = 0;
    char *args[] = {payload, payload + P, NULL};
    check_cmdline(args, 1, payload, P);
    check_cmdline(args, 2, payload, 2*P);
    payload[P - 1] = 'x';
    check_cmdline(args, 1, payload, 2*P);
}

int main(void)
{
    CHECK(!i686_vm32_init(&cpu, UINT64_MAX));
    i686_syscalls_init_once();
    i686_threads_main_init(&cpu);
    maps_positive();
    maps_negative();
    maps_regression();
    brk_positive();
    brk_negative();
    brk_regression();
    shrink_positive();
    shrink_negative();
    shrink_regression();
    exec_positive();
    exec_negative();
    exec_regression();
    cmdline_positive();
    cmdline_negative();
    cmdline_regression();
    puts("R10 OK: maps, brk, mremap, execve, cmdline (+, -, regression)");
    return 0;
}
