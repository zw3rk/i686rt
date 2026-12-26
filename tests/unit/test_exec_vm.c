/* Copyright 2026 Moritz Angermann <moritz@zw3rk.com>, zw3rk pte. ltd.
 * SPDX-License-Identifier: Apache-2.0 */
#include "interp/seg.h"
#include "os/threads.h"
#include <sys/wait.h>
#include <signal.h>
#include "interp/interp.h"
#include "os/marshal.h"
#include "rt32/rt32.h"
#include "vm/vm32.h"
#include "os/host_errno.h"
#include "vm/vm_file.h"
#include <fcntl.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/mman.h>
#include <unistd.h>

static i686_ctx_t cpu;
static int failures;
#define CHECK(x) do { if (!(x)) { fprintf(stderr, "FAIL %d: %s\n", __LINE__, #x); failures++; } } while (0)
#define REQUIRE(x) do { if (!(x)) { fprintf(stderr, "fixture failure: %s\n", #x); exit(2); } } while (0)

enum { DATA = 0x400000, TEXT = 0x8048000, PAGE = 16384 };
static void image(int fd, uint32_t base, int interp)
{
    uint32_t w[PAGE / 4] = {0x464c457f, 0x10101, 0, 0, 0x30002, 1, base + 256,
        52, 0, 0, 0x200034, 1, 0, 1, 0, base, base, PAGE, PAGE, 5, 4096};
    if (interp) {
        static const char missing[] = "/missing-i686rt-ld.so";
        w[11] = 2;
        w[21] = 3;
        w[22] = 128;
        w[25] = sizeof missing;
        memcpy(w + 32, missing, sizeof missing);
    }
    w[64] = 0x90;
    REQUIRE(pwrite(fd, w, sizeof w, 0) == (ssize_t)sizeof w);
}

static int64_t call(long nr, uint32_t a, uint32_t b, uint32_t c)
{
    cpu.gpr[I686_REG_EBX] = a;
    cpu.gpr[I686_REG_ECX] = b;
    cpu.gpr[I686_REG_EDX] = c;
    return i686_sys_dispatch(&cpu, nr);
}

static void syscalls(const char *path)
{
    CHECK(i686_host_error(EDEADLK) == -35 && i686_host_error(ENOSYS) == -38);
    CHECK(i686_host_error(ECONNREFUSED) == -111 && i686_host_error(EOVERFLOW) == -75);
    CHECK(call(999, 0, 0, 0) == -38); /* marshal already returns Linux errno */
    int fds[2];
    REQUIRE(pipe(fds) == 0 && fcntl(fds[0], F_SETFL, O_NONBLOCK) == 0);
    CHECK(call(3, (uint32_t)fds[0], DATA + 256, 1) == -11);
    close(fds[0]);
    close(fds[1]);
    /* Guest epoll end-to-end: create/ctl/wait/pwait on the host
     * backend (kqueue on Darwin), then guest close drops the set. */
    {
        int ef[2];
        REQUIRE(pipe(ef) == 0 && fcntl(ef[0], F_SETFL, O_NONBLOCK) == 0);
        int64_t ep = call(254, 16, 0, 0);
        CHECK(ep >= 0);
        if (ep >= 0) {
            uint8_t *ev = i686_guest_ptr(&cpu, DATA + 512);
            uint32_t ev32 = 1;
            uint64_t cookie = UINT64_C(0x1122334455667788);
            uint32_t got32 = 0;
            uint64_t got64 = 0;
            memset(ev, 0, 12);
            memcpy(ev, &ev32, 4);
            memcpy(ev + 4, &cookie, 8);
            cpu.gpr[I686_REG_ESI] = DATA + 512;
            CHECK(call(255, (uint32_t)ep, 1, (uint32_t)ef[0]) == 0);
            int64_t alias = call(41, (uint32_t)ep, 0, 0);
            REQUIRE(alias >= 0 && alias != ep);
            CHECK(call(6, (uint32_t)ep, 0, 0) == 0);
            ep = alias;
            CHECK(write(ef[1], "z", 1) == 1);
            memset(ev, 0, 12);
            cpu.gpr[I686_REG_ESI] = 2000;
            CHECK(call(256, (uint32_t)ep, DATA + 512, 4) == 1);
            memcpy(&got32, ev, 4);
            memcpy(&got64, ev + 4, 8);
            CHECK((got32 & 1u) != 0 && got64 == cookie);
            char drain;
            CHECK(read(ef[0], &drain, 1) == 1);
            cpu.gpr[I686_REG_ESI] = 100;
            cpu.gpr[I686_REG_EDI] = 0;
            cpu.gpr[I686_REG_EBP] = 0;
            CHECK(call(319, (uint32_t)ep, DATA + 512, 4) == 0);
            cpu.gpr[I686_REG_ESI] = DATA + 512;
            CHECK(call(255, (uint32_t)ep, 2, (uint32_t)ef[0]) == 0);
            CHECK(call(6, (uint32_t)ep, 0, 0) == 0);
            CHECK(call(255, (uint32_t)ep, 1, (uint32_t)ef[0]) == -9);
            cpu.gpr[I686_REG_ESI] = 0;
            CHECK(call(256, (uint32_t)ep, DATA + 512, 4) == -9);
        }
        close(ef[0]);
        close(ef[1]);
    }
    CHECK(call(136, UINT32_MAX, 0, 0) == 0);
    CHECK(call(136, 0x8000000, 0, 0) == 0);
    CHECK(call(136, UINT32_MAX, 0, 0) == 0x8000000);
    CHECK(rt32_vm_mmap2(&cpu, 0xc0000000u, PAGE, 1, 0x32, -1, 0) == (uint32_t)-12);
    CHECK(rt32_vm_mmap2(&cpu, 0xc8000000u, PAGE, 1, 0x22, -1, 0) < 0xc0000000u);
    CHECK(call(136, 0, 0, 0) == 0x8000000);
    CHECK(rt32_vm_mmap2(&cpu, 0xc0000000u, PAGE, 1, 0x32, -1, 0) == 0xc0000000u);
    int64_t ts[] = {0, 1000000000};
    cpu.gpr[I686_REG_ESI] = DATA + 16;
    memcpy(i686_guest_ptr(&cpu, DATA + 16), ts, sizeof ts);
    CHECK(call(422, DATA, 128, 0) == -22);
    ts[1] = 5000000;
    memcpy(i686_guest_ptr(&cpu, DATA + 16), ts, sizeof ts);
    CHECK(call(422, DATA, 128, 0) == -110);
    CHECK(call(422, DATA, 129, 1) == 0);
    int ro = open(path, O_RDONLY);
    REQUIRE(ro >= 0);
    uint32_t va = rt32_vm_mmap2(&cpu, 0x800000, PAGE, 1, 0x11, ro, 0);
    REQUIRE(va == 0x800000);
    close(ro);
    CHECK(rt32_vm_mprotect(&cpu, va, PAGE, 3) < 0);
    CHECK(i686_vm_file_prot(va) == 1);
    size_t i = 0;
    while (i < cpu.region_count && cpu.regions[i].start != va) i++;
    CHECK(i < cpu.region_count && cpu.regions[i].prot == 1);
}

static void replace(const char *path, int fd, uint32_t old, int kind)
{
    uint32_t args[2] = { DATA, 0 };
    REQUIRE(rt32_vm_mmap2(&cpu, DATA, PAGE, 3, 0x32, -1, 0) == DATA);
    memcpy(i686_guest_ptr(&cpu, DATA), path, strlen(path) + 1);
    memcpy(i686_guest_ptr(&cpu, DATA + 128), args, sizeof args);
    cpu.eip = old + 256;
    size_t count = cpu.region_count;
    if (kind == 1) REQUIRE(ftruncate(fd, 0) == 0);
    else image(fd, old + PAGE, kind == 2);
    if (kind == 4) {
        /* 2050 strings fill more than the guest stack, despite reusing
         * the same 4096-byte source. A truncated argv must not succeed. */
        uint32_t *vec = i686_guest_ptr(&cpu, DATA + 128);
        for (size_t i = 0; i < 2050; i++) vec[i] = DATA + 12288;
        vec[2050] = 0;
        memset(i686_guest_ptr(&cpu, DATA + 12288), 'a', 4095);
    }
    if (!kind) i686_vm_file_set_state(old, PAGE, I686_PAGE_COW_DIRTY);
    int64_t rc = call(11, DATA, kind == 3 ? 0 : DATA + 128, 0);
    if (kind) {
        CHECK(rc == (kind >= 3 ? -12 : kind == 2 ? -ENOENT : -ENOEXEC));
        CHECK(cpu.eip == old + 256 && cpu.region_count == count);
        CHECK(i686_vm_file_prot(old) == 5 && i686_vm_file_prot(DATA) == 3);
        if (i686_vm_file_prot(old) == 5) {
            CHECK(*(uint8_t *)i686_guest_ptr(&cpu, old + 256) == 0x90);
            CHECK(i686_interp_step(&cpu) == 0 && cpu.eip == old + 257);
        }
        return;
    }
    CHECK(i686_vm_file_state(old) == I686_PAGE_ANON);
    CHECK(rc == 0 && cpu.eip == old + PAGE + 256);
    CHECK(i686_vm_file_prot(old) == 0 && i686_vm_file_prot(DATA) == 0);
    int n = 0;
    for (size_t i = 0; i < cpu.region_count; i++) {
        if (!strcmp(cpu.regions[i].name, "[vdso]")) {
            CHECK(cpu.regions[i].start == cpu.vdso_base);
            n++;
        }
    }
    CHECK(n == 1 && cpu.vdso_base != 0);
    /* The old page should be reserved, with fresh anonymous backing. */
    void *p = i686_guest_ptr(&cpu, old);
    if (mprotect(p, PAGE, PROT_READ)) CHECK(0);
    else {
        CHECK(((uint8_t *)p)[256] == 0);
        REQUIRE(mprotect(p, PAGE, PROT_NONE) == 0);
    }
}

/* Model glibc spawn's error word and a separate child stack. On success
 * the caller must resume before the new image exits (the pipe gates it). */
static void spawn_test(const char *path, int fd, int success)
{
    int gate[2], status;
    REQUIRE(pipe(gate) == 0);
    image(fd, TEXT + PAGE, 0);
    memcpy(i686_guest_ptr(&cpu, DATA), path, strlen(path) + 1);
    uint32_t *args = i686_guest_ptr(&cpu, DATA + 128);
    args[0] = DATA;
    args[1] = args[2] = 0;
    uint32_t stack = DATA + PAGE - 128;
    cpu.gpr[I686_REG_ESP] = stack - 128;
    int64_t pid = call(120, I686_CLONE_VM | I686_CLONE_VFORK | 17U, stack, 0);
    REQUIRE(pid >= 0);
    if (!pid) {
        alarm(5);
        REQUIRE(cpu.gpr[I686_REG_ESP] == stack);
        REQUIRE(close(gate[1]) == 0);
        if (success) {
            args[2] = 17;
            REQUIRE(call(11, DATA, DATA + 128, 0) == 0);
            char c;
            REQUIRE(read(gate[0], &c, 1) == 1);
        } else {
            int64_t rc = call(11, DATA + 127, 0, 0);
            REQUIRE(rc == -ENOENT);
            args[2] = (uint32_t)-rc;
        }
        REQUIRE(call(1, 0, 0, 0) == 0);
        _exit(0);
    }
    CHECK(args[2] == (success ? 17U : ENOENT));
    CHECK(cpu.gpr[I686_REG_ESP] == stack - 128);
    REQUIRE(write(gate[1], "x", 1) == 1);
    REQUIRE(close(gate[0]) == 0 && close(gate[1]) == 0);
    REQUIRE(waitpid((pid_t)pid, &status, 0) == pid && status == 0);
}

static void worker_exec(const char *path, int fd)
{
    /* Exec from the nonleader must also retire the original host main
     * thread. Only the replacement ELF can produce the expected exit. */
    static const uint8_t exec_code[] = {
        0xb8, 11, 0, 0, 0, 0xbb, 0, 0, 0x40, 0,
        0xb9, 128, 0, 0x40, 0, 0x31, 0xd2, 0xcd, 0x80, 0x0f, 0x0b
    };
    static const uint8_t exit_code[] = {
        0xb8, 1, 0, 0, 0, 0xbb, 39, 0, 0, 0, 0xcd, 0x80
    };
    image(fd, TEXT + PAGE, 0);
    REQUIRE(pwrite(fd, exit_code, sizeof exit_code, 256) == (ssize_t)sizeof exit_code);
    pid_t pid = fork();
    REQUIRE(pid >= 0);
    if (!pid) {
        alarm(8);
        REQUIRE(rt32_vm_mmap2(&cpu, DATA + PAGE, PAGE, 7, 0x32, -1, 0) == DATA + PAGE);
        memcpy(i686_guest_ptr(&cpu, DATA), path, strlen(path) + 1);
        uint32_t args[2] = {DATA, 0};
        memcpy(i686_guest_ptr(&cpu, DATA + 128), args, sizeof args);
        memcpy(i686_guest_ptr(&cpu, DATA + PAGE), exec_code, sizeof exec_code);
        memcpy(i686_guest_ptr(&cpu, DATA + PAGE + 32), "\xeb\xfe", 2);
        cpu.eip = DATA + PAGE;
        cpu.engine = I686_ENGINE_INTERP;
        REQUIRE(call(120, I686_CLONE_VM | I686_CLONE_THREAD | I686_CLONE_SIGHAND,
                     DATA + PAGE - 128, 0) > 0);
        cpu.eip += 32;
        int reason = i686_interp_run(&cpu);
        _exit(reason == I686_EXIT_SYSCALL ? (int)cpu.exit_arg : 98);
    }
    int status;
    REQUIRE(waitpid(pid, &status, 0) == pid);
    CHECK(WIFEXITED(status) && WEXITSTATUS(status) == 39);
}

static void exec_with_worker(const char *path, int fd)
{
    /* A sibling executing JMP $ must leave the old image at a safe point.
     * The failed replacement must leave that very same thread running. */
    uint8_t loop[] = {0xeb, 0xfe};
    REQUIRE(rt32_vm_mmap2(&cpu, DATA + PAGE, PAGE, 7, 0x32, -1, 0) == DATA + PAGE);
    memcpy(i686_guest_ptr(&cpu, DATA + PAGE), loop, sizeof loop);
    cpu.eip = DATA + PAGE;
#ifdef I686RT_NO_DBT
    cpu.engine = I686_ENGINE_INTERP;
#else
    cpu.mxcsr = 0x1f80;
    cpu.engine = I686_ENGINE_DBT;
#endif
    int64_t tid = call(120, I686_CLONE_VM | I686_CLONE_THREAD | I686_CLONE_SIGHAND,
                       DATA + PAGE - 128, 0);
    REQUIRE(tid > 0);
    replace(path, fd, TEXT, 2);
    CHECK(i686_thread_signal((uint32_t)tid, 0) == 0);
    replace(path, fd, TEXT, 0);
    CHECK(i686_thread_signal((uint32_t)tid, 0) == -ESRCH);
    CHECK(i686_thread_registry_self_tid(&cpu) == (uint32_t)getpid());
}

int main(int argc, char **argv)
{
    char path[] = "_build/exec-XXXXXX";
    int fd = mkstemp(path);
    REQUIRE(fd >= 0);
    uint64_t base = argc == 3 ? strtoull(argv[2], NULL, 0) : UINT64_MAX;
    REQUIRE(i686_vm32_init(&cpu, base) == 0);
    i686_interp_init_all();
    i686_seg_init(&cpu);
    i686_syscalls_init_once();
    i686_threads_main_init(&cpu);
    REQUIRE(rt32_vm_mmap2(&cpu, DATA, PAGE, 3, 0x32, -1, 0) == DATA);
    image(fd, TEXT, 0);
    if (argc == 1 || !strcmp(argv[1], "all") || !strcmp(argv[1], "syscalls")) syscalls(path);
    rt32_elf_info_t info;
    REQUIRE(rt32_elf_load(&cpu, fd, path, &info) == 0);
    if (fcntl(fd, F_GETFD) < 0) {
        CHECK(0 && "loader closed borrowed fd");
        fd = open(path, O_RDWR);
        REQUIRE(fd >= 0);
    }
    if (argc == 1 || !strcmp(argv[1], "all") || !strcmp(argv[1], "recover"))
        for (int k = 1; k <= 4; k++) replace(path, fd, TEXT, k);
    if (argc == 1 || !strcmp(argv[1], "all") || !strcmp(argv[1], "success")) {
        spawn_test(path, fd, 0);
        spawn_test(path, fd, 1);
        worker_exec(path, fd);
        exec_with_worker(path, fd);
        replace(path, fd, TEXT + PAGE, 0);
    }
    REQUIRE(close(fd) == 0 && unlink(path) == 0);
    if (!failures) printf("EXEC-VM OK G=%#llx\n", (unsigned long long)cpu.guest_base);
    return failures != 0;
}
