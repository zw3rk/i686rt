/* Copyright 2026 Moritz Angermann <moritz@zw3rk.com>, zw3rk pte. ltd.
 * SPDX-License-Identifier: Apache-2.0 */
#include "interp/seg.h"
#include "os/threads.h"
#include <sys/wait.h>
#include <sys/resource.h>
#include <signal.h>
#include "interp/interp.h"
#include "os/marshal.h"
#include "os/sigframe_i386.h"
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

/* Exercise host fault capture and the Linux i386 SA_SIGINFO layout.
 * A Darwin protection failure can arrive as SIGBUS, just like EOF. */
static void fault_info(int fd)
{
    extern int i686_deliver_sync(i686_ctx_t *, int);
    uint32_t action[] = {DATA, 4, 0, 0, 0};
    memcpy(i686_guest_ptr(&cpu, DATA), action, sizeof action);
    cpu.gpr[I686_REG_ESI] = 8;
    REQUIRE(!call(174, 11, DATA, 0) && !call(174, 7, DATA, 0));
    const uint32_t addr = 0x600000;
    for (unsigned k = 0; k < 4; k++) {
        uint32_t fault = addr;
        if (k == 1) {
            REQUIRE(rt32_vm_mmap2(&cpu, addr, PAGE, 3, 0x32, -1, 0) == addr);
            REQUIRE(rt32_vm_mprotect(&cpu, addr, PAGE, 0) == 0);
        } else if (k >= 2) {
            if (k == 3)
                REQUIRE(rt32_vm_mmap2(&cpu, addr, PAGE, 3, 0x32, -1, 0) == addr);
            uint32_t size = k == 2 ? PAGE : 4096;
            REQUIRE(rt32_vm_mmap2(&cpu, addr, size, 1, 0x12, fd, 4) == addr);
        }
        uint8_t value;
        CHECK(i686_copy_from_guest(&cpu, &value, fault, 1) == -EFAULT);
        cpu.gpr[I686_REG_ESP] = DATA + PAGE;
        cpu.fault_addr = fault;
        cpu.exit_arg = 14;
        cpu.sig_mask = 0;
        cpu.sig_last_frame_va = 0;
        REQUIRE(i686_deliver_sync(&cpu, I686_EXIT_FAULT) == 0);
        i686_rt_sigframe_t frame;
        REQUIRE(!i686_copy_from_guest(&cpu, &frame, cpu.gpr[I686_REG_ESP], sizeof frame));
        uint32_t info[4];
        memcpy(info, frame.siginfo, sizeof info);
        CHECK(info[0] == (k < 2 ? 11u : 7u));
        CHECK(info[2] == (k == 0 ? 1u : 2u));
        CHECK(info[3] == fault);
    }
    /* A staged beyond-EOF page must follow file growth and truncation. */
    uint8_t value;
    REQUIRE(ftruncate(fd, PAGE + 1) == 0);
    (void)i686_vm_file_note_ftruncate(&cpu, fd, PAGE + 1);
    CHECK(!i686_copy_from_guest(&cpu, &value, addr, 1) && value == 0);
    REQUIRE(ftruncate(fd, PAGE) == 0);
    (void)i686_vm_file_note_ftruncate(&cpu, fd, PAGE);
    CHECK(i686_copy_from_guest(&cpu, &value, addr, 1) == -EFAULT);
    cpu.sig_mask = 0;
    cpu.sig_last_frame_va = 0;
    memset(i686_guest_ptr(&cpu, DATA), 0, sizeof action);
    REQUIRE(!call(174, 11, DATA, 0) && !call(174, 7, DATA, 0));
    REQUIRE(rt32_vm_munmap(&cpu, addr, PAGE) == 0);
}

static void shared_anon(void)
{
    const uint32_t addr = 0x700000;
    uint32_t old = 123, new_word = 321, readback = 0;
    REQUIRE(rt32_vm_mmap2(&cpu, addr, PAGE, 3, 0x31, -1, 0) == addr);
    REQUIRE(!i686_copy_to_guest(&cpu, addr + 4096, &old, 4));
    int ready[2], resume[2];
    REQUIRE(pipe(ready) == 0 && pipe(resume) == 0);
    pid_t pid = fork();
    REQUIRE(pid >= 0);
    char marker;
    if (pid == 0) {
        alarm(5);
        REQUIRE(rt32_vm_mmap2(&cpu, addr + 4096, 4096, 3, 0x32, -1, 0) == addr + 4096);
        REQUIRE(!i686_vm32_shared_word(&cpu, addr + 4096));
        REQUIRE(i686_vm32_shared_word(&cpu, addr));
        REQUIRE(!i686_copy_from_guest(&cpu, &readback, addr + 4096, 4) && !readback);
        REQUIRE(!i686_copy_to_guest(&cpu, addr + 4096, &new_word, 4));
        REQUIRE(!i686_copy_to_guest(&cpu, addr, &new_word, 4));
        REQUIRE(write(ready[1], "a", 1) == 1 && read(resume[0], &marker, 1) == 1);
        REQUIRE(!i686_copy_from_guest(&cpu, &readback, addr + 8192, 4) && readback == old);
        REQUIRE(!i686_copy_from_guest(&cpu, &readback, addr + 4096, 4) && readback == new_word);
        _exit(0);
    }
    close(ready[1]);
    close(resume[0]);
    REQUIRE(read(ready[0], &marker, 1) == 1);
    CHECK(!i686_copy_from_guest(&cpu, &readback, addr + 4096, 4) && readback == old);
    CHECK(!i686_copy_from_guest(&cpu, &readback, addr, 4) && readback == new_word);
    REQUIRE(!i686_copy_to_guest(&cpu, addr + 8192, &old, 4));
    REQUIRE(write(resume[1], "b", 1) == 1);
    close(ready[0]);
    close(resume[1]);
    int status;
    REQUIRE(waitpid(pid, &status, 0) == pid);
    CHECK(WIFEXITED(status) && WEXITSTATUS(status) == 0);
    REQUIRE(rt32_vm_munmap(&cpu, addr, PAGE) == 0);
}

static void shared_file(int fd)
{
    uint32_t a = 0x940000, b = 0x951000;
    REQUIRE(rt32_vm_mmap2(&cpu, a, PAGE, 3, 0x11, fd, 0) == a);
    REQUIRE(rt32_vm_mmap2(&cpu, b, 4096, 3, 0x13, fd, 1) == b);
    uint64_t dev[2], ino[2], off[2];
    REQUIRE(i686_vm32_shared_file(a + 4100, dev, ino, off));
    REQUIRE(i686_vm32_shared_file(b + 4, dev + 1, ino + 1, off + 1));
    CHECK(dev[0] == dev[1] && ino[0] == ino[1] && off[0] == 4100 && off[1] == 4100);
    uint32_t value = 123, readback;
    REQUIRE(!i686_copy_to_guest(&cpu, a + 4100, &value, 4));
    CHECK(!i686_copy_from_guest(&cpu, &readback, b + 4, 4) && readback == value);
    value = 321;
    REQUIRE(!i686_copy_to_guest(&cpu, b + 4, &value, 4));
    CHECK(!i686_copy_from_guest(&cpu, &readback, a + 4100, 4) && readback == value);
    REQUIRE(!rt32_vm_munmap(&cpu, a, PAGE));
    REQUIRE(!rt32_vm_munmap(&cpu, b, 4096));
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
    CHECK(rt32_vm_mmap2(&cpu, 0x900000, PAGE, 1, 0x13, ro, 0) == 0x900000);
    CHECK(rt32_vm_mmap2(&cpu, 0x900000, PAGE, 1, 0x80013, ro, 0) == (uint32_t)-95);
    CHECK(rt32_vm_mmap2(&cpu, 0x900000, PAGE, 1, 0x33, -1, 0) == (uint32_t)-EINVAL);
    REQUIRE(!rt32_vm_munmap(&cpu, 0x900000, PAGE));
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
    else image(fd, old + PAGE, kind == 2 || kind == 5);
    if (kind == 5) {
        static const char bad[] = "/dev/null";
        REQUIRE(pwrite(fd, bad, sizeof bad, 128) == (ssize_t)sizeof bad);
    }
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
        CHECK(rc == (kind == 5 ? -80 : kind >= 3 ? -12 : kind == 2 ? -ENOENT : -ENOEXEC));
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

/* Observe the old robust word from outside the replacement window.
 * A failed exec must leave the owner and registration intact. */
static void exec_owner_death(const char *path, int fd)
{
    const uint32_t addr = 0x580000;
    REQUIRE(rt32_vm_mmap2(&cpu, addr, PAGE, 3, 0x31, -1, 0) == addr);
    uint32_t *list = i686_guest_ptr(&cpu, addr);
    list[0] = addr + 16;
    list[1] = 4;
    list[2] = 0;
    list[4] = addr;
    pid_t child = fork();
    REQUIRE(child >= 0);
    if (!child) {
        alarm(5);
        list[5] = (uint32_t)getpid() | 0x80000000U;
        REQUIRE(!call(311, addr, 12, 0));
        replace(path, fd, TEXT, 2);
        REQUIRE(list[5] == ((uint32_t)getpid() | 0x80000000U));
        replace(path, fd, TEXT, 0);
        _exit(failures != 0);
    }
    int status;
    REQUIRE(waitpid(child, &status, 0) == child && !status);
    CHECK(list[5] == 0xc0000000U);
    REQUIRE(!rt32_vm_munmap(&cpu, addr, PAGE));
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

/* New VMAs, protection changes, removals and break growth must follow
 * the shared window in both directions, including at a guest instruction. */
static void clone_topology(void)
{
    pid_t isolated = fork();
    REQUIRE(isolated >= 0);
    int status;
    if (!isolated) {
        alarm(8);
        uint32_t base = 0x880000;
        REQUIRE(!i686_seg_load(&cpu, I686_SEG_DS, 0x2b));
        cpu.brk_base = cpu.brk_curr = 0x900000;
        REQUIRE(rt32_vm_brk(&cpu, 0) == 0x900000);
        int go[2], ack[2];
        REQUIRE(!pipe(go) && !pipe(ack));
        char ch = 'x';
        long pid = call(120, I686_CLONE_VM | 17, DATA + PAGE - 64, 0);
        REQUIRE(pid >= 0);
        if (!pid) {
            alarm(5);
            REQUIRE(read(go[0], &ch, 1) == 1);
            uint8_t mov[] = {0xa1,0,0,0x88,0};
            memcpy(i686_guest_ptr(&cpu, DATA), mov, sizeof mov);
            cpu.eip = DATA;
            REQUIRE(!i686_interp_step(&cpu) && cpu.gpr[0] == 123);
            REQUIRE(rt32_vm_brk(&cpu, 0) == 0x904000);
            REQUIRE(*(uint32_t *)i686_guest_ptr(&cpu, 0x900000) == 21);
            *(uint32_t *)i686_guest_ptr(&cpu, base) = 55;
            REQUIRE(!rt32_vm_mprotect(&cpu, base, PAGE, 1));
            REQUIRE(!rt32_vm_munmap(&cpu, base + PAGE, PAGE));
            REQUIRE(write(ack[1], &ch, 1) == 1);
            _exit(0);
        }
        REQUIRE(rt32_vm_mmap2(&cpu, base, 2 * PAGE, 3, 0x32, -1, 0) == base);
        *(uint32_t *)i686_guest_ptr(&cpu, base) = 123;
        REQUIRE(rt32_vm_brk(&cpu, 0x904000) == 0x904000);
        *(uint32_t *)i686_guest_ptr(&cpu, 0x900000) = 21;
        REQUIRE(write(go[1], &ch, 1) == 1);
        close(ack[1]);
        REQUIRE(read(ack[0], &ch, 1) == 1);
        REQUIRE(waitpid((pid_t)pid, &status, 0) == pid && status == 0);
        REQUIRE(rt32_vm_brk(&cpu, 0) == 0x904000);
        REQUIRE(*(uint32_t *)i686_guest_ptr(&cpu, base) == 55);
        REQUIRE(i686_vm_file_prot(base) == 1);
        REQUIRE(!(i686_vm_file_flags(base + PAGE) & 0x80));
        _exit(0);
    }
    CHECK(waitpid(isolated, &status, 0) == isolated && !status);
}

static void file_abi(int fd)
{
    int pair[2];
    REQUIRE(!pipe(pair));
    CHECK(!call(55, pair[0], 4, 04000));
    CHECK(fcntl(pair[0], F_GETFL) & O_NONBLOCK);
    REQUIRE(!fcntl(pair[1], F_SETFL, O_NONBLOCK));
    CHECK((call(55, pair[1], 3, 0) & 04003) == 04001);
    close(pair[0]);
    close(pair[1]);

    uint32_t *data = i686_guest_ptr(&cpu, DATA);
    for (unsigned wide = 0; wide <= 1; ++wide) {
        memset(data, 0, 24);
        data[0] = 1; /* Linux F_WRLCK */
        data[1] = 12;
        data[wide ? 3 : 2] = 4;
        CHECK(!call(wide ? 221 : 55, fd, wide ? 13 : 6, DATA));
        CHECK(!call(wide ? 221 : 55, fd, wide ? 12 : 5, DATA));
        CHECK(data[0] == 2 && data[1] == 12 && data[wide ? 3 : 2] == 4);
        data[0] = 2;
        CHECK(!call(wide ? 221 : 55, fd, wide ? 13 : 6, DATA));
    }

    const int limits[] = {RLIMIT_FSIZE, RLIMIT_NOFILE, RLIMIT_MEMLOCK};
    const unsigned guest[] = {1, 7, 8};
    for (unsigned i = 0; i < 3; ++i) {
        struct rlimit r;
        REQUIRE(!getrlimit(limits[i], &r));
        for (unsigned old = 0; old <= 1; ++old) {
            uint32_t cap = old ? INT32_MAX : UINT32_MAX;
            CHECK(!call(old ? 76 : 191, guest[i], DATA, 0));
            CHECK(data[0] == (r.rlim_cur > cap ? cap : r.rlim_cur));
            CHECK(data[1] == (r.rlim_max > cap ? cap : r.rlim_max));
        }
    }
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
    file_abi(fd);
    if (argc == 1 || !strcmp(argv[1], "all") || !strcmp(argv[1], "clone")) clone_topology();
    if (argc == 1 || !strcmp(argv[1], "all") || !strcmp(argv[1], "syscalls")) {
        fault_info(fd);
        shared_anon();
        shared_file(fd);
        syscalls(path);
    }
    rt32_elf_info_t info;
    REQUIRE(rt32_elf_load(&cpu, fd, path, &info) == 0);
    if (fcntl(fd, F_GETFD) < 0) {
        CHECK(0 && "loader closed borrowed fd");
        fd = open(path, O_RDWR);
        REQUIRE(fd >= 0);
    }
    if (argc == 1 || !strcmp(argv[1], "all") || !strcmp(argv[1], "recover"))
        for (int k = 1; k <= 5; k++) replace(path, fd, TEXT, k);
    if (argc == 1 || !strcmp(argv[1], "all") || !strcmp(argv[1], "success")) {
        exec_owner_death(path, fd);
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
