/* Signal and process ABI regressions using the guest syscall dispatcher.
 * Copyright 2026 Moritz Angermann <moritz@zw3rk.com>, zw3rk pte. ltd.
 * SPDX-License-Identifier: Apache-2.0 */
#include <errno.h>
#include <signal.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/wait.h>
#include <sys/socket.h>
#include <unistd.h>

#include "interp/seg.h"
#include "os/marshal.h"
#include "os/sigframe_i386.h"
#include "os/signal_state.h"
#include "os/syscalls_i386.h"
#include "os/threads.h"
#include "rt32/rt32.h"
#include "vm/vm32.h"

extern int i686_deliver_pending(i686_ctx_t *);
extern int i686_deliver_sync(i686_ctx_t *, int);
extern void i686_fault_sig_record(int);
extern long i686_handle_syscall(i686_ctx_t *);

static i686_ctx_t cpu;
enum { DATA = 0x10000, TOP = 0x18000, HANDLER = 0x11000 };
#define CHECK(x) do { if (!(x)) {     fprintf(stderr, "%s:%d: %s\n", __func__, __LINE__, #x); _exit(99); } } while (0)

static long invoke(i686_ctx_t *c, long nr, uint32_t b, uint32_t d,
                   uint32_t e, uint32_t s)
{
    c->gpr[I686_REG_EBX] = b;
    c->gpr[I686_REG_ECX] = d;
    c->gpr[I686_REG_EDX] = e;
    c->gpr[I686_REG_ESI] = s;
    return (long)i686_sys_dispatch(c, nr);
}

static void action(uint32_t sig, uint32_t handler)
{
    uint32_t words[] = {handler, 4, 0, 0, 0};
    CHECK(!i686_copy_to_guest(&cpu, DATA, words, sizeof words));
    CHECK(!invoke(&cpu, I686__NR_rt_sigaction, sig, DATA, 0, 8));
}

static uint32_t handler_of(uint32_t sig)
{
    uint32_t value;
    CHECK(!invoke(&cpu, I686__NR_rt_sigaction, sig, 0, DATA, 8));
    CHECK(!i686_copy_from_guest(&cpu, &value, DATA, sizeof value));
    return value;
}

static void send_self(uint32_t sig)
{
    uint32_t pid = (uint32_t)getpid();
    CHECK(!invoke(&cpu, I686__NR_tgkill, pid, pid, sig, 0));
}

static i686_rt_sigframe_t frame(void)
{
    i686_rt_sigframe_t f;
    CHECK(!i686_copy_from_guest(&cpu, &f, cpu.gpr[I686_REG_ESP], sizeof f));
    return f;
}

static void check_segments(void)
{
    i686_seg_init(&cpu);
    i686_segstate_t *st = cpu.ldt;
    CHECK(st);
    st->ldt[42] = (i686_desc_t){0x4000, 65535, 0x1b, 3, 0, I686_DESC_PRESENT};
    st->ldt[43] = (i686_desc_t){0x5000, 65535, 0x13, 3, 0, I686_DESC_PRESENT};
    CHECK(!i686_seg_load(&cpu, I686_SEG_CS, 0x157));
    CHECK(!i686_seg_load(&cpu, I686_SEG_DS, 0x15f));
    CHECK(!i686_seg_load(&cpu, I686_SEG_ES, 0x15f));
    CHECK(!i686_seg_load(&cpu, I686_SEG_SS, 0x15f));
    action(10, HANDLER);
    send_self(10);
    CHECK(!i686_deliver_pending(&cpu));
    i686_rt_sigframe_t f = frame();
    CHECK(f.ucontext.mcontext.cs == 0x157 && f.ucontext.mcontext.ss == 0x15f);
    CHECK(cpu.cs_d && cpu.ss_b && cpu.seg_sel[I686_SEG_CS] == 0x23);
    CHECK(!cpu.seg_base[I686_SEG_CS] && !cpu.seg_base[I686_SEG_SS]);
    CHECK(cpu.seg_sel[I686_SEG_SS] == 0x2b && cpu.seg_sel[I686_SEG_DS] == 0x2b);
    CHECK(cpu.seg_sel[I686_SEG_ES] == 0x2b && !cpu.seg_base[I686_SEG_DS]);
    CHECK(!cpu.seg_base[I686_SEG_ES]);
    cpu.gpr[I686_REG_ESP] += 4;
    CHECK(!i686_sigreturn(&cpu, 1));
    CHECK(!cpu.cs_d && !cpu.ss_b && cpu.seg_base[I686_SEG_CS] == 0x4000);
}

static void check_pipe(void)
{
    int fds[2];
    CHECK(!pipe(fds) && !close(fds[0]));
    action(13, 1);
    CHECK(invoke(&cpu, I686__NR_write, fds[1], DATA, 1, 0) == -EPIPE);
    CHECK(!cpu.pending_signals);
    action(13, HANDLER);
    cpu.sig_mask = 1u << 12;
    CHECK(invoke(&cpu, I686__NR_write, fds[1], DATA, 1, 0) == -EPIPE);
    CHECK(cpu.pending_signals == cpu.sig_mask);
    cpu.sig_mask = 0;
    CHECK(!i686_deliver_pending(&cpu) && frame().sig == 13);
    CHECK(!close(fds[1]));

    CHECK(!socketpair(AF_UNIX, SOCK_STREAM, 0, fds) && !close(fds[0]));
    cpu.gpr[I686_REG_EDI] = cpu.gpr[I686_REG_EBP] = 0;
    CHECK(invoke(&cpu, I686__NR_sendto, fds[1], DATA, 1, 0x4000) == -EPIPE);
    CHECK(!(cpu.pending_signals & (1u << 12)));
    CHECK(invoke(&cpu, I686__NR_sendto, fds[1], DATA, 1, 0) == -EPIPE);
    CHECK(cpu.pending_signals & (1u << 12));
    CHECK(!close(fds[1]));
}

static void check_queue(void)
{
    action(35, HANDLER);
    cpu.sig_mask = UINT64_C(1) << 34;
    send_self(35);
    send_self(35);
    /* Distinct origins make FIFO ordering observable as well. */
    i686_signal_registry_lock();
    CHECK(!i686_pending_add_locked(&cpu, 35, UINT64_C(0x123400000001)));
    CHECK(!i686_pending_add_locked(&cpu, 35, UINT64_C(0x567800000002)));
    i686_signal_registry_unlock();
    CHECK(i686_deliver_pending(&cpu) == -1);
    cpu.sig_mask = 0;
    for (unsigned n = 0; n < 4; ++n) {
        uint32_t info[5];
        CHECK(!i686_deliver_pending(&cpu));
        i686_rt_sigframe_t f = frame();
        memcpy(info, f.siginfo, sizeof info);
        CHECK(info[0] == 35 && info[2] == (uint32_t)-6);
        CHECK(info[3] == (n < 2 ? (uint32_t)getpid() : n - 1));
        CHECK(info[4] == (n < 2 ? (uint32_t)getuid() : n == 2 ? 0x1234u : 0x5678u));
        cpu.gpr[I686_REG_ESP] += 4;
        CHECK(!i686_sigreturn(&cpu, 1));
    }
    CHECK(!cpu.pending_signals);
}

static void check_discard(void)
{
    cpu.sig_mask = UINT64_MAX;
    for (uint32_t sig = 10; sig <= 35; sig += 25) {
        action(sig, HANDLER);
        send_self(sig);
        send_self(sig);
        action(sig, 1);
        action(sig, HANDLER);
        CHECK(!cpu.pending_signals);
    }
    cpu.sig_mask = 0;
    CHECK(i686_deliver_pending(&cpu) == -1);
}

static void check_fault(uint32_t sig)
{
    uint32_t info[5];
    action(sig, HANDLER);
    cpu.eip = 0x12345;
    i686_fault_sig_record(sig);
    CHECK(!i686_deliver_sync(&cpu, sig == 4 ? I686_EXIT_UNDEF : I686_EXIT_FAULT));
    i686_rt_sigframe_t f = frame();
    memcpy(info, f.siginfo, sizeof info);
    CHECK(info[0] == sig && info[2] == (sig == 4 ? 2u : 1u));
    CHECK(info[3] == 0x12345);
}

static void check_ill(void) { check_fault(4); }
static void check_div(void) { check_fault(8); }

static void check_frame(void)
{
    action(10, HANDLER);
    send_self(10);
    CHECK(!i686_deliver_pending(&cpu));
    i686_rt_sigframe_t f = frame();
    f.ucontext.mcontext.eip = 0x12345;
    f.ucontext.stack_sp = 0x12000;
    f.ucontext.stack_size = 8192;
    f.ucontext.stack_flags = 0;
    CHECK(!i686_copy_to_guest(&cpu, DATA, &f, sizeof f));
    cpu.gpr[I686_REG_ESP] = DATA + 4;
    CHECK(!i686_sigreturn(&cpu, 1));
    CHECK(cpu.eip == 0x12345);
    CHECK(cpu.altstack_sp == 0x12000 && cpu.altstack_size == 8192);
    CHECK(!cpu.altstack_flags);
}

static void check_bad_frame(void)
{
    action(11, HANDLER);
    cpu.gpr[I686_REG_ESP] = TOP + 4;
    cpu.gpr[I686_REG_EAX] = I686__NR_rt_sigreturn;
    CHECK(!i686_handle_syscall(&cpu));
    CHECK(cpu.eip == HANDLER && cpu.gpr[I686_REG_EAX] == 11);
}

static void check_name(void)
{
    char name[16];
    CHECK(!i686_copy_to_guest(&cpu, TOP - 2, "x", 2));
    CHECK(!invoke(&cpu, I686__NR_prctl, 15, TOP - 2, 0, 0));
    CHECK(!invoke(&cpu, I686__NR_prctl, 16, DATA, 0, 0));
    CHECK(!i686_copy_from_guest(&cpu, name, DATA, sizeof name));
    CHECK(!memcmp(name, (char[16]){'x'}, sizeof name));
}

static void check_peer_name(void)
{
    static i686_ctx_t peer;
    const char value[] = "1234567890123456";
    CHECK(!i686_copy_to_guest(&cpu, DATA, value, sizeof value));
    CHECK(!invoke(&cpu, I686__NR_prctl, 15, DATA, 0, 0));
    peer = cpu;
    CHECK(!invoke(&peer, I686__NR_prctl, 15, DATA + 5, 0, 0));
    CHECK(!invoke(&cpu, I686__NR_prctl, 16, DATA, 0, 0));
    CHECK(!memcmp(i686_guest_ptr(&cpu, DATA), "123456789012345", 16));
}

static void check_prefix(void)
{
    uint8_t bytes[4] = {0, 0, 0, 0x7f};
    cpu.sig_mask = UINT64_MAX;
    send_self(10);
    CHECK(!i686_copy_to_guest(&cpu, DATA, bytes, sizeof bytes));
    CHECK(!invoke(&cpu, I686__NR_rt_sigpending, DATA, 3, 0, 0));
    CHECK(!i686_copy_from_guest(&cpu, bytes, DATA, sizeof bytes));
    CHECK(!bytes[0] && bytes[1] == 2 && !bytes[2] && bytes[3] == 0x7f);
    CHECK(invoke(&cpu, I686__NR_rt_sigpending, DATA, 9, 0, 0) == -EINVAL);
    CHECK(!invoke(&cpu, I686__NR_rt_sigpending, 0, 0, 0, 0));
}

static void check_sharing(void)
{
    action(10, HANDLER);
    for (unsigned n = 0; n < 3; ++n) {
        uint32_t flags = I686_CLONE_VM | 17;
        if (n != 1) flags |= I686_CLONE_SIGHAND;
        long pid = invoke(&cpu, I686__NR_clone, flags, TOP, 0, 0);
        CHECK(pid >= 0);
        if (!pid) {
            if (n == 2) i686_gsig_exec_reset();
            else action(10, HANDLER + 1 + n);
            _exit(0);
        }
        int status;
        CHECK(waitpid((pid_t)pid, &status, 0) == pid && !status);
        CHECK(handler_of(10) == HANDLER + 1);
    }
}

static void check_default(void)
{
    pid_t pid = fork();
    CHECK(pid >= 0);
    if (!pid) {
        send_self(10);
        (void)i686_deliver_pending(&cpu);
        _exit(99);
    }
    int status;
    CHECK(waitpid(pid, &status, 0) == pid);
    CHECK(WIFSIGNALED(status) && WTERMSIG(status) == SIGUSR1);
}

static void check_wait(void)
{
    pid_t pid = fork();
    CHECK(pid >= 0);
    if (!pid) {
        (void)signal(SIGUSR2, SIG_DFL);
        (void)raise(SIGUSR2);
        _exit(99);
    }
    CHECK(invoke(&cpu, I686__NR_wait4, pid, DATA, 8, 0) == pid);
    uint32_t status;
    CHECK(!i686_copy_from_guest(&cpu, &status, DATA, sizeof status));
    CHECK(status == 12);
}

static void check_job_control(void)
{
    int fds[2];
    CHECK(!pipe(fds));
    pid_t pid = fork();
    CHECK(pid >= 0);
    if (!pid) {
        char byte;
        close(fds[1]);
        alarm(3);
        (void)raise(SIGSTOP);
        (void)read(fds[0], &byte, 1);
        _exit(0);
    }
    close(fds[0]);
    long stopped = invoke(&cpu, I686__NR_wait4, pid, DATA, 2, 0);
    int resumed = kill(pid, SIGCONT);
    uint32_t status;
    CHECK(stopped == pid && !resumed);
    CHECK(!i686_copy_from_guest(&cpu, &status, DATA, sizeof status));
    CHECK(status == ((19U << 8) | 0x7fU));
    CHECK(invoke(&cpu, I686__NR_wait4, pid, DATA, 8, 0) == pid);
    CHECK(!i686_copy_from_guest(&cpu, &status, DATA, sizeof status));
    CHECK(status == 0xffff);
    CHECK(!close(fds[1]));
    int st;
    CHECK(waitpid(pid, &st, 0) == pid && !st);
}

int main(void)
{
    static void (*const cases[])(void) = {
        check_segments, check_pipe, check_queue, check_discard, check_ill, check_div,
        check_frame, check_bad_frame, check_name, check_peer_name, check_prefix,
        check_sharing, check_default, check_wait, check_job_control
    };
    unsigned failed = 0;
    for (size_t i = 0; i < sizeof cases / sizeof cases[0]; ++i) {
        pid_t pid = fork();
        CHECK(pid >= 0);
        if (!pid) {
            alarm(5);
            CHECK(!i686_vm32_init(&cpu, UINT64_MAX));
            CHECK(rt32_vm_mmap2(&cpu, DATA, TOP - DATA, 3, 0x32, -1, 0) == DATA);
            cpu.gpr[I686_REG_ESP] = TOP;
            cpu.altstack_flags = 2;
            i686_syscalls_init_once();
            i686_threads_main_init(&cpu);
            i686_signals_i386_init();
            cases[i]();
            _exit(0);
        }
        int status;
        CHECK(waitpid(pid, &status, 0) == pid);
        if (status) {
            fprintf(stderr, "signal case %zu failed (status %#x)\n", i, status);
            ++failed;
        }
    }
    if (failed) return 1;
    puts("R5-SIGNAL OK");
    return 0;
}
