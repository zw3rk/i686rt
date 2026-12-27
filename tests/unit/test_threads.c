/* Thread lifecycle regressions using the runtime's clone and syscall paths.
 * Copyright 2026 Moritz Angermann <moritz@zw3rk.com>, zw3rk pte. ltd.
 * SPDX-License-Identifier: Apache-2.0
 */
#if defined(__linux__) && !defined(_GNU_SOURCE)
#define _GNU_SOURCE
#endif
#include <errno.h>
#include <fcntl.h>
#include <sys/mman.h>
#include <pthread.h>
#include <signal.h>
#include <stdatomic.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/wait.h>
#include <sys/select.h>
#include <sys/time.h>
#include <unistd.h>

#include "os/threads.h"
#include "os/backend.h"
#include "os/sigframe_i386.h"
#include "os/vdso.h"
#include "rt32/rt32.h"
#include "os/marshal.h"
#include "os/syscalls_i386.h"

static pthread_t worker;
static _Atomic int outstanding;
static int race;

static void *tracked_malloc(size_t n)
{
    void *p = malloc(n);
    if (p) atomic_fetch_add(&outstanding, 1);
    return p;
}

static void tracked_free(void *p)
{
    if (p) atomic_fetch_sub(&outstanding, 1);
    free(p);
}

static int keep_joinable(pthread_t thread)
{
    worker = thread;
    return 0;
}

/* Force an owner change precisely between the load and the first CAS. */
static int raced_cas(_Atomic uint32_t *word, uint32_t *expected, uint32_t value)
{
    if (race) {
        race = 0;
        atomic_store(word, 123U);
    }
    return atomic_compare_exchange_strong(word, expected, value);
}

/* Only this translation unit sees these hooks. The test owns the join and
 * runs a deterministic child program in place of instruction decoding. */
#define i686_interp_run child_program
#define malloc tracked_malloc
#define free tracked_free
#define pthread_detach keep_joinable
#undef atomic_compare_exchange_strong
#define atomic_compare_exchange_strong raced_cas
#include "os/clone.c"
#undef i686_interp_run
#undef malloc
#undef free
#undef pthread_detach

static i686_ctx_t leader;
static uint32_t window[8192];
enum scenario { GROUP, LEADER, GUARD, ALTSTACK, RECLAIM, ROBUST, RACE, NOHANG,
                FORK_TID, CLONE_TID, ROBUST_LIMIT, ROBUST_TAGS, EXIT_ONE,
                SIG_FRAME, RT_FRAME, NODEFER, PWAIT, PI32, PI64,
                ORIGIN, HANDLER, PSELECT, PREWAIT, ALARM, RESTART, RESTART_READ, RESTART_WRITE,
                RESTART_WAIT, AUTO_STACK, NEST_STACK, EXEC_ROBUST,
                BAD_CLONE, VM_CLONE, SHARED_FUTEX, FILE_FUTEX, SHARE_FILES,
                SHARE_FS, PRIVATE_FILES, PRIVATE_FS, NULL_TLS, PROCESS_TLS };
static enum scenario which;

#define REQUIRE(expr) do { if (!(expr)) { \
    fprintf(stderr, "thread regression line %d: %s\n", __LINE__, #expr); \
    _exit(99); } } while (0)

static long invoke(i686_ctx_t *ctx, long nr, uint32_t b, uint32_t c,
                   uint32_t d, uint32_t s)
{
    ctx->gpr[I686_REG_EBX] = b;
    ctx->gpr[I686_REG_ECX] = c;
    ctx->gpr[I686_REG_EDX] = d;
    ctx->gpr[I686_REG_ESI] = s;
    return (long)i686_sys_dispatch(ctx, nr);
}

#include "thread_resources.h"

int child_program(i686_ctx_t *ctx)
{
    if (which == PRIVATE_FILES || which == PRIVATE_FS) change_resources(ctx);
    switch (which) {
    case LEADER:
        /* Wait for raw leader exit, then replace its status via exit_group. */
        while (i686_thread_registry_self_tid(&leader)) (void)sched_yield();
        (void)pthread_mutex_lock(&s_registry_lock);
        while (s_registry_n > 1) (void)pthread_cond_wait(&s_empty, &s_registry_lock);
        (void)pthread_mutex_unlock(&s_registry_lock);
        REQUIRE(invoke(ctx, I686__NR_tkill, (uint32_t)getpid(), 0, 0, 0) == -ESRCH);
        REQUIRE(window[1024] == 0);
        REQUIRE(invoke(ctx, I686__NR_execve, 0x2000, 0, 0, 0) < 0);
        REQUIRE(ctx->is_thread_clone);
        REQUIRE(i686_thread_registry_self_tid(ctx) != (uint32_t)getpid());
        /* fall through */
    case GROUP:
        (void)invoke(ctx, I686__NR_exit_group, 37, 0, 0, 0);
        _exit(98);
    case GUARD:
        REQUIRE(invoke(ctx, I686__NR_execve, 0x2000, 0, 0, 0) == -ENOENT);
        REQUIRE(i686_thread_registry_main_ctx() == &leader);
        break;
    case ALTSTACK:
        REQUIRE(invoke(ctx, I686__NR_sigaltstack, 0, 0x1000, 0, 0) == 0);
        REQUIRE(window[1024] == 0 && window[1025] == 2 && window[1026] == 0);
        break;
    case ROBUST:
    case RACE:
        window[1024] = 0x1010;
        window[1025] = 4;
        window[1028] = 0x1000;
        window[1029] = (uint32_t)invoke(ctx, I686__NR_gettid, 0, 0, 0, 0)
                       | UINT32_C(0x80000000);
        REQUIRE(invoke(ctx, I686__NR_set_robust_list, 0x1000, 12, 0, 0) == 0);
        race = which == RACE;
        break;
    default:
        break;
    }
    REQUIRE(invoke(ctx, I686__NR_exit, 7, 0, 0, 0) == 7);
    return I686_EXIT_SYSCALL;
}

#ifdef __linux__
/* Move a sleeping waiter onto the robust word. A successful requeue
 * proves it reached the kernel before owner death, without a timing guess. */
static void *wait_at_source(void *arg)
{
    int priv = *(int *)arg;
    struct timespec limit = {1, 0};
    REQUIRE(syscall(SYS_futex, &window[1032], 0 | priv, 0, &limit, NULL, 0) == 0);
    return NULL;
}

static void check_wake(int priv)
{
    pthread_t waiter;
    struct timespec delay = {0, 1000000};
    window[1029] = 0x8000002a;
    REQUIRE(pthread_create(&waiter, NULL, wait_at_source, &priv) == 0);
    long moved = 0;
    for (int i = 0; !moved && i < 500; i++) {
        (void)nanosleep(&delay, NULL);
        moved = syscall(SYS_futex, &window[1032], 4 | priv, 0, 1, &window[1029], 0);
    }
    REQUIRE(moved == 1);
    robust_handle_death(&leader, 0x1014, 42, false, false);
    REQUIRE(pthread_join(waiter, NULL) == 0);
    REQUIRE(window[1029] == 0xc0000000);
}
#endif

static void *exit_one(void *arg)
{
    (void)arg;
    rt_host_exit_thread(42);
}

static void check_fork_tid(void)
{
    int status;
    uint32_t flags = I686_CLONE_CHILD_CLEARTID | I686_CLONE_CHILD_SETTID |
                     I686_CLONE_PARENT_SETTID | 17U;
    i686_thread_set_robust(&leader, 0x2000, 12);
    leader.gpr[I686_REG_EDI] = 0x1020;
    long pid = invoke(&leader, which == FORK_TID ? I686__NR_fork : I686__NR_clone,
                      flags, 0x6000, 0x1024, 0);
    REQUIRE(pid >= 0);
    if (pid == 0) {
        REQUIRE(!invoke(&leader, I686__NR_get_robust_list, 0, 0x2010, 0x2014, 0));
        REQUIRE(!window[2052] && window[2053] == 12);
        REQUIRE(leader.clear_child_tid == (which == FORK_TID ? 0U : 0x1020U));
        if (which == CLONE_TID) REQUIRE(leader.gpr[I686_REG_ESP] == 0x6000);
        if (which == CLONE_TID) REQUIRE(window[1032] == (uint32_t)getpid());
        REQUIRE(invoke(&leader, I686__NR_exit, 0, 0, 0, 0) == 0);
        REQUIRE(window[1024] == 42 && window[1032] == 0U);
        _exit(0);
    }
    REQUIRE(waitpid((pid_t)pid, &status, 0) == pid);
    REQUIRE(WIFEXITED(status) && WEXITSTATUS(status) == 0);
    REQUIRE(leader.clear_child_tid == 0x1000);
    if (which == CLONE_TID) REQUIRE(window[1033] == (uint32_t)pid);
}

static void check_robust_walk(void)
{
    uint32_t tag = which == ROBUST_TAGS ? 1U : 0U;
    uint32_t first = 0x1010;
    window[1024] = first | tag;
    window[1025] = 4;
    window[1026] = 0x7000 | tag;
    window[0x7004 / 4] = 42;
    for (uint32_t i = 0; i < 2049; i++) {
        size_t n = (first + 8 * i) / 4;
        window[n] = (first + 8 * (i + 1)) | (i % 2 ? 0U : tag);
        window[n + 1] = 42;
    }
    REQUIRE(invoke(&leader, I686__NR_set_robust_list, 0x1000, 12, 0, 0) == 0);
    robust_exit_walk(&leader, 42);
    for (uint32_t i = 0; i < 2048; i++)
        REQUIRE(window[(first + 8 * i + 4) / 4] == 0x40000000U);
    REQUIRE(window[(first + 8 * 2048 + 4) / 4] == 42);
    REQUIRE(window[0x7004 / 4] == 0x40000000U);
}

extern int i686_deliver_pending(i686_ctx_t *ctx);

enum { SIGNAL_NR = 10, SIGNAL_BIT = 1U << 9, NODEFER_FLAG = 0x40000000U };

static void set_action(uint32_t flags, uint32_t mask)
{
    uint32_t action[] = {0x2000, flags, 0x2040, mask, 0};
    REQUIRE(i686_copy_to_guest(&leader, 0x11000, action, sizeof(action)) == 0);
    REQUIRE(invoke(&leader, I686__NR_rt_sigaction, SIGNAL_NR, 0x11000, 0, 8) == 0);
    leader.gpr[I686_REG_ESP] = 0x18000;
    leader.gpr[I686_REG_EAX] = 0x1111;
    leader.gpr[I686_REG_ECX] = 0x2222;
    leader.gpr[I686_REG_EDX] = 0x3333;
}

static uint32_t deliver(void)
{
    leader.pending_signals = SIGNAL_BIT;
    REQUIRE(i686_deliver_pending(&leader) == 0);
    REQUIRE(leader.pending_signals == 0 && leader.eip == 0x2000);
    return leader.gpr[I686_REG_ESP];
}

static void restore(int rt)
{
    leader.gpr[I686_REG_ESP] += rt ? 4U : 8U;
    REQUIRE(i686_sigreturn(&leader, rt) == 0);
}

static void check_delivery(void)
{
    static const uint8_t sigret[] = {0x58, 0xb8, 119, 0, 0, 0, 0xcd, 0x80};
    static const uint8_t rtret[] = {0xb8, 173, 0, 0, 0, 0xcd, 0x80};
    int rt = which == RT_FRAME;
    leader.region_count = 0;
    REQUIRE(i686_vm32_init(&leader, UINT64_MAX) == 0);
    REQUIRE(rt32_vm_mmap2(&leader, 0x10000, 0x8000, 3, 0x32, -1, 0) == 0x10000);
    REQUIRE(i686_vdso_map(&leader) != 0);
    if (which == AUTO_STACK || which == NEST_STACK) {
        uint32_t *stack = i686_guest_ptr(&leader, 0x12000);
        stack[0] = 0x13000;
        stack[1] = which == AUTO_STACK ? 0x80000000U : 0;
        stack[2] = 0x3000;
        set_action(4U | NODEFER_FLAG | 0x08000000U, 0);
        REQUIRE(!invoke(&leader, I686__NR_sigaltstack, 0x12000, 0, 0, 0));
        uint32_t outer = deliver();
        REQUIRE(outer > 0x13000 && outer < 0x16000);
        if (which == NEST_STACK) {
            REQUIRE(deliver() < outer);
            restore(1);
            REQUIRE(leader.gpr[I686_REG_ESP] == outer);
        }
        REQUIRE(!invoke(&leader, I686__NR_sigaltstack, 0, 0x12010, 0, 0));
        REQUIRE(stack[5] == (which == AUTO_STACK ? 2U : 1U));
        stack[0] = 0x10000;
        stack[1] = 0;
        REQUIRE(invoke(&leader, I686__NR_sigaltstack, 0x12000, 0, 0, 0) ==
                (which == AUTO_STACK ? 0 : -EPERM));
        restore(1);
        REQUIRE(!invoke(&leader, I686__NR_sigaltstack, 0, 0x12010, 0, 0));
        REQUIRE(stack[4] == 0x13000 && stack[5] == (which == AUTO_STACK ? 0x80000000U : 0));
        return;
    }
    if (which == NODEFER) {
        set_action(NODEFER_FLAG, 2U);
        uint32_t first = deliver();
        REQUIRE(leader.sig_mask == 2U);
        REQUIRE(deliver() < first);
        restore(0);
        REQUIRE(leader.sig_mask == 2U && leader.gpr[I686_REG_ESP] == first);
        restore(0);
        REQUIRE(leader.sig_mask == 0U);
        set_action(NODEFER_FLAG, SIGNAL_BIT);
        first = deliver();
        REQUIRE(leader.sig_mask == SIGNAL_BIT);
        leader.pending_signals = SIGNAL_BIT;
        REQUIRE(i686_deliver_pending(&leader) == -1);
        REQUIRE(leader.pending_signals == SIGNAL_BIT && leader.gpr[I686_REG_ESP] == first);
        return;
    }
    set_action(rt ? 4U : 0U, 0U);
    uint32_t frame = deliver();
    uint32_t entry;
    REQUIRE(i686_copy_from_guest(&leader, &entry, frame, sizeof(entry)) == 0);
    REQUIRE(entry >= leader.vdso_base && entry - leader.vdso_base < 4096U);
    REQUIRE(memcmp(i686_guest_ptr(&leader, entry), rt ? rtret : sigret,
                   rt ? sizeof(rtret) : sizeof(sigret)) == 0);
    REQUIRE(leader.gpr[I686_REG_EAX] == SIGNAL_NR);
    REQUIRE(leader.gpr[I686_REG_EDX] == (rt ? frame + 0x10U : 0U));
    REQUIRE(leader.gpr[I686_REG_ECX] == (rt ? frame + 0x90U : 0U));
    REQUIRE(leader.sig_mask == SIGNAL_BIT);
    restore(rt);
    REQUIRE(leader.gpr[I686_REG_EAX] == 0x1111 && leader.gpr[I686_REG_ECX] == 0x2222);
    REQUIRE(leader.gpr[I686_REG_EDX] == 0x3333 && leader.sig_mask == 0);
    set_action(0x04000000U, 0U);
    frame = deliver();
    REQUIRE(i686_copy_from_guest(&leader, &entry, frame, sizeof(entry)) == 0);
    REQUIRE(entry == 0x2040U);
}

static void *interrupt_leader(void *unused)
{
    (void)unused;
    REQUIRE(i686_thread_signal((uint32_t)getpid(), SIGNAL_NR) == 0);
    return NULL;
}

/* Interpose at the last boundary before sleep, where a plain pending
 * check followed by pselect(..., NULL) would lose the interrupt. */
int pselect(int nfds, fd_set *readfds, fd_set *writefds, fd_set *exceptfds,
            const struct timespec *ts, const sigset_t *mask)
{
    pthread_t sender;
    sigset_t pending, blocked;
    REQUIRE((which == PSELECT && nfds == 0) || (which == PWAIT && nfds > 0));
    REQUIRE(ts != NULL);
    REQUIRE((readfds == NULL) == (which == PSELECT) && !writefds && !exceptfds);
    REQUIRE(pthread_create(&sender, NULL, interrupt_leader, NULL) == 0);
    REQUIRE(pthread_join(sender, NULL) == 0);
    REQUIRE(pthread_sigmask(SIG_SETMASK, NULL, &blocked) == 0);
    REQUIRE(sigismember(&blocked, SIGUSR1) == 1 && sigismember(&blocked, SIGALRM) == 1);
    REQUIRE(mask && !sigismember(mask, SIGUSR1) && !sigismember(mask, SIGALRM));
    REQUIRE(sigismember(mask, SIGUSR2) == 1);
    REQUIRE(sigpending(&pending) == 0 && sigismember(&pending, SIGUSR1) == 1);
#ifdef __linux__
    struct { const sigset_t *mask; size_t size; } arg = {mask, 8};
    struct timespec limit = *ts;
    return (int)syscall(SYS_pselect6, nfds, readfds, writefds, exceptfds, &limit, &arg);
#else
    /* Darwin's pselect has no public raw syscall. Exercise the mask handoff. */
    REQUIRE(pthread_sigmask(SIG_SETMASK, mask, NULL) == 0);
    REQUIRE(pthread_sigmask(SIG_SETMASK, &blocked, NULL) == 0);
    errno = EINTR;
    return -1;
#endif
}

/* Exercise process-directed delivery when the timer lands on a worker. */
static void *alarm_from_worker(void *unused)
{
    (void)unused;
    struct timespec delay = {0, 50000000};
    REQUIRE(nanosleep(&delay, NULL) == 0);
    REQUIRE(raise(SIGALRM) == 0);
    return NULL;
}

static void check_interrupt(void)
{
    extern long i686_handle_syscall(i686_ctx_t *);
    extern void i686_host_alarm_set(int, int);
    uint32_t action[] = {0x2000, 4U, 0, 0, 0};
    uint32_t sig = (which >= ALARM && which <= RESTART_WAIT) ? 14 :
                   which == ORIGIN ? 32 : SIGNAL_NR;
    uint32_t pid = (uint32_t)getpid();
    if (which >= RESTART) action[1] |= 0x10000000U;
    memcpy(&window[1024], action, sizeof(action));
    REQUIRE(invoke(&leader, I686__NR_rt_sigaction, sig, 0x1000, 0, 8) == 0);
    leader.gpr[I686_REG_ESP] = 0x7000;
    leader.eip = 0x3002;
    if (which == PSELECT) {
        sigset_t mask;
        REQUIRE(sigemptyset(&mask) == 0 && sigaddset(&mask, SIGUSR2) == 0);
        REQUIRE(pthread_sigmask(SIG_SETMASK, &mask, NULL) == 0);
        window[0x1100 / 4] = 2;
        window[0x1110 / 4] = 0x1100;
        window[0x1114 / 4] = 8;
        leader.gpr[I686_REG_EDI] = 0x1120;
        leader.gpr[I686_REG_EBP] = 0x1110;
        window[0x1120 / 4] = 1;
        leader.sig_mask = SIGNAL_BIT;
        REQUIRE(invoke(&leader, I686__NR_pselect6, 0, 0, 0, 0) == -EINTR);
        REQUIRE(pthread_sigmask(SIG_SETMASK, NULL, &mask) == 0);
        REQUIRE(!sigismember(&mask, SIGUSR1) && sigismember(&mask, SIGUSR2) == 1);
        REQUIRE(!sigismember(&mask, SIGALRM));
        REQUIRE(i686_deliver_pending(&leader) == 0);
        restore(1);
        REQUIRE(leader.sig_mask == SIGNAL_BIT && !leader.sig_pselect_oldmask_valid);
        return;
    }
    if (which >= ALARM && which <= RESTART_WAIT) {
        struct itimerval timer = { {0,0}, {0,50000} };
        struct sigaction sa;
        i686_signals_i386_init();
        REQUIRE(sigaction(SIGALRM, NULL, &sa) == 0 && !(sa.sa_flags & SA_RESTART));
        i686_host_alarm_set(1, 0);
        if (which == ALARM) REQUIRE(setitimer(ITIMER_REAL, &timer, NULL) == 0);
        else if (which == RESTART) REQUIRE(pthread_create(&worker, NULL, alarm_from_worker, NULL) == 0);
        leader.gpr[I686_REG_EAX] = I686__NR_futex;
        leader.gpr[I686_REG_EBX] = 0x1200;
        leader.gpr[I686_REG_ECX] = 128;
        leader.gpr[I686_REG_EDX] = leader.gpr[I686_REG_ESI] = 0;
        int fds[2];
        pid_t child = 0;
        if (which >= RESTART_READ) {
            REQUIRE(!pipe(fds));
            if (which == RESTART_WAIT) {
                child = fork();
                REQUIRE(child >= 0);
                if (!child) {
                    char byte;
                    close(fds[1]);
                    (void)read(fds[0], &byte, 1);
                    _exit(0);
                }
                leader.gpr[I686_REG_EAX] = I686__NR_wait4;
                leader.gpr[I686_REG_EBX] = (uint32_t)child;
                leader.gpr[I686_REG_ECX] = 0;
            } else {
                if (which == RESTART_WRITE) {
                    char buf[4096] = {0};
                    REQUIRE(!fcntl(fds[1], F_SETFL, O_NONBLOCK));
                    while (write(fds[1], buf, sizeof buf) > 0) {}
                    while (write(fds[1], buf, 1) > 0) {}
                    REQUIRE(errno == EAGAIN);
                    REQUIRE(!fcntl(fds[1], F_SETFL, 0));
                }
                leader.gpr[I686_REG_EAX] = which == RESTART_READ ? I686__NR_read : I686__NR_write;
                leader.gpr[I686_REG_EBX] = (uint32_t)fds[which == RESTART_WRITE];
                leader.gpr[I686_REG_ECX] = 0x1200;
                leader.gpr[I686_REG_EDX] = 1;
            }
        }
        uint32_t nr = leader.gpr[I686_REG_EAX];
        if (which >= RESTART_READ) REQUIRE(setitimer(ITIMER_REAL, &timer, NULL) == 0);
        REQUIRE(i686_handle_syscall(&leader) == -EINTR);
        if (which >= RESTART_READ) {
            close(fds[0]);
            close(fds[1]);
            if (child) REQUIRE(waitpid(child, NULL, 0) == child);
        }
        if (which == RESTART) REQUIRE(pthread_join(worker, NULL) == 0);
        REQUIRE(leader.eip == 0x2000 && leader.gpr[I686_REG_EAX] == sig);
        restore(1);
        REQUIRE(leader.eip == (which >= RESTART ? 0x3000U : 0x3002U));
        REQUIRE(leader.gpr[I686_REG_EAX] ==
                (which >= RESTART ? nr : (uint32_t)-EINTR));
        return;
    }
    leader.sig_mask = UINT64_C(1) << (sig - 1);
    REQUIRE(invoke(&leader, I686__NR_tgkill, pid, pid, sig, 0) == 0);
    REQUIRE(i686_deliver_pending(&leader) == -1);
    leader.sig_mask = 0;
    if (which == PREWAIT) {
        window[0x1104 / 4] = 200000000;
        REQUIRE(invoke(&leader, I686__NR_futex, 0x1200, 128, 0, 0x1100) == -EINTR);
        REQUIRE(leader.pending_signals == SIGNAL_BIT);
        return;
    }
    uint32_t flags = I686_EF_DF | I686_EF_TF | I686_EF_RF;
    leader.eflags = flags | 0x202U;
    leader.fctrl = 0x77f;
    leader.fstat = 3;
    leader.mxcsr = 0x5f80;
    leader.xmm[7][15] = 0xde;
    REQUIRE(i686_deliver_pending(&leader) == 0);
    if (which == ORIGIN) {
        uint32_t info[32], expected[32] = {sig, 0, (uint32_t)-6, pid, (uint32_t)getuid()};
        REQUIRE(i686_copy_from_guest(&leader, info, leader.gpr[I686_REG_EDX],
                                     sizeof info) == 0);
        REQUIRE(memcmp(info, expected, sizeof info) == 0);
    } else {
        REQUIRE(leader.eflags == 0x202U);
        REQUIRE(leader.fctrl == 0x37f && !leader.fstat && leader.ftag == 0xffff);
        REQUIRE(leader.mxcsr == 0x1f80 && !leader.xmm[7][15]);
    }
    restore(1);
    REQUIRE(leader.fctrl == 0x77f && leader.fstat == 3);
    REQUIRE(leader.eflags == (flags | 0x202U));
    REQUIRE(leader.mxcsr == 0x5f80 && leader.xmm[7][15] == 0xde);
}

#ifdef __linux__
#include <sys/epoll.h>
#include <sys/ucontext.h>

/* Model a signal on either side of the native wait's syscall boundary.
 * Once a successful futex return is in the saved registers, it must
 * survive delivery, even under SA_RESTART. */
static void check_wait_boundary(void)
{
    extern const char i686_wait_begin[], i686_wait_done[], i686_wait_eintr[];
    ucontext_t uc;
    memset(&uc, 0, sizeof uc);
#if defined(__aarch64__)
#define TEST_PC uc.uc_mcontext.pc
#else
#define TEST_PC uc.uc_mcontext.gregs[REG_RIP]
#endif
    TEST_PC = (uintptr_t)i686_wait_begin;
    wake_sig_handler(SIGUSR1, NULL, &uc);
    REQUIRE((uintptr_t)TEST_PC == (uintptr_t)i686_wait_eintr);
    TEST_PC = (uintptr_t)i686_wait_done;
    wake_sig_handler(SIGUSR1, NULL, &uc);
    REQUIRE((uintptr_t)TEST_PC == (uintptr_t)i686_wait_done);
#undef TEST_PC
}


/* Inject an actual guest signal after the pending check, precisely at the
 * libc boundary. A non-atomic epoll_wait loses the wake and times out. */
static int interrupt_pwait;

int epoll_pwait(int fd, struct epoll_event *events, int count, int ms,
                const sigset_t *mask)
{
    if (interrupt_pwait) {
        pthread_t sender;
        sigset_t blocked;
        REQUIRE(!pthread_sigmask(SIG_SETMASK, NULL, &blocked));
        REQUIRE(sigismember(&blocked, SIGALRM) == 1);
        interrupt_pwait = 0;
        REQUIRE(pthread_create(&sender, NULL, interrupt_leader, NULL) == 0);
        REQUIRE(pthread_join(sender, NULL) == 0);
    }
    return (int)syscall(SYS_epoll_pwait, fd, events, count, ms, mask, 8);
}

int epoll_wait(int fd, struct epoll_event *events, int count, int ms)
{
    return epoll_pwait(fd, events, count, ms, NULL);
}

#endif

static void check_pwait_race(uint32_t fd)
{
    sigset_t mask;
    REQUIRE(sigemptyset(&mask) == 0 && sigaddset(&mask, SIGUSR2) == 0);
    REQUIRE(pthread_sigmask(SIG_SETMASK, &mask, NULL) == 0);
    leader.sig_mask = SIGNAL_BIT;
    leader.pending_signals = 0;
    window[0x1100 / 4] = 2U;
#ifdef __linux__
    interrupt_pwait = 1;
#endif
    REQUIRE(invoke(&leader, I686__NR_epoll_pwait, fd, 0x1200, 1, 100) == -EINTR);
#ifdef __linux__
    REQUIRE(!interrupt_pwait);
#endif
    REQUIRE(leader.pending_signals == SIGNAL_BIT);
    REQUIRE(leader.sig_mask == 2U && leader.sig_pselect_oldmask_valid);
    REQUIRE(pthread_sigmask(SIG_SETMASK, NULL, &mask) == 0);
    REQUIRE(!sigismember(&mask, SIGUSR1) && sigismember(&mask, SIGUSR2) == 1);
    REQUIRE(i686_deliver_pending(&leader) == 0);
    restore(0);
    REQUIRE(leader.sig_mask == SIGNAL_BIT && !leader.sig_pselect_oldmask_valid);
    leader.gpr[I686_REG_EBP] = 4;
    REQUIRE(invoke(&leader, I686__NR_epoll_pwait, fd, 0x1200, 1, 0) == -EINVAL);
    REQUIRE(pthread_sigmask(SIG_SETMASK, NULL, &mask) == 0);
    REQUIRE(!sigismember(&mask, SIGUSR1) && sigismember(&mask, SIGUSR2) == 1);
}

static void check_pwait(void)
{
    long fd = invoke(&leader, I686__NR_epoll_create, 1, 0, 0, 0);
    REQUIRE(fd >= 0);
    uint32_t action[] = {0x2000, 0, 0, 0, 0};
    memcpy(&window[1024], action, sizeof(action));
    REQUIRE(invoke(&leader, I686__NR_rt_sigaction, SIGNAL_NR, 0x1000, 0, 8) == 0);
    leader.gpr[I686_REG_ESP] = 0x7000;
    leader.gpr[I686_REG_EDI] = 0x1100;
    leader.gpr[I686_REG_EBP] = 8;
    leader.sig_mask = SIGNAL_BIT;
    leader.pending_signals = SIGNAL_BIT;
    /* The temporary mask cannot block SIGKILL or SIGSTOP. */
    window[0x1100 / 4] = 2U | (1U << 8) | (1U << 18);
    REQUIRE(invoke(&leader, I686__NR_epoll_pwait, (uint32_t)fd, 0x1200, 1, 0) == -EINTR);
    REQUIRE(leader.sig_mask == 2U && leader.sig_pselect_oldmask_valid);
    REQUIRE(i686_deliver_pending(&leader) == 0);
    REQUIRE(leader.sig_mask == (2U | SIGNAL_BIT));
    restore(0);
    REQUIRE(leader.sig_mask == SIGNAL_BIT && !leader.sig_pselect_oldmask_valid);
    /* The opposite swap must time out and leave the signal pending. */
    leader.sig_mask = 0;
    leader.pending_signals = SIGNAL_BIT;
    window[0x1100 / 4] = SIGNAL_BIT;
    long rc = invoke(&leader, I686__NR_epoll_pwait, (uint32_t)fd, 0x1200, 1, 0);
    REQUIRE(rc == 0);
    REQUIRE(leader.sig_mask == 0 && !leader.sig_pselect_oldmask_valid);
    REQUIRE(leader.pending_signals == SIGNAL_BIT);
    check_pwait_race((uint32_t)fd);
    REQUIRE(invoke(&leader, 6, (uint32_t)fd, 0, 0, 0) == 0);
}

static void shared_memory(void)
{
    leader.region_count = 0;
    REQUIRE(!i686_vm32_init(&leader, UINT64_MAX));
    if (which == FILE_FUTEX) {
        char name[] = "_build/shared-futex-XXXXXX";
        int fd = mkstemp(name);
        REQUIRE(fd >= 0);
        int sized = ftruncate(fd, 0x4000);
        REQUIRE(!unlink(name));
        REQUIRE(!sized);
        REQUIRE(rt32_vm_mmap2(&leader, 0x10000, 0x4000, 3, 0x11, fd, 0) == 0x10000);
        REQUIRE(rt32_vm_mmap2(&leader, 0x20000, 0x4000, 3, 0x11, fd, 0) == 0x20000);
        REQUIRE(!close(fd));
    } else {
        uint32_t flags = which == SHARED_FUTEX ? 0x31 : 0x32;
        REQUIRE(rt32_vm_mmap2(&leader, 0x10000, 0x4000, 3, flags, -1, 0) == 0x10000);
    }
    _Atomic uint32_t *data = i686_guest_ptr(&leader, 0x10000);
    uint32_t *timeout = i686_guest_ptr(&leader, 0x10100);
    timeout[0] = 1;
    long pid = which == VM_CLONE ?
        invoke(&leader, I686__NR_clone, I686_CLONE_VM | 17, 0x13ff0, 0, 0) : fork();
    REQUIRE(pid >= 0);
    if (!pid) {
        alarm(3);
        atomic_store(data, 42);
        if (which == FILE_FUTEX) {
            leader.gpr[I686_REG_EBP] = 1;
            REQUIRE(!invoke(&leader, I686__NR_futex, 0x10004, 9, 0, 0));
        } else if (which == SHARED_FUTEX)
            REQUIRE(!invoke(&leader, I686__NR_futex, 0x10004, 0, 0, 0x10100));
        else {
            while (atomic_load(data) != 43) (void)sched_yield();
            atomic_store(data, 44);
        }
        _exit(7);
    }
    struct timespec delay = {0, 1000000};
    for (int i = 0; i < 500 && atomic_load(data) != 42; ++i) nanosleep(&delay, NULL);
    bool visible = atomic_load(data) == 42;
    long woke = 0;
    if (which == FILE_FUTEX) {
        /* Requeue proves admission before testing the private and bitset
         * exclusions. The waker knows only the second file mapping. */
        leader.gpr[I686_REG_EDI] = 0x20008;
        long moved = 0;
        for (int i = 0; i < 500 && !moved; ++i) {
            moved = invoke(&leader, I686__NR_futex, 0x20004, 3, 0, 1);
            if (!moved) nanosleep(&delay, NULL);
        }
        REQUIRE(moved == 1);
        REQUIRE(!invoke(&leader, I686__NR_futex, 0x20008, 129, 1, 0));
        leader.gpr[I686_REG_EBP] = 2;
        REQUIRE(!invoke(&leader, I686__NR_futex, 0x20008, 10, 1, 0));
        leader.gpr[I686_REG_EBP] = 1;
        woke = invoke(&leader, I686__NR_futex, 0x20008, 10, 1, 0);
    } else if (which == SHARED_FUTEX) {
        for (int i = 0; i < 500 && !woke; ++i) {
            woke = invoke(&leader, I686__NR_futex, 0x10004, 1, 1, 0);
            if (!woke) nanosleep(&delay, NULL);
        }
    } else if (visible) atomic_store(data, 43);
    else (void)kill((pid_t)pid, SIGKILL);
    int status;
    REQUIRE(waitpid((pid_t)pid, &status, 0) == pid);
    REQUIRE(visible && WIFEXITED(status) && WEXITSTATUS(status) == 7);
    REQUIRE(which != VM_CLONE ? woke == 1 : atomic_load(data) == 44);
    if (which == VM_CLONE) {
        pid_t ordinary = fork();
        REQUIRE(ordinary >= 0);
        if (!ordinary) {
            atomic_store(data, 45);
            _exit(0);
        }
        REQUIRE(waitpid(ordinary, &status, 0) == ordinary && !status);
        REQUIRE(atomic_load(data) == 44);
    }
}

static void run_case(void)
{
    uint32_t flags = I686_CLONE_VM | I686_CLONE_THREAD | I686_CLONE_SIGHAND;
    leader.guest_base = (uintptr_t)window;
    leader.engine = I686_ENGINE_INTERP;
    leader.region_count = 1;
    leader.regions[0].start = 0x1000;
    leader.regions[0].end = sizeof(window);
    leader.regions[0].prot = 3;
    leader.altstack_sp = 0x3000;
    leader.altstack_size = 8192;
    if (which == ALTSTACK) leader.gpr[I686_REG_ESP] = 0x4000;
    leader.clear_child_tid = 0x1000;
    window[1024] = 42;
    i686_syscalls_init_once();
    i686_threads_main_init(&leader);
#ifdef __linux__
    if (which == PREWAIT) check_wait_boundary();
    if (which == ROBUST) {
        check_wake(0);
        check_wake(128);
    }
#endif
    switch (which) {
    case SHARE_FILES: case SHARE_FS: case PRIVATE_FILES: case PRIVATE_FS:
        check_resources(flags);
        return;
    case NULL_TLS: case PROCESS_TLS:
        check_tls_clone(flags);
        return;
    case BAD_CLONE: {
        uint32_t bad[] = { flags | 0x10000000U, flags | 0x20000000U,
                           I686_CLONE_FS | 0x20000U, I686_CLONE_FS | 0x10000000U,
                           I686_CLONE_VM | I686_CLONE_THREAD, I686_CLONE_THREAD,
                           I686_CLONE_SIGHAND, I686_CLONE_THREAD | I686_CLONE_SIGHAND };
        for (size_t i = 0; i < sizeof bad / sizeof bad[0]; ++i)
            REQUIRE(invoke(&leader, I686__NR_clone, bad[i], 0, 0, 0) == -EINVAL);
        return;
    }
    case VM_CLONE: case SHARED_FUTEX: case FILE_FUTEX:
        shared_memory();
        return;
    case EXEC_ROBUST:
        window[1024] = 0x1010;
        window[1025] = 4;
        window[1028] = 0x1000;
        window[1029] = (uint32_t)getpid() | 0x80000000U;
        i686_thread_set_robust(&leader, 0x1000, 12);
        REQUIRE(invoke(&leader, I686__NR_execve, 0x2000, 0, 0, 0) < 0);
        REQUIRE(window[1029] == ((uint32_t)getpid() | 0x80000000U));
        REQUIRE(!i686_thread_exec_begin(&leader));
        REQUIRE(window[1029] == 0xc0000000U);
        i686_thread_exec_commit(&leader);
        return;
    case FORK_TID: case CLONE_TID:
        check_fork_tid();
        return;
    case ROBUST_LIMIT: case ROBUST_TAGS:
        check_robust_walk();
        return;
    case EXIT_ONE: {
        void *result;
        REQUIRE(pthread_create(&worker, NULL, exit_one, NULL) == 0);
        REQUIRE(pthread_join(worker, &result) == 0);
        REQUIRE((intptr_t)result == 42);
        return;
    }
    case AUTO_STACK: case NEST_STACK: case SIG_FRAME: case RT_FRAME: case NODEFER:
        check_delivery();
        return;
    case RESTART_READ: case RESTART_WRITE: case RESTART_WAIT:
    case ORIGIN: case HANDLER: case PSELECT: case PREWAIT: case ALARM: case RESTART:
        check_interrupt();
        return;
    case PWAIT:
        check_pwait();
        return;
    case PI32: case PI64:
        /* A timeout spanning the address-space boundary must fault even
         * on hosts without PI futex support, before entering the wait. */
        window[1024] = 0;
        REQUIRE(invoke(&leader, which == PI32 ? I686__NR_futex : I686__NR_futex_time64,
                       0x1000, 13U | 128U, 0, UINT32_MAX - 3U) == -EFAULT);
        return;
    default:
        break;
    }
    if (which == NOHANG) {
        int fd[2];
        REQUIRE(pipe(fd) == 0);
        pid_t pid = fork();
        REQUIRE(pid >= 0);
        if (pid == 0) {
            char ch;
            close(fd[1]);
            (void)read(fd[0], &ch, 1);
            _exit(0);
        }
        close(fd[0]);
        window[1025] = 73;
        long result = invoke(&leader, I686__NR_wait4, (uint32_t)pid, 0x1000,
                             WNOHANG, 0x1004);
        close(fd[1]);
        REQUIRE(waitpid(pid, NULL, 0) == pid);
        REQUIRE(result == 0 && window[1024] == 42 && window[1025] == 73);
        return;
    }
    unsigned count = which == RECLAIM ? 32 : 1;
    for (unsigned i = 0; i < count; ++i) {
        long tid = invoke(&leader, I686__NR_clone, flags, 0x7000, 0, 0);
        REQUIRE(tid > 0);
        if (which == GROUP) {
            /* A guest engine observes retirement before another dispatch.
             * A host pthread_join here would bypass that boundary. */
            while (!__atomic_load_n(&leader.exec_retire, __ATOMIC_ACQUIRE))
                (void)sched_yield();
            (void)i686_thread_retire(&leader);
            _exit(98);
        }
        if (which == LEADER) {
            _exit((int)invoke(&leader, I686__NR_exit, 11, 0, 0, 0));
        }
        if (which == RECLAIM) {
            long rc = invoke(&leader, I686__NR_tkill, (uint32_t)tid, 0, 0, 0);
            REQUIRE(rc == 0 || rc == -ESRCH);
            rc = invoke(&leader, I686__NR_get_robust_list, (uint32_t)tid,
                        0x2010, 0x2014, 0);
            REQUIRE(rc == -ESRCH ||
                    (rc == 0 && window[2052] == 0 && window[2053] == 12));
        }
        REQUIRE(pthread_join(worker, NULL) == 0);
        REQUIRE(invoke(&leader, I686__NR_tkill, (uint32_t)tid, 0, 0, 0) == -ESRCH);
    }
    if (which == ROBUST) REQUIRE(window[1029] == UINT32_C(0xc0000000));
    if (which == RACE) REQUIRE(window[1029] == 123);
    if (which == RECLAIM) REQUIRE(atomic_load(&outstanding) == 0);
    if (which == ALTSTACK) REQUIRE(leader.altstack_sp == 0x3000);
    if (which == GUARD) {
        REQUIRE(i686_thread_exec_begin(&leader) == 0);
        REQUIRE(leader.clear_child_tid == 0x1000);
        i686_thread_exec_commit(&leader);
        REQUIRE(leader.clear_child_tid == 0);
    }
}

int main(void)
{
    static const char *const names[] = {
        "worker exit_group", "leader exit", "exec guard", "altstack",
        "context reclamation", "owner death", "owner change", "wait4 WNOHANG",
        "fork cleartid", "clone cleartid", "robust limit", "robust PI tags",
        "backend thread exit", "sigframe", "rt_sigframe", "SA_NODEFER",
        "epoll_pwait", "LOCK_PI2 time32", "LOCK_PI2 time64",
        "SI_TKILL", "handler state", "pselect6 wake race", "pending futex",
        "alarm EINTR", "alarm SA_RESTART", "read restart", "write restart",
        "wait4 restart", "autodisarm", "nested altstack", "exec robust",
        "invalid clone", "shared VM clone", "process shared futex", "file alias futex",
        "shared fds", "shared fs", "private fds", "private fs", "null TLS", "process TLS"
    };
    int failures = 0;
    /* Keep terminal syscalls and registry state isolated per scenario. */
    for (which = GROUP; which <= PROCESS_TLS; ++which) {
        pid_t pid = fork();
        REQUIRE(pid >= 0);
        if (pid == 0) {
            alarm(4);
            run_case();
            _exit(0);
        }
        int status;
        REQUIRE(waitpid(pid, &status, 0) == pid);
        int want = which == GROUP || which == LEADER ? 37 : 0;
        if (!WIFEXITED(status) || WEXITSTATUS(status) != want) {
            fprintf(stderr, "FAIL %s status %#x expected %d\n", names[which],
                    status, want);
            ++failures;
        }
    }
    if (failures) return 1;
    puts("THREADS OK");
    return 0;
}
