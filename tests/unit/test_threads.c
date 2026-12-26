/* Thread lifecycle regressions using the runtime's clone and syscall paths.
 * Copyright 2026 Moritz Angermann <moritz@zw3rk.com>, zw3rk pte. ltd.
 * SPDX-License-Identifier: Apache-2.0
 */
#include <errno.h>
#include <pthread.h>
#include <signal.h>
#include <stdatomic.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/wait.h>
#include <unistd.h>

#include "os/threads.h"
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
enum scenario { GROUP, LEADER, GUARD, ALTSTACK, RECLAIM, ROBUST, RACE, NOHANG };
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

int child_program(i686_ctx_t *ctx)
{
    switch (which) {
    case LEADER:
        /* Wait for raw leader exit, then replace its status via exit_group. */
        while (i686_thread_exec_begin(ctx) != 0) (void)sched_yield();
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
        REQUIRE(invoke(ctx, I686__NR_execve, 0x2000, 0, 0, 0) == -38);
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
    robust_handle_death(&leader, 0x1014, 42, 0);
    REQUIRE(pthread_join(waiter, NULL) == 0);
    REQUIRE(window[1029] == 0xc0000000);
}
#endif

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
    leader.altstack_onstack = 1;
    leader.clear_child_tid = 0x1000;
    window[1024] = 42;
    i686_syscalls_init_once();
    i686_threads_main_init(&leader);
#ifdef __linux__
    if (which == ROBUST) {
        check_wake(0);
        check_wake(128);
    }
#endif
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
        if (which == LEADER) {
            _exit((int)invoke(&leader, I686__NR_exit, 11, 0, 0, 0));
        }
        if (which == RECLAIM) {
            long rc = invoke(&leader, I686__NR_tkill, (uint32_t)tid, 0, 0, 0);
            REQUIRE(rc == 0 || rc == -ESRCH);
            rc = invoke(&leader, I686__NR_get_robust_list, (uint32_t)tid,
                        0x2010, 0x2014, 0);
            REQUIRE(rc == -ESRCH ||
                    (rc == 0 && window[2052] == 0 && window[2053] == 0));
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
        "context reclamation", "owner death", "owner change", "wait4 WNOHANG"
    };
    int failures = 0;
    /* Keep terminal syscalls and registry state isolated per scenario. */
    for (which = GROUP; which <= NOHANG; ++which) {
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
