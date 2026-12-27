/* Round 9 fault recovery, guest teardown and JIT publication regressions.
 * Copyright 2026 Moritz Angermann <moritz@zw3rk.com>, zw3rk pte. ltd.
 * SPDX-License-Identifier: Apache-2.0 */
#ifndef I686RT_NO_DBT
static void before_epoch_check(void);
#define I686_TEST_BEFORE_EPOCH_CHECK before_epoch_check
#include "dbt/engine.c"
#elif defined(__linux__)
#define _GNU_SOURCE
#endif
#include <errno.h>
#include <pthread.h>
#include <sched.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/mman.h>
#include <sys/wait.h>
#include <unistd.h>
#include "dbt/aot/aot.h"
#include "interp/interp.h"
#include "interp/seg.h"
#include "os/marshal.h"
#include "os/syscalls_i386_nr.h"
#include "os/threads.h"
#include "vm/vm32.h"
#include "vm/vm_file.h"

#define REQUIRE(x) do { if (!(x)) { \
    fprintf(stderr, "%s:%d: %s\n", __func__, __LINE__, #x); _exit(99); \
} } while (0)

static void wait_for(pid_t pid, int want)
{
    int status;
    REQUIRE(waitpid(pid, &status, 0) == pid);
    REQUIRE(WIFEXITED(status) && WEXITSTATUS(status) == want);
}

static void test_sites(void)
{
    _Alignas(dbt_mem_site_t) uint8_t payload[256];
    const uint8_t code[16] = {0};
    const dbt_mem_site_t cases[] = {
        /* + Last complete instruction and exclusive end at code_len. */
        {.seq_start_offset = 8, .host_insn_offset = 12, .cont_insn_offset = 16},
        /* - Reject reversed, empty and misaligned sequences. */
        {.seq_start_offset = 8, .host_insn_offset = 4, .cont_insn_offset = 12},
        {.host_insn_offset = 8, .cont_insn_offset = 8},
        {.seq_start_offset = 1, .host_insn_offset = 4, .cont_insn_offset = 8},
        {.host_insn_offset = 3, .cont_insn_offset = 8},
        {.host_insn_offset = 4, .cont_insn_offset = 9},
        /* Regression: correctly checksummed but outside the block. */
        {.host_insn_offset = 12, .cont_insn_offset = 20},
        {.host_insn_offset = 16, .cont_insn_offset = 20},
    };
    for (size_t i = 0; i < sizeof cases / sizeof *cases; ++i) {
        dbt_mem_site_t sites[] = {{.cont_insn_offset = 4}, cases[i]};
        size_t n = i686_aot_write_block(payload, sizeof payload, 0, code,
                                         sizeof code, sites, 2, 1);
        REQUIRE(n);
        dbt_mem_site_t out[2] = {{.width = 42}, {.width = 43}};
        const uint8_t *bytes = NULL;
        i686_aot_block_hdr_t hdr = {.magic = 7};
        size_t got = i686_aot_read_block(payload, n, &hdr, &bytes, out, 2);
        if (!i) {
            REQUIRE(got == n && hdr.magic == I686_AOT_MAGIC && bytes);
            REQUIRE(!memcmp(sites, out, sizeof sites));
        } else {
            REQUIRE(!got && hdr.magic == 7 && !bytes);
            REQUIRE(out[0].width == 42 && out[1].width == 43);
            REQUIRE(!i686_aot_read_block(payload, n, NULL, NULL, NULL, 0));
        }
    }
}

static i686_ctx_t cpu;
enum { SIZE = 0x8000, ENTRY = 0x1000, HEAD = 0x2000, WORD = HEAD + 20 };
#define DIED UINT32_C(0x40000000)
#define WAITERS UINT32_C(0x80000000)

static void init_cpu(uint8_t *mem)
{
    cpu.guest_base = (uintptr_t)mem;
    cpu.regions[0] = (i686_region_t){.start = ENTRY, .end = SIZE, .prot = 7};
    cpu.region_count = 1;
    cpu.engine = I686_ENGINE_INTERP;
    cpu.eflags = 0x202;
    i686_interp_init_all();
    i686_seg_init(&cpu);
    REQUIRE(cpu.ldt && !i686_seg_load(&cpu, I686_SEG_CS, 0x23));
    i686_syscalls_init_once();
    i686_threads_main_init(&cpu);
}

static void group_exit(bool from_worker, bool foreign)
{
    uint8_t *mem = mmap(NULL, SIZE, PROT_READ | PROT_WRITE,
                        MAP_ANONYMOUS | MAP_SHARED, -1, 0);
    REQUIRE(mem != MAP_FAILED);
    uint32_t *word = (uint32_t *)(void *)(mem + WORD);
    const uint32_t head[] = {HEAD + 16, 4, 0, 0, HEAD};
    memcpy(mem + HEAD, head, sizeof head);
    pid_t pid = fork();
    REQUIRE(pid >= 0);
    if (!pid) {
        alarm(5);
        init_cpu(mem);
        /* The worker either registers a robust list and loops in the
         * interpreter, or calls exit_group while the leader is running. */
        const uint8_t owner[] = {
            0xb8, 0x37,1,0,0, 0xbb, 0,0x20,0,0, 0xb9, 12,0,0,0,
            0xcd,0x80, 0xeb,0xfe
        };
        const uint8_t terminate[] = {
            0xb8, 252,0,0,0, 0xbb, 37,0,0,0, 0xcd,0x80
        };
        memcpy(mem + ENTRY, owner, sizeof owner);
        memcpy(mem + ENTRY + 64, terminate, sizeof terminate);
        if (from_worker) {
            i686_thread_set_robust(&cpu, HEAD, 12);
            *word = WAITERS | (uint32_t)getpid();
        }
        cpu.eip = ENTRY + (from_worker ? 64 : 0);
        cpu.gpr[I686_REG_EBX] = I686_CLONE_VM | I686_CLONE_THREAD | I686_CLONE_SIGHAND;
        cpu.gpr[I686_REG_ECX] = SIZE;
        int64_t tid = i686_sys_dispatch(&cpu, I686__NR_clone);
        REQUIRE(tid > 0);
        if (from_worker) {
            cpu.eip = ENTRY + sizeof owner - 2;
            (void)i686_interp_run(&cpu);
        } else {
            uint32_t addr, len;
            do {
                REQUIRE(!i686_thread_get_robust((uint32_t)tid, &addr, &len));
                if (!addr) (void)sched_yield();
            } while (!addr);
            REQUIRE(addr == HEAD && len == 12);
            *word = WAITERS | (foreign ? 0x3fffffffU : (uint32_t)tid);
            cpu.gpr[I686_REG_EBX] = 37;
            (void)i686_sys_dispatch(&cpu, I686__NR_exit_group);
        }
        _exit(98);
    }
    wait_for(pid, 37);
    REQUIRE(*word == (WAITERS | (foreign ? 0x3fffffffU : DIED)));
    REQUIRE(!munmap(mem, SIZE));
}

static void robust_page(uint32_t base, bool writable)
{
    /* Only the last subpage is present. The list and its final word
     * require separate temporary openings of the same host page. */
    const unsigned hps = 16384;
    uint8_t *mem = mmap(NULL, hps, PROT_READ | PROT_WRITE,
                        MAP_ANONYMOUS | MAP_SHARED, -1, 0);
    REQUIRE(mem != MAP_FAILED);
    uint32_t *data = (uint32_t *)(void *)(mem + hps - 32);
    uint32_t head = base + (hps - 32);
    data[0] = head + 16;
    data[1] = 12;
    data[4] = head;
    pid_t pid = fork();
    REQUIRE(pid >= 0);
    if (!pid) {
        alarm(5);
        cpu.guest_base = (uintptr_t)mem - base;
        cpu.vm_regime = I686_VM_REGIME_A2;
        cpu.vm_host_page = hps;
        cpu.vm_reserved[0] = 1;
        REQUIRE(!i686_vm_file_init(cpu.guest_base));
        i686_vm_file_set_prot(base + 12288, 4096, writable ? 3 : 1);
        i686_vm_file_flags_add(base + 12288, 4096, 0x80);
        i686_threads_main_init(&cpu);
        i686_thread_set_robust(&cpu, head, 12);
        data[7] = (uint32_t)getpid();
        REQUIRE(!mprotect(mem, hps, PROT_NONE));
        REQUIRE(i686_thread_exit(&cpu, 17, false) == 17);
        uint32_t denied;
        REQUIRE(i686_copy_from_guest(&cpu, &denied, base, 4) < 0);
        REQUIRE(i686_vm32_futex(&cpu, head + 28, 128, 0, NULL, 0, 0, 0) == -11);
        REQUIRE(i686_copy_from_guest(&cpu, &denied, base, 4) < 0);
        _exit(0);
    }
    wait_for(pid, 0);
    REQUIRE(data[7] == (writable ? DIED : (uint32_t)pid));
    REQUIRE(!munmap(mem, hps));
}

#ifndef I686RT_NO_DBT
static uint8_t *guest;
static unsigned replace_value, checks;

static void *flush_peer(void *unused)
{
    (void)unused;
    guest[ENTRY + 1] = (uint8_t)replace_value;
    i686_dbt_flush_all();
    return NULL;
}

/* Join before the final validation load to force the exact race window,
 * without substituting a cache, translator, or invalidation operation. */
static void before_epoch_check(void)
{
    ++checks;
    if (!replace_value) return;
    pthread_t peer;
    REQUIRE(!pthread_create(&peer, NULL, flush_peer, NULL));
    REQUIRE(!pthread_join(peer, NULL));
    replace_value = 0;
}

static void run_block(unsigned value, unsigned replacement)
{
    checks = 0;
    replace_value = replacement;
    dbt_entry_t *e = dbt_get_or_compile(&cpu, ENTRY);
    REQUIRE(e && checks == (replacement ? 2u : 1u));
    i686_ibtc_entry_t slot = cpu.ibtc[i686_ibtc_hash(ENTRY)];
    REQUIRE(slot.key == ENTRY && slot.host_code == e->code);
    REQUIRE(slot.epoch == atomic_load(&g_dbt_cache_epoch));
    cpu.gpr[I686_REG_EAX] = 0;
    (void)i686_jit_run_block(&cpu, slot.host_code, NULL, &g_dbt_cache_epoch);
    REQUIRE(cpu.exit_reason == I686_EXIT_SYSCALL);
    REQUIRE(cpu.gpr[I686_REG_EAX] == value);
}

#ifdef __APPLE__
static bool locked_at_fork;
static int ready[2], release_writer[2];
static _Atomic bool finished_write;

static void *jit_writer(void *unused)
{
    (void)unused;
    char byte;
    REQUIRE(!pthread_mutex_lock(&s_jit_toggle_mutex));
    REQUIRE(write(ready[1], "r", 1) == 1);
    REQUIRE(read(release_writer[0], &byte, 1) == 1);
    atomic_store(&finished_write, true);
    REQUIRE(!pthread_mutex_unlock(&s_jit_toggle_mutex));
    return NULL;
}

/* This handler runs first. The sibling still owns the mutex when the
 * fork begins, and only the runtime prepare can take it from here. */
static void begin_fork(void)
{
    REQUIRE(pthread_mutex_trylock(&s_jit_toggle_mutex) == EBUSY);
    REQUIRE(write(release_writer[1], "f", 1) == 1);
}

/* Prepare callbacks run in reverse order. Observe the mutex after the
 * runtime has prepared for fork but before the address space is copied. */
static void observe_prepare(void)
{
    int rc = pthread_mutex_trylock(&s_jit_toggle_mutex);
    locked_at_fork = atomic_load(&finished_write) && rc == EBUSY;
    if (!rc) (void)pthread_mutex_unlock(&s_jit_toggle_mutex);
}

static void test_fork(void)
{
    pthread_t writer;
    char byte;
    REQUIRE(!pipe(ready) && !pipe(release_writer));
    REQUIRE(!pthread_create(&writer, NULL, jit_writer, NULL));
    REQUIRE(read(ready[0], &byte, 1) == 1);
    REQUIRE(!pthread_atfork(begin_fork, NULL, NULL));
    pid_t pid = fork();
    REQUIRE(pid >= 0);
    REQUIRE(locked_at_fork);
    REQUIRE(!pthread_mutex_trylock(&s_jit_toggle_mutex));
    REQUIRE(!pthread_mutex_unlock(&s_jit_toggle_mutex));
    i686_dbt_flush_all();
    run_block(33, 0); /* both processes can translate again */
    if (!pid) _exit(0);
    REQUIRE(!pthread_join(writer, NULL));
    wait_for(pid, 0);
    for (unsigned i = 0; i < 2; ++i) {
        REQUIRE(!close(ready[i]));
        REQUIRE(!close(release_writer[i]));
    }
}
#endif

static void test_jit(void)
{
    guest = mmap(NULL, SIZE, PROT_READ | PROT_WRITE,
                 MAP_ANONYMOUS | MAP_PRIVATE, -1, 0);
    REQUIRE(guest != MAP_FAILED);
#ifdef __APPLE__
    REQUIRE(!pthread_atfork(observe_prepare, NULL, NULL));
#endif
    init_cpu(guest);
    /* This test drives explicit flushes, independent of SMC traps. */
    REQUIRE(!setenv("I686RT_SMC_OFF", "1", 1));
    const uint8_t bytes[] = {0xb8, 11,0,0,0, 0xcd,0x80};
    memcpy(guest + ENTRY, bytes, sizeof bytes);
    run_block(11, 0); /* + cold */
    run_block(11, 0); /* + stable hit */
    REQUIRE(cpu.wx_transitions == 1);
    run_block(22, 22); /* - hit invalidated after cache sync */
    REQUIRE(cpu.wx_transitions == 2);
    i686_dbt_flush_all();
    run_block(33, 33); /* regression: flush after generation check */
    REQUIRE(cpu.wx_transitions == 3);
#ifdef __APPLE__
    test_fork();
#endif
    dbt_tcache_fini();
    REQUIRE(!munmap(guest, SIZE));
}
#endif

int main(void)
{
    test_sites();
    robust_page(0x10000, true);      /* + ordinary A2 host page */
    robust_page(0xffffc000, false);  /* - read-only owner word */
    robust_page(0xffffc000, true);   /* regression: exclusive end 4 GiB */
    group_exit(false, false); /* + leader retires a live owner */
    group_exit(false, true);  /* - no ownership, no mutation */
    group_exit(true, false);  /* regression: worker retires leader */
#ifndef I686RT_NO_DBT
    test_jit();
#endif
    puts("R9 OK");
    return 0;
}
