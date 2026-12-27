/*
 * tests/unit/test_u3_sites.c — Wave U3 lane u3-i686 host-side check
 *
 * Copyright 2026 Moritz Angermann <moritz@zw3rk.com>, zw3rk pte. ltd.
 * SPDX-License-Identifier: Apache-2.0
 *
 * Portable host test (macOS arm64 and aarch64 Linux): pins the 24-byte
 * dbt_mem_site_t layout, the PUSH sp_rollback_delta convention, the AOT
 * round-trip + corruption rejection, Provider A in-place COW promotion
 * (HVA stability), regime selection, and the dual-backend smoke set
 * (map/protect/unmap, JIT alloc/seal, worker sync, futex wait/wake with
 * a real cross-thread wake, epoll readiness). Expected final line:
 * U3-I686 OK.
 */

#include <errno.h>
#include <fcntl.h>
#include <pthread.h>
#include <signal.h>
#include <stdatomic.h>
#include <stddef.h>
#include <stdint.h>
#include <stdio.h>
#include <string.h>
#include <time.h>
#include <sys/socket.h>
#include <unistd.h>

#include "dbt/aot/aot.h"
#include "os/backend.h"
#include "os/sys_misc_epoll.h"
#include "vm/vm32.h"
#include "vm/vm_file.h"

static int s_fail;
static int s_gap;

#define CHECK(cond, name)                                                  \
    do {                                                                   \
        if (!(cond)) {                                                     \
            printf("FAIL: %s (line %d)\n", name, __LINE__);                \
            s_fail++;                                                      \
        }                                                                  \
    } while (0)

/* ---- site layout -------------------------------------------------- */

static void t_site_layout(void)
{
    CHECK(sizeof(dbt_mem_site_t) == 24u, "site is 24 bytes");
    CHECK(offsetof(dbt_mem_site_t, seq_start_offset) == 0u, "site seq off");
    CHECK(offsetof(dbt_mem_site_t, host_insn_offset) == 2u, "site mem off");
    CHECK(offsetof(dbt_mem_site_t, cont_insn_offset) == 4u, "site cont off");
    CHECK(offsetof(dbt_mem_site_t, guest_pc_delta) == 6u, "site pc off");
    CHECK(offsetof(dbt_mem_site_t, npc_delta) == 8u, "site npc off");
    CHECK(offsetof(dbt_mem_site_t, insn_word) == 12u, "site insn off");
    CHECK(offsetof(dbt_mem_site_t, sp_rollback_delta) == 16u, "site sp off");
    CHECK(offsetof(dbt_mem_site_t, width) == 19u, "site width off");
    CHECK(offsetof(dbt_mem_site_t, flags) == 20u, "site flags off");
    CHECK(sizeof(i686_tlb_entry_t) == 32u, "tlb entry is 32 bytes");

    /* PUSH32 rollback: ESP pre-decremented by 4 faults -> restore +4. */
    CHECK(i686_aot_apply_rollback(0xBFFFF000u, -4) == 0xBFFFF004u,
          "push32 rollback");
    CHECK(i686_aot_apply_rollback(0xBFFFF000u, -2) == 0xBFFFF002u,
          "push16 rollback");
    CHECK(i686_aot_apply_rollback(0xBFFFF000u, 0) == 0xBFFFF000u,
          "pop rollback is identity");
}

/* ---- site ring ---------------------------------------------------- */

static void t_site_ring(void)
{
    dbt_mem_site_t site;
    dbt_mem_site_t got;
    size_t slot;
    uint64_t gen;
    memset(&site, 0, sizeof(site));
    site.insn_word = 0x00ABCD68u; /* PUSH Iz class key */
    site.width = 4u;
    site.sp_rollback_delta = -4;
    site.flags = (uint8_t)(I686_SITE_STORE | I686_SITE_PRE_COMMITTED_SP);
    site.addr_base_reg = 4u;
    site.guest_pc_delta = I686_SITE_PC_UNKNOWN;
    slot = i686_aot_note_stack_site(&site);
    gen = i686_aot_site_generation(slot);
    CHECK(i686_aot_find_site(0x00ABCD68u, &got) == 1, "ring find hits");
    CHECK(got.sp_rollback_delta == -4, "ring preserves rollback");
    CHECK(got.width == 4u, "ring preserves width");
    i686_aot_patch_pc_delta(slot, gen, 3u);
    CHECK(i686_aot_find_site(0x00ABCD68u, &got) == 1, "ring find after patch");
    CHECK(got.guest_pc_delta == 3u, "patch applies with live generation");
    i686_aot_patch_pc_delta(slot, gen + 1000000u, 9u);
    CHECK(i686_aot_find_site(0x00ABCD68u, &got) == 1, "ring find after stale");
    CHECK(got.guest_pc_delta == 3u, "stale patch is dropped");
    CHECK(i686_aot_find_site(0x00DCBA98u, &got) == 0, "ring miss returns 0");
}

/* ---- AOT round-trip ------------------------------------------------ */

static void t_aot_roundtrip(void)
{
    uint8_t code[64];
    _Alignas(dbt_mem_site_t) uint8_t buf[512];
    dbt_mem_site_t sites[2];
    i686_aot_block_hdr_t hdr;
    const uint8_t *rcode;
    dbt_mem_site_t rsites[2];
    size_t n;
    size_t i;
    for (i = 0u; i < sizeof(code); i++) {
        code[i] = (uint8_t)(i * 7u + 1u);
    }
    memset(sites, 0, sizeof(sites));
    sites[0].cont_insn_offset = 4;
    sites[0].width = 4u;
    sites[0].sp_rollback_delta = -4;
    sites[1].seq_start_offset = sites[1].host_insn_offset = 4;
    sites[1].cont_insn_offset = 8;
    sites[1].width = 2u;
    sites[1].sp_rollback_delta = -2;
    n = i686_aot_write_block(buf, sizeof(buf), 0x08048000u, code, sizeof(code),
                             sites, 2u, 5u);
    CHECK(n > 0u, "aot write fits");
    CHECK(i686_aot_read_block(buf, n, &hdr, &rcode, rsites, 2) == n,
          "aot read consumes exactly");
    CHECK(!i686_aot_read_block(buf, n, NULL, NULL, rsites, 1),
          "aot insufficient output capacity");
    CHECK(hdr.magic == I686_AOT_MAGIC, "aot magic");
    CHECK(hdr.version == I686_AOT_VERSION, "aot version");
    CHECK(hdr.guest_base == 0x08048000u, "aot guest base");
    CHECK(hdr.code_len == sizeof(code), "aot code len");
    CHECK(hdr.site_count == 2u, "aot site count");
    CHECK(memcmp(rcode, code, sizeof(code)) == 0, "aot code intact");
    CHECK(rsites[0].sp_rollback_delta == -4, "aot site0 rollback");
    CHECK(rsites[1].width == 2u, "aot site1 width");

    buf[n - sizeof(sites)] ^= 1;
    CHECK(memcmp(rsites, sites, sizeof sites) == 0, "decoded records independent of bytes");
    buf[n - sizeof(sites)] ^= 1;
    static i686_ctx_t other;
    other.personality = I686_OS2;
    memcpy(buf + offsetof(i686_aot_block_hdr_t, personality),
           &other.personality, sizeof other.personality);
    CHECK(!i686_aot_read_block_for(&other, buf, n, NULL, NULL, NULL, 0),
          "aot tampered personality rejected even in matching context");
    other.personality = I686_LINUX;
    memcpy(buf + offsetof(i686_aot_block_hdr_t, personality),
           &other.personality, sizeof other.personality);
    for (unsigned shift = 0; shift < 64; shift += 8) {
        other.aot_personality_hash = UINT64_C(1) << shift;
        memcpy(buf + offsetof(i686_aot_block_hdr_t, abi_hash),
               &other.aot_personality_hash, sizeof other.aot_personality_hash);
        CHECK(!i686_aot_read_block_for(&other, buf, n, NULL, NULL, NULL, 0),
              "aot tampered ABI hash rejected in matching context");
    }
    memset(buf + offsetof(i686_aot_block_hdr_t, abi_hash), 0, sizeof hdr.abi_hash);
    memmove(buf + 1, buf, n);
    CHECK(!i686_aot_read_block(buf + 1, n, NULL, NULL, rsites, 2),
          "aot misaligned site address rejected");
    CHECK(!i686_aot_read_block(buf + 1, n, NULL, NULL, NULL, 0),
          "aot metadata check rejects misalignment");
    memmove(buf, buf + 1, n);
    _Alignas(dbt_mem_site_t) uint8_t shifted[512];
    CHECK(!i686_aot_write_block(shifted + 1, sizeof shifted - 1, 0, code, sizeof code, sites, 2, 5),
          "aot writer rejects misalignment");

    /* Corruption anywhere rejects the whole entry. */
    buf[n / 2] ^= 0xFFu;
    CHECK(i686_aot_read_block(buf, n, NULL, NULL, NULL, 0) == 0u,
          "aot corrupt rejects");
    buf[n / 2] ^= 0xFFu;
    CHECK(i686_aot_read_block(buf, n, NULL, NULL, NULL, 0) == n,
          "aot healed accepts");
    CHECK(i686_aot_read_block(buf, n - 1u, NULL, NULL, NULL, 0) == 0u,
          "aot truncation rejects");
    CHECK(i686_aot_write_block(buf, 10u, 0u, code, sizeof(code), sites, 2u,
                               1u) == 0u,
          "aot short cap writes nothing");
}

/* ---- regime + Provider A ------------------------------------------- */

static void t_regime_file(void)
{
    void *before = NULL;
    FILE *file = tmpfile();
    CHECK(file != NULL, "temporary COW backing");
    if (!file) return;
    CHECK(rt_host_map_anon(NULL, 8192u, RT_PROT_READ | RT_PROT_WRITE,
                           0, 0, &before) == 0 && before, "map COW staging pages");
    if (!before) { fclose(file); return; }
    const uint64_t arena = (uintptr_t)before - 0x08048000u;
    CHECK(pwrite(fileno(file), "A", 1, 0) == 1 &&
          pwrite(fileno(file), "Z", 1, 8191) == 1, "seed both COW pages");
    size_t promoted;
    CHECK(i686_vm_regime_for_host_page(4096u) == I686_VM_REGIME_A1,
          "4K selects A1");
    CHECK(i686_vm_regime_for_host_page(16384u) == I686_VM_REGIME_A2,
          "16K selects A2");
    CHECK(i686_vm_regime_for_host_page(65536u) == I686_VM_REGIME_A2,
          "64K selects A2");
    CHECK(i686_vm_file_init(arena) == 0, "vm_file init");
    i686_vm_file_set_prot(0x08048000u, 8192u, 0x03u);
    CHECK(i686_vm_file_prot(0x08048000u) == 0x03u, "prot sticks");
    CHECK(!i686_vm_file_map_private(arena, 0x08048000u, 8192u, fileno(file), 0),
          "map two private pages");
    volatile uint8_t *p = before;
    CHECK(p[0] == 'A' && p[8191] == 'Z', "private map populated");
    promoted = i686_vm_file_promote_cow(0x08048000u, 8192u);
    CHECK(promoted == 2u, "two pages promoted");
    CHECK(p[0] == 'A' && p[8191] == 'Z', "original HVA retains both pages");
    p[0] = 'B';
    char ch;
    CHECK(p[0] == 'B' && pread(fileno(file), &ch, 1, 0) == 1 && ch == 'A',
          "original HVA writable and private after promotion");
    CHECK(!rt_host_unmap(before, 8192u) && !fclose(file), "release private map");
    CHECK(i686_vm_file_state(0x08048000u) == 2u, "state is DIRTY");
    CHECK(i686_vm_file_promote_cow(0x08048000u, 8192u) == 0u,
          "second promotion is empty");
    i686_vm_file_flags_add(0x08048000u, 4096u, 0x01u);
    CHECK((i686_vm_file_flags(0x08048000u) & 0x01u) != 0u, "flag sticks");
    i686_vm_file_flags_clear(0x08048000u, 4096u, 0x01u);
    CHECK((i686_vm_file_flags(0x08048000u) & 0x01u) == 0u, "flag clears");
    {
        int pfd[2] = { -1, -1 };
        int prefix_fd = -1;
        int suffix_fd = -1;
        uint64_t out_off = 0u;
        uint8_t out_kind = 0u;
        CHECK(pipe(pfd) == 0, "pipe for file map test");
        CHECK(i686_vm_file_track_map(pfd[0], 0x40000000u, 3u * 4096u, 4096u,
                                     I686_BACKING_SHARED_FILE, 0u) == 0,
              "track file map succeeds");
        (void)close(pfd[0]);
        (void)close(pfd[1]);
        /* Interior hole split (I686-R2-7) + owned_fd retention (I686-R2-6). */
        CHECK(i686_vm_file_untrack_map(0x40001000u, 4096u) == 0,
              "interior hole split succeeds");
        CHECK(i686_vm_file_lookup_map(0x40000000u, &prefix_fd, &out_off,
                                      &out_kind, NULL) == 0 &&
              prefix_fd >= 0 && out_off == 4096u &&
              out_kind == I686_BACKING_SHARED_FILE,
              "prefix retained after interior hole split");
        CHECK(i686_vm_file_lookup_map(0x40002000u, &suffix_fd, &out_off,
                                      &out_kind, NULL) == 0 &&
              suffix_fd >= 0 && out_off == 12288u &&
              out_kind == I686_BACKING_SHARED_FILE,
              "suffix retained with adjusted file_off after hole split");
        /* Both retained entries must hold live independent owned fds:
         * the caller-closed pfd[0] number may be recycled by dup(), so
         * the integer value alone proves nothing. */
        CHECK(prefix_fd >= 0 && fcntl(prefix_fd, F_GETFD) >= 0,
              "prefix owned fd is live");
        CHECK(suffix_fd >= 0 && fcntl(suffix_fd, F_GETFD) >= 0,
              "suffix owned fd is live");
        CHECK(prefix_fd != suffix_fd,
              "prefix and suffix hold independent fds");
    }
    i686_vm_file_fini();
}

/* I686-R2-7 follow-up: pass 1 must free fully covered entries before
 * pass 2 splits a straddling entry, so the split reuses the freed slot
 * even when the only free slot sits at a higher index than the
 * straddling entry. The old single-pass order silently dropped the
 * suffix in that layout. */
static void t_file_untrack_high_slot(void)
{
    uint32_t k;
    int fill_ok = 1;
    int out_fd = -2;
    uint64_t out_off = 0u;
    uint8_t out_kind = 0u;
    CHECK(i686_vm_file_init(0x100000000ULL) == 0, "vm_file re-init");
    /* Slot 0: straddling entry needing an interior split. */
    CHECK(i686_vm_file_track_map(-1, 0x50000000u, 5u * 4096u, 0u,
                                 I686_BACKING_SHARED_FILE, 0u) == 0,
          "track straddler");
    /* Slots 1..254: dummies outside the untrack range. */
    for (k = 0u; k < 254u; k++) {
        if (i686_vm_file_track_map(-1, 0x60000000u + k * 4096u, 4096u, 0u,
                                   I686_BACKING_SHARED_FILE, 0u) != 0) {
            fill_ok = 0;
        }
    }
    CHECK(fill_ok, "fill registry 1..254");
    /* Slot 255: fully covered entry inside the untrack range. */
    CHECK(i686_vm_file_track_map(-1, 0x50002000u, 4096u, 0x2000u,
                                 I686_BACKING_SHARED_FILE, 0u) == 0,
          "track covered high slot");
    CHECK(i686_vm_file_untrack_map(0x50002000u, 2u * 4096u) == 0,
          "high-slot interior untrack succeeds");
    CHECK(i686_vm_file_lookup_map(0x50000000u, &out_fd, &out_off,
                                  &out_kind, NULL) == 0 && out_off == 0u &&
          out_kind == I686_BACKING_SHARED_FILE,
          "prefix retained after high-slot split");
    CHECK(i686_vm_file_lookup_map(0x50004000u, &out_fd, &out_off,
                                  &out_kind, NULL) == 0 && out_off == 0x4000u &&
          out_kind == I686_BACKING_SHARED_FILE,
          "suffix split into freed high slot");
    CHECK(i686_vm_file_lookup_map(0x50002000u, NULL, NULL, NULL,
                                  NULL) != 0,
          "covered high entry freed");
    i686_vm_file_fini();
}

/* ---- backend smoke -------------------------------------------------- */

static void t_backend_mem(void)
{
    void *p = NULL;
    CHECK(rt_host_page_size() >= 4096u, "page size sane");
    CHECK(rt_host_map_anon(NULL, 16384u, RT_PROT_READ | RT_PROT_WRITE, 0, 0,
                           &p) == 0 && p != NULL,
          "map anon");
    if (p != NULL) {
        memset(p, 0xA5, 16384u);
        CHECK(((volatile uint8_t *)p)[1000] == 0xA5u, "anon writable");
        CHECK(rt_host_protect(p, 16384u, RT_PROT_READ) == 0, "protect RO");
        CHECK(rt_host_unmap(p, 16384u) == 0, "unmap");
    }
}

static void t_backend_jit(void)
{
    uint8_t *code = rt_host_jit_alloc(16384u);
    CHECK(code != NULL, "jit alloc");
    if (code != NULL) {
        rt_host_jit_thread_init();
        rt_host_jit_begin_write(code, 16384u);
        memset(code, 0xC0, 64u);
        CHECK(rt_host_jit_seal_rx(code, 16384u) == 0, "jit seal RX");
        rt_host_jit_free(code, 16384u);
    }
}

static void t_backend_sync(void)
{
    rt_worker_sync_t ws;
    uint32_t seq;
    CHECK(rt_host_worker_sync_init(&ws) == 0, "sync init");
    seq = atomic_load(&ws.sig_seq);
    rt_host_worker_notify_signal(&ws);
    CHECK(atomic_load(&ws.sig_seq) == seq + 1u, "notify bumps seq");
    rt_host_worker_sync_destroy(&ws);
}

static int64_t elapsed_ns(struct timespec a, struct timespec b)
{
    return (b.tv_sec - a.tv_sec) * INT64_C(1000000000) + b.tv_nsec - a.tv_nsec;
}

static void t_backend_futex(void)
{
    _Atomic uint32_t cell = 7u;
    rt_futex_key_t key = {.kind = RT_FUTEX_KEY_PRIVATE};
    int64_t rc = rt_host_futex_wait_bitset(&cell, &key, 8u, NULL, 0, 0,
                                            UINT32_MAX, NULL, 0u);
    CHECK(rc == -11, "futex mismatch is Linux EAGAIN");
    for (int mode = 0; mode < 3; ++mode) {
        /* Relative duration, absolute monotonic, absolute realtime. */
        struct timespec ts = {0, 0}, start, end;
        CHECK(clock_gettime(CLOCK_MONOTONIC, &start) == 0, "start timer");
        if (mode != 0)
            CHECK(clock_gettime(mode == 2 ? CLOCK_REALTIME : CLOCK_MONOTONIC,
                                &ts) == 0, "read absolute clock");
        ts.tv_nsec += 50000000L;
        if (ts.tv_nsec >= 1000000000L) {
            ++ts.tv_sec;
            ts.tv_nsec -= 1000000000L;
        }
        rc = rt_host_futex_wait_bitset(&cell, &key, 7u, &ts, mode != 0,
                                        mode == 2, UINT32_MAX, NULL, 0u);
        CHECK(clock_gettime(CLOCK_MONOTONIC, &end) == 0, "end timer");
        CHECK(rc == -110, "futex expiry is Linux ETIMEDOUT");
        CHECK(elapsed_ns(start, end) >= 45000000, "50 ms wait must sleep");
    }
    for (long ns = 0; ns <= 1; ++ns) {
        struct timespec ts = {0, ns};
        rc = rt_host_futex_wait_bitset(&cell, &key, 7u, &ts, 0, 0,
                                        UINT32_MAX, NULL, 0u);
        CHECK(rc == -110, "zero and 1 ns durations are finite");
    }
    rc = rt_host_futex_wake_bitset(&cell, &key, 1, UINT32_MAX);
    CHECK(rc == 0, "futex wake with no waiters");
}

struct wake_case {
    _Atomic uint32_t *cell;
    uint32_t mask;
    int64_t result;
};

static void *futex_waiter(void *arg)
{
    struct wake_case *w = arg;
    struct timespec ts = {3, 0};
    w->result = rt_host_futex_wait_bitset(w->cell, NULL, 100u, &ts, 0, 0,
                                          w->mask, NULL, 0u);
    return NULL;
}

static void t_backend_futex_threaded(void)
{
    _Atomic uint32_t src = 100, dst = 0, last = 0;
    struct wake_case w[3] = {{&src, 1, -1}, {&src, 2, -1}, {&src, 2, -1}};
    pthread_t th[3];
    uint32_t cmp = 99;
    CHECK(rt_host_futex_requeue(&src, NULL, 0, &dst, NULL, 1, &cmp) == -11,
          "compare mismatch rejects requeue");
    cmp = 100;
    unsigned started = 0;
    while (started < 3 && !pthread_create(&th[started], NULL, futex_waiter,
                                         &w[started])) ++started;
    CHECK(started == 3, "waiters spawned");
    /* A counted move proves admission. Never change the compared word
     * while a late waiter could still be entering the kernel. */
    int moved = 0;
    struct timespec nap = {0, 1000000L};
    for (int retry = 0; moved < 3 && retry < 1000; ++retry) {
        int64_t n = rt_host_futex_requeue(&src, NULL, 0, &dst, NULL, 1, &cmp);
        if (n < 0 || n > 1) break;
        moved += (int)n;
        if (!n) nanosleep(&nap, NULL);
    }
    CHECK(moved == 3, "all three waiters admitted and requeued one at a time");
    CHECK(rt_host_futex_wake_bitset(&src, NULL, 3, UINT32_MAX) == 0,
          "source empty after requeue");
    CHECK(rt_host_futex_wake_bitset(&dst, NULL, 3, 4) == 0, "no matching bit");
    CHECK(rt_host_futex_wake_bitset(&dst, NULL, 1, 2) == 1, "limit one of two");
    CHECK(rt_host_futex_wake_bitset(&dst, NULL, 3, 2) == 1, "only matching bit");
    cmp = 0;
    CHECK(rt_host_futex_requeue(&dst, NULL, 1, &last, NULL, 1, &cmp) == 1,
          "requeue counts woken waiter");
    CHECK(rt_host_futex_wake_bitset(&last, NULL, 1, 1) == 0, "wake before move");
    for (unsigned i = 0; i < started; ++i)
        CHECK(!pthread_join(th[i], NULL) && w[i].result == 0, "waiter woke successfully");
}

static void *guest_waiter(void *arg)
{
    i686_ctx_t *ctx = arg;
    struct timespec ts = {3, 0};
    long rc = i686_vm32_futex(ctx, 4096, 0, 100, &ts, 0, 0, 0);
    return rc ? arg : NULL;
}

static void t_guest_requeue(void)
{
    static i686_ctx_t ctx;
    _Atomic uint32_t word = 100;
    ctx.guest_base = (uintptr_t)&word - 4096;
    pthread_t thread;
    int error = pthread_create(&thread, NULL, guest_waiter, &ctx);
    CHECK(!error, "guest waiter spawned");
    if (error) return;
    struct timespec nap = {0, 1000000L};
    long count = 0;
    for (unsigned i = 0; !count && i < 1000; ++i) {
        count = i686_vm32_futex(&ctx, 4096, 3, 0, NULL, 1, 8192, 0);
        if (!count) nanosleep(&nap, NULL);
    }
    CHECK(count == 1, "guest REQUEUE counts moved waiters");
    CHECK(i686_vm32_futex_wake(&ctx, 8192, 1, UINT32_MAX) == 1, "guest wake after move");
    void *result;
    CHECK(!pthread_join(thread, &result) && !result, "guest waiter returned success");
}

static void t_backend_epoll(void)
{
    int64_t epfd = rt_host_epoll_create1(0);
    int fds[2] = { -1, -1 };
    const uint64_t cookie = UINT64_C(0xfedcba9876543210);
    i686_host_epoll_event_t event = {.events = 1, .data.u64 = cookie};
    i686_host_epoll_event_t events[4] = {0};
    int64_t n;
    if (epfd < 0) {
        s_gap++;
        printf("GAP: epoll backend unavailable (%lld)\n", (long long)epfd);
        return;
    }
    CHECK(rt_host_pipe2(fds, 0) == 0, "pipe for epoll");
    int flags = fcntl(fds[0], F_GETFL);
    CHECK(flags >= 0 && !fcntl(fds[0], F_SETFL, flags | O_NONBLOCK), "nonblocking pipe");
    char byte;
    CHECK(rt_host_read(fds[0], &byte, 1, NULL, 0) == -11,
          "backend read returns Linux EAGAIN without polling");
    CHECK(rt_host_epoll_ctl(epfd, 1, fds[0], &event) == 0, "epoll add");
    CHECK(write(fds[1], "x", 1) == 1, "epoll stimulus");
    n = rt_host_epoll_pwait(epfd, events, 4, 2000, NULL, NULL, 0u);
    CHECK(n >= 1, "epoll fires");
    if (n >= 1) {
        CHECK((events[0].events & 1U) && events[0].data.u64 == cookie,
              "epoll readable with exact 64-bit cookie");
    }
    CHECK(rt_host_epoll_ctl(epfd, 2, fds[0], NULL) == 0, "epoll del");
    (void)close(fds[0]);
    (void)close(fds[1]);
    if (socketpair(AF_UNIX, SOCK_STREAM, 0, fds) == 0) {
        event.events = 5;
        CHECK(!rt_host_epoll_ctl(epfd, 1, fds[0], &event), "add read/write");
        CHECK(write(fds[1], "y", 1) == 1, "socket readable");
        for (int limit = 4; limit >= 1; limit -= 3) {
            n = rt_host_epoll_pwait(epfd, events, limit, 100, NULL, NULL, 0);
            CHECK(n == 1 && events[0].events == 5 && events[0].data.u64 == cookie,
                  "one combined event per registration");
        }
        event.events = 1;
        event.data.u64++;
        CHECK(!rt_host_epoll_ctl(epfd, 3, fds[0], &event), "remove write interest");
        n = rt_host_epoll_pwait(epfd, events, 4, 100, NULL, NULL, 0);
        CHECK(n == 1 && events[0].events == 1 && events[0].data.u64 == cookie + 1,
              "modified registration");
        CHECK(read(fds[0], &byte, 1) == 1, "drain socket");
        CHECK(!rt_host_epoll_pwait(epfd, events, 4, 0, NULL, NULL, 0),
              "deleted write filter stays silent");
        CHECK(!rt_host_epoll_ctl(epfd, 2, fds[0], NULL), "remove socket");
        close(fds[0]);
        close(fds[1]);
    } else CHECK(0, "socket pair");
#ifdef __linux__
    (void)close((int)epfd);
#else
    i686_epoll_release(epfd);
#endif
}

#ifdef __APPLE__
/* ---- backend signal translation -------------------------------------- */

static _Atomic int s_last_async_signo = -1;
static _Atomic unsigned s_async_hits;
static _Atomic unsigned s_sync_hits;

static void test_async_cb(const rt_host_async_siginfo_t *a)
{
    atomic_store(&s_last_async_signo, a->linux_si_signo);
    atomic_fetch_add(&s_async_hits, 1u);
}

static void test_sync_cb(const rt_host_sync_fault_t *f)
{
    (void)f;
    atomic_fetch_add(&s_sync_hits, 1u);
}

static void test_preempt_cb(void *uc)
{
    (void)uc;
}

static int wait_async_hits(unsigned want)
{
    for (int i = 0; i < 1000; i++) {
        if (atomic_load(&s_async_hits) >= want) {
            return 1;
        }
        struct timespec ts = { 0, 1000000L };
        nanosleep(&ts, NULL);
    }
    return atomic_load(&s_async_hits) >= want;
}

static void t_backend_signals(void)
{
    CHECK(rt_host_install_signal_handlers(test_sync_cb, test_async_cb,
                                          test_preempt_cb) == 0,
          "install signal handlers");
    /* Linux SIGUSR1 is 10; it must not become host SIGBUS on Darwin. */
    CHECK(rt_host_kill((int64_t)getpid(), 10) == 0, "kill linux SIGUSR1");
    CHECK(wait_async_hits(1u), "linux SIGUSR1 delivered as async");
    CHECK(atomic_load(&s_last_async_signo) == 10,
          "async signo translated back to linux");
    CHECK(atomic_load(&s_sync_hits) == 0, "SIGUSR1 raises no sync fault");
    CHECK(rt_host_kill((int64_t)getpid(), 34) == -EINVAL,
          "linux SIGRTMIN rejected on darwin");
    CHECK(rt_host_kill((int64_t)getpid(), 32) == -EINVAL,
          "reserved linux signal rejected on darwin");
    unsigned before = atomic_load(&s_async_hits);
    int64_t tid = (int64_t)(uintptr_t)pthread_self();
    CHECK(rt_host_tgkill((int64_t)getpid(), tid, 10) == 0,
          "tgkill linux SIGUSR1");
    CHECK(wait_async_hits(before + 1u), "linux tgkill SIGUSR1 delivered");
    /* Mask: Linux how values (BLOCK=0, SETMASK=2) and bit (signo-1). */
    uint64_t zero = 0u, saved = 0u;
    uint64_t bits = (UINT64_C(1) << 0) | (UINT64_C(1) << 16); /* HUP|CHLD */
    CHECK(rt_host_sigprocmask(2, &zero, &saved) == 0,
          "sigprocmask SETMASK clears");
    CHECK(rt_host_sigprocmask(0, &bits, NULL) == 0, "sigprocmask BLOCK");
    sigset_t cur;
    sigemptyset(&cur);
    CHECK(pthread_sigmask(SIG_BLOCK, NULL, &cur) == 0, "query host mask");
    CHECK(sigismember(&cur, SIGCHLD) == 1,
          "linux SIGCHLD bit blocks host SIGCHLD");
    CHECK(sigismember(&cur, SIGHUP) == 1,
          "linux SIGHUP bit0 blocks host SIGHUP");
    CHECK(sigismember(&cur, SIGSTOP) == 0,
          "linux SIGCHLD bit does not block host SIGSTOP");
    uint64_t back = 0u;
    CHECK(rt_host_sigprocmask(2, &zero, &back) == 0, "sigprocmask readback");
    CHECK((back & bits) == bits, "mask readback keeps signo-1 bits");
    CHECK((back & (UINT64_C(1) << 1)) == 0 && (back & (UINT64_C(1) << 17)) == 0,
          "mask readback is not off by one");
    CHECK(rt_host_sigprocmask(2, &saved, NULL) == 0, "sigprocmask restores");
}

#endif

int main(void)
{
    t_site_layout();
    t_site_ring();
    t_aot_roundtrip();
    t_regime_file();
    t_file_untrack_high_slot();
    t_backend_mem();
    t_backend_jit();
    t_backend_sync();
    t_backend_futex();
    t_backend_futex_threaded();
    t_guest_requeue();
    t_backend_epoll();
#ifdef __APPLE__
    t_backend_signals();
#endif
    if (s_fail == 0 && s_gap == 0) {
        printf("U3-I686 OK (0 FAIL, 0 GAP)\n");
        return 0;
    }
    printf("U3-I686 done: %d FAIL, %d GAP\n", s_fail, s_gap);
    return 1;
}
