/*
 * Standalone G02-x86 caller. Hand-encoded i386 fixtures exercise the
 * production decode/dispatch path, with a shared guest window and LDT.
 * Copyright 2026 Moritz Angermann <moritz@zw3rk.com>, zw3rk pte. ltd.
 * SPDX-License-Identifier: Apache-2.0
 */
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/mman.h>

#include "dbt/aot/aot.h"
#ifndef I686RT_NO_DBT
#include "dbt/engine_internal.h"
#endif
#include "interp/seg.h"
#include "os/host_bridge.h"
#include "vm/vm32.h"

#define CHECK(x) do { if (!(x)) { fprintf(stderr, "%d: %s\n", __LINE__, #x); exit(1); } } while (0)
#define SEL(i) (((i) << 3) | 7u)
#define CODE 0x20000u
#define CODE16 0x30000u
#define STACK 0x50000u
#define SP 0x58000u
#define FS 0x60000u
#define GS 0x70000u

typedef struct {
    uint32_t features, redirect, new_fs, new_gs, action, flush;
    a32h_x86_trap_t trap;
    a32h_x86_cpu_state_t cpu;
    bool refresh, incremental, invalid, clear, null_tls, omit_last, bad_ptr, edit_state;
    uint32_t dirty, prot;
} mock_t;

static int handler(void *opaque, uint32_t arch, unsigned long op, void *arg)
{
    mock_t *m = opaque;
    CHECK(arch == A32H_ARCH_I686);
    if (op == A32H_X86_BOOT) {
        a32h_x86_boot_t *b = arg;
        CHECK(b->arch == arch && b->abi_minor == 3 && b->vmap_cap >= 3);
        a32h_darwin_vmap_t *v = (void *)(uintptr_t)b->vmap_ptr;
        v[0] = (a32h_darwin_vmap_t){CODE, 0x20000, 5, 0};
        v[1] = (a32h_darwin_vmap_t){0x40000, 0x40000, 3, 0};
        v[2] = (a32h_darwin_vmap_t){0x80000, 0x10000, 1, 0};
        b->vmap_count = m->omit_last ? 2 : 3;
        b->x86_features = m->features;
        b->entry_eip = CODE;
        b->entry_esp = SP;
        b->entry_eflags = 0x23203;
        b->initial_tid = 42;
        b->initial_fs_base = FS;
        b->initial_gs_base = GS;
        b->aot_personality_hash = 0x12345678;
        return 0;
    }
    if (op == A32H_X86_SYNC_LDT) {
        a32h_x86_ldt_sync_t *s = arg;
        a32h_x86_ldt_entry_t *e = (void *)(uintptr_t)s->entries_ptr;
        CHECK(s->capacity == 8192);
        if (m->features & A32H_X86_FEAT_HAIKU_INT63) return 0;
        if (m->refresh) {
            e[0] = (a32h_x86_ldt_entry_t){CODE, 0xff, 10, 3, 1, 1, 1, 0};
            e[1] = (a32h_x86_ldt_entry_t){GS, 0x1234, 2, 3, 1, 1, 2, 0};
            s->count = 2;
            s->generation++;
            return 0;
        }
        if (m->incremental) {
            CHECK(s->generation == 1);
            e[0] = (a32h_x86_ldt_entry_t){STACK, 0x123, 2, 3, 0, 1, 9, 0};
            s->count = 1;
            s->generation = 2;
            return 0;
        }
        if (m->clear) {
            s->flags = A32H_X86_LDT_REPLACE;
            s->generation = 2;
            return 0;
        }
        if (m->invalid) {
            CHECK(s->generation == 1);
            e[0] = (a32h_x86_ldt_entry_t){0, 0, 2, 3, 0, 1, 1, 0};
            e[1] = (a32h_x86_ldt_entry_t){0, 0, 4, 3, 32, 5, 2, 0};
            s->count = 2;
            s->flags = A32H_X86_LDT_REPLACE;
            return 0;
        }
        const a32h_x86_ldt_entry_t table[] = {
            {CODE16, 0xff, 10, 3, 0, 1, 1, 0},
            {STACK, 0xffff, 2, 3, 0, 1, 2, 0},
            {SEL(1), 0, 12, 3, 0, 5, 3, 0},
            {SEL(1), 0x20, 4, 3, 0, 5, 4, 0},
            {0, 0, 4, 3, 3, 13, 5, 123},
            {0, 0, 12, 3, 31, 13, 6, 456},
            {0, 0, 4, 3, 0, 4, 7, 0},
            {STACK, 7, 2, 3, 0, 1, 8, 0},
            {STACK, 0xabc, 0, 3, 0, 1, 9, 0},
            {STACK, 0xffff, 2, 0, 0, 1, 10, 0},
            {0, 0, 12, 0, 0, 5, 11, 0},
            {0, 0, 12, 0, 0, 4, 12, 0},
            {SEL(16), 0, 12, 3, 0, 5, 13, 0},
            {SEL(17), 0, 12, 3, 0, 5, 14, 0},
            {SEL(18), 1, 12, 3, 0, 5, 15, 0},
            {CODE16, 0, 10, 0, 0, 0, 16, 0},
            {STACK, 0, 2, 3, 0, 0, 17, 0},
            {CODE16, 0, 10, 3, 0, 0, 18, 0},
            {STACK, 0x1ffff, 2, 3, 0, 1, 19, 0}
        };
        memcpy(e, table, sizeof(table));
        s->count = sizeof(table) / sizeof(table[0]);
        s->generation = 1;
        s->flags = A32H_X86_LDT_REPLACE;
        return 0;
    }
    CHECK(op == A32H_X86_TRAP);
    a32h_x86_trap_t *t = arg;
    a32h_x86_cpu_state_t *s = (void *)(uintptr_t)t->cpu_state_ptr;
    CHECK(t->arch == arch && s && !((uintptr_t)s & 15));
    CHECK(!(s->eflags & (I686_EF_IOPL | I686_EF_VM)));
    m->trap = *t;
    m->cpu = *s;
    if (m->redirect) s->eip = m->redirect;
    if (m->bad_ptr) t->cpu_state_ptr++;
    if (m->edit_state) {
        s->state_flags |= m->dirty;
        s->fcw = 0x077f;
        s->fsw = 7u << 11;
        s->ftw = 0x3fff;
        s->fop = 0x123;
        memset(s->st, 0, sizeof(s->st));
        s->st[0][7] = 0x80; /* ST(0) = 1.0, physical register 7 */
        s->st[0][8] = 0xff;
        s->st[0][9] = 0x3f;
        s->mxcsr = 0x3f80;
        memset(s->xmm[7], 0x5a, 16);
    }
    if (m->null_tls) {
        s->seg_sel[I686_SEG_FS] = 0;
        s->seg_sel[I686_SEG_GS] = 3; /* null with RPL 3 */
    }
    if (m->new_fs) s->tls_fs_base = m->new_fs;
    if (m->new_gs) s->tls_gs_base = m->new_gs;
    s->eflags |= I686_EF_IOPL | I686_EF_VM;
    t->reply_action = m->action;
    t->prot_va = 0x40000;
    t->prot_len = 0x4000;
    t->prot_flags = m->prot;
    t->flush_va = m->flush;
    t->flush_len = 16;
    t->exit_status = 37;
    return 0;
}

static void run(i686_ctx_t *c, mock_t *m, uint32_t ip, uint32_t reason)
{
    int32_t status = -1;
    c->eip = ip;
    CHECK(i686_bridge_run(c, &status) == 0);
    if (m->trap.exit_reason != reason) {
        fprintf(stderr, "at %x wanted %u got %u vector %u EIP %x VA %x\n", ip,
                reason, m->trap.exit_reason, m->trap.x86_trapno, m->cpu.eip, m->trap.fault_va);
        exit(1);
    }
    CHECK(!(c->eflags & (I686_EF_IOPL | I686_EF_VM)));
}

#define PUT(c, addr, ...) do { const uint8_t data[] = {__VA_ARGS__}; \
    memcpy(i686_guest_ptr(c, addr), data, sizeof(data)); } while (0)

#include "g02_cpu.h"
#include "g02_sse.h"
#include "g02_precision.h"
#include "g02_lifecycle.h"

static void query(i686_ctx_t *c, mock_t *m, uint8_t op, uint8_t modrm, uint16_t sel,
                  bool ok, uint32_t result)
{
    PUT(c, CODE, 0x0f, op, modrm, 0xcc);
    c->gpr[0] = 0xfeed1234;
    c->gpr[1] = sel;
    c->eflags |= I686_EF_CF;
    run(c, m, CODE, A32H_DEXIT_BKPT);
    CHECK(!!(c->eflags & I686_EF_ZF) == ok && (c->eflags & I686_EF_CF));
    CHECK(c->gpr[0] == (ok && op ? result : 0xfeed1234));
}

static void descriptors(i686_ctx_t *c, mock_t *m)
{
    i686_segstate_t *st = c->ldt;
    CHECK(st->ldt_bm[0] == 0xffffeu && st->host_generation == 1);
    m->invalid = true;
    CHECK(i686_bridge_sync_ldt(c) < 0 && st->ldt[1].base == CODE16 && st->ldt[2].base == STACK);
    m->invalid = false;
    query(c, m, 2, 0xc1, SEL(2), true, 0xf200);
    query(c, m, 2, 0xc1, SEL(5), true, 0xe400);
    query(c, m, 3, 0xc1, SEL(9), true, 0xabc);
    query(c, m, 3, 0xc1, SEL(3), false, 0);
    query(c, m, 2, 0xc1, SEL(10), false, 0);
    query(c, m, 3, 0xc1, 0, false, 0);
    query(c, m, 0, 0xe1, SEL(1), true, 0);
    query(c, m, 0, 0xe9, SEL(1), false, 0);
    query(c, m, 0, 0xe9, SEL(2), true, 0);
    query(c, m, 0, 0xe9, SEL(9), false, 0);
    query(c, m, 0, 0xe1, SEL(5), false, 0);
    PUT(c, CODE, 0x66,0x0f,3,0x0d,0,0,5,0,0xcc);
    PUT(c, STACK, SEL(2), 0);
    c->gpr[1] = 0xfedc0000;
    run(c, m, CODE, A32H_DEXIT_BKPT);
    CHECK(c->gpr[1] == 0xfedcffff);
    uint16_t sel, off;
    for (uint32_t i = 0; i < 8192; i++) {
        uint32_t flat = (i << 16) | 0xffff;
        CHECK(i686_seg_tile(flat, &sel, &off) && sel == SEL(i));
        CHECK((((uint32_t)sel & ~7u) << 13) + off == flat);
    }
    CHECK(!i686_seg_tile(1u << 29, &sel, &off));
    /* The host can request an incremental LDT update at a service exit. */
    m->incremental = true;
    m->action = A32H_DACT_SYNC_LDT;
    PUT(c, CODE, 0xcd,0x81);
    run(c, m, CODE, A32H_DEXIT_SVC_TRAP);
    m->action = 0;
    m->incremental = false;
    CHECK(st->host_generation == 2 && c->eip == CODE + 2);
    query(c, m, 3, 0xc1, SEL(9), true, 0x123);
    query(c, m, 3, 0xc1, SEL(2), true, 0xffff);
    m->clear = true;
    CHECK(!i686_bridge_sync_ldt(c) && st->ldt_bm[0] == 0);
    CHECK(i686_seg_tile(0x40012, &sel, &off));
    CHECK(!i686_seg_load(c, I686_SEG_DS, sel));
    PUT(c, 0x40012, 0xde,0xad,0xbe,0xef);
    PUT(c, CODE, 0x67,0xa1,0x12,0,0x67,0xa3,0x16,0,0xcc);
    run(c, m, CODE, A32H_DEXIT_BKPT);
    CHECK(c->gpr[0] == 0xefbeadde && !memcmp(i686_guest_ptr(c, 0x40012),
                                               i686_guest_ptr(c, 0x40016), 4));
    CHECK(!i686_seg_load(c, I686_SEG_DS, 0x2b));
    m->clear = false;
    CHECK(!i686_bridge_sync_ldt(c));
}

static void fault(i686_ctx_t *c, mock_t *m, unsigned vector, unsigned err)
{
    uint32_t sp = c->gpr[4];
    run(c, m, CODE, A32H_DEXIT_FAULT);
    CHECK(m->trap.x86_trapno == vector && m->trap.x86_errcode == err);
    CHECK(c->eip == CODE && c->gpr[4] == sp);
}

static void gates(i686_ctx_t *c, mock_t *m)
{
    uint8_t *args = i686_guest_ptr(c, SP);
    for (unsigned i = 0; i < 124; i++) args[i] = (uint8_t)(i + 1);
    for (unsigned i = 5; i <= 6; i++) {
        PUT(c, CODE, 0x9a,0,0,0,0,SEL(i),0);
        run(c, m, CODE, A32H_DEXIT_SVC_TRAP);
        CHECK(m->trap.trap_vector == 0xff && m->trap.trap_cookie == (i == 5 ? 123u : 456u));
        CHECK(m->cpu.gate_arg_bytes == (i == 5 ? 6u : 124u));
        CHECK(!memcmp(m->cpu.gate_args, args, m->cpu.gate_arg_bytes));
        CHECK(c->eip == CODE + 7 && c->gpr[4] == SP);
    }
    CHECK(!i686_seg_load(c, I686_SEG_SS, SEL(8)));
    fault(c, m, 12, 0);
    /* Two readable words followed by a stack limit fault. Even the
     * unused bytes of the trap snapshot must stay clear. */
    const uint8_t empty[sizeof(m->cpu.gate_args)] = {0};
    PUT(c, STACK, 1,2,3,4,5,6,7,8);
    c->gpr[4] = 0;
    fault(c, m, 12, 0);
    CHECK(!m->cpu.gate_arg_bytes && !memcmp(m->cpu.gate_args, empty, sizeof(empty)));
    CHECK(!i686_seg_load(c, I686_SEG_SS, 0x2b));
    c->gpr[4] = 0x8fffc;
    PUT(c, 0x8fffc, 5,6,7,8);
    fault(c, m, 14, 4);
    CHECK(m->trap.fault_va == 0x90000 && !m->cpu.gate_arg_bytes &&
          !memcmp(m->cpu.gate_args, empty, sizeof(empty)));
    c->gpr[4] = SP;
    PUT(c, CODE, 0x9a,0,0,0,0,SEL(7),0);
    fault(c, m, 11, SEL(7) & ~3u);
    CHECK(m->trap.fault_selector == SEL(7));
    PUT(c, CODE, 0x9a,0,0,0,0,SEL(11),0);
    fault(c, m, 13, SEL(11) & ~3u);
    /* Both inaccessible and absent. Privilege wins over presence. */
    PUT(c, CODE, 0x9a,0,0,0,0,SEL(12),0);
    fault(c, m, 13, SEL(12) & ~3u);
    CHECK(m->trap.fault_selector == SEL(12));
    /* Present gates to absent targets. Wrong DPL and data both give
     * #GP(target). Eligible code gives #NP before the offset check. */
    for (unsigned i = 13; i <= 15; i++) {
        PUT(c, CODE, 0x9a,0,0,0,0,SEL(i),0);
        fault(c, m, i == 15 ? 11 : 13, SEL(i + 3) & ~3u);
        CHECK(m->trap.fault_selector == SEL(i + 3) && m->cpu.seg_sel[I686_SEG_CS] == 0x23);
    }
    PUT(c, CODE, 0xea,0,1,0,0,SEL(1),0);
    fault(c, m, 13, 0);
    PUT(c, CODE, 0xa1,0,0,9,0);
    fault(c, m, 14, 4);
    CHECK(m->trap.fault_va == 0x90000 && !m->trap.fault_is_prot &&
          m->trap.fault_kind == A32H_DFAULT_READ);
    PUT(c, CODE, 0xa3,0,0,8,0);
    fault(c, m, 14, 7);
    CHECK(m->trap.fault_va == 0x80000 && m->trap.fault_is_prot &&
          m->trap.fault_kind == A32H_DFAULT_WRITE);
    run(c, m, STACK, A32H_DEXIT_FAULT);
    CHECK(m->trap.fault_kind == A32H_DFAULT_EXEC && m->trap.x86_errcode == 21);
    PUT(c, CODE, 0xcd,0x80);
    fault(c, m, 13, 0);
    PUT(c, CODE, 0x0f,0x0b);
    run(c, m, CODE, A32H_DEXIT_ILLEGAL);
    CHECK(m->trap.x86_trapno == 6);
}

static void repeated_faults(i686_ctx_t *c, mock_t *m)
{
    /* REP MOVSB crosses the ES limit. Widen ES, change the bytes already
     * copied and resume at the saved PC. Replaying them would be visible. */
    CHECK(!i686_seg_load(c, I686_SEG_ES, SEL(8)));
    PUT(c, CODE, 0xf3,0xa4,0xcc);
    PUT(c, FS, 1,2,3,4);
    PUT(c, STACK + 6, 0,0,0,0);
    c->gpr[1] = 4;
    c->gpr[6] = FS;
    c->gpr[7] = 6;
    fault(c, m, 13, 0);
    CHECK(m->cpu.gpr[1] == 2 && m->cpu.gpr[6] == FS + 2 && m->cpu.gpr[7] == 8);
    CHECK(!memcmp(i686_guest_ptr(c, STACK + 6), "\1\2\0\0", 4));
    PUT(c, FS, 9,9);
    CHECK(!i686_seg_load(c, I686_SEG_ES, SEL(2)));
    run(c, m, c->eip, A32H_DEXIT_BKPT);
    CHECK(!c->gpr[1] && c->gpr[6] == FS + 4 && c->gpr[7] == 10);
    CHECK(!memcmp(i686_guest_ptr(c, STACK + 6), "\1\2\3\4", 4));
    CHECK(!i686_seg_load(c, I686_SEG_ES, 0x2b));

    PUT(c, CODE, 0xf3,0xaa);
    c->gpr[0] = 0xab;
    c->gpr[1] = 3;
    c->gpr[7] = 0x7fffe;
    fault(c, m, 14, 7);
    CHECK(c->gpr[1] == 1 && c->gpr[7] == 0x80000);
    CHECK(!memcmp(i686_guest_ptr(c, 0x7fffe), "\xab\xab", 2));

    /* A non-string fault must still undo partial register updates.
     * POPAD loads EDI and ESI before the third slot faults. */
    PUT(c, CODE, 0x61);
    c->gpr[4] = 0x8fff8;
    uint32_t saved[8];
    memcpy(saved, c->gpr, sizeof(saved));
    fault(c, m, 14, 4);
    CHECK(!memcmp(m->cpu.gpr, saved, sizeof(saved)));
    c->gpr[4] = SP;
}

static void transfer_faults(i686_ctx_t *c, mock_t *m)
{
    CHECK(!i686_seg_load(c, I686_SEG_CS, SEL(1)));
    /* The active CS ends at 0xff. All four targets are 0x100. */
    PUT(c, CODE16, 0xe8,0xfd,0);
    PUT(c, CODE16 + 8, 0xff,0xd0);
    PUT(c, CODE16 + 16, 0xc3);
    PUT(c, CODE16 + 24, 0xc2,8,0);
    PUT(c, SP - 2, 0xde,0xad,0,1);
    c->gpr[0] = 0x100;
    for (unsigned ip = 0; ip <= 24; ip += 8) {
        run(c, m, ip, A32H_DEXIT_FAULT);
        CHECK(m->trap.x86_trapno == 13 && m->trap.x86_errcode == 0);
        CHECK(m->cpu.eip == ip && m->cpu.gpr[4] == SP);
        CHECK(!memcmp(i686_guest_ptr(c, SP - 2), "\xde\xad\0\1", 4));
    }
    CHECK(!i686_seg_load(c, I686_SEG_CS, 0x23));
    /* IRETD must validate the full offset even for a D=0 target. */
    PUT(c, CODE, 0xcf);
    PUT(c, SP, 0,0,1,0, SEL(1),0,0,0, 2,4,0,0);
    c->eflags = 0x203;
    fault(c, m, 13, 0);
    CHECK(m->cpu.seg_sel[I686_SEG_CS] == 0x23 && !m->cpu.seg_base[I686_SEG_CS] &&
          m->cpu.cs_d && m->cpu.eflags == 0x203);
    c->gpr[4] = 0x8fff8;
    PUT(c, 0x8fff8, 0,0,0,0, SEL(1),0,0,0);
    fault(c, m, 14, 4);
    CHECK(m->trap.fault_va == 0x90000 && m->cpu.seg_sel[I686_SEG_CS] == 0x23 &&
          m->cpu.cs_d && m->cpu.eflags == 0x203);
    c->gpr[4] = SP;
    PUT(c, SP, 0x40,0,0,0);
    PUT(c, CODE16 + 0x40, 0xcc);
    run(c, m, CODE, A32H_DEXIT_BKPT);
    CHECK(!c->cs_d && c->eip == 0x41 && c->gpr[4] == SP + 12 && c->eflags == 0x602); /* CPL3 retains IF. */
    CHECK(!i686_seg_load(c, I686_SEG_CS, 0x23));
    c->eflags = 0x203;
    c->gpr[4] = SP;
}

static void enter_faults(i686_ctx_t *c, mock_t *m)
{
    const uint8_t guard[] = {1,2,3,4,5,6,7,8};
    /* The second display read falls below the mapped window. */
    PUT(c, CODE, 0xc8,0,0,3);
    memcpy(i686_guest_ptr(c, SP - 8), guard, sizeof(guard));
    c->gpr[5] = CODE + 4;
    fault(c, m, 14, 4);
    CHECK(m->trap.fault_va == CODE - 4 && c->gpr[5] == CODE + 4);
    CHECK(!memcmp(i686_guest_ptr(c, SP - 8), guard, sizeof(guard)));

    /* A final push or just the local allocation reaches a read-only page. */
    c->gpr[4] = 0x40008;
    c->gpr[5] = SP;
    memcpy(i686_guest_ptr(c, 0x40000), guard, sizeof(guard));
    PUT(c, CODE, 0xc8,0,0,2);
    fault(c, m, 14, 7);
    CHECK(m->trap.fault_va == 0x3fffc && c->gpr[5] == SP);
    CHECK(!memcmp(i686_guest_ptr(c, 0x40000), guard, sizeof(guard)));
    PUT(c, CODE, 0xc8,8,0,0);
    fault(c, m, 14, 7);
    CHECK(m->trap.fault_va == 0x3fffc && c->gpr[5] == SP);
    CHECK(!memcmp(i686_guest_ptr(c, 0x40000), guard, sizeof(guard)));

    CHECK(!i686_seg_load(c, I686_SEG_SS, SEL(8)));
    c->gpr[4] = 0xabcd0008;
    c->gpr[5] = 8;
    memcpy(i686_guest_ptr(c, STACK), guard, sizeof(guard));
    PUT(c, CODE, 0xc8,0,0,2);
    fault(c, m, 12, 0);
    CHECK(c->gpr[5] == 8 && !memcmp(i686_guest_ptr(c, STACK), guard, sizeof(guard)));

    /* SS.B=0 wraps slot starts, but a dword at fffe extends to 10001.
     * Exercise both directions of the false alias and a real overlap. */
    CHECK(!i686_seg_load(c, I686_SEG_SS, SEL(19)));
    PUT(c, CODE, 0xc8,0,0,2,0xcc);
    c->gpr[4] = 0xabcd0004;
    c->gpr[5] = 2;
    PUT(c, STACK + 0xfffe, 1,2,3,4);
    run(c, m, CODE, A32H_DEXIT_BKPT);
    CHECK(c->gpr[4] == 0xabcdfff8 && c->gpr[5] == 0xabcd0000);
    CHECK(!memcmp(i686_guest_ptr(c, STACK + 0xfffc), "\x01\x02\x03\x04", 4));
    c->gpr[4] = 2;
    c->gpr[5] = 4;
    PUT(c, STACK, 5,6,7,8);
    run(c, m, CODE, A32H_DEXIT_BKPT);
    CHECK(!memcmp(i686_guest_ptr(c, STACK + 0xfffa), "\x05\x06\x07\x08", 4));
    c->gpr[4] = 2;
    c->gpr[5] = 0x12340003;
    PUT(c, STACK + 0x10002, 9);
    run(c, m, CODE, A32H_DEXIT_BKPT);
    CHECK(!memcmp(i686_guest_ptr(c, STACK + 0xfffa), "\x00\x34\x12\x09", 4));
    CHECK(!i686_seg_load(c, I686_SEG_SS, 0x2b));

    /* Each overlapping display read must observe the previous push. */
    c->gpr[4] = c->gpr[5] = SP;
    PUT(c, CODE, 0xc8,4,0,3,0xcc);
    run(c, m, CODE, A32H_DEXIT_BKPT);
    const uint32_t frame[] = {SP - 4, SP, SP, SP};
    CHECK(c->gpr[4] == SP - 20 && c->gpr[5] == SP - 4);
    CHECK(!memcmp(i686_guest_ptr(c, SP - 16), frame, sizeof(frame)));
    c->gpr[4] = SP;
}

static void wrap(i686_ctx_t *c, mock_t *m)
{
    CHECK(!i686_seg_load(c, I686_SEG_SS, SEL(2)));
    CHECK(!i686_seg_load(c, I686_SEG_CS, SEL(1)));
    CHECK(!c->cs_d && !c->ss_b && !i686_seg_dbt_eligible(c));
    c->gpr[4] = 0xa55a0000;
    c->gpr[5] = 0xfede0001;
    /* PUSH AX, POP BX, ENTER 4,0, LEAVE, CALL near, INT3, RET. */
    PUT(c, CODE16, 0x50,0x5b,0xc8,4,0,0,0xc9,0xe8,1,0,0xcc,0xc3);
    run(c, m, 0, A32H_DEXIT_BKPT);
    CHECK(c->gpr[4] == 0xa55a0000 && c->gpr[5] == 0xfede0001 && c->eip == 11);
    PUT(c, CODE16, 0xc2,4,0,0xcc);
    PUT(c, STACK + 0xfffe, 3,0);
    c->gpr[4] = 0xa55afffe;
    run(c, m, 0, A32H_DEXIT_BKPT);
    CHECK(c->gpr[4] == 0xa55a0004);
    CHECK(!i686_seg_load(c, I686_SEG_SS, 0x2b));
    CHECK(!i686_seg_load(c, I686_SEG_CS, 0x23));
    c->gpr[4] = SP;
}

static void thunk(i686_ctx_t *c, i686_ctx_t *peer, mock_t *m)
{
    /* INC EAX, CALL 386 gate, INT 81. In the 16-bit target CALL a
     * 286 gate, then use operand override for the outer 32-bit RETF. */
    PUT(c, CODE, 0x40,0x9a,0,0,0,0,SEL(3),0,0xcd,0x81);
    PUT(c, CODE16, 0x9a,0,0,SEL(4),0,0x66,0xcb);
    PUT(c, CODE16 + 0x20, 0x41,0xcb);
    memcpy(peer->gpr, c->gpr, sizeof(c->gpr));
    peer->eflags = c->eflags;
    c->gpr[0] = peer->gpr[0] = 0;
    c->gpr[1] = peer->gpr[1] = 0;
#ifndef I686RT_NO_DBT
    peer->engine = I686_ENGINE_DBT;
    CHECK(i686_seg_dbt_eligible(peer));
    /* Observe this block directly before allowing interpreter fallback. */
    peer->eip = CODE;
    uint64_t before = peer->blocks_executed;
    CHECK(i686_dbt_run(peer) == I686_EXIT_UNDEF);
    CHECK(peer->blocks_executed == before + 1 && peer->eip == CODE + 1 &&
          peer->gpr[0] == 1 && peer->gpr[4] == SP);
    peer->gpr[0] = 0;
    peer->eflags = c->eflags;
    peer->lazy_op = I686_FOP_NONE;
#endif
    for (unsigned i = 1; i <= 100000; i++) {
        run(c, m, CODE, A32H_DEXIT_SVC_TRAP);
        CHECK(c->gpr[4] == SP && c->eip == CODE + 10 && c->cs_d);
        CHECK(c->gpr[0] == i && c->gpr[1] == (i & 0xffffu));
        run(peer, m, CODE, A32H_DEXIT_SVC_TRAP);
        CHECK(peer->eip == c->eip && peer->eflags == c->eflags && peer->cs_d);
        CHECK(!memcmp(peer->gpr, c->gpr, sizeof(c->gpr)));
    }
#ifndef I686RT_NO_DBT
    puts("100000 thunk round-trips, ESP drift 0, DIFFTEST: EQUAL");
#else
    puts("100000 interpreter thunk round-trips, ESP drift 0");
#endif
}

#ifndef I686RT_NO_DBT
static void dbt_string_faults(i686_ctx_t *c, mock_t *m)
{
    /* Preserve a committed prefix and force real host protection faults
     * at the translated stores. Use separate PCs to keep both blocks. */
    uint32_t pc = CODE + 0x4000;
    PUT(c, pc, 0xba,1,0,0,0, 0xaa,0xcc);           /* MOV EDX,1 + STOSB */
    PUT(c, pc + 16, 0xba,2,0,0,0, 0xa5,0xcc);      /* MOV EDX,2 + MOVSD */
    CHECK(!mprotect(i686_guest_ptr(c, 0x80000), 0x10000, PROT_READ));
    CHECK(c->engine == I686_ENGINE_DBT && i686_seg_dbt_eligible(c));
    c->gpr[6] = FS;
    c->gpr[7] = 0x80000;
    for (unsigned i = 0; i < 2; i++, pc += 16) {
        /* Split the MOVSD load and store across the ring boundary. */
        const dbt_mem_site_t filler = {0};
        if (i) {
            size_t n = I686_AOT_SITE_RING - 1 - i686_aot_ring_count() % I686_AOT_SITE_RING;
            for (size_t j = 0; j < n; j++) i686_aot_note_stack_site(&filler);
        }
        size_t start = i686_aot_ring_count();
        run(c, m, pc, A32H_DEXIT_FAULT);
        CHECK(m->cpu.eip == pc + 5 && m->cpu.gpr[2] == i + 1);
        CHECK(m->cpu.gpr[6] == FS && m->cpu.gpr[7] == 0x80000);
        CHECK(m->trap.fault_va == 0x80000 && m->trap.x86_trapno == 14 &&
              m->trap.fault_kind == A32H_DFAULT_WRITE && m->trap.x86_errcode == 7);
        dbt_mem_site_t store;
        CHECK(i686_aot_ring_at(start + i, &store));
        CHECK((store.flags & I686_SITE_STORE) && store.guest_pc_delta == 5 &&
              store.width == (i ? 4 : 1));
        if (i) {
            dbt_mem_site_t load;
            CHECK(i686_aot_ring_at(start, &load));
            CHECK(!(load.flags & I686_SITE_STORE) && load.guest_pc_delta == 5 &&
                  load.width == 4 && load.host_insn_offset < store.host_insn_offset &&
                  load.cont_insn_offset <= store.seq_start_offset);
            /* Recycle both slots, then fault in the cached block again. */
            for (size_t j = 0; j < I686_AOT_SITE_RING; j++) i686_aot_note_stack_site(&filler);
            CHECK(!i686_aot_ring_at(start, NULL) && !i686_aot_ring_at(start + 1, NULL));
            uint64_t compiled = c->wx_transitions;
            run(c, m, pc, A32H_DEXIT_FAULT);
            CHECK(c->wx_transitions == compiled && m->cpu.eip == pc + 5 &&
                  m->trap.fault_va == 0x80000 && m->trap.x86_trapno == 14 &&
                  m->trap.fault_kind == A32H_DFAULT_WRITE && m->trap.x86_errcode == 7);
            /* The same MOVS block now faults before reaching the store. */
            c->gpr[6] = 0x90000;
            run(c, m, pc, A32H_DEXIT_FAULT);
            CHECK(m->cpu.eip == pc + 5 && m->trap.fault_va == 0x90000 &&
                  m->trap.x86_trapno == 14 && m->trap.x86_errcode == 4 &&
                  m->trap.fault_kind == A32H_DFAULT_READ);
        }
    }
    CHECK(!mprotect(i686_guest_ptr(c, 0x80000), 0x10000, PROT_READ | PROT_WRITE));
}
#endif

static void tls(i686_ctx_t *c, i686_ctx_t *peer, mock_t *m, uint8_t vector)
{
    uint32_t pc = CODE + (vector == 0x63 ? 0xc000 : 0x8000);
    /* MOV EAX, FS:[0]; MOV GS:[4], EAX; MOV ECX, GS:[4]; INT vector */
    PUT(c, pc, 0x64,0x8b,5,0,0,0,0,0x65,0x89,5,4,0,0,0,
        0x65,0x8b,0x0d,4,0,0,0,0xcd,vector,0x0f,0x34);
    PUT(c, FS, 1,2,3,4);
    PUT(c, FS + 16, 5,6,7,8);
    m->null_tls = true;
    m->new_fs = FS + 16;
    m->new_gs = GS + 16;
    run(c, m, pc, A32H_DEXIT_SVC_TRAP);
    CHECK(m->trap.trap_vector == vector && m->trap.tid == 42);
    CHECK(m->cpu.eip == pc + 21 && c->eip == pc + 23);
    CHECK(m->cpu.tls_fs_base == FS && m->cpu.tls_gs_base == GS);
    CHECK(c->gpr[1] == 0x04030201);
    CHECK(c->seg_sel[I686_SEG_FS] == 0x33 && c->seg_sel[I686_SEG_GS] == 0x3b);
    m->new_fs = FS;
    m->new_gs = GS;
    run(c, m, pc, A32H_DEXIT_SVC_TRAP);
    CHECK(m->cpu.tls_fs_base == FS + 16 && m->cpu.tls_gs_base == GS + 16);
    CHECK(c->gpr[1] == 0x08070605 && !memcmp(i686_guest_ptr(c, GS + 20),
                                            i686_guest_ptr(c, FS + 16), 4));
    m->new_fs = m->new_gs = 0;
    m->null_tls = false;
#ifndef I686RT_NO_DBT
    peer->engine = I686_ENGINE_DBT;
#endif
    m->redirect = pc + 100;
    m->new_gs = GS + 32;
    m->action = A32H_DACT_FLUSH_ICACHE;
    m->flush = pc;
    run(peer, m, pc, A32H_DEXIT_SVC_TRAP);
    CHECK(m->trap.tid == 43 && m->trap.trap_vector == vector);
    CHECK(m->cpu.tls_fs_base == FS + 16 && m->cpu.tls_gs_base == GS + 16);
    CHECK(peer->gpr[1] == 0x08070605 && peer->eip == pc + 100);
    CHECK(c->seg_base[I686_SEG_GS] == GS && peer->seg_base[I686_SEG_GS] == GS + 32);
    m->redirect = m->new_gs = m->action = 0;
    /* A host patch followed by the requested invalidation must execute
     * fresh bytes even at the same PC. Write through the host data view. */
    CHECK(!mprotect(i686_guest_ptr(c, pc), 0x4000, PROT_READ | PROT_WRITE));
    PUT(c, pc, 0xb8,0x78,0x56,0x34,0x12,0xcd,vector);
    CHECK(!mprotect(i686_guest_ptr(c, pc), 0x4000, PROT_READ));
    run(peer, m, pc, A32H_DEXIT_SVC_TRAP);
    CHECK(peer->gpr[0] == 0x12345678 && peer->eip == pc + 7);
    if (vector == 0x63) {
        run(peer, m, pc + 23, A32H_DEXIT_SVC_TRAP);
        CHECK(m->trap.trap_vector == 0x63 && peer->eip == pc + 25);
    }
}

static void aot(i686_ctx_t *c, uint8_t *saved)
{
    uint8_t buf[128], code[] = {1, 2, 3, 4};
    size_t n = i686_aot_write_block_for(c, buf, sizeof(buf), CODE, code, sizeof(code),
                                        NULL, 0, 4);
    CHECK(n && i686_aot_read_block_for(c, buf, n, NULL, NULL, NULL, 0) == n);
    CHECK(!i686_aot_read_block(buf, n, NULL, NULL, NULL, 0));
    if (c->personality == I686_OS2) memcpy(saved, buf, n);
    else CHECK(!i686_aot_read_block_for(c, saved, n, NULL, NULL, NULL, 0));
    c->aot_personality_hash++;
    CHECK(!i686_aot_read_block_for(c, buf, n, NULL, NULL, NULL, 0));
    c->aot_personality_hash--;
}

/* A stop is consumed once. Host edits apply to the requested register
 * file only, and the next exit must show the reloaded architectural state. */
static void replies(i686_ctx_t *c, i686_ctx_t *child, mock_t *m)
{
    const uint32_t pc = CODE + 0x18000;
    int32_t status = -1;
    PUT(c, pc, 0xcc,0xcc,0xcc,0xcc);
    __atomic_store_n(&c->pending_signals, 1, __ATOMIC_SEQ_CST);
    __atomic_store_n(&c->sig_mask, 8, __ATOMIC_SEQ_CST);
    __atomic_store_n(&c->sig_sender[0], 42, __ATOMIC_SEQ_CST);
    CHECK(!i686_bridge_thread(child, c, 44, 0, 0));
    CHECK(__atomic_load_n(&child->sig_mask, __ATOMIC_SEQ_CST) == 8);
    CHECK(!__atomic_load_n(&child->sig_sender[0], __ATOMIC_SEQ_CST));
    __atomic_store_n(&c->sig_mask, 0, __ATOMIC_SEQ_CST);
    __atomic_store_n(&c->sig_sender[0], 0, __ATOMIC_SEQ_CST);
    CHECK(!__atomic_load_n(&child->pending_signals, __ATOMIC_SEQ_CST));
    CHECK(i686_seg_load(child, I686_SEG_FS, 0x33) == I686_SEG_F_NP);
    CHECK(i686_seg_load(child, I686_SEG_GS, 0x3b) == I686_SEG_F_NP);
    i686_bridge_close(child);
    CHECK(c->seg_base[I686_SEG_FS] == FS && c->seg_base[I686_SEG_GS] == GS);

    m->redirect = pc;
    m->action = A32H_DACT_DELIVER_SIGNAL;
    m->edit_state = true;
    m->dirty = A32H_DSTATE_FP_DIRTY;
    run(c, m, CODE, A32H_DEXIT_INTERRUPT);
    CHECK(c->eip == pc);
    m->redirect = m->action = 0;
    m->dirty = A32H_DSTATE_VEC_DIRTY;
    CHECK(!i686_bridge_run(c, &status) && m->trap.exit_reason == A32H_DEXIT_BKPT);
    CHECK(m->cpu.eip == pc + 1 && m->cpu.fcw == 0x077f && m->cpu.fsw == (7u << 11));
    CHECK(m->cpu.ftw == 0x3fff && m->cpu.fop == 0x123 && m->cpu.st[0][7] == 0x80 &&
          m->cpu.st[0][8] == 0xff && m->cpu.st[0][9] == 0x3f);
    CHECK(m->cpu.mxcsr == 0x1f80 && m->cpu.xmm[7][15] == 0);
    m->edit_state = false;
    CHECK(!i686_bridge_run(c, &status) && m->trap.exit_reason == A32H_DEXIT_BKPT);
    CHECK(m->cpu.mxcsr == 0x3f80 && m->cpu.xmm[7][15] == 0x5a);

    m->bad_ptr = true;
    CHECK(i686_bridge_run(c, &status) < 0);
    CHECK(i686_bridge_thread_exit(c, 0) < 0);
    m->bad_ptr = false;
    m->action = A32H_DACT_SYNC_VM_PROT | A32H_DACT_FLUSH_ICACHE;
    m->prot = 1;
    m->flush = UINT32_MAX - 7;
    CHECK(i686_bridge_run(c, &status) < 0);
    /* Reject the overflowing flush before it can change protections. */
    PUT(c, pc, 0xa3,0,0,4,0,0xcc); /* MOV [0x40000], EAX; INT3 */
    m->action = A32H_DACT_SYNC_VM_PROT;
    run(c, m, pc, A32H_DEXIT_BKPT);
    m->prot = 3;
    run(c, m, pc, A32H_DEXIT_FAULT);
    CHECK(m->trap.x86_trapno == 14 && m->trap.x86_errcode == 7 &&
          m->trap.fault_va == 0x40000 && c->eip == pc);
    m->action = 0;
    CHECK(!i686_bridge_run(c, &status) && m->trap.exit_reason == A32H_DEXIT_BKPT);
}

static void reboot(i686_ctx_t *c)
{
    mock_t m = {.features = A32H_X86_FEAT_HAIKU_INT63, .omit_last = true};
    const uint32_t pc = CODE + 0x18000;
    CHECK(!i686_bridge_boot(c, handler, &m));
    /* The host mapping survives. The previous image's BOOT permissions
     * must not make a page absent from this BOOT readable. */
    PUT(c, pc, 0xa1,0,0,8,0,0xcc);
    run(c, &m, pc, A32H_DEXIT_FAULT);
    CHECK(m.trap.x86_trapno == 14 && m.trap.fault_va == 0x80000 && !m.trap.fault_is_prot);
    CHECK(m.cpu.fop == 0 && m.cpu.ftw == 0xffff && m.cpu.st[7][7] == 0);
    i686_bridge_close(c);
}

int main(int argc, char **argv)
{
    static i686_ctx_t cpu, peer;
    uint8_t saved[128] = {0};
    CHECK(argc == 2 && !strcmp(argv[1], "--difftest"));
    CHECK(!i686_vm32_init(&cpu, UINT64_MAX));
    CHECK(!mprotect(i686_guest_ptr(&cpu, CODE), 0x70000, PROT_READ | PROT_WRITE));
    linux_precision(&cpu);
    lifecycle(&cpu);
    i686_seg_init(&peer);
    CHECK(peer.ldt && ((i686_segstate_t *)peer.ldt)->ldt_bm[0] == UINT32_MAX);
    free(peer.ldt);
    memset(&peer, 0, sizeof(peer));
    mock_t setup = {.features = A32H_X86_FEAT_HAIKU_INT63};
    CHECK(!i686_bridge_boot(&cpu, handler, &setup));
    replies(&cpu, &peer, &setup);
    i686_bridge_close(&cpu);
    reboot(&cpu);
    for (unsigned i = 0; i < 2; i++) {
        mock_t m = {.features = i ? A32H_X86_FEAT_HAIKU_INT63 :
                    A32H_X86_FEAT_OS2_TRAP_GATE | A32H_X86_FEAT_OS2_TILED_512M};
        CHECK(!i686_bridge_boot(&cpu, handler, &m));
        CHECK(!i686_bridge_thread(&peer, &cpu, 43, FS + 16, GS + 16));
        CHECK(cpu.ldt == peer.ldt);
        aot(&cpu, saved);
        if (!i) {
            bridge_protection(&cpu, &peer, &m);
            low_ldt_cycle(&cpu, false);
            descriptors(&cpu, &m);
            gates(&cpu, &m);
            repeated_faults(&cpu, &m);
            transfer_faults(&cpu, &m);
            enter_faults(&cpu, &m);
            wrap(&cpu, &m);
            g02_legacy(&cpu, &m);
            g02_x87(&cpu, &m);
            g02_sse(&cpu, &m);
#ifndef I686RT_NO_DBT
            dbt_precision(&peer, &m);
            g02_dbt_cpu(&peer, &m);
#endif
            thunk(&cpu, &peer, &m);
#ifndef I686RT_NO_DBT
            dbt_string_faults(&peer, &m);
#endif
        }
        tls(&cpu, &peer, &m, i ? 0x63 : 0x81);
        int32_t status = 0;
        __atomic_store_n(&cpu.pending_signals, 1, __ATOMIC_SEQ_CST);
        m.action = A32H_DACT_EXIT_THREAD;
        CHECK(i686_bridge_run(&cpu, &status) == 1 && status == 37);
        CHECK(m.trap.exit_reason == A32H_DEXIT_INTERRUPT);
        CHECK(!__atomic_load_n(&cpu.pending_signals, __ATOMIC_SEQ_CST));
        CHECK(!i686_bridge_thread_exit(&peer, 37));
        CHECK(m.trap.exit_reason == A32H_DEXIT_THREAD_EXIT && m.trap.tid == 43);
        i686_bridge_close(&peer);
        i686_bridge_close(&cpu);
        CHECK(!cpu.seg_base[I686_SEG_GS] && !peer.seg_base[I686_SEG_FS]);
    }
    i686_vm32_fini(&cpu);
    CHECK(!munmap(i686_guest_ptr(&cpu, 0), 1ULL << 32));
    puts("G02-I686 OK");
    return 0;
}
