/*
 * Fault precision across the Linux interpreter and G02 DBT.
 * Copyright 2026 Moritz Angermann <moritz@zw3rk.com>, zw3rk pte. ltd.
 * SPDX-License-Identifier: Apache-2.0
 */
#include <setjmp.h>

extern long i686_ldt_clone_settls(i686_ctx_t *, uint32_t);
extern void i686_fault_arm(sigjmp_buf *);
extern void i686_fault_disarm(void);
extern void i686_host_faults_install(void);
#ifndef I686RT_NO_DBT
#include "dbt/emit.h"
extern uint64_t i686_fault_host_pc(void);
#endif

/* Observe the handler's own state, before either engine applies rollback.
 * Bridge delivery otherwise restores all GPRs and hides a partial POPAD. */
static int linux_step(i686_ctx_t *c, uint32_t pc)
{
    sigjmp_buf jb;
    c->eip = pc;
    c->exit_arg = 0;
    if (sigsetjmp(jb, 1)) {
        i686_fault_disarm();
        i686_vm32_exec_leave();
        return I686_EXIT_FAULT;
    }
    i686_fault_arm(&jb);
    int r = i686_interp_step(c);
    i686_fault_disarm();
    return r;
}

#define EXPECT(id, cond) do { if (!(cond)) { \
    fprintf(stderr, "%s line %d: %s\n", id, __LINE__, #cond); errors++; \
} } while (0)

#include "g02_protection.h"

static void low_ldt_cycle(i686_ctx_t *c, bool reserved)
{
    i686_segstate_t *st = c->ldt;
    unsigned errors = 0;
    uint32_t before = st->ldt_bm[0];
    CHECK(!!(before & (1u << 25)) == reserved);
    PUT(c, STACK, 25,0,0,0, 0,0,5,0, 7,0,0,0, 1,0,0,0);
    CHECK(!i686_sys_modify_ldt(c, 0x11, STACK, 16));
    CHECK((st->ldt_bm[0] & (1u << 25)) && (st->ldt[25].flags & I686_DESC_PRESENT));
    PUT(c, STACK + 12, 0x20);
    CHECK(!i686_sys_modify_ldt(c, 0x11, STACK, 16));
    EXPECT("M13", st->ldt_bm[0] == before && !(st->ldt[25].flags & I686_DESC_PRESENT));
    CHECK(!errors);
}

static void linux_precision(const i686_ctx_t *window)
{
    static i686_ctx_t state;
    i686_ctx_t *c = &state;
    unsigned errors = 0;
    c->guest_base = window->guest_base;
    i686_interp_init_all();
    i686_host_faults_install();
    i686_seg_init(c);
    i686_segstate_t *st = c->ldt;
    CHECK(st && !i686_seg_load(c, I686_SEG_CS, 0x23));
    CHECK(!i686_seg_load(c, I686_SEG_SS, 0x2b) && !i686_seg_load(c, I686_SEG_ES, 0x2b));
    c->gpr[4] = SP;
    PUT(c, SP, 1,2,3,4, 0,0,0,0);
    PUT(c, CODE, 0x8f,0x04,0x24);
    EXPECT("M02", !linux_step(c, CODE) && c->gpr[4] == SP + 4 &&
           !memcmp(i686_guest_ptr(c, SP), i686_guest_ptr(c, SP + 4), 4));
    PUT(c, CODE, 0xd7);
    c->gpr[3] = SP;
    EXPECT("M03", linux_step(c, CODE) == I686_EXIT_FAULT && c->exit_arg == 13 && c->eip == CODE);
    CHECK(!i686_seg_load(c, I686_SEG_DS, 0x2b));
    PUT(c, 0x8fffe, 0x8d, 0xc0);
    EXPECT("M06", linux_step(c, 0x8fffe) == I686_EXIT_UNDEF && c->eip == 0x8fffe);
    PUT(c, CODE, 0x61);
    c->gpr[4] = 0x8fffc;
    PUT(c, 0x8fffc, 1,2,3,4);
    uint32_t saved[8];
    memcpy(saved, c->gpr, sizeof(saved));
    EXPECT("H04", linux_step(c, CODE) == I686_EXIT_FAULT && c->eip == CODE &&
           !memcmp(saved, c->gpr, sizeof(saved)));
    c->gpr[4] = SP;
    PUT(c, SP, 1,0,2,0,3,0,0xee,0xff,4,0,5,0,6,0,7,0);
    PUT(c, CODE, 0x66,0x61);
    EXPECT("H04", !linux_step(c, CODE) && c->gpr[4] == SP + 16 &&
           c->gpr[7] == 1 && c->gpr[6] == 2 && c->gpr[5] == 3 &&
           c->gpr[3] == 0x50004 && c->gpr[2] == 5 && c->gpr[1] == 6 && c->gpr[0] == 7);
    PUT(c, CODE, 0xea,0x80,0,2,0,0x20,0);
    EXPECT("M04", !linux_step(c, CODE) && c->eip == CODE + 0x80 && c->seg_sel[I686_SEG_CS] == 0x23);
    c->gpr[4] = SP;
    PUT(c, CODE, 0xcb);
    PUT(c, SP, 4,0,0,0,0x20,0,0,0);
    EXPECT("M04", linux_step(c, CODE) == I686_EXIT_FAULT && c->exit_arg == 13 &&
           c->gpr[4] == SP && c->eip == CODE);
    c->eflags = I686_EF_ID | I686_EF_IF | 2;
    PUT(c, SP, 4,0,0x23,0,1,0x30);
    PUT(c, CODE, 0x66,0xcf);
    EXPECT("M05", !linux_step(c, CODE) && c->eip == 4 && c->gpr[4] == SP + 6 &&
           c->eflags == (I686_EF_ID | I686_EF_IF | 3));
    c->eflags = I686_EF_IOPL | I686_EF_IF | 2;
    c->gpr[4] = SP;
    PUT(c, SP, 4,0,0,0,0x23,0,0,0,2,0,0,0);
    PUT(c, CODE, 0xcf);
    EXPECT("M05", !linux_step(c, CODE) && c->eflags == (I686_EF_IOPL | 2));

    st->ldt[1] = (i686_desc_t){CODE16, 7, 0x1b, 3, 0, I686_DESC_PRESENT};
    CHECK(!i686_seg_load(c, I686_SEG_CS, SEL(1)));
    PUT(c, CODE16 + 6, 0xb8,1,0);
    EXPECT("H03", linux_step(c, 6) == I686_EXIT_FAULT && c->exit_arg == 13 && c->eip == 6);
    c->eflags = I686_EF_ZF | 2;
    const uint8_t branch[] = {0xeb,0x74,0xe2};
    for (unsigned i = 0; i < sizeof(branch); i++) {
        PUT(c, CODE16, branch[i],6);
        c->gpr[1] = 2;
        EXPECT("H03", linux_step(c, 0) == I686_EXIT_FAULT && c->exit_arg == 13 &&
               !c->eip && c->gpr[1] == 2);
    }
    st->ldt[1].limit = 0xffff;
    for (unsigned i = 0; i < 2; i++) {
        PUT(c, CODE16 + 0xfffc, 0xe2 + i,4);
        c->gpr[1] = 0xf0000000 | (i ? 0 : 2);
        EXPECT("M01", !linux_step(c, 0xfffc) && c->eip == 2 &&
               c->gpr[1] == (0xf0000000 | (i ? 0 : 1)));
    }
    CHECK(!i686_seg_load(c, I686_SEG_CS, 0x23));
#ifndef I686RT_NO_DBT
    /* Aligned moves use the interpreter on G02. Check the actual STR Q
     * word at each recorded site in a Linux translation. */
    PUT(c, CODE, 0x0f,0x29,0, 0x66,0x0f,0x7f,0, 0x66,0x0f,0xe7,0, 0xcc);
    uint32_t words[512];
    size_t start = i686_aot_ring_count();
    size_t bytes = i686_dbt_translate(c, CODE, (uint8_t *)words, sizeof(words));
    const uint16_t offsets[] = {0,3,7};
    for (unsigned i = 0; i < 3; i++) {
        dbt_mem_site_t site;
        CHECK(i686_aot_ring_at(start + i, &site));
        EXPECT("H02", site.guest_pc_delta == offsets[i] && (site.flags & I686_SITE_STORE) &&
               site.width == 16 && site.host_insn_offset < bytes &&
               (words[site.host_insn_offset / 4] & 0xffc00000u) == 0x3d800000u);
    }
#endif
    PUT(c, STACK, 6,0,0,0, 0,0,6,0, 3,0,0,0, 1,0,0,0);
    CHECK(!i686_sys_set_thread_area(c, STACK));
    CHECK(!i686_seg_load(c, I686_SEG_FS, 0x33) && !i686_seg_load(c, I686_SEG_GS, 0x2b));
    EXPECT("H01", !i686_seg_dbt_eligible(c));
    PUT(c, CODE, 0x64,0x8b,0x08); /* MOV ECX,FS:[EAX] */
    PUT(c, FS, 0x78,0x56,0x34,0x12);
    c->gpr[0] = 0;
    EXPECT("H01", !linux_step(c, CODE) && c->gpr[1] == 0x12345678);
    c->gpr[0] = 1;
    EXPECT("H01", linux_step(c, CODE) == I686_EXIT_FAULT && c->exit_arg == 13 &&
           c->eip == CODE && c->gpr[1] == 0x12345678);
    PUT(c, STACK + 6, 7);
    CHECK(!i686_sys_set_thread_area(c, STACK));
    EXPECT("M12", c->seg_base[I686_SEG_FS] == GS && !c->seg_base[I686_SEG_GS]);
    PUT(c, STACK + 6, 6);
    CHECK(!i686_ldt_clone_settls(c, STACK));
    EXPECT("M12", c->seg_base[I686_SEG_FS] == FS && c->seg_sel[I686_SEG_GS] == 0x2b &&
           !c->seg_base[I686_SEG_GS]);
    /* A segment restored from a sigcontext may have no backing GDT entry. */
    c->seg_sel[I686_SEG_FS] = 0x43;
    c->seg_base[I686_SEG_FS] = 0;
    c->gpr[0] = SP;
    EXPECT("H01", linux_step(c, CODE) == I686_EXIT_FAULT && c->exit_arg == 13 &&
           !c->exit_dest && c->eip == CODE);
    low_ldt_cycle(c, true);
    errors += linux_protection(c);
    free(c->ldt);
    CHECK(!errors);
}

#ifndef I686RT_NO_DBT
static void dbt_precision(i686_ctx_t *c, mock_t *m)
{
    unsigned errors = 0;
    uint32_t pc = CODE + 0x1c000;
    PUT(c, pc, 0x64,0x8b,0,0xcc);
    PUT(c, pc + 16, 0x65,0x8b,0,0xcc);
    PUT(c, pc + 32, 0x8d,0xc0,0xcc);
    PUT(c, pc + 48, 0x0f,0x11,0,0xcc);
    PUT(c, pc + 64, 0xf2,0x0f,0x11,0,0xcc);
    PUT(c, pc + 80, 0xf3,0x0f,0x11,0,0xcc);
    PUT(c, pc + 96, 0x66,0x0f,0x11,0,0xcc); /* MOVUPD */
    PUT(c, pc + 112, 0x66,0x0f,0xd6,0,0xcc); /* MOVQ */
    PUT(c, pc + 128, 0x0f,0xae,0x18,0xcc); /* STMXCSR */
    PUT(c, pc + 160, 0x0f,0x2f,0xc0,0xcc); /* COMISS XMM0,XMM0 */
    PUT(c, pc + 144, 0x0f,0x10,0,0xcc); /* MOVUPS load */
    c->engine = I686_ENGINE_DBT;
    int32_t status;
    for (unsigned reg = I686_SEG_FS; reg <= I686_SEG_GS; reg++, pc += 16) {
        uint16_t sel = c->seg_sel[reg];
        CHECK(!i686_seg_load(c, reg, 0));
        c->eip = pc;
        c->gpr[0] = SP;
        CHECK(!i686_bridge_run(c, &status));
        EXPECT("H01", m->trap.x86_trapno == 13 && !m->trap.x86_errcode &&
               c->eip == pc && c->gpr[0] == SP);
        CHECK(!i686_seg_load(c, reg, sel));
    }
    c->eip = pc;
    c->gpr[0] = 0xfeed;
    CHECK(!i686_bridge_run(c, &status));
    EXPECT("M06", m->trap.x86_trapno == 6 && c->eip == pc && c->gpr[0] == 0xfeed);
    CHECK(!mprotect(i686_guest_ptr(c, 0x80000), 0x10000, PROT_READ));
    const uint8_t widths[] = {16,8,4,16,8,4,16};
    for (unsigned i = 0; i < sizeof(widths); i++) {
        bool store = i < 6;
        c->gpr[0] = store ? 0x80000 : 0x90000;
        pc += 16;
        size_t start = i686_aot_ring_count();
        run(c, m, pc, A32H_DEXIT_FAULT);
        dbt_mem_site_t s;
        CHECK(i686_aot_ring_at(start, &s));
        EXPECT("H02", m->trap.fault_kind == (store ? A32H_DFAULT_WRITE : A32H_DFAULT_READ) &&
               m->trap.x86_errcode == (store ? 7u : 4u) && c->eip == pc &&
               !!(s.flags & I686_SITE_STORE) == store && s.width == widths[i] &&
               i686_fault_host_pc() == (uintptr_t)c->ibtc[i686_ibtc_hash(pc)].host_code +
                                       s.host_insn_offset);
    }
    CHECK(!mprotect(i686_guest_ptr(c, 0x80000), 0x10000, PROT_READ | PROT_WRITE));
    uint32_t qnan = 0x7fc00000u;
    memcpy(c->xmm[0], &qnan, sizeof qnan);
    c->mxcsr = 0x1f01; /* unmasked invalid, already sticky */
    c->eflags = 0x202;
    c->lazy_op = I686_FOP_NONE;
    c->eip = pc + 16;
    CHECK(!i686_bridge_run(c, &status));
    EXPECT("H05", m->trap.x86_trapno == 19 && c->eip == pc + 16 && c->eflags == 0x202);
    c->mxcsr = 0x1f80;
    CHECK(!errors);
}
#endif
#undef EXPECT
