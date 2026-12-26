/*
 * Architectural state across stack faults, engine returns and host resumes.
 * Copyright 2026 Moritz Angermann <moritz@zw3rk.com>, zw3rk pte. ltd.
 * SPDX-License-Identifier: Apache-2.0
 */

extern sigjmp_buf *i686_fault_save(void);

static void engine_return(i686_ctx_t *c, int (*engine)(i686_ctx_t *))
{
    /* Use a page separate from the mutable G02 code fixtures. The DBT
     * write-protects the entire host page during translation. */
    const uint32_t pc = 0x88000;
    c->eip = pc;
    c->gpr[I686_REG_EAX] = 1; /* exit */
    c->gpr[I686_REG_EBX] = 37;
    CHECK(engine(c) == I686_EXIT_SYSCALL && c->exit_arg == 37);
    CHECK(!i686_fault_save());
    c->eip = pc + 2;
    CHECK(i686_interp_step(c) == I686_EXIT_FAULT && c->exit_arg == 13 &&
          c->eip == pc + 2 && !i686_fault_save());

    sigjmp_buf outer;
    if (sigsetjmp(outer, 1)) CHECK(false);
    i686_fault_arm(&outer);
    c->eip = pc;
    c->gpr[I686_REG_EAX] = 1;
    CHECK(engine(c) == I686_EXIT_SYSCALL && i686_fault_save() == &outer);
    i686_fault_disarm();
}

static unsigned linux_protection(i686_ctx_t *c)
{
    unsigned errors = 0;
    c->regions[0] = (i686_region_t){.start = STACK, .end = STACK + 0x10000, .prot = 3};
    c->region_count = 1;
    i686_segstate_t *st = c->ldt;
    st->ldt[2] = (i686_desc_t){STACK, 7, 0x13, 3, 0, I686_DESC_PRESENT};
    CHECK(!i686_seg_load(c, I686_SEG_SS, SEL(2)));
    const uint8_t guard[] = {8,7,6,5,4,3,2,1};
    memcpy(i686_guest_ptr(c, STACK), guard, sizeof guard);
    c->gpr[4] = 0x12340008;
    PUT(c, CODE, 0x60);
    c->eip = CODE;
    EXPECT("PUSHAD stack limit", i686_interp_step(c) == I686_EXIT_FAULT &&
           c->exit_arg == 12 && c->eip == CODE && c->gpr[4] == 0x12340008 &&
           !memcmp(i686_guest_ptr(c, STACK), guard, sizeof guard));
    /* With a full 16-bit stack the third store wraps to offset 0xfffc. */
    st->ldt[2].limit = 0xffff;
    c->gpr[4] = 0x12340008;
    c->gpr[2] = 0xfeedface;
    EXPECT("PUSHAD wrap", !linux_step(c, CODE) && c->gpr[4] == 0x1234ffe8 &&
           !memcmp(i686_guest_ptr(c, STACK + 0xfffc), "\xce\xfa\xed\xfe", 4) &&
           !memcmp(i686_guest_ptr(c, STACK + 0xfff4), "\x08\x00\x34\x12", 4));
    /* A 16-bit PUSHA also preflights the last page before any store. */
    c->regions[0].end = STACK + 0x1000;
    memcpy(i686_guest_ptr(c, STACK), guard, sizeof guard);
    c->gpr[4] = 0x12340008;
    PUT(c, CODE, 0x66,0x60);
    EXPECT("PUSHA page fault", linux_step(c, CODE) == I686_EXIT_FAULT &&
           c->exit_arg == 14 && c->fault_addr == STACK + 0xfffe &&
           c->gpr[4] == 0x12340008 && !memcmp(i686_guest_ptr(c, STACK), guard, sizeof guard));
    c->regions[0].end = STACK + 0x10000;
    c->gpr[4] = 0x12340100;
    PUT(c, CODE, 0xc8,0,0,1);
    EXPECT("ENTER frame", !linux_step(c, CODE) && c->gpr[4] == 0x123400f8 &&
           c->gpr[5] == 0x123400fc &&
           !memcmp(i686_guest_ptr(c, STACK + 0xf8), "\xfc\x00\x34\x12", 4));
    CHECK(!i686_seg_load(c, I686_SEG_SS, 0x2b));
    c->gpr[4] = SP;
    for (unsigned i = 0; i < 3; i++) {
        PUT(c, CODE, 0xf0, i == 2 ? 0x91 : 0x86 + i, 0xc1);
        c->gpr[0] = 1;
        c->gpr[1] = 2;
        EXPECT("LOCK XCHG register", linux_step(c, CODE) == I686_EXIT_UNDEF &&
               c->eip == CODE && c->gpr[0] == 1 && c->gpr[1] == 2);
    }
    PUT(c, CODE, 0xf0,0x87,0x08);
    PUT(c, STACK, 9,0,0,0);
    c->gpr[0] = STACK;
    c->gpr[1] = 3;
    EXPECT("LOCK XCHG memory", !linux_step(c, CODE) && c->gpr[1] == 9 &&
           !memcmp(i686_guest_ptr(c, STACK), "\03\0\0\0", 4));
    PUT(c, CODE, 0x0f,0x02,0xc1);
    for (unsigned i = 0; i < 2; i++) {
        c->gpr[1] = i ? 0x2b : 0x23;
        EXPECT("LAR flat GDT", !linux_step(c, CODE) && (c->eflags & I686_EF_ZF) &&
               c->gpr[0] == (i ? 0xc0f300u : 0xc0fb00u));
    }
    PUT(c, 0x88000, 0xcd,0x80,0x2e,0x89,0x08);
    c->mxcsr = 0x1f80;
    CHECK(!i686_seg_load(c, I686_SEG_FS, 0));
    CHECK(i686_seg_dbt_eligible(c));
    engine_return(c, i686_interp_run);
#ifndef I686RT_NO_DBT
    engine_return(c, i686_dbt_run);
#endif
    return errors;
}

static void bridge_protection(i686_ctx_t *c, i686_ctx_t *peer, mock_t *m)
{
    unsigned errors = 0;
    const uint32_t pc = CODE + 0x800;
    PUT(c, pc, 0xcc);
    CHECK(!i686_seg_load(c, I686_SEG_GS, 0x33));
    m->new_fs = FS + 32;
    run(c, m, pc, A32H_DEXIT_BKPT);
    EXPECT("shared GDT caches", c->seg_base[I686_SEG_FS] == FS + 32 &&
           c->seg_base[I686_SEG_GS] == FS);
    m->new_fs = 0;
    run(c, m, pc, A32H_DEXIT_BKPT);
    CHECK(!i686_seg_load(c, I686_SEG_FS, 0x33));
    EXPECT("shared GDT FS reload", c->seg_base[I686_SEG_FS] == FS + 32);
    m->new_gs = FS + 64;
    run(c, m, pc, A32H_DEXIT_BKPT);
    m->new_gs = 0;
    CHECK(!i686_seg_load(c, I686_SEG_GS, 0x33));
    EXPECT("shared GDT GS reload", c->seg_base[I686_SEG_GS] == FS + 64 &&
           c->seg_base[I686_SEG_FS] == FS + 32);
    CHECK(!i686_seg_load(c, I686_SEG_GS, 0x3b));
    m->new_fs = FS;
    run(c, m, pc, A32H_DEXIT_BKPT);
    m->new_fs = 0;

    CHECK(!i686_seg_load(c, I686_SEG_CS, SEL(1)));
    CHECK(!i686_seg_load(c, I686_SEG_SS, SEL(2)));
    CHECK(!i686_seg_load(c, I686_SEG_DS, SEL(2)));
    CHECK(!i686_seg_load(c, I686_SEG_ES, SEL(2)));
    CHECK(!i686_seg_load(peer, I686_SEG_DS, SEL(2)));
    PUT(c, CODE16, 0xcc);
    PUT(c, CODE + 1, 0xb8,1,2,3,4,0xcc);
    PUT(c, CODE16 + 1, 0xcc);
    m->action = A32H_DACT_SYNC_LDT;
    m->refresh = true;
    run(c, m, 0, A32H_DEXIT_BKPT);
    m->action = 0;
    m->refresh = false;
    EXPECT("LDT caches", c->cs_d && c->ss_b && c->seg_base[I686_SEG_CS] == CODE &&
           c->seg_base[I686_SEG_SS] == GS && c->seg_base[I686_SEG_ES] == GS &&
           c->seg_base[I686_SEG_DS] == GS);
    run(c, m, 1, A32H_DEXIT_BKPT);
    EXPECT("LDT resume", m->cpu.gpr[0] == 0x04030201 && m->cpu.cs_d &&
           m->cpu.ss_b && m->cpu.seg_limit[I686_SEG_SS] == 0x1234);
    run(peer, m, pc, A32H_DEXIT_BKPT);
    EXPECT("shared LDT", m->cpu.seg_base[I686_SEG_DS] == GS);
    CHECK(!i686_seg_load(peer, I686_SEG_DS, 0x2b));
    CHECK(!i686_seg_load(c, I686_SEG_CS, 0x23));
    CHECK(!i686_seg_load(c, I686_SEG_SS, 0x2b));
    CHECK(!i686_seg_load(c, I686_SEG_DS, 0x2b));
    CHECK(!i686_seg_load(c, I686_SEG_ES, 0x2b));
    CHECK(!i686_bridge_sync_ldt(c));
#ifndef I686RT_NO_DBT
    int32_t status = 0;
    const uint32_t block = CODE + 0x18080;
    PUT(c, block, 0x83,0xc2,1, 0x2e,0x89,0x08, 0x31,0xd2,0xcc);
    PUT(c, STACK, 1,2,3,4);
    peer->gpr[0] = STACK;
    peer->gpr[1] = 0;
    peer->gpr[2] = UINT32_MAX;
    peer->eip = block;
    peer->engine = I686_ENGINE_DBT;
    CHECK(!i686_bridge_run(peer, &status));
    EXPECT("DBT CS write", m->trap.x86_trapno == 13 && !m->trap.x86_errcode &&
           m->cpu.eip == block + 3 && (m->cpu.eflags & I686_EF_CF) &&
           !memcmp(i686_guest_ptr(c, STACK), "\1\2\3\4", 4));
    peer->engine = I686_ENGINE_INTERP;
#endif
    CHECK(!errors);
}
