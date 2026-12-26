/*
 * tests/unit/test_l1d.c — host-native unit driver for Phase 1 L1d
 *
 * Copyright 2026 Moritz Angermann <moritz@zw3rk.com>, zw3rk pte. ltd.
 * SPDX-License-Identifier: Apache-2.0
 *
 * Drives the h_branch.c / h_bit.c handlers directly against hand-built
 * x86_insn_t values over a fake 64 KiB guest window (guest VA N maps to
 * window[N]).  Inspect the production handler registry directly.
 *
 * Prints "L1D OK" and exits 0 when every check passes.
 */

#include "interp/interp.c"
#include "test_l1d_internal.h"

/* ------------------------------------------------------------------ */
/* Fake guest window + driver state                                    */
/* ------------------------------------------------------------------ */

uint8_t window[0x10000U];
i686_ctx_t ctx;
int failures;


void reset_ctx(void)
{
    (void)memset(&ctx, 0, sizeof ctx);
    (void)memset(window, 0, sizeof window);
    ctx.seg_sel[I686_SEG_CS] = 0x23;
    ctx.seg_sel[I686_SEG_DS] = ctx.seg_sel[I686_SEG_ES] = ctx.seg_sel[I686_SEG_SS] = 0x2b;
    ctx.cs_d = ctx.ss_b = 1;
    ctx.guest_base = (uint64_t)(uintptr_t)&window[0];
    ctx.lazy_op = I686_FOP_NONE;
}

uint32_t tload32(uint32_t va)
{
    uint32_t v = 0U;
    unsigned i;

    for (i = 0U; i < 4U; i++) {
        v |= (uint32_t)window[va + i] << (8U * i);
    }
    return v;
}

void tstore32(uint32_t va, uint32_t v)
{
    unsigned i;

    for (i = 0U; i < 4U; i++) {
        window[va + i] = (uint8_t)(v >> (8U * i));
    }
}

/* ------------------------------------------------------------------ */
i686_interp_fn *const test_handlers = s_registry;

int run(uint16_t op, i686_ctx_t *c, const x86_insn_t *in)
{
    CHECK(op < TEST_MAX_OPS);
    if (op >= TEST_MAX_OPS) return -1;
    CHECK(test_handlers[op] != NULL);
    if (test_handlers[op] == NULL) {
        return -1;
    }
    return test_handlers[op](c, in);
}

/* ------------------------------------------------------------------ */
/* Independent expected flag values. */
/* ------------------------------------------------------------------ */

unsigned test_parity(uint8_t v)
{
    unsigned ones = 0U;
    unsigned i;

    for (i = 0U; i < 8U; i++) {
        ones += (v >> i) & 1U;
    }
    return (ones % 2U == 0U) ? 1U : 0U; /* PF set = even parity */
}

void test_set_arith(i686_ctx_t *c, unsigned cf, unsigned pf, unsigned af,
                           unsigned zf, unsigned sf, unsigned of)
{
    uint32_t fl = c->eflags & ~I686_EF_ARITH_MASK;

    if (cf != 0U) {
        fl |= I686_EF_CF;
    }
    if (pf != 0U) {
        fl |= I686_EF_PF;
    }
    if (af != 0U) {
        fl |= I686_EF_AF;
    }
    if (zf != 0U) {
        fl |= I686_EF_ZF;
    }
    if (sf != 0U) {
        fl |= I686_EF_SF;
    }
    if (of != 0U) {
        fl |= I686_EF_OF;
    }
    c->eflags = fl;
    c->lazy_op = I686_FOP_NONE;
}

uint32_t test_rm_load(const i686_ctx_t *c, uint32_t va, unsigned width)
{
    const uint8_t *p = (const uint8_t *)i686_guest_ptr(c, va);
    uint32_t v = 0U;
    unsigned i;

    for (i = 0U; i < width / 8U; i++) {
        v |= (uint32_t)p[i] << (8U * i);
    }
    return v;
}

/* Hand-built instruction helpers                                     */
/* ------------------------------------------------------------------ */

x86_insn_t mk_insn(uint16_t op)
{
    x86_insn_t in;

    (void)memset(&in, 0, sizeof in);
    in.op = op;
    in.pfx_seg = 0xFFU; /* no segment override */
    in.ea_base = 0xFFU; /* no base */
    in.ea_index = 0xFFU; /* no index */
    return in;
}

/* modrm register-register form: rm is operand[0]'s register. */
void set_rr(x86_insn_t *in, uint8_t reg, uint8_t rm)
{
    in->has_modrm = 1U;
    in->modrm_mod = 3U;
    in->modrm_reg = reg;
    in->modrm_rm = rm;
}

/* modrm memory form: plain disp32 addressing inside the unit window. */
void set_mem(x86_insn_t *in, uint8_t reg, uint32_t disp)
{
    in->has_modrm = 1U;
    in->modrm_mod = 0U;
    in->modrm_reg = reg;
    in->modrm_rm = 5U; /* disp32, no base */
    in->ea_has = 1U;
    in->ea_disp = disp;
    in->ea_base = 0xFFU;
    in->ea_index = 0xFFU;
    in->ea_scale = 0U;
}

/* ------------------------------------------------------------------ */
/* Groups                                                             */
/* ------------------------------------------------------------------ */


static void test_jmp(void)
{
    x86_insn_t in;

    /* JMP_Jz forward: eip + len + rel32 */
    reset_ctx();
    ctx.eip = 0x1000U;
    in = mk_insn(I686_OP_JMP_Jz);
    in.len = 5U;
    in.imm = 0x100U;
    in.imm_size = 4U;
    CHECK(run(I686_OP_JMP_Jz, &ctx, &in) == I686_INTERP_CONTINUE);
    CHECK(ctx.eip == 0x1105U);

    /* JMP_Jb backward: eip + len + sign-extended rel8 */
    reset_ctx();
    ctx.eip = 0x1000U;
    in = mk_insn(I686_OP_JMP_Jb);
    in.len = 2U;
    in.imm = 0xF0U; /* -16 */
    in.imm_size = 1U;
    CHECK(run(I686_OP_JMP_Jb, &ctx, &in) == I686_INTERP_CONTINUE);
    CHECK(ctx.eip == 0x0FF2U);

    /* JMP_Ev register form */
    reset_ctx();
    ctx.eip = 0x1000U;
    ctx.gpr[I686_REG_EDI] = 0x4000U;
    in = mk_insn(I686_OP_JMP_Ev);
    in.len = 2U;
    set_rr(&in, 0U, I686_REG_EDI);
    CHECK(run(I686_OP_JMP_Ev, &ctx, &in) == I686_INTERP_CONTINUE);
    CHECK(ctx.eip == 0x4000U);

    /* JMP_Ev memory form */
    reset_ctx();
    ctx.eip = 0x1000U;
    tstore32(0x3000U, 0xB0000000U);
    in = mk_insn(I686_OP_JMP_Ev);
    in.len = 6U;
    set_mem(&in, 0U, 0x3000U);
    CHECK(run(I686_OP_JMP_Ev, &ctx, &in) == I686_INTERP_CONTINUE);
    CHECK(ctx.eip == 0xB0000000U);
}

static void test_jcc(void)
{
    static const uint32_t pat[4] = {
        I686_EF_OF | I686_EF_ZF | I686_EF_SF | I686_EF_PF, /* A: CF=0 */
        I686_EF_CF | I686_EF_PF,                           /* B */
        0U,                                                 /* C: none */
        I686_EF_SF,                                         /* D */
    };
    static const uint8_t expect[4][16] = {
        { 1, 0, 0, 1, 1, 0, 1, 0, 1, 0, 1, 0, 0, 1, 1, 0 }, /* A */
        { 0, 1, 1, 0, 0, 1, 1, 0, 0, 1, 1, 0, 0, 1, 0, 1 }, /* B */
        { 0, 1, 0, 1, 0, 1, 0, 1, 0, 1, 0, 1, 0, 1, 0, 1 }, /* C */
        { 0, 1, 0, 1, 0, 1, 0, 1, 1, 0, 0, 1, 1, 0, 1, 0 }, /* D */
    };
    unsigned p, c;

    for (p = 0U; p < 4U; p++) {
        for (c = 0U; c < 16U; c++) {
            x86_insn_t in;

            reset_ctx();
            ctx.eip = 0x1000U;
            ctx.eflags = pat[p]; /* lazy_op = NONE from reset */
            in = mk_insn(I686_OP_JCC_Jz);
            in.len = 6U;
            in.imm = 8U;
            in.imm_size = 4U;
            in.modrm_reg = (uint8_t)c; /* family condition */
            CHECK(run(I686_OP_JCC_Jz, &ctx, &in) == I686_INTERP_CONTINUE);
            CHECK(ctx.eip == (expect[p][c] != 0U ? 0x100EU : 0x1006U));
        }
    }

    /* JCC_Jb short form, backward, taken (OF set) */
    reset_ctx();
    ctx.eip = 0x2000U;
    ctx.eflags = I686_EF_OF;
    {
        x86_insn_t in = mk_insn(I686_OP_JCC_Jb);

        in.len = 2U;
        in.imm = 0xFCU; /* -4 */
        in.imm_size = 1U;
        in.modrm_reg = 0U; /* JO */
        CHECK(run(I686_OP_JCC_Jb, &ctx, &in) == I686_INTERP_CONTINUE);
        CHECK(ctx.eip == 0x1FFEU);
    }
}

static void test_call_ret(void)
{
    x86_insn_t in;

    /* CALL_Jz + RET pairing: return address pushed, stack restored */
    reset_ctx();
    ctx.eip = 0x1000U;
    ctx.gpr[I686_REG_ESP] = 0xFF00U;
    in = mk_insn(I686_OP_CALL_Jz);
    in.len = 5U;
    in.imm = 0x10U;
    in.imm_size = 4U;
    CHECK(run(I686_OP_CALL_Jz, &ctx, &in) == I686_INTERP_CONTINUE);
    CHECK(ctx.eip == 0x1015U);
    CHECK(ctx.gpr[I686_REG_ESP] == 0xFEFCU);
    CHECK(tload32(0xFEFCU) == 0x1005U);

    in = mk_insn(I686_OP_RET);
    in.len = 1U;
    CHECK(run(I686_OP_RET, &ctx, &in) == I686_INTERP_CONTINUE);
    CHECK(ctx.eip == 0x1005U);
    CHECK(ctx.gpr[I686_REG_ESP] == 0xFF00U);

    /* RET_Iw: pop, then esp += imm */
    reset_ctx();
    tstore32(0xFF00U, 0x777U);
    ctx.eip = 0x0U;
    ctx.gpr[I686_REG_ESP] = 0xFF00U;
    in = mk_insn(I686_OP_RET_Iw);
    in.len = 3U;
    in.imm = 0x12U;
    in.imm_size = 2U;
    CHECK(run(I686_OP_RET_Iw, &ctx, &in) == I686_INTERP_CONTINUE);
    CHECK(ctx.eip == 0x777U);
    CHECK(ctx.gpr[I686_REG_ESP] == 0xFF16U); /* 0xFF00 + 4 + 0x12 */

    /* CALL_Ev memory form: target read, next_eip pushed */
    reset_ctx();
    ctx.eip = 0x1000U;
    ctx.gpr[I686_REG_ESP] = 0xFF00U;
    tstore32(0x3000U, 0x3000U);
    in = mk_insn(I686_OP_CALL_Ev);
    in.len = 6U;
    set_mem(&in, 0U, 0x3000U);
    CHECK(run(I686_OP_CALL_Ev, &ctx, &in) == I686_INTERP_CONTINUE);
    CHECK(ctx.eip == 0x3000U);
    CHECK(ctx.gpr[I686_REG_ESP] == 0xFEFCU);
    CHECK(tload32(0xFEFCU) == 0x1006U);
}

static void test_loop_jcxz(void)
{
    x86_insn_t in;
    uint32_t taken = 0x0FFAU; /* 0x1000 + 2 - 8 */
    uint32_t next = 0x1002U;

    /* LOOP: dec then branch while ECX != 0 */
    reset_ctx();
    ctx.eip = 0x1000U;
    ctx.gpr[I686_REG_ECX] = 2U;
    in = mk_insn(I686_OP_LOOP_Jb);
    in.len = 2U;
    in.imm = 0xF8U; /* -8 */
    in.imm_size = 1U;
    CHECK(run(I686_OP_LOOP_Jb, &ctx, &in) == I686_INTERP_CONTINUE);
    CHECK(ctx.gpr[I686_REG_ECX] == 1U);
    CHECK(ctx.eip == taken);

    reset_ctx();
    ctx.eip = 0x1000U;
    ctx.gpr[I686_REG_ECX] = 1U;
    CHECK(run(I686_OP_LOOP_Jb, &ctx, &in) == I686_INTERP_CONTINUE);
    CHECK(ctx.gpr[I686_REG_ECX] == 0U);
    CHECK(ctx.eip == next);

    /* ECX = 0 wraps to 0xFFFFFFFF and the branch is taken */
    reset_ctx();
    ctx.eip = 0x1000U;
    ctx.gpr[I686_REG_ECX] = 0U;
    CHECK(run(I686_OP_LOOP_Jb, &ctx, &in) == I686_INTERP_CONTINUE);
    CHECK(ctx.gpr[I686_REG_ECX] == 0xFFFFFFFFU);
    CHECK(ctx.eip == taken);

    /* LOOPZ / LOOPNZ also gate on ZF */
    in = mk_insn(I686_OP_LOOPZ_Jb);
    in.len = 2U;
    in.imm = 0xF8U;
    in.imm_size = 1U;
    reset_ctx();
    ctx.eip = 0x1000U;
    ctx.gpr[I686_REG_ECX] = 5U;
    ctx.eflags = I686_EF_ZF;
    CHECK(run(I686_OP_LOOPZ_Jb, &ctx, &in) == I686_INTERP_CONTINUE);
    CHECK(ctx.gpr[I686_REG_ECX] == 4U);
    CHECK(ctx.eip == taken);

    reset_ctx();
    ctx.eip = 0x1000U;
    ctx.gpr[I686_REG_ECX] = 5U; /* ZF clear: falls through */
    CHECK(run(I686_OP_LOOPZ_Jb, &ctx, &in) == I686_INTERP_CONTINUE);
    CHECK(ctx.eip == next);

    in = mk_insn(I686_OP_LOOPNZ_Jb);
    in.len = 2U;
    in.imm = 0xF8U;
    in.imm_size = 1U;
    reset_ctx();
    ctx.eip = 0x1000U;
    ctx.gpr[I686_REG_ECX] = 5U; /* ZF clear: taken */
    CHECK(run(I686_OP_LOOPNZ_Jb, &ctx, &in) == I686_INTERP_CONTINUE);
    CHECK(ctx.eip == taken);

    reset_ctx();
    ctx.eip = 0x1000U;
    ctx.gpr[I686_REG_ECX] = 5U;
    ctx.eflags = I686_EF_ZF; /* ZF set: falls through */
    CHECK(run(I686_OP_LOOPNZ_Jb, &ctx, &in) == I686_INTERP_CONTINUE);
    CHECK(ctx.eip == next);

    /* 16-bit address size counts CX, not ECX */
    reset_ctx();
    ctx.eip = 0x1000U;
    ctx.gpr[I686_REG_ECX] = 0x00010001U;
    in = mk_insn(I686_OP_LOOP_Jb);
    in.len = 3U; /* 67 E2 cb */
    in.imm = 0xF8U;
    in.imm_size = 1U;
    in.pfx_addrsize = 1U;
    CHECK(run(I686_OP_LOOP_Jb, &ctx, &in) == I686_INTERP_CONTINUE);
    CHECK((ctx.gpr[I686_REG_ECX] & 0xFFFFU) == 0U); /* CX hit zero */
    CHECK(ctx.eip == 0x1000U + 3U);

    /* JCXZ both ways, including the 16-bit CX view */
    in = mk_insn(I686_OP_JCXZ_Jb);
    in.len = 2U;
    in.imm = 0x10U;
    in.imm_size = 1U;
    reset_ctx();
    ctx.eip = 0x1000U;
    ctx.gpr[I686_REG_ECX] = 0U;
    CHECK(run(I686_OP_JCXZ_Jb, &ctx, &in) == I686_INTERP_CONTINUE);
    CHECK(ctx.eip == 0x1012U);

    reset_ctx();
    ctx.eip = 0x1000U;
    ctx.gpr[I686_REG_ECX] = 3U;
    CHECK(run(I686_OP_JCXZ_Jb, &ctx, &in) == I686_INTERP_CONTINUE);
    CHECK(ctx.eip == 0x1002U);

    in.len = 3U; /* 67 E3 cb */
    in.pfx_addrsize = 1U;
    reset_ctx();
    ctx.eip = 0x1000U;
    ctx.gpr[I686_REG_ECX] = 0x00010000U; /* CX == 0 while ECX != 0 */
    CHECK(run(I686_OP_JCXZ_Jb, &ctx, &in) == I686_INTERP_CONTINUE);
    CHECK(ctx.eip == 0x1013U);
}

static void test_setcc_cmovcc(void)
{
    x86_insn_t in;

    /* SETcc to AL (register form), both flag polarities */
    in = mk_insn(I686_OP_SETcc_Eb);
    in.len = 3U; /* 0F 9x /r */
    set_rr(&in, 4U, I686_REG_EAX); /* rm = AL, cond E */
    reset_ctx();
    ctx.eip = 0x1000U;
    ctx.eflags = I686_EF_ZF;
    CHECK(run(I686_OP_SETcc_Eb, &ctx, &in) == I686_INTERP_CONTINUE);
    CHECK((ctx.gpr[I686_REG_EAX] & 0xFFU) == 1U);
    CHECK(ctx.eip == 0x1003U);

    reset_ctx();
    ctx.eip = 0x1000U; /* ZF clear: E false */
    CHECK(run(I686_OP_SETcc_Eb, &ctx, &in) == I686_INTERP_CONTINUE);
    CHECK((ctx.gpr[I686_REG_EAX] & 0xFFU) == 0U);

    /* SETcc to AH (byte register 4) */
    set_rr(&in, 5U /*NE*/, 4U /*AH*/);
    reset_ctx();
    ctx.eip = 0x1000U;
    ctx.gpr[I686_REG_EAX] = 0U;
    CHECK(run(I686_OP_SETcc_Eb, &ctx, &in) == I686_INTERP_CONTINUE);
    CHECK((ctx.gpr[I686_REG_EAX] >> 8U) == 1U);

    /* SETcc to memory */
    set_mem(&in, 2U /*B*/, 0x2400U);
    in.len = 7U;
    reset_ctx();
    ctx.eip = 0x1000U;
    ctx.eflags = I686_EF_CF;
    CHECK(run(I686_OP_SETcc_Eb, &ctx, &in) == I686_INTERP_CONTINUE);
    CHECK(window[0x2400U] == 1U);

    /* CMOVcc taken: full 32-bit move (cond NE rides in imm, dst is reg) */
    in = mk_insn(I686_OP_CMOVcc_Gv);
    in.len = 3U;
    set_rr(&in, I686_REG_EBX, I686_REG_EAX); /* dst EBX <- src EAX */
    in.imm = 5U; /* condition NE */
    reset_ctx();
    ctx.eip = 0x1000U;
    ctx.gpr[I686_REG_EAX] = 0xDEADBEEFU;
    ctx.gpr[I686_REG_EBX] = 0x12345678U;
    CHECK(run(I686_OP_CMOVcc_Gv, &ctx, &in) == I686_INTERP_CONTINUE);
    CHECK(ctx.gpr[I686_REG_EBX] == 0xDEADBEEFU);
    CHECK(ctx.eip == 0x1003U);

    /* CMOVcc not taken: destination untouched */
    reset_ctx();
    ctx.eip = 0x1000U;
    ctx.eflags = I686_EF_ZF;
    ctx.gpr[I686_REG_EAX] = 0xDEADBEEFU;
    ctx.gpr[I686_REG_EBX] = 0x12345678U;
    CHECK(run(I686_OP_CMOVcc_Gv, &ctx, &in) == I686_INTERP_CONTINUE);
    CHECK(ctx.gpr[I686_REG_EBX] == 0x12345678U);

    /* CMOVcc 16-bit: merge into the low half (cond E) */
    in.len = 4U; /* 66 0F 4x /r */
    in.pfx_opsize = 1U;
    set_rr(&in, I686_REG_EBX, I686_REG_EAX);
    in.imm = 4U; /* condition E */
    reset_ctx();
    ctx.eip = 0x1000U;
    ctx.eflags = I686_EF_ZF;
    ctx.gpr[I686_REG_EAX] = 0x0000ABCDU;
    ctx.gpr[I686_REG_EBX] = 0xFFFF1111U;
    CHECK(run(I686_OP_CMOVcc_Gv, &ctx, &in) == I686_INTERP_CONTINUE);
    CHECK(ctx.gpr[I686_REG_EBX] == 0xFFFFABCDU);
}

int main(void)
{
    _Static_assert(TEST_MAX_OPS == I686_REGISTRY_MAX, "registry size");
    reset_ctx();
    i686_interp_init_all();

    test_registration();
    test_jmp();
    test_jcc();
    test_call_ret();
    test_loop_jcxz();
    test_setcc_cmovcc();
    test_bt_regs();
    test_bt_mem();
    test_bsf_bsr();
    test_shld_shrd();
    test_int_trap();

    if (failures != 0) {
        (void)printf("L1D FAILED (%d)\n", failures);
        return 1;
    }
    (void)printf("L1D OK\n");
    return 0;
}
