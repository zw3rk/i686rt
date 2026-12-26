/*
 * tests/unit/test_l1b.c — host-native unit driver for the L1b handlers
 *
 * Copyright 2026 Moritz Angermann <moritz@zw3rk.com>, zw3rk pte. ltd.
 * SPDX-License-Identifier: Apache-2.0
 *
 * Drive the production handlers and check lazy flags before materialization.
 */

#include "interp/interp.c"
#include "test_l1b_internal.h"



int g_fail;
int g_checks;


int run_rc(i686_ctx_t *ctx, uint16_t op, const x86_insn_t *insn)
{
    i686_interp_fn fn = op < I686_REGISTRY_MAX ? s_registry[op] : NULL;
    CHECK(fn != NULL);
    return (fn != NULL) ? fn(ctx, insn) : -1;
}

void run(i686_ctx_t *ctx, uint16_t op, const x86_insn_t *insn)
{
    CHECK(run_rc(ctx, op, insn) == I686_INTERP_CONTINUE);
}

uint32_t mem_read(const i686_ctx_t *ctx, uint32_t va, unsigned width)
{
    const uint8_t *p = i686_guest_ptr(ctx, va);
    uint32_t v = 0U;
    for (unsigned i = 0U; i < width / 8U; i++) {
        v |= (uint32_t)p[i] << (8U * i);
    }
    return v;
}

void mem_write(i686_ctx_t *ctx, uint32_t va, unsigned width, uint32_t val)
{
    uint8_t *p = i686_guest_ptr(ctx, va);
    for (unsigned i = 0U; i < width / 8U; i++) {
        p[i] = (uint8_t)(val & 0xFFU);
        val >>= 8U;
    }
}

/* ---- fixture: fake guest window + hand-built insns --------------------- */


uint8_t *g_win;

i686_ctx_t *new_ctx(void)
{
    if (g_win == NULL) {
        g_win = calloc(1U, WIN_SIZE);
        if (g_win == NULL) {
            fprintf(stderr, "L1B FAILED: out of memory\n");
            exit(1);
        }
    }
    i686_ctx_t *ctx = calloc(1U, sizeof(*ctx));
    if (ctx == NULL) {
        fprintf(stderr, "L1B FAILED: out of memory\n");
        exit(1);
    }
    ctx->guest_base = (uint64_t)(uintptr_t)g_win;
    /* Flat segments (mirrors main.c): seg limit checks in the linked
     * handlers must not fault on a null DS before the insn runs. */
    ctx->seg_sel[I686_SEG_CS] = 0x23U;
    ctx->seg_sel[I686_SEG_DS] = 0x2bU;
    ctx->seg_sel[I686_SEG_ES] = 0x2bU;
    ctx->seg_sel[I686_SEG_SS] = 0x2bU;
    ctx->cs_d = 1U;
    ctx->ss_b = 1U;
    ctx->gpr[I686_REG_ESP] = WIN_SIZE; /* stack top, grows down */
    ctx->eip = 0x1000U;
    ctx->eflags = 0x02U; /* reserved bit 1; everything else clear */
    ctx->lazy_op = I686_FOP_NONE;
    return ctx;
}

x86_insn_t mk(uint16_t op)
{
    x86_insn_t i;
    memset(&i, 0, sizeof(i));
    i.op = op;
    i.len = 2U;
    i.pfx_seg = 0xFFU;
    i.ea_base = 0xFFU;
    i.ea_index = 0xFFU;
    return i;
}

/* modrm register-register form (mod == 3). */
x86_insn_t mk_rr(uint16_t op, uint8_t reg, uint8_t rm)
{
    x86_insn_t i = mk(op);
    i.has_modrm = 1U;
    i.modrm_mod = 3U;
    i.modrm_reg = reg;
    i.modrm_rm = rm;
    i.opnd[0] = I686_OPND_RM32;
    i.opnd[1] = I686_OPND_R32;
    return i;
}

/* modrm memory form at ea_disp (no base/index). */
x86_insn_t mk_mem(uint16_t op, uint8_t reg, uint32_t va)
{
    x86_insn_t i = mk(op);
    i.has_modrm = 1U;
    i.modrm_mod = 0U;
    i.modrm_reg = reg;
    i.modrm_rm = 0U;
    i.ea_has = 1U;
    i.ea_disp = va;
    i.opnd[0] = I686_OPND_RM32;
    i.opnd[1] = I686_OPND_R32;
    return i;
}

/* ---- scenarios ---------------------------------------------------------- */


static void t_add_forms(void)
{
    i686_ctx_t *c = new_ctx();
    x86_insn_t i;

    /* ADD_EbGb reg (00 /r): AL += BL */
    c->gpr[I686_REG_EAX] = 0x12340034U;
    c->gpr[I686_REG_EBX] = 0x00000012U;
    i = mk_rr(I686_OP_ADD_EbGb, 3U, 0U);
    i.opnd[0] = I686_OPND_RM8;
    i.opnd[1] = I686_OPND_R8;
    run(c, I686_OP_ADD_EbGb, &i);
    CHECK(c->gpr[I686_REG_EAX] == 0x12340046U);
    CHECK(c->lazy_op == (uint32_t)I686_FOP_ADD);
    CHECK(c->lazy_src1 == 0x34U);
    CHECK(c->lazy_src2 == 0x12U);
    CHECK(c->lazy_res == 0x46U);
    CHECK(c->eip == 0x1002U);

    /* ADD_EbGb mem with LOCK (F0 is a no-op for the interpreter) */
    c = new_ctx();
    mem_write(c, 0x2000U, 8U, 0xFFU);
    c->gpr[I686_REG_ECX] = 1U;
    i = mk_mem(I686_OP_ADD_EbGb, 1U, 0x2000U);
    i.opnd[0] = I686_OPND_RM8;
    i.opnd[1] = I686_OPND_R8;
    i.pfx_lock = 1U;
    run(c, I686_OP_ADD_EbGb, &i);
    CHECK(mem_read(c, 0x2000U, 8U) == 0x00U);
    CHECK(c->lazy_op == (uint32_t)I686_FOP_ADD);
    CHECK(c->lazy_src1 == 0xFFU);
    CHECK(c->lazy_src2 == 0x01U);
    CHECK(c->lazy_res == 0x00U);

    /* ADD_EvGv reg, 32-bit: EAX = 0x7FFFFFFF + 1 */
    c = new_ctx();
    c->gpr[I686_REG_EAX] = 0x7FFFFFFFU;
    c->gpr[I686_REG_EDX] = 1U;
    i = mk_rr(I686_OP_ADD_EvGv, 2U, 0U);
    run(c, I686_OP_ADD_EvGv, &i);
    CHECK(c->gpr[I686_REG_EAX] == 0x80000000U);
    CHECK(c->lazy_res == 0x80000000U);
    CHECK(c->lazy_src1 == 0x7FFFFFFFU);

    /* ADD_EvGv reg with 66 prefix: AX wraps, upper of EAX preserved */
    c = new_ctx();
    c->gpr[I686_REG_EAX] = 0x1234FFFFU;
    c->gpr[I686_REG_EDX] = 0xABCD0001U;
    i = mk_rr(I686_OP_ADD_EvGv, 2U, 0U);
    i.pfx_opsize = 1U;
    run(c, I686_OP_ADD_EvGv, &i);
    CHECK(c->gpr[I686_REG_EAX] == 0x12340000U);
    CHECK(c->lazy_res == 0x0000U);
    CHECK(c->lazy_src1 == 0xFFFFU); /* width-masked operands */
    CHECK(c->lazy_src2 == 0x0001U);

    /* ADD_GvEv mem: EDI (wrap) += dword */
    c = new_ctx();
    mem_write(c, 0x3000U, 32U, 0x10U);
    c->gpr[I686_REG_EDI] = 0xFFFFFFFDU;
    i = mk_mem(I686_OP_ADD_GvEv, 7U, 0x3000U);
    run(c, I686_OP_ADD_GvEv, &i);
    CHECK(c->gpr[I686_REG_EDI] == 0x0000000DU);
    CHECK(c->lazy_res == 0x0000000DU);
    CHECK(c->lazy_src1 == 0xFFFFFFFDU);

    /* ADD_eAXIz with 66 prefix: imm16 into AX */
    c = new_ctx();
    c->gpr[I686_REG_EAX] = 0xFFFF0030U;
    i = mk(I686_OP_ADD_eAXIz);
    i.pfx_opsize = 1U;
    i.imm = 0x0010U;
    i.imm_size = 2U;
    run(c, I686_OP_ADD_eAXIz, &i);
    CHECK(c->gpr[I686_REG_EAX] == 0xFFFF0040U);
    CHECK(c->lazy_res == 0x0040U);
    CHECK(c->lazy_src1 == 0x0030U);
    CHECK(c->lazy_src2 == 0x0010U);
}

static void t_logic_forms(void)
{
    i686_ctx_t *c = new_ctx();
    x86_insn_t i;

    /* OR_ALIb: 0xF0 | 0x0F */
    c->gpr[I686_REG_EAX] = 0xF0U;
    i = mk(I686_OP_OR_ALIb);
    i.imm = 0x0FU;
    i.imm_size = 1U;
    run(c, I686_OP_OR_ALIb, &i);
    CHECK(c->gpr[I686_REG_EAX] == 0xFFU);
    CHECK(c->lazy_op == (uint32_t)I686_FOP_LOGIC);
    CHECK(c->lazy_res == 0xFFU);

    /* XOR_EvIbSX: 0 ^ sext(0xFF) */
    mem_write(c, 0x3004U, 32U, 0U);
    i = mk_mem(I686_OP_XOR_EvIbSX, 0U, 0x3004U);
    i.imm = 0xFFU;
    i.imm_size = 1U;
    run(c, I686_OP_XOR_EvIbSX, &i);
    CHECK(mem_read(c, 0x3004U, 32U) == 0xFFFFFFFFU);
    CHECK(c->lazy_op == (uint32_t)I686_FOP_LOGIC);
    CHECK(c->lazy_res == 0xFFFFFFFFU);

    /* AND_eAXIz */
    c->gpr[I686_REG_EAX] = 0xF0F0F0F0U;
    i = mk(I686_OP_AND_eAXIz);
    i.imm = 0x0F0F0F0FU;
    i.imm_size = 4U;
    run(c, I686_OP_AND_eAXIz, &i);
    CHECK(c->gpr[I686_REG_EAX] == 0U);
    CHECK(c->lazy_op == (uint32_t)I686_FOP_LOGIC);
    CHECK(c->lazy_res == 0U);

    /* TEST_EvIz: like AND but no writeback */
    c->gpr[I686_REG_EAX] = 0xF0F0F0F0U;
    i = mk(I686_OP_TEST_eAXIz);
    i.imm = 0x0F0F0F0FU;
    i.imm_size = 4U;
    run(c, I686_OP_TEST_eAXIz, &i);
    CHECK(c->gpr[I686_REG_EAX] == 0xF0F0F0F0U);
    CHECK(c->lazy_op == (uint32_t)I686_FOP_LOGIC);
    CHECK(c->lazy_res == 0U);
}

static void t_adc_sbb_carry(void)
{
    i686_ctx_t *c;
    x86_insn_t i;

    /* ADC_ALIb with CF = 1 in eflags (lazy NONE) */
    c = new_ctx();
    c->eflags = 0x03U; /* CF | bit1 */
    c->gpr[I686_REG_EAX] = 0x10U;
    i = mk(I686_OP_ADC_ALIb);
    i.imm = 0xFFU;
    i.imm_size = 1U;
    run(c, I686_OP_ADC_ALIb, &i);
    CHECK((c->gpr[I686_REG_EAX] & 0xFFU) == 0x10U); /* 0x10+0xFF+1 wraps */
    CHECK(c->lazy_op == (uint32_t)I686_FOP_ADC);
    CHECK(c->lazy_cf_in == 1U);
    CHECK(c->lazy_res == 0x10U);
    CHECK(c->lazy_src2 == 0xFFU);

    /* ADC right after ADD: the carry-in must come from the pending ADD */
    c = new_ctx();
    c->gpr[I686_REG_EAX] = 0xFFFFFFFFU;
    i = mk(I686_OP_ADD_eAXIz);
    i.imm = 1U;
    i.imm_size = 4U;
    run(c, I686_OP_ADD_eAXIz, &i);
    CHECK(c->gpr[I686_REG_EAX] == 0U);
    i = mk(I686_OP_ADC_eAXIz);
    i.imm = 0U;
    i.imm_size = 4U;
    run(c, I686_OP_ADC_eAXIz, &i);
    CHECK(c->gpr[I686_REG_EAX] == 1U);
    CHECK(c->lazy_op == (uint32_t)I686_FOP_ADC);
    CHECK(c->lazy_cf_in == 1U); /* ADD 0xFFFFFFFF+1 materialized to CF=1 */
    CHECK(c->lazy_src1 == 0U);

    /* SBB_eAXIz with CF = 1: 0 - 0 - 1 */
    c = new_ctx();
    c->eflags = 0x03U;
    i = mk(I686_OP_SBB_eAXIz);
    i.imm = 0U;
    i.imm_size = 4U;
    run(c, I686_OP_SBB_eAXIz, &i);
    CHECK(c->gpr[I686_REG_EAX] == 0xFFFFFFFFU);
    CHECK(c->lazy_op == (uint32_t)I686_FOP_SBB);
    CHECK(c->lazy_cf_in == 1U);
    CHECK(c->lazy_res == 0xFFFFFFFFU);
}

int main(void)
{
    i686_interp_alu_init(); /* registers ALU + flag-op handlers */
    i686_interp_seg_init(); /* CLI/STI + segment handlers (h_seg.c) */

    t_add_forms();
    t_logic_forms();
    t_adc_sbb_carry();
    t_sub_cmp();
    t_incdec_neg_not();
    t_xchg();
    t_cmpxchg_xadd();
    t_pushf_popf();
    t_flag_bits_sahf_lahf();

    if (g_fail != 0) {
        fprintf(stderr, "L1B FAILED: %d of %d checks failed\n", g_fail,
                g_checks);
        return 1;
    }
    puts("L1B OK");
    return 0;
}
