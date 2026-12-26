/*
 * Legacy i386 decimal arithmetic, bounds and selector operations.
 * Copyright 2026 Moritz Angermann <moritz@zw3rk.com>, zw3rk pte. ltd.
 * SPDX-License-Identifier: Apache-2.0
 */
#include <string.h>
#include "interp/flags.h"
#include "interp/interp.h"
#include "interp/seg.h"

static int fault(i686_ctx_t *ctx, unsigned vector)
{
    extern void i686_fault_sig_record(int sig);
    i686_fault_sig_record(vector == 0 ? 8 : 11);
    ctx->exit_arg = vector;
    ctx->exit_dest = ctx->fault_addr = 0;
    return I686_EXIT_FAULT;
}

static int adjust(i686_ctx_t *ctx, const x86_insn_t *insn)
{
    uint32_t ax = x86_reg_read(ctx, I686_REG_EAX, 16);
    unsigned al = ax & 255;
    uint32_t flags = i686_flags_read(ctx);
    bool low = (al & 15) > 9 || (flags & I686_EF_AF);
    bool high = al > 0x99 || (flags & I686_EF_CF);
    unsigned base = insn->imm & 255;
    switch (insn->op) {
    case I686_OP_DAA:
    case I686_OP_DAS: {
        bool sub = insn->op == I686_OP_DAS;
        unsigned delta = (low ? 6 : 0) + (high ? 0x60 : 0);
        uint8_t result = (uint8_t)(sub ? al - delta : al + delta);
        x86_reg_write(ctx, I686_REG_EAX, 8, result);
        i686_flags_logiczx(ctx, result, 8);
        if (low) ctx->eflags |= I686_EF_AF;
        if (high || (sub && low && al < 6)) ctx->eflags |= I686_EF_CF;
        break;
    }
    case I686_OP_AAA:
    case I686_OP_AAS:
        if (low) ax = insn->op == I686_OP_AAA ? ax + 0x106 : ax - 0x106;
        x86_reg_write(ctx, I686_REG_EAX, 16, ax & 0xff0f);
        ctx->eflags &= ~(I686_EF_AF | I686_EF_CF);
        if (low) ctx->eflags |= I686_EF_AF | I686_EF_CF;
        break;
    case I686_OP_AAM:
    case I686_OP_AAD:
        if (insn->op == I686_OP_AAM) {
            if (!base) return fault(ctx, 0);
            ax = ((al / base) << 8) | (al % base);
        } else {
            ax = ((ax >> 8) * base + al) & 255;
        }
        x86_reg_write(ctx, I686_REG_EAX, 16, ax);
        i686_flags_logiczx(ctx, ax & 255, 8);
        break;
    case I686_OP_SALC:
        x86_reg_write(ctx, I686_REG_EAX, 8, (flags & I686_EF_CF) ? 255 : 0);
        break;
    default: return I686_EXIT_UNDEF;
    }
    ctx->eip += insn->len;
    return I686_INTERP_CONTINUE;
}

static int arpl(i686_ctx_t *ctx, const x86_insn_t *insn)
{
    unsigned dest = x86_rm_read(ctx, insn, 16);
    unsigned rpl = x86_reg_read(ctx, insn->modrm_reg, 16) & 3;
    bool change = (dest & 3) < rpl;
    if (change) x86_rm_write(ctx, insn, 16, (dest & ~3u) | rpl);
    i686_flags_materialize(ctx);
    if (change) ctx->eflags |= I686_EF_ZF;
    else ctx->eflags &= ~I686_EF_ZF;
    ctx->eip += insn->len;
    return I686_INTERP_CONTINUE;
}

static int bound(i686_ctx_t *ctx, const x86_insn_t *insn)
{
    if (insn->modrm_mod == 3) return I686_EXIT_UNDEF;
    unsigned bytes = insn->pfx_opsize ? 2 : 4;
    uint32_t va = x86_ea_compute(ctx, insn);
    i686_seg_check_data(ctx, x86_ea_seg(insn), va, 2 * bytes, 0);
    const uint8_t *p = i686_guest_ptr(ctx, va);
    uint32_t lo = 0, hi = 0;
    memcpy(&lo, p, bytes);
    memcpy(&hi, p + bytes, bytes);
    /* Flip the sign bit to compare in signed order at either width. */
    uint32_t sign = 1u << (8 * bytes - 1);
    uint32_t index = x86_reg_read(ctx, insn->modrm_reg, 8 * bytes) ^ sign;
    if (index < (lo ^ sign) || index > (hi ^ sign)) return fault(ctx, 5);
    ctx->eip += insn->len;
    return I686_INTERP_CONTINUE;
}

void i686_interp_legacy_init(void)
{
    i686_interp_register(I686_OP_DAA, adjust);
    i686_interp_register(I686_OP_DAS, adjust);
    i686_interp_register(I686_OP_AAA, adjust);
    i686_interp_register(I686_OP_AAS, adjust);
    i686_interp_register(I686_OP_AAM, adjust);
    i686_interp_register(I686_OP_AAD, adjust);
    i686_interp_register(I686_OP_SALC, adjust);
    i686_interp_register(I686_OP_ARPL, arpl);
    i686_interp_register(I686_OP_BOUND, bound);
}
