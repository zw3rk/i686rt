/*
 * x87 integer arithmetic and packed decimal transfers.
 * Copyright 2026 Moritz Angermann <moritz@zw3rk.com>, zw3rk pte. ltd.
 * SPDX-License-Identifier: Apache-2.0
 */
#include "interp/h_x87_internal.h"

/* DA and DE memory forms use signed integers. Both widths convert
 * exactly even in double mode. Keep ST(0) in its native precision. */
static int h_fi(i686_ctx_t *ctx, const x86_insn_t *insn)
{
    static const unsigned kind[] = {
        K_ADD, K_MUL, 0, 0, K_SUB, K_SUBR, K_DIV, K_DIVR
    };
    unsigned op = insn->modrm_reg;
    unsigned bytes = insn->op == I686_OP_FI16 ? 2 : 4;
    uint32_t va = x87_ea_checked(ctx, insn, bytes, 0);
    uint64_t raw = mem_rd(ctx, va, bytes);
    int64_t sign = INT64_C(1) << (bytes * 8 - 1);
    int64_t n = (int64_t)(raw ^ (uint64_t)sign) - sign;
    bool compare = op == 2 || op == 3;
    if (x87_src(ctx, 0)) return I686_EXIT_FAULT;
    if (ctx->x87_80) {
        uint8_t a[10], b[10], r[10];
        x87_get_ext80(ctx, 0, a);
        x87_80_from_i64(b, n);
        if (compare) {
            unsigned c0, c2, c3;
            x87_80_fcom(a, b, false, &c3, &c2, &c0);
            if (c2 && x87_exc_raise(ctx, SW_IE)) return I686_EXIT_FAULT;
            set_cc(ctx, c0, 0, c2, c3);
        } else {
            unsigned exc = x80calc(ctx, kind[op], r, a, b);
            if (x87_exc_raise(ctx, exc)) return I686_EXIT_FAULT;
            x87_set_ext80(ctx, 0, r);
        }
    } else {
        double a = x87_get_f64(ctx, 0);
        if (compare) {
            if (isnan(a) && x87_exc_raise(ctx, SW_IE)) return I686_EXIT_FAULT;
            cc_of_cmp(a, (double)n, ctx);
        } else {
            double r = dcalc(ctx, kind[op], a, (double)n);
            if (x87_exc_raise(ctx, 0)) return I686_EXIT_FAULT;
            x87_set_f64(ctx, 0, r);
        }
    }
    if (op == 3) x87_pop(ctx);
    return done(ctx, insn);
}

static int h_fbld(i686_ctx_t *ctx, const x86_insn_t *insn)
{
    uint32_t va = x87_ea_checked(ctx, insn, 10, 0);
    const uint8_t *p = i686_guest_ptr(ctx, va);
    int64_t n = 0;
    for (int i = 8; i >= 0; i--)
        n = n * 100 + (p[i] >> 4) * 10 + (p[i] & 15);
    /* The sign bit also applies to zero. */
    bool negative = (p[9] & 0x80) != 0;
    if (!n && negative) {
        if (push_f64(ctx, -0.0)) return I686_EXIT_FAULT;
    } else {
        push_int(ctx, negative ? -n : n);
        if (x87_es_fault(ctx)) return I686_EXIT_FAULT;
    }
    return done(ctx, insn);
}

static int h_fbstp(i686_ctx_t *ctx, const x86_insn_t *insn)
{
    uint32_t va = x87_ea_checked(ctx, insn, 10, 1);
    uint8_t out[10] = {0};
    unsigned exc;
    if (x87_src(ctx, 0)) return I686_EXIT_FAULT;
    int64_t v = x87_get_int_exc(ctx, 0, x87_round_mode(ctx), &exc);
    uint64_t mag = v < 0 ? 0 - (uint64_t)v : (uint64_t)v;
    if ((exc & SW_IE) || mag >= UINT64_C(1000000000000000000)) {
        exc = SW_IE;
        out[7] = 0xc0;
        out[8] = out[9] = 0xff;
    } else {
        uint8_t ext[10];
        x87_get_ext80(ctx, 0, ext);
        out[9] = ext[9] & 0x80;
        for (unsigned i = 0; i < 9; i++) {
            out[i] = (uint8_t)((mag % 10) | (((mag / 10) % 10) << 4));
            mag /= 100;
        }
    }
    if (x87_exc_raise(ctx, exc)) return I686_EXIT_FAULT;
    memcpy(i686_guest_ptr(ctx, va), out, sizeof(out));
    x87_pop(ctx);
    return done(ctx, insn);
}

void i686_interp_x87_init_integer(void)
{
    fp_reg(I686_OP_FI16, h_fi);
    fp_reg(I686_OP_FI32, h_fi);
    fp_reg(I686_OP_FBLD, h_fbld);
    fp_reg(I686_OP_FBSTP, h_fbstp);
}
