/* Round 6 guest instruction tests for test_r2_fp.c.
 * Copyright 2026 Moritz Angermann <moritz@zw3rk.com>, zw3rk pte. ltd.
 * SPDX-License-Identifier: Apache-2.0 */
#include <math.h>
#include "interp/flags.h"
#ifndef I686RT_NO_DBT
#include "dbt/emit.h"
#endif

static void exact_underflow(i686_ctx_t *c)
{
    /* MULSS/MULSD of the smallest normal by 0.5 is exact. Only masked
     * FTZ may flush it and set PE. A trap must suppress all writeback. */
    static const struct { uint32_t control, raised; bool trap, flush; } cases[] = {
        {0x1f80, 0, false, false}, {0x9f80, 0x30, false, true},
        {0x1780, 0x10, true, false}, {0x9780, 0x10, true, false}
    };
    for (unsigned wide = 0; wide < 2; ++wide) {
        uint8_t prefix = wide ? 0xf2 : 0xf3;
        uint64_t min = UINT64_C(1) << (wide ? 52 : 23);
        uint64_t half = wide ? UINT64_C(0x3fe0000000000000) : 0x3f000000;
        memcpy(c->xmm[1], &half, 8);
        for (unsigned neg = 0; neg < 2; ++neg) {
            uint64_t sign = (uint64_t)neg << (wide ? 63 : 31);
            for (unsigned i = 0; i < sizeof cases / sizeof cases[0]; ++i) {
                uint64_t input = sign | min;
                uint64_t expected = sign | (cases[i].trap ? min : cases[i].flush ? 0 : min / 2);
                c->mxcsr = cases[i].control;
                memcpy(c->xmm[0], &input, 8);
                int rc = STEP(c, prefix,0x0f,0x59,0xc1);
                if (cases[i].trap) {
                    CHECK(rc == I686_EXIT_FAULT && c->exit_arg == 19 && c->eip == CODE);
                } else {
                    CHECK(rc == 0 && c->eip == CODE + 4);
                }
                CHECK(!memcmp(c->xmm[0], &expected, 8));
                CHECK(c->mxcsr == (cases[i].control | cases[i].raised));
            }
        }
        /* Exact zero is never tiny, even with UM clear and FTZ set. */
        c->mxcsr = 0x9780;
        memset(c->xmm[0], 0, 16);
        CHECK(!STEP(c, prefix,0x0f,0x59,0xc1) && c->mxcsr == 0x9780);
    }
    c->mxcsr = 0x1f80;
}

static void fcomi_flags(i686_ctx_t *c)
{
    const unsigned clear = I686_EF_OF | I686_EF_SF | I686_EF_AF;
    const unsigned cmp = I686_EF_CF | I686_EF_ZF | I686_EF_PF;
    const unsigned keep = 2 | I686_EF_IF;
    for (unsigned pop = 0; pop < 2; ++pop) {
        uint8_t op = pop ? 0xdf : 0xdb;
        i686_x87_reset(c);
        x87_set_f64(c, 0, 1.0);
        x87_set_f64(c, 1, 2.0);
        c->lazy_op = 0;
        c->eflags = keep | clear | cmp;
        CHECK(!STEP(c, op,0xf1) && c->eflags == (keep | I686_EF_CF) && c->x87_top == pop);

        for (unsigned masked = 0; masked < 2; ++masked) {
            i686_x87_reset(c);
            x87_set_f64(c, 0, NAN);
            x87_set_f64(c, 1, 1.0);
            if (!masked) c->fctrl &= ~1U;
            c->eflags = keep | clear | I686_EF_ZF | I686_EF_CF;
            /* Lazy ADD sets OF, SF, AF and PF, leaving CF and ZF clear. */
            if (pop) i686_flags_add(c, 0x7f, 2, 8);
            unsigned old = pop ? I686_EF_PF : I686_EF_ZF | I686_EF_CF;
            CHECK(!STEP(c, op,0xf1) && c->eip == CODE + 2);
            CHECK(i686_flags_read(c) == (keep | (masked ? cmp : old)));
            CHECK(c->x87_top == (masked ? pop : 0));
            CHECK((c->fstat & 0x81) == (masked ? 1 : 0x81));
            if (!masked) CHECK(STEP(c, 0x9b) == I686_EXIT_FAULT && c->exit_arg == 16);
        }
    }
    i686_x87_reset(c);
}

static void rotate_lock(i686_ctx_t *c)
{
    /* Directly exercise the emitter as well as dispatch, which already
     * rejects illegal LOCK forms before calling the ALU emitter. */
    static const struct { uint8_t op, modrm, count; } forms[] = {
        {0xc1,0x00,0}, {0xc1,0x08,32}, {0xc0,0xc0,0}, {0xc1,0xc8,1}, {0xd3,0xc0,0}
    };
    for (unsigned i = 0; i < sizeof forms / sizeof forms[0]; ++i) {
        uint8_t code[] = {0xf0, forms[i].op, forms[i].modrm, forms[i].count};
        size_t n = forms[i].op == 0xd3 ? 3 : 4;
        c->gpr[0] = END; /* unmapped, so a premature load would fault */
        c->gpr[1] = 0;
        CHECK(step(c, code, n) == I686_EXIT_UNDEF && c->eip == CODE && c->gpr[0] == END);
#ifndef I686RT_NO_DBT
        for (unsigned skip = 0; skip <= 1; ++skip) {
            uint32_t words[256];
            i686_emit_ctx_t e;
            x86_insn_t insn;
            if (x86_decode(c, CODE + skip, &insn) != 0) {
                CHECK(false);
                continue;
            }
            i686_emit_begin(&e, c, (uint8_t *)words, sizeof words, CODE + skip);
            int rc = i686_emit_alu(&e, &insn);
            if (!skip) {
                CHECK(rc == -1 && !e.insn_count && !e.buf.count);
            } else {
                CHECK(!rc && e.insn_count == 1 && !e.buf.overflow);
                if (insn.modrm_mod != 3) CHECK(e.buf.count > 0);
            }
        }
#endif
    }
    CHECK(STEP(c, 0xc1,0x00,0) == I686_EXIT_FAULT && c->eip == CODE);
    CHECK(!STEP(c, 0xc1,0xc0,0) && c->gpr[0] == END);
}
