/*
 * Hand-encoded CPU regressions through the production G02 dispatcher.
 * Copyright 2026 Moritz Angermann <moritz@zw3rk.com>, zw3rk pte. ltd.
 * SPDX-License-Identifier: Apache-2.0
 */
#include "interp/interp.h"
#include "interp/x87.h"

static void g02_legacy(i686_ctx_t *c, mock_t *m)
{
    const uint32_t pc = CODE + 0x100;
    PUT(c, pc, 0x0e,0x58,0x16,0x59,0x8c,0xca,0xcc);
    c->gpr[2] = UINT32_MAX;
    run(c, m, pc, A32H_DEXIT_BKPT);
    CHECK(c->gpr[0] == 0x23 && c->gpr[1] == 0x2b && c->gpr[2] == 0x23 &&
          c->gpr[4] == SP);
    PUT(c, pc, 0x8d,0xc0,0xcc); /* LEA requires a memory operand. */
    run(c, m, pc, A32H_DEXIT_ILLEGAL);
    CHECK(m->cpu.eip == pc && m->trap.x86_trapno == 6 && c->gpr[0] == 0x23);
    /* Invalid MOV to CS takes #UD before fetching the absent operand. */
    PUT(c, pc, 0x8e,0x0d,0,0,9,0);
    run(c, m, pc, A32H_DEXIT_ILLEGAL);
    CHECK(m->cpu.eip == pc && m->trap.x86_trapno == 6);
    PUT(c, pc, 0x63,0xc8,0xcc);
    c->gpr[0] = 0x12340028;
    c->gpr[1] = 3;
    run(c, m, pc, A32H_DEXIT_BKPT);
    CHECK(c->gpr[0] == 0x1234002b && (c->eflags & I686_EF_ZF));
    run(c, m, pc, A32H_DEXIT_BKPT);
    CHECK(c->gpr[0] == 0x1234002b && !(c->eflags & I686_EF_ZF));
    PUT(c, STACK, 0xfe,0xff,0xff,0xff, 1,0,0,0);
    PUT(c, pc, 0x62,0x08,0xcc);
    c->gpr[0] = STACK;
    c->gpr[1] = 0xfffffffe;
    run(c, m, pc, A32H_DEXIT_BKPT);
    c->gpr[1]--;
    run(c, m, pc, A32H_DEXIT_FAULT);
    CHECK(m->trap.x86_trapno == 5 && c->eip == pc);
    PUT(c, pc, 0xce,0xf1,0xcc);
    c->eflags = 0x202;
    run(c, m, pc, A32H_DEXIT_BKPT);
    CHECK(c->eip == pc + 2 && m->trap.x86_trapno == 1);
    c->eflags |= I686_EF_OF;
    run(c, m, pc, A32H_DEXIT_FAULT);
    CHECK(m->trap.x86_trapno == 4 && c->eip == pc + 1);

    const struct { uint8_t op; uint16_t in, out; bool carry; } cases[] = {
        {0x27, 0x9a, 0, true}, {0x2f, 0xff, 0x99, true},
        {0x37, 0x0b, 0x101, true}, {0x3f, 0x10b, 5, true},
        {0xd4, 42, 0x402, false}, {0xd5, 0x402, 42, false}
    };
    for (unsigned i = 0; i < sizeof(cases) / sizeof(cases[0]); i++) {
        PUT(c, pc, cases[i].op, cases[i].op >= 0xd4 ? 10 : 0x90, 0xcc);
        c->eflags = 0x202;
        c->gpr[0] = 0xfeed0000 | cases[i].in;
        run(c, m, pc, A32H_DEXIT_BKPT);
        CHECK(c->gpr[0] == (0xfeed0000 | cases[i].out));
        if (cases[i].carry) CHECK((c->eflags & 0x11) == 0x11);
    }
    PUT(c, pc, 0xf9,0xd6,0xd4,0);
    run(c, m, pc, A32H_DEXIT_FAULT);
    CHECK(m->trap.x86_trapno == 0 && c->eip == pc + 2 && c->gpr[0] == 0xfeed00ff);
}

static void g02_x87(i686_ctx_t *c, mock_t *m)
{
    const uint32_t pc = CODE + 0x200;
    for (unsigned mode = 0; mode < 2; mode++) {
        c->x87_80 = mode != 0;
        /* Push two pairs. Compare 0 < 1 then 1 > 0, checking TOP and
         * physical tags at both exits. A single pop reverses the result. */
        PUT(c, pc, 0xdb,0xe3,0xd9,0xee,0xd9,0xe8,0xd9,0xe8,0xd9,0xee,
            0xde,0xd9,0xcc,0xde,0xd9,0xcc);
        run(c, m, pc, A32H_DEXIT_BKPT);
        CHECK(m->cpu.fsw == 0x3100 && m->cpu.ftw == 0x4fff);
        run(c, m, c->eip, A32H_DEXIT_BKPT);
        CHECK(m->cpu.fsw == 0 && m->cpu.ftw == 0xffff);
        PUT(c, pc, 0xd9,0xe8,0xd9,0xee,0xd8,0xd9,0xcc);
        run(c, m, pc, A32H_DEXIT_BKPT);
        CHECK(m->cpu.fsw == 0x3900 && x87_get_f64(c, 0) == 1);
        PUT(c, pc, 0xde,0xda);
        run(c, m, pc, A32H_DEXIT_ILLEGAL);
        CHECK(c->eip == pc && x87_top(c) == 7);
        PUT(c, pc, 0xde,0xd9,0x9b); /* FCOMPP raises IE, FWAIT delivers #MF */
        c->fctrl &= ~1u;
        run(c, m, pc, A32H_DEXIT_FAULT);
        CHECK(m->trap.x86_trapno == 16 && c->eip == pc + 2 && x87_top(c) == 7);
        CHECK(c->fpu_ip == pc && (c->fstat & 0x80c1u) == 0x80c1u);
        i686_x87_reset(c);
        PUT(c, pc, 0xd9,0xe8,0xd9,0xee,0xf8,0xdb,0xc1,0xda,0xe9,0xcc);
        run(c, m, pc, A32H_DEXIT_BKPT);
        CHECK(m->cpu.fsw == 0x4000 && m->cpu.ftw == 0xffff);

        PUT(c, pc, 0xd9,0xe8,0xd9,0xee,0xdf,0xc1,0xcc);
        run(c, m, pc, A32H_DEXIT_BKPT);
        CHECK(x87_top(c) == 7 && m->cpu.ftw == 0xffff);

        c->gpr[0] = STACK;
        PUT(c, STACK, 0xfe,0xff,0xff,0xff);
        const double expected[] = {2, -8, 4, 0, 6, -6, -2, -0.5};
        for (unsigned op = 0; op < 8; op++) {
            for (unsigned w = 0; w < 2; w++) {
                i686_x87_reset(c);
                x87_set_int(c, 4);
                PUT(c, pc, w ? 0xde : 0xda, op << 3, 0xcc);
                run(c, m, pc, A32H_DEXIT_BKPT);
                CHECK(x87_top(c) == (op == 3 ? 0 : 7));
                if (op != 3) CHECK(x87_get_f64(c, 0) == expected[op]);
                if (op == 2 || op == 3) CHECK(!(m->cpu.fsw & 0x4700));
            }
        }
        i686_x87_reset(c);
        PUT(c, STACK, 0x56,0x34,0x12,0,0,0,0,0,0,0x80);
        PUT(c, pc, 0xdf,0x20,0xcc,0xdf,0x70,10,0xcc);
        run(c, m, pc, A32H_DEXIT_BKPT);
        CHECK(x87_get_f64(c, 0) == -123456);
        run(c, m, c->eip, A32H_DEXIT_BKPT);
        CHECK(!memcmp(i686_guest_ptr(c, STACK), i686_guest_ptr(c, STACK + 10), 10));
        CHECK(m->cpu.ftw == 0xffff);
    }
    c->x87_80 = false;
    i686_x87_reset(c);
}

#ifndef I686RT_NO_DBT
static void g02_dbt_cpu(i686_ctx_t *c, mock_t *m)
{
    const uint32_t pc = CODE + 0x14000;
    PUT(c, pc, 0xd9,0xe8,0xd9,0xee,0xde,0xd9,0x0f,0xae,0xe8,0x0f,0xae,0xf0,
        0xf3,0x0f,0x90,0xc0,0xcc);
    PUT(c, pc + 32, 0x0f,0x28,0x00,0xcc);
    PUT(c, pc + 48, 0x66,0x0f,0x7f,0x00,0xcc);
    PUT(c, pc + 64, 0x66,0x0f,0xe7,0x00,0xcc);
    PUT(c, pc + 80, 0x0f,0xe7,0x00,0xcc);
    c->engine = I686_ENGINE_DBT;
    c->eflags = 0x202 | I686_EF_OF;
    c->gpr[0] = STACK;
    run(c, m, pc, A32H_DEXIT_BKPT);
    CHECK(m->cpu.fsw == 0x100 && m->cpu.ftw == 0xffff && c->gpr[0] == STACK + 1);
    for (unsigned i = 32; i <= 80; i += 16) {
        run(c, m, pc + i, A32H_DEXIT_FAULT);
        CHECK(m->trap.x86_trapno == 13 && c->eip == pc + i);
    }
}
#endif
