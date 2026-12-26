/*
 * G02-x86 SIMD execution and precise fault fixtures.
 * Copyright 2026 Moritz Angermann <moritz@zw3rk.com>, zw3rk pte. ltd.
 * SPDX-License-Identifier: Apache-2.0
 */
static void g02_sse(i686_ctx_t *c, mock_t *m)
{
    const uint32_t pc = CODE + 0x1200;
    uint8_t *dst = i686_guest_ptr(c, STACK + 0x100);
    uint8_t *tls = i686_guest_ptr(c, FS + 0x100);
    uint8_t *edge = i686_guest_ptr(c, 0x7ffff);
    uint8_t values[16];
    for (unsigned i = 0; i < 16; i++) values[i] = (uint8_t)(i + 1);
    memcpy(c->xmm[1], values, sizeof(values));
    c->gpr[I686_REG_EAX] = STACK + 0x100;
    memset(dst, 0, 32);
    PUT(c, pc, 0x0f,0x2b,0x08,             /* MOVNTPS [EAX],XMM1 */
               0x66,0x0f,0x2b,0x48,0x10,  /* MOVNTPD [EAX+16],XMM1 */
               0x0f,0xae,0xf8,0x0f,0xae,0xe8,0x0f,0xae,0xf0,0xcc);
    run(c, m, pc, A32H_DEXIT_BKPT);
    CHECK(!memcmp(dst, values, 16) && !memcmp(dst + 16, values, 16));
    CHECK(!memcmp(m->cpu.xmm[1], values, 16));
    c->gpr[I686_REG_EAX]++;
    run(c, m, pc, A32H_DEXIT_FAULT);
    CHECK(m->trap.x86_trapno == 13 && m->cpu.eip == pc);
    CHECK(!memcmp(dst, values, 16) && !memcmp(dst + 16, values, 16));

    /* Invalid ModR/M forms must raise #UD before any memory access. */
    static const uint8_t invalid[][6] = {
        {0x0f,0x2b,0xc1,0xcc}, {0xf3,0x0f,0xd6,0x00,0xcc},
        {0x66,0x0f,0x73,0x18,1,0xcc}, {0x0f,0xae,0x28,0xcc},
        {0x0f,0xae,0x30,0xcc}, {0x0f,0x13,0xc1,0xcc},
        {0x0f,0x17,0xc1,0xcc}, {0x66,0x0f,0x13,0xc1,0xcc},
        {0x66,0x0f,0x17,0xc1,0xcc}
    };
    c->gpr[I686_REG_EAX] = 0x90000;
    for (unsigned i = 0; i < sizeof(invalid) / sizeof(invalid[0]); i++) {
        memcpy(i686_guest_ptr(c, pc), invalid[i], sizeof(invalid[i]));
        run(c, m, pc, A32H_DEXIT_ILLEGAL);
        CHECK(m->trap.x86_trapno == 6 && m->cpu.eip == pc);
    }

    /* Reserved MXCSR bits must give #GP(0) before any state change. */
    c->gpr[I686_REG_EAX] = STACK + 0x200;
    c->mxcsr = 0x1fc0;
    PUT(c, STACK + 0x200, 0,0,1,0);
    PUT(c, pc, 0x0f,0xae,0x10,0xcc);
    run(c, m, pc, A32H_DEXIT_FAULT);
    CHECK(m->trap.x86_trapno == 13 && !m->trap.x86_errcode && m->cpu.eip == pc);
    CHECK(c->mxcsr == 0x1fc0 && m->cpu.mxcsr == 0x1fc0);
    PUT(c, STACK + 0x200, 0x80,0x1f,0,0);
    run(c, m, pc, A32H_DEXIT_BKPT);
    CHECK(c->mxcsr == 0x1f80);

    /* MASKMOVDQU XMM1,XMM2 uses the address-size-selected DI and FS. */
    PUT(c, pc, 0x64,0x67,0x66,0x0f,0xf7,0xca,0xcc);
    c->gpr[I686_REG_EDI] = 0x50100;
    memset(tls, 0xff, 16);
    memset(c->xmm[2], 0x7f, 16);
    c->xmm[2][0] = c->xmm[2][15] = 0x80;
    run(c, m, pc, A32H_DEXIT_BKPT);
    CHECK(tls[0] == 1 && tls[15] == 16);
    for (unsigned i = 1; i < 15; i++) CHECK(tls[i] == 0xff);
    CHECK(!memcmp(dst, values, 16));

    /* A later selected byte in a read-only mapping must fault before
     * the first byte changes. Clearing that mask bit allows a retry. */
    PUT(c, pc, 0x66,0x0f,0xf7,0xca,0xcc);
    c->gpr[I686_REG_EDI] = 0x7ffff;
    *edge = 42;
    run(c, m, pc, A32H_DEXIT_FAULT);
    CHECK(m->trap.x86_trapno == 14 && m->trap.x86_errcode == 7);
    CHECK(m->trap.fault_va == 0x8000e && m->cpu.eip == pc && *edge == 42);
    c->xmm[2][15] = 0;
    run(c, m, pc, A32H_DEXIT_BKPT);
    CHECK(*edge == 1);
}
