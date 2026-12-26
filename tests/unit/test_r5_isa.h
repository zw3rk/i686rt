/* Copyright 2026 Moritz Angermann <moritz@zw3rk.com>, zw3rk pte. ltd.
 * SPDX-License-Identifier: Apache-2.0
 * Production decoder, interpreter and DBT regressions for test_r2_fp.c. */
static void isa_edges(i686_ctx_t *c)
{
    /* The register bit offset is part of the 16-bit effective address.
     * DS spans exactly the fixture, making a missed wrap visible. */
    i686_segstate_t *st = c->ldt;
    st->ldt[32] = (i686_desc_t){CODE, 65535, 0x12, 3, 1, I686_DESC_PRESENT};
    CHECK(!i686_seg_load(c, I686_SEG_DS, 0x107));
    c->gpr[I686_REG_EBX] = 0xfffe;
    c->gpr[I686_REG_ECX] = 16;
    /* Use offset 0x10 after wrapping, clear of the code bytes. */
    c->gpr[I686_REG_ECX] += 8 * 16;
    uint8_t *target = i686_guest_ptr(c, CODE + 16);
    *target = 0;
    CHECK(!STEP(c, 0x67,0x66,0x0f,0xab,0x0f) && *target == 1);
    c->gpr[0] = 0xfffc;
    memset(i686_guest_ptr(c, END - 4), 0xff, 4);
    for (unsigned op = 0x60; op <= 0x62; ++op) {
        static const uint64_t result[] = {UINT64_C(0xff00ff00ff00ff00),
            UINT64_C(0xffff0000ffff0000), UINT64_C(0xffffffff00000000)};
        mmx_set(c, 0, 0);
        CHECK(!STEP(c, 0x0f,op,0) && mmx_get(c, 0) == result[op - 0x60]);
    }
    CHECK(!i686_seg_load(c, I686_SEG_DS, 0x2b));
    for (unsigned op = 0x6c; op <= 0x6d; ++op) {
        i686_x87_reset(c);
        mmx_set(c, 0, 123);
        CHECK(STEP(c, 0x0f,op,0xc1) == I686_EXIT_UNDEF && c->eip == CODE &&
              c->ftag == 0xffff && mmx_get(c, 0) == 123);
    }
    uint32_t sub = 1;
    memcpy(c->xmm[0], &sub, 4);
    c->mxcsr = 0x1e80;
    CHECK(!STEP(c, 0xf3,0x0f,0x2c,0xc0) && !c->gpr[0] && c->mxcsr == 0x1ea0);
    c->mxcsr = 0x1ec0;
    CHECK(!STEP(c, 0xf3,0x0f,0x2c,0xc0) && !c->gpr[0] && c->mxcsr == 0x1ec0);
    c->mxcsr = 0x1f80;

    c->lazy_op = 0;
    c->eflags = 2 | I686_EF_IF | I686_EF_VIF;
    c->gpr[I686_REG_ESP] = END - 4;
    uint32_t popped = 3 | I686_EF_VIP;
    memcpy(i686_guest_ptr(c, END - 4), &popped, 4);
    CHECK(!STEP(c, 0x9d) && c->eflags == (3 | I686_EF_IF | I686_EF_VIF));
    c->gpr[I686_REG_ESP] = END - 4;
    c->eflags = 2 | I686_EF_IF | I686_EF_IOPL;
    CHECK(!STEP(c, 0x66,0x9d) && c->eflags == (3 | I686_EF_IOPL));
    c->eflags = 0x247;
    c->gpr[0] = END;
    c->gpr[1] = 32;
    CHECK(STEP(c, 0xc1,0x20,0) == I686_EXIT_FAULT && c->eip == CODE && c->eflags == 0x247);
    CHECK(STEP(c, 0xd3,0x20) == I686_EXIT_FAULT && c->eip == CODE && c->eflags == 0x247);
    c->gpr[I686_REG_ESP] = END - 4;
    CHECK(STEP(c, 0xc6,0xc8,1) == I686_EXIT_UNDEF && c->gpr[0] == END);
    CHECK(STEP(c, 0xc7,0xc8,1,0,0,0) == I686_EXIT_UNDEF && c->gpr[0] == END);
    CHECK(STEP(c, 0x8f,0xc8) == I686_EXIT_UNDEF && c->gpr[I686_REG_ESP] == END - 4);
    CHECK(STEP(c, 0xcd,3) == I686_EXIT_TRAP && c->exit_arg == 3 && c->eip == CODE + 2);
    uint8_t buf[16];
    memset(buf, 0x66, sizeof buf);
    buf[15] = 0x90;
    CHECK(step(c, buf, sizeof buf) == I686_EXIT_FAULT && c->exit_arg == 13 &&
          !c->exit_dest && c->eip == CODE);
    buf[14] = 0x90;
    CHECK(!step(c, buf, sizeof buf) && c->eip == CODE + 15);
    buf[14] = 0xb8;
    CHECK(step(c, buf, sizeof buf) == I686_EXIT_FAULT && c->exit_arg == 13 &&
          !c->exit_dest && c->eip == CODE);
}

static void fpu_edges(i686_ctx_t *c)
{
    uint64_t raw = UINT64_C(0x3ff0000000000000);
    i686_x87_reset(c);
    c->gpr[0] = END - 512;
    uint8_t *img = i686_guest_ptr(c, END - 512);
    memcpy(img, &raw, 8);
    CHECK(!STEP(c, 0x0f,0x6f,0x08)); /* MOVQ mm1,[eax] */
    CHECK(!STEP(c, 0x0f,0xae,0) && !memcmp(img+48, &raw, 8) &&
          img[56] == 0xff && img[57] == 0xff);
    mmx_set(c, 1, 0);
    CHECK(!STEP(c, 0x0f,0xae,8) && mmx_get(c, 1) == raw);
    for (unsigned clear = 0; clear < 2; ++clear) {
        i686_x87_reset(c);
        c->fctrl &= ~1u;
        CHECK(!STEP(c, 0xd9,0xee) && !STEP(c, 0xd9,0xee));
        CHECK(!STEP(c, 0xde,0xf9) && c->eip == CODE + 2 && c->fpu_ip == CODE &&
              (c->fstat & 0x8081) == 0x8081 && c->x87_top == 6 && !x87_get_f64(c, 1));
        if (clear) {
            CHECK(!STEP(c, 0xdb,0xe2) && !STEP(c, 0x9b));
        } else {
            CHECK(STEP(c, 0x9b) == I686_EXIT_FAULT && c->exit_arg == 16 && c->eip == CODE);
            uint16_t tags = c->ftag;
            CHECK(STEP(c, 0x0f,0x77) == I686_EXIT_FAULT && c->exit_arg == 16 &&
                  c->ftag == tags && c->eip == CODE);
        }
    }
    for (unsigned overflow = 0; overflow < 2; ++overflow) {
        i686_x87_reset(c);
        if (overflow) for (unsigned i = 0; i < 8; ++i) CHECK(!STEP(c, 0xd9,0xe8));
        CHECK(!STEP(c, 0xd9,overflow ? 0xe8 : 0xc0));
        uint8_t b[10], indefinite[10];
        x87_get_ext80(c, 0, b);
        x87_80_nan(indefinite, false, true);
        CHECK(c->x87_top == 7 && (c->fstat & 0x241) == (overflow ? 0x241 : 0x41) &&
              !memcmp(b, indefinite, 10));
    }
    i686_x87_reset(c);
}

#ifndef I686RT_NO_DBT
#include "dbt/aot/aot.h"
extern size_t i686_dbt_translate(i686_ctx_t *, uint32_t, uint8_t *, size_t);
static void site_widths(i686_ctx_t *c)
{
    static const uint8_t cases[][5] = {
        {0x03,0x08,0xf4}, {0xf0,0x01,0x08,0xf4}, {0xff,0x10}, {0xff,0x20},
        {0xc1,0x20,0,0xf4}, {0xd3,0x20,0xf4}
    };
    uint32_t code[1024];
    for (unsigned i = 0; i < sizeof cases / sizeof cases[0]; ++i) {
        uint32_t pc = CODE + 0x4000 + 16 * i;
        memcpy(i686_guest_ptr(c, pc), cases[i], sizeof cases[i]);
        size_t seq = i686_aot_ring_count();
        CHECK(i686_dbt_translate(c, pc, (uint8_t *)code, sizeof code));
        dbt_mem_site_t s;
        CHECK(i686_aot_ring_at(seq, &s) && s.width == 4 && s.guest_pc_delta == 0);
    }
}
#endif
