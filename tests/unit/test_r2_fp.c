/*
 * Precise x87 restore and SIMD exception regressions through real guest bytes.
 * Copyright 2026 Moritz Angermann <moritz@zw3rk.com>, zw3rk pte. ltd.
 * SPDX-License-Identifier: Apache-2.0
 */
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/mman.h>

#include "interp/interp.h"
#include "interp/seg.h"
#include "interp/x87.h"
#include "interp/x87_80.h"
#include "vm/vm32.h"

extern void i686_host_faults_install(void);

#define CODE 0x20000u
#define END  0x30000u
#define CHECK(cond) do { if (!(cond)) { \
    fprintf(stderr, "%d: %s\n", __LINE__, #cond); failures++; \
} } while (0)
static unsigned failures;

static int step(i686_ctx_t *c, const uint8_t *code, size_t size)
{
    memcpy(i686_guest_ptr(c, CODE), code, size);
    c->eip = CODE;
    c->exit_arg = 0;
    return i686_interp_step(c);
}
#define STEP(c, ...) step(c, (const uint8_t[]){__VA_ARGS__}, sizeof((uint8_t[]){__VA_ARGS__}))

/* Leave most of the image readable and put the tail in a PROT_NONE page.
 * The standalone interpreter must report the fault without any rollback
 * assistance from the host bridge. */
static void restore(i686_ctx_t *c)
{
    static const struct {
        uint8_t code[3], len; unsigned readable;
    } cases[] = {
        {{0xd9,0x20}, 2, 24}, {{0x66,0xd9,0x20}, 3, 12},  /* FLDENV */
        {{0xdd,0x20}, 2, 96}, {{0x66,0xdd,0x20}, 3, 88},  /* FRSTOR */
        {{0x0f,0xae,0x08}, 3, 272}                        /* FXRSTOR */
    };
    for (unsigned i = 0; i < sizeof cases / sizeof cases[0]; i++) {
        uint8_t before[512] = {0}, after[512] = {0};
        i686_x87_reset(c);
        x87_push(c);
        x87_set_f64(c, 0, 3.25);
        c->fpu_ip = 0x1234;
        c->mxcsr = 0x1f80;
        memset(c->xmm, 0x37, sizeof c->xmm);
        x87_save_fx_image(c, before);
        c->gpr[0] = END - cases[i].readable;
        memset(i686_guest_ptr(c, c->gpr[0]), 0, cases[i].readable);
        CHECK(step(c, cases[i].code, cases[i].len) == I686_EXIT_FAULT);
        x87_save_fx_image(c, after);
        CHECK(c->eip == CODE && c->x87_top == 7 && c->ftag == 0x3fff &&
              !memcmp(before, after, sizeof before));
    }
    c->mxcsr = 0x1f80;
    c->gpr[0] = END - 512;
    memset(i686_guest_ptr(c, c->gpr[0]), 0, 512);
    uint32_t bad = 0x10000;
    memcpy(i686_guest_ptr(c, c->gpr[0] + 24), &bad, sizeof bad);
    CHECK(STEP(c, 0x0f,0xae,0x08) == I686_EXIT_FAULT && c->exit_arg == 13 &&
          c->eip == CODE && c->mxcsr == 0x1f80);
}

static void x87_status(i686_ctx_t *c)
{
    i686_x87_reset(c);
    c->gpr[0] = END - 2;
    uint16_t cw = 0x37e;
    memcpy(i686_guest_ptr(c, c->gpr[0]), &cw, sizeof cw);
    c->fstat = 1; /* sticky invalid */
    CHECK(!STEP(c, 0xd9,0x28) && (c->fstat & 0x8081) == 0x8081);
    CHECK(STEP(c, 0x9b) == I686_EXIT_FAULT && c->exit_arg == 16 && c->eip == CODE);
    for (unsigned pop = 0; pop < 2; pop++) {
        i686_x87_reset(c);
        x87_set_f64(c, 0, 1.0);
        x87_set_f64(c, 1, 2.0);
        if (c->x87_80) {
            uint8_t snan[10];
            x87_80_nan(snan, true, false);
            x87_set_ext80(c, 1, snan);
        } else {
            uint64_t snan = UINT64_C(0x7ff0000000000001);
            memcpy(c->x87_st[1], &snan, 8);
        }
        c->fctrl = cw;
        c->fstat = 0x0100;
        CHECK(STEP(c, 0xdd, pop ? 0xe9 : 0xe1) == I686_EXIT_FAULT &&
              c->exit_arg == 16 && c->eip == CODE && c->x87_top == 0);
        CHECK((c->fstat & 0x4701) == 0x0101);
    }
}

static void remainders(i686_ctx_t *c)
{
    /* Quotient bits Q2/Q1/Q0 go to C0/C3/C1. For 2^60 / 3, a binary64
     * division would round away all three low bits of the quotient. */
    static const struct { double a, b, rem; uint8_t op; unsigned cc; } cases[] = {
        {5, 2, 1, 0xf8, 0x4000}, {7, 2, -1, 0xf5, 0x0100},
        {3, 4, -1, 0xf5, 0x0200}, {0x1p60, 3, 1, 0xf8, 0x0300},
        {0x1p60, 3, 1, 0xf5, 0x0300}
    };
    for (unsigned i = 0; i < sizeof cases / sizeof cases[0]; i++) {
        i686_x87_reset(c);
        c->fctrl &= ~0x20u; /* precision unmasked */
        x87_set_f64(c, 0, cases[i].a);
        x87_set_f64(c, 1, cases[i].b);
        CHECK(!STEP(c, 0xd9, cases[i].op) && x87_get_f64(c, 0) == cases[i].rem &&
              c->fstat == cases[i].cc);
    }
}

static uint32_t low(const i686_ctx_t *c)
{
    uint32_t v;
    memcpy(&v, c->xmm[0], sizeof v);
    return v;
}

static void scalar(i686_ctx_t *c)
{
    uint32_t one = 0x3f800000, tiny = 0x21800000; /* 2^-60 */
    c->mxcsr = 0x5f80;
    memcpy(c->xmm[0], &one, 4);
    memcpy(c->xmm[1], &tiny, 4);
    CHECK(!STEP(c, 0xf3,0x0f,0x58,0xc1) && low(c) == one + 1 && c->mxcsr == 0x5fa0);
    c->mxcsr = 0x4f80;
    memcpy(c->xmm[0], &one, 4);
    CHECK(STEP(c, 0xf3,0x0f,0x58,0xc1) == I686_EXIT_FAULT && c->exit_arg == 19 &&
          c->eip == CODE && low(c) == one && c->mxcsr == 0x4fa0);

    /* Approximate reciprocals always treat denormals as signed zero and
     * quiet signaling NaNs without setting any guest exception. */
    static const struct { uint8_t op; uint32_t in, out; } cases[] = {
        {0x52,0xbf800000,0xffc00000}, {0x52,0x80000001,0xff800000},
        {0x53,1,0x7f800000}, {0x53,0xff7fffff,0x80000000},
        {0x52,0x7f800123,0x7fc00123}, {0x53,0x7f800123,0x7fc00123}
    };
    for (unsigned i = 0; i < sizeof cases / sizeof cases[0]; i++) {
        c->mxcsr = 4; /* all unmasked, preexisting sticky ZE */
        memcpy(c->xmm[1], &cases[i].in, 4);
        CHECK(!STEP(c, 0xf3,0x0f,cases[i].op,0xc1) &&
              low(c) == cases[i].out && c->mxcsr == 4);
    }
}

#ifndef I686RT_NO_DBT
static void translated(i686_ctx_t *c)
{
    static const uint8_t ops[][4] = {
        {0xf3,0x0f,0x2a,0xc0}, {0xf2,0x0f,0x5a,0xc1}, /* CVTSI2SS, CVTSD2SS */
        {0x0f,0x2f,0xc1,0x90}, {0x0f,0x2e,0xc1,0x90}, /* COMISS, UCOMISS */
        {0x66,0x0f,0x2c,0xc1}, {0x0f,0x2c,0xc1,0x90}  /* CVTTPD2PI, CVTTPS2PI */
    };
    static const uint8_t stop[] = {0xb8,1,0,0,0,0xcd,0x80};
    CHECK(i686_seg_dbt_eligible(c));
    for (unsigned i = 0; i < sizeof ops / sizeof ops[0]; i++) {
        uint32_t pc = CODE + 64 * i;
        memcpy(i686_guest_ptr(c, pc), ops[i], 4);
        memcpy(i686_guest_ptr(c, pc + 4), stop, sizeof stop);
    }
    for (unsigned i = 0; i < sizeof ops / sizeof ops[0]; i++) {
        uint32_t pc = CODE + 64 * i;
        for (unsigned j = 0; j < 3; j++) {
            uint64_t blocks = c->blocks_executed;
            c->eip = pc;
            c->mxcsr = 0x1f80;
            c->eflags = 2;
            memset(c->xmm, 0, sizeof c->xmm);
            if (i < 2) {
                c->gpr[0] = j == 2 ? 16777218 : 16777217;
                double source = c->gpr[0];
                memcpy(c->xmm[1], &source, 8);
                if (j == 1) c->mxcsr |= 0x4000;
            } else if (i < 4) {
                uint32_t source = j ? 1 : 0x7fc00001;
                memcpy(c->xmm[1], &source, 4);
                if (j == 1) c->mxcsr |= 0x40;
            } else {
                c->ftag = 0xffff;
                double source[] = {j == 2 ? -2.5 : (j ? -2147483649. : 4294967296.), 7.};
                if (i == 4) {
                    memcpy(c->xmm[1], source, 16);
                } else {
                    float packed[] = {j == 2 ? -2.5f : (j ? -0x1p32f : 0x1p32f), 7.f};
                    memcpy(c->xmm[1], packed, 8);
                }
            }
            CHECK(i686_dbt_run(c) == I686_EXIT_SYSCALL && c->blocks_executed > blocks);
            if (i < 2) {
                CHECK(low(c) == 0x4b800000u + (j != 0) && (c->mxcsr & 63) == (j == 2 ? 0u : 32u));
            } else if (i < 4) {
                const uint32_t flags[] = {0x45, 0x40, 1};
                CHECK((c->eflags & 0x45) == flags[j]);
                CHECK((c->mxcsr & 63) == (j == 2 ? 2u : (!j && i == 2 ? 1u : 0u)));
            } else {
                uint64_t out = j == 2 ? UINT64_C(0x7fffffffe) : UINT64_C(0x780000000);
                CHECK(mmx_get(c, 0) == out && (c->mxcsr & 63) == (j == 2 ? 32u : 1u));
                CHECK(!c->ftag);
                if (j == 2) CHECK(c->blocks_executed == blocks + 1);
            }
        }
    }
}
#endif

static void segment_faults(i686_ctx_t *c)
{
    i686_segstate_t *st = c->ldt;
    i686_desc_t *d = &st->ldt[32];
    uint16_t ss = c->seg_sel[I686_SEG_SS];
    c->gpr[0] = 3;
    CHECK(STEP(c, 0x8e,0xd0) == I686_EXIT_FAULT && c->exit_arg == 13 &&
          c->exit_dest == 0 && c->eip == CODE);
    c->gpr[0] = 0x107;
    *d = (i686_desc_t){.type=0x10, .dpl=3}; /* read-only, absent */
    CHECK(STEP(c, 0x8e,0xd0) == I686_EXIT_FAULT && c->exit_arg == 13);
    d->type = 0x12;
    d->dpl = 0;
    CHECK(STEP(c, 0x8e,0xd0) == I686_EXIT_FAULT && c->exit_arg == 13);
    CHECK(STEP(c, 0x8e,0xd8) == I686_EXIT_FAULT && c->exit_arg == 13);
    d->dpl = 3;
    CHECK(STEP(c, 0x8e,0xd0) == I686_EXIT_FAULT && c->exit_arg == 12 &&
          c->exit_dest == 0x104 && c->seg_sel[I686_SEG_SS] == ss);
    CHECK(STEP(c, 0x8e,0xd8) == I686_EXIT_FAULT && c->exit_arg == 11 &&
          c->exit_dest == 0x104 && c->eip == CODE);
}

static void env_pending(i686_ctx_t *c)
{
    for (unsigned i = 0; i < 4; i++) {
        uint8_t op = i & 1 ? 0xdd : 0xd9;
        uint8_t *img = i686_guest_ptr(c, END - 128);
        c->gpr[0] = END - 128;
        for (unsigned mask = 0; mask < 2; mask++) {
            i686_x87_reset(c);
            memset(img, 0, 128);
            img[0] = 0x7e | mask;
            img[1] = 3;
            img[i < 2 ? 4 : 2] = mask ? 0x81 : 1;
            img[i < 2 ? 5 : 3] = mask ? 0x80 : 0;
            CHECK(!(i < 2 ? STEP(c, op,0x20) : STEP(c, 0x66,op,0x20)));
            CHECK(c->fstat == (mask ? 1 : 0x8081));
            if (mask) CHECK(!STEP(c, 0x9b));
            else CHECK(STEP(c, 0x9b) == I686_EXIT_FAULT && c->exit_arg == 16);
        }
    }
}

static void rounding(i686_ctx_t *c)
{
    for (unsigned rc = 0; rc < 4; rc++) {
        i686_x87_reset(c);
        c->x87_80 = false;
        c->fctrl |= rc << 10;
        x87_set_f64(c, 0, 2);
        CHECK(!STEP(c, 0xd9,0xfa));
        bool up = rc == 0 || rc == 2;
        CHECK(x87_get_f64(c, 0) == (up ? 0x1.6a09e667f3bcdp0 : 0x1.6a09e667f3bccp0));
        CHECK((c->fstat & 0x23f) == (up ? 0x220 : 0x20));
        x87_set_f64(c, 0, 4);
        CHECK(!STEP(c, 0xd9,0xfa) && x87_get_f64(c, 0) == 2 && !(c->fstat & 0x200));

        c->x87_80 = true;
        static const struct { uint8_t op; uint16_t exp; uint64_t floor; } constants[] = {
            {0xe9, 0x4000, UINT64_C(0xd49a784bcd1b8afe)},
            {0xec, 0x3ffd, UINT64_C(0x9a209a84fbcff798)}
        };
        for (unsigned i = 0; i < 2; i++) {
            i686_x87_reset(c);
            c->fctrl |= rc << 10;
            CHECK(!STEP(c, 0xd9,constants[i].op));
            uint8_t b[10];
            uint64_t mant;
            x87_get_ext80(c, 0, b);
            memcpy(&mant, b, 8);
            CHECK(mant == constants[i].floor + (rc == 2 || (rc == 0 && i)) &&
                  (b[8] | (b[9] << 8)) == constants[i].exp && !(c->fstat & 0x23f));
        }

        i686_x87_reset(c);
        c->fctrl |= rc << 10;
        x87_set_f64(c, 0, -0.25);
        CHECK(!STEP(c, 0xd9,0xfc));
        uint8_t b[10], want[10];
        x87_get_ext80(c, 0, b);
        x87_80_from_f64(want, rc == 1 ? -1. : -0.);
        CHECK(!memcmp(b, want, 10) && (c->fstat & 0x23f) == (rc == 1 ? 0x220 : 0x20));

        /* +2^63 - 0.5 is the last fractional positive extended value. */
        memset(b, 0xff, 8);
        b[8] = 0x3d;
        b[9] = 0x40;
        x87_set_ext80(c, 0, b);
        c->fstat = 0;
        CHECK(!STEP(c, 0xd9,0xfc));
        x87_get_ext80(c, 0, b);
        if (up) x87_80_from_f64(want, 0x1p63);
        else x87_80_from_i64(want, INT64_MAX);
        CHECK(!memcmp(b, want, 10) && (c->fstat & 0x23f) == (up ? 0x220 : 0x20));
    }
}

static void double_ftz(i686_ctx_t *c)
{
    for (unsigned i = 0; i < 4; i++) {
        uint64_t sign = (uint64_t)(i & 1) << 63;
        uint64_t value = sign | (UINT64_C(1) << 52);
        double half = 0.5;
        c->mxcsr = i < 2 ? 0x9f80 : 0x9780; /* FTZ ignored if UE unmasked */
        memcpy(c->xmm[0], &value, 8);
        memcpy(c->xmm[1], &half, 8);
        CHECK(!STEP(c, 0xf2,0x0f,0x59,0xc1));
        memcpy(&value, c->xmm[0], 8);
        CHECK(value == (i < 2 ? sign : (sign | (UINT64_C(1) << 51))));
        CHECK(c->mxcsr == (i < 2 ? 0x9fb0u : 0x9780u));
    }
}

#ifndef I686RT_NO_DBT
#include "interp/flags.h"
#include "os/host_bridge.h"

static int boot(void *opaque, uint32_t arch, unsigned long op, void *arg)
{
    (void)opaque;
    CHECK(arch == A32H_ARCH_I686);
    if (op == A32H_X86_SYNC_LDT) return 0;
    if (op != A32H_X86_BOOT) return -1;
    a32h_x86_boot_t *b = arg;
    a32h_darwin_vmap_t *map = (void *)(uintptr_t)b->vmap_ptr;
    *map = (a32h_darwin_vmap_t){CODE, END - CODE, 5, 0};
    b->vmap_count = 1;
    b->x86_features = A32H_X86_FEAT_HAIKU_INT63;
    b->initial_tid = 1;
    return 0;
}

static void precise_exits(i686_ctx_t *c)
{
    CHECK(!i686_bridge_boot(c, boot, NULL));
    if (!c->bridge) return;
    c->engine = I686_ENGINE_DBT;
    /* CMP eax,ebx has a live descriptor until ADD ecx,[esi] succeeds. */
    static const uint8_t program[] = {0x39,0xd8,0x03,0x0e,0xcd,0x63};
    c->eip = CODE + 0x2000;
    memcpy(i686_guest_ptr(c, c->eip), program, sizeof program);
    c->gpr[I686_REG_ESI] = END;
    c->gpr[I686_REG_EBX] = 1;
    for (unsigned i = 0; i < 2; i++) {
        c->gpr[I686_REG_EAX] = i;
        c->eip = CODE + 0x2000;
        CHECK(i686_dbt_run(c) == I686_EXIT_FAULT && c->eip == CODE + 0x2002);
        CHECK((c->lazy_op & 255U) == I686_FOP_SUB && c->lazy_res == i - 1U);
        i686_flags_materialize(c);
        CHECK((c->eflags & 0x8d5) == (i ? 0x44u : 0x95u));
    }
    for (unsigned i = 1; i <= 15; i++) {
        c->eip = CODE + 0x2000 - i;
        CHECK(i686_dbt_run(c) == I686_EXIT_UNDEF && c->eip == CODE + 0x2000 - i);
    }
    i686_bridge_close(c);
}

static void simd_controls(i686_ctx_t *c)
{
    static const struct {
        uint8_t op[5]; uint32_t mxcsr;
        uint64_t lhs, rhs, result; uint32_t status;
    } cases[] = {
        {{0xf3,0x0f,0xc2,0xc1,0}, 0x1fc0, 1, 0, UINT32_MAX, 0},
        {{0xf3,0x0f,0xc2,0xc1,1}, 0x1f80, 0x7fc00001, 0, 0, 1},
        {{0x66,0x0f,0xc2,0xc1,0}, 0x1f80, 1, 0, 0, 2},
        {{0xf3,0x0f,0x5a,0xc1,0x90}, 0x1fc0, 0, 1, 0, 0},
        {{0x0f,0x5a,0xc1,0x90,0x90}, 0x1f80, 0, UINT64_C(1)<<32, 0, 2},
        {{0xf3,0x0f,0x5a,0xc1,0x90}, 0x1f80, 0, 0x7f800001, UINT64_C(0x7ff8000020000000), 1},
        {{0xf3,0x0f,0x2c,0xd1,0x90}, 0x1f84, 0, 0x3fc00000, 1, 32},
        {{0xf2,0x0f,0x2c,0xd1,0x90}, 0x1f80, 0, UINT64_C(0x3ff8000000000000), 1, 32},
        {{0xf2,0x0f,0x2c,0xd1,0x90}, 0x1f80, 0, UINT64_C(0x41e0000000000000), 0x80000000, 1}
    };
    static const uint8_t stop[] = {0xb8,1,0,0,0,0xcd,0x80};
    for (unsigned i = 0; i < sizeof cases / sizeof cases[0]; i++) {
        uint32_t pc = CODE + 0x400 + 64 * i;
        memcpy(i686_guest_ptr(c, pc), cases[i].op, 5);
        memcpy(i686_guest_ptr(c, pc + 5), stop, sizeof stop);
    }
    for (unsigned i = 0; i < sizeof cases / sizeof cases[0]; i++) {
        c->eip = CODE + 0x400 + 64 * i;
        c->mxcsr = cases[i].mxcsr;
        memset(c->xmm, 0, sizeof c->xmm);
        memcpy(c->xmm[0], &cases[i].lhs, 8);
        memcpy(c->xmm[1], &cases[i].rhs, 8);
        uint64_t blocks = c->blocks_executed;
        CHECK(i686_dbt_run(c) == I686_EXIT_SYSCALL && c->blocks_executed > blocks);
        uint64_t result;
        memcpy(&result, c->xmm[0], 8);
        if (cases[i].op[2] == 0x2c) result = c->gpr[I686_REG_EDX];
        if (result != cases[i].result || c->mxcsr != (cases[i].mxcsr | cases[i].status)) {
            fprintf(stderr, "SIMD case %u result %llx MXCSR %x\n", i,
                    (unsigned long long)result, c->mxcsr);
            failures++;
        }
    }
}
#endif

int main(void)
{
    static i686_ctx_t c;
    if (i686_vm32_init(&c, UINT64_MAX)) return 1;
    if (mprotect(i686_guest_ptr(&c, CODE), END - CODE, PROT_READ | PROT_WRITE)) return 1;
    i686_interp_init_all();
    i686_host_faults_install();
    i686_seg_init(&c);
    CHECK(c.ldt && !i686_seg_load(&c, I686_SEG_CS, 0x23) &&
          !i686_seg_load(&c, I686_SEG_SS, 0x2b) &&
          !i686_seg_load(&c, I686_SEG_DS, 0x2b) &&
          !i686_seg_load(&c, I686_SEG_ES, 0x2b));
    for (unsigned i = 0; i < 2; i++) {
        c.x87_80 = i != 0;
        restore(&c);
        x87_status(&c);
        env_pending(&c);
    }
    segment_faults(&c);
    rounding(&c);
    c.x87_80 = false;
    double_ftz(&c);
    remainders(&c);
    scalar(&c);
#ifndef I686RT_NO_DBT
    simd_controls(&c);
    translated(&c);
#endif
    free(c.ldt);
    c.ldt = NULL;
#ifndef I686RT_NO_DBT
    precise_exits(&c);
#endif
    i686_vm32_fini(&c);
    CHECK(!munmap(i686_guest_ptr(&c, 0), UINT64_C(1) << 32));
    if (failures) return 1;
    puts("FP-PRECISION OK");
    return 0;
}
