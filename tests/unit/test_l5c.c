/*
 * tests/unit/test_l5c.c — host-native unit driver for lane L5c
 *
 * Copyright 2026 Moritz Angermann <moritz@zw3rk.com>, zw3rk pte. ltd.
 * SPDX-License-Identifier: Apache-2.0
 *
 * Drives the x87 handlers in src/interp/h_x87.c (and the state core in
 * src/interp/x87.c) through the REAL decoder (src/x86/decode.c) against
 * a fake malloc'ed guest window, in BOTH storage modes (two context
 * variants: default double and --x87-80).  Arithmetic is checked against
 * a host long double oracle where the modes agree exactly (dyadic
 * values) and against fixed bit patterns for mode-specific storage,
 * encoding and rounding cases. Use the production interpreter and
 * extended-precision core for both modes.
 */

#include "test_l5c_internal.h"

uint8_t *t_win;
int t_pass;
int t_fail;


uint32_t gm_rd32(const i686_ctx_t *ctx, uint32_t va)
{
    const uint8_t *p = (const uint8_t *)i686_guest_ptr(ctx, va);

    return (uint32_t)p[0] | ((uint32_t)p[1] << 8) | ((uint32_t)p[2] << 16) |
           ((uint32_t)p[3] << 24);
}

uint64_t gm_rd64(const i686_ctx_t *ctx, uint32_t va)
{
    return (uint64_t)gm_rd32(ctx, va) | ((uint64_t)gm_rd32(ctx, va + 4) << 32);
}

void gm_wr32(i686_ctx_t *ctx, uint32_t va, uint32_t v)
{
    uint8_t *p = (uint8_t *)i686_guest_ptr(ctx, va);

    p[0] = (uint8_t)v;
    p[1] = (uint8_t)(v >> 8);
    p[2] = (uint8_t)(v >> 16);
    p[3] = (uint8_t)(v >> 24);
}

void gm_wr64m(i686_ctx_t *ctx, uint32_t va, uint64_t v)
{
    gm_wr32(ctx, va, (uint32_t)v);
    gm_wr32(ctx, va + 4, (uint32_t)(v >> 32));
}

void reset_fpu(i686_ctx_t *ctx)
{
    ctx->fctrl = 0x037fU;
    ctx->fstat = 0;
    ctx->ftag = 0xffffU;
    ctx->x87_top = 0;
    ctx->fop = 0;
    ctx->fpu_ip = 0;
    ctx->fpu_dp = 0;
    ctx->fpu_cs = ctx->fpu_ds = 0;
}

i686_ctx_t *mkctx(int mode80)
{
    i686_ctx_t *ctx = calloc(1, sizeof(*ctx));

    if (!ctx) exit(1);
    ctx->seg_sel[I686_SEG_DS] = ctx->seg_sel[I686_SEG_SS] = 0x2b;
    ctx->guest_base = (uint64_t)(uintptr_t)t_win;
    ctx->x87_80 = mode80 != 0;
    ctx->gpr[I686_REG_EAX] = DATA_VA;
    reset_fpu(ctx);
    return ctx;
}

int run(i686_ctx_t *ctx, const uint8_t *b, unsigned n)
{
    if (!b || !n || n > 15) return -1;
    memcpy(i686_guest_ptr(ctx, CODE_VA), b, n);
    ctx->eip = CODE_VA;
    return i686_interp_step(ctx);
}

/* runb(ctx, 0xD9, 0xFF, -1): bytes then a negative terminator. */
int runb(i686_ctx_t *ctx, ...)
{
    uint8_t buf[16];
    unsigned n = 0;
    va_list ap;

    va_start(ap, ctx);
    for (;;) {
        int v = va_arg(ap, int);

        if (v < 0 || n == sizeof(buf)) {
            break;
        }
        buf[n++] = (uint8_t)v;
    }
    va_end(ap);
    return run(ctx, buf, n);
}

void wr32m(i686_ctx_t *ctx, uint32_t v)
{
    gm_wr32(ctx, DATA_VA, v);
}

void wr64m(i686_ctx_t *ctx, double d)
{
    uint64_t bits;

    memcpy(&bits, &d, 8);
    gm_wr64m(ctx, DATA_VA, bits);
}

/* Push a double through the state core (stack depth + 1). */
void push_d(i686_ctx_t *ctx, double v)
{
    x87_push(ctx);
    x87_set_f64(ctx, 0, v);
}

/* ------------------------------------------------------------------ */
/* 1. state core: stack wrap, storage layout, tags, CW/SW helpers      */
/* ------------------------------------------------------------------ */


static void test_state_core(void)
{
    i686_ctx_t *c = mkctx(0);
    double d = 1.5;
    uint64_t dbits;

    memcpy(&dbits, &d, 8);

    /* top wrap 8 + fstat mirror */
    x87_set_top(c, 0);
    for (int i = 0; i < 9; i++) {
        x87_push(c);
    }
    CHECK(x87_top(c) == 7U);
    x87_pop(c);
    x87_pop(c);
    CHECK(x87_top(c) == 1U);
    CHECK(((c->fstat >> 11) & 7U) == 1U);

    /* default-mode storage: double bits low 8, zeros above */
    reset_fpu(c);
    x87_set_f64(c, 0, d);
    {
        uint64_t lo = 0;
        uint64_t hi = 0;

        for (unsigned i = 0; i < 8; i++) {
            lo |= (uint64_t)c->x87_st[x87_top(c)][i] << (8U * i);
        }
        for (unsigned i = 8; i < 16; i++) {
            hi |= (uint64_t)c->x87_st[x87_top(c)][i] << (8U * (i - 8U));
        }
        CHECK(lo == dbits);
        CHECK(hi == 0U);
    }
    CHECK(x87_get_f64(c, 0) == 1.5);

    /* tag classification: valid / zero / special / empty / sync */
    CHECK(((c->ftag >> (x87_top(c) * 2U)) & 3U) == 0U);
    x87_set_f64(c, 0, 0.0);
    CHECK(((c->ftag >> (x87_top(c) * 2U)) & 3U) == 1U);
    x87_set_f64(c, 0, INFINITY);
    CHECK(((c->ftag >> (x87_top(c) * 2U)) & 3U) == 2U);
    x87_mark_empty(c, 0);
    CHECK(((c->ftag >> (x87_top(c) * 2U)) & 3U) == 3U);
    x87_sync_tag(c);
    CHECK(((c->ftag >> (x87_top(c) * 2U)) & 3U) == 3U);
    x87_set_f64(c, 0, 2.0);
    CHECK(((c->ftag >> (x87_top(c) * 2U)) & 3U) == 0U);

    /* mmx raw view */
    mmx_set(c, 3, 0x1122334455667788ULL);
    CHECK(mmx_get(c, 3) == 0x1122334455667788ULL);

    /* round/prec mode decode */
    c->fctrl = 0x037fU;
    CHECK(x87_round_mode(c) == 0U);
    CHECK(x87_prec_mode(c) == 64U);
    c->fctrl = 0x027fU;
    CHECK(x87_prec_mode(c) == 53U);
    c->fctrl = 0x007fU;
    CHECK(x87_prec_mode(c) == 24U);
    c->fctrl = 0x0c7fU;
    CHECK(x87_round_mode(c) == 3U);

    /* set_exc: ES/B only when unmasked */
    c->fstat = 0;
    c->fctrl = 0x003fU;
    x87_set_exc(c, 0x21U);
    CHECK((c->fstat & 0x21U) == 0x21U);
    CHECK((c->fstat & 0x8080U) == 0U);
    c->fctrl = 0x0000U;
    x87_set_exc(c, 0x02U);
    CHECK((c->fstat & 0x8080U) == 0x8080U);

    /* integer push/pop + get_int under CW RC (default mode) */
    reset_fpu(c);
    x87_set_int(c, -5);
    CHECK(x87_get_f64(c, 0) == -5.0);
    x87_set_f64(c, 0, 2.5);
    c->fctrl = 0x037fU;
    CHECK(x87_get_int(c, 0) == 2);
    c->fctrl = 0x077fU;
    CHECK(x87_get_int(c, 0) == 2);
    c->fctrl = 0x0b7fU;
    CHECK(x87_get_int(c, 0) == 3);
    c->fctrl = 0x0f7fU;
    CHECK(x87_get_int(c, 0) == 2);
    x87_set_f64(c, 0, -2.5);
    c->fctrl = 0x0b7fU;
    CHECK(x87_get_int(c, 0) == -2);
    free(c);
}

/* ------------------------------------------------------------------ */
/* 2. f64 <-> ext80 conversions (fixed bit patterns)                   */
/* ------------------------------------------------------------------ */

uint64_t e80_lo(const uint8_t b[10])
{
    uint64_t v = 0;

    for (unsigned i = 0; i < 8; i++) {
        v |= (uint64_t)b[i] << (8U * i);
    }
    return v;
}

uint16_t e80_hi(const uint8_t b[10])
{
    return (uint16_t)((uint16_t)b[8] | ((uint16_t)b[9] << 8));
}

static void test_conversions(void)
{
    uint8_t b[10];

    x87_f64_to_ext80(1.0, b);
    CHECK(e80_lo(b) == 0x8000000000000000ULL);
    CHECK(e80_hi(b) == 0x3fffU);
    x87_f64_to_ext80(-2.5, b);
    CHECK(e80_lo(b) == 0xa000000000000000ULL);
    CHECK(e80_hi(b) == 0xc000U); /* sign | (1 + 16383) */
    x87_f64_to_ext80((double)FLT_TRUE_MIN, b);
    CHECK(x87_ext80_to_f64(b) == (double)FLT_TRUE_MIN);
    x87_f64_to_ext80(INFINITY, b);
    CHECK(e80_hi(b) == 0x7fffU && e80_lo(b) == 0x8000000000000000ULL);
    CHECK(isinf(x87_ext80_to_f64(b)));
    x87_f64_to_ext80((double)NAN, b);
    CHECK(isnan(x87_ext80_to_f64(b)));

    /* RNE on ext80 -> f64: 1+2^-53 rounds down to 1.0; just above the
     * tie rounds up to 1+2^-52 */
    {
        uint64_t mant = 0x8000000000000000ULL | (1ULL << 10); /* 1+2^-53 */

        for (unsigned i = 0; i < 8; i++) {
            b[i] = (uint8_t)(mant >> (8U * i));
        }
        b[8] = 0xffU;
        b[9] = 0x3fU;
        CHECK(x87_ext80_to_f64(b) == 1.0);
        mant |= 1ULL; /* strictly above the tie */
        for (unsigned i = 0; i < 8; i++) {
            b[i] = (uint8_t)(mant >> (8U * i));
        }
        CHECK(x87_ext80_to_f64(b) == 1.0 + 0x1p-52);
    }

    /* round trip over a spread of doubles */
    {
        static const double vs[] = { 0.0, -0.0, 1.0, -1.0, 0.1,
                                     3.141592653589793, 1e300, 1e-300,
                                     9223372036854775808.0 };
        for (unsigned k = 0; k < sizeof(vs) / sizeof(vs[0]); k++) {
            x87_f64_to_ext80(vs[k], b);
            CHECK(x87_ext80_to_f64(b) == vs[k]);
        }
    }

    /* 80-bit mode raw passthrough through the accessors */
    {
        i686_ctx_t *c = mkctx(1);
        uint8_t in[10];
        uint8_t out[10];

        x87_f64_to_ext80(1.5, in);
        x87_push(c);
        x87_set_ext80(c, 0, in);
        x87_get_ext80(c, 0, out);
        CHECK(memcmp(in, out, 10) == 0);
        CHECK(e80_lo(in) == 0xc000000000000000ULL);
        CHECK(e80_hi(in) == 0x3fffU);
        free(c);
    }
}

/* ------------------------------------------------------------------ */
/* 3. handlers, both modes                                             */
/* ------------------------------------------------------------------ */

static void test_load_store(int mode80)
{
    i686_ctx_t *c = mkctx(mode80);

    /* fld/fstp m32 */
    wr32m(c, 0x40200000U); /* 2.5f */
    CHECK(runb(c, 0xD9, 0x00, -1) == 0);
    CHECK(x87_get_f64(c, 0) == 2.5);
    CHECK(c->eip == CODE_VA + 2);
    CHECK(runb(c, 0xD9, 0x18, -1) == 0); /* fstp m32 */
    CHECK(gm_rd32(c, DATA_VA) == 0x40200000U);

    /* fld/fstp m64 */
    wr64m(c, 3.141592653589793);
    CHECK(runb(c, 0xDD, 0x00, -1) == 0); /* fld m64 */
    CHECK(x87_get_f64(c, 0) == 3.141592653589793);
    CHECK(runb(c, 0xDD, 0x18, -1) == 0); /* fstp m64 */
    {
        uint64_t want;

        memcpy(&want, &(double){3.141592653589793}, 8);
        CHECK(gm_rd64(c, DATA_VA) == want);
    }

    /* fld m80 / fstp m80 round trip (1.5's exact ext80) */
    {
        uint64_t mant = 0xc000000000000000ULL;
        uint8_t *p = (uint8_t *)i686_guest_ptr(c, DATA_VA);

        for (unsigned i = 0; i < 8; i++) {
            p[i] = (uint8_t)(mant >> (8U * i));
        }
        p[8] = 0xffU;
        p[9] = 0x3fU;
        CHECK(runb(c, 0xDB, 0x28, -1) == 0); /* fld m80 */
        CHECK(x87_get_f64(c, 0) == 1.5);
        CHECK(runb(c, 0xDB, 0x38, -1) == 0); /* fstp m80 */
        CHECK(p[8] == 0xffU && p[9] == 0x3fU);
        CHECK(gm_rd64(c, DATA_VA) == mant);
    }

    /* fild m32 / fistp m32 */
    wr32m(c, 42U);
    CHECK(runb(c, 0xDB, 0x00, -1) == 0);
    CHECK(x87_get_f64(c, 0) == 42.0);
    CHECK(runb(c, 0xDB, 0x18, -1) == 0);
    CHECK((int32_t)gm_rd32(c, DATA_VA) == 42);

    /* fild m16 negative / fistp m16 */
    wr32m(c, 0xFC18U); /* -1000 int16 */
    CHECK(runb(c, 0xDF, 0x00, -1) == 0);
    CHECK(x87_get_f64(c, 0) == -1000.0);
    CHECK(runb(c, 0xDF, 0x18, -1) == 0);
    CHECK((int16_t)gm_rd32(c, DATA_VA) == -1000);

    /* fistp m16 overflow -> integer indefinite 0x8000 */
    x87_set_f64(c, 0, 1e10);
    CHECK(runb(c, 0xDF, 0x18, -1) == 0);
    CHECK((gm_rd32(c, DATA_VA) & 0xffffU) == 0x8000U);

    /* fild m64 / fistp m64 (within 2^53) */
    gm_wr64m(c, DATA_VA, (uint64_t)1234567890123LL);
    CHECK(runb(c, 0xDF, 0x28, -1) == 0);
    CHECK(x87_get_f64(c, 0) == 1234567890123.0);
    CHECK(runb(c, 0xDF, 0x38, -1) == 0);
    CHECK(gm_rd64(c, DATA_VA) == 1234567890123ULL);

    /* fist rounding per CW RC (m32) */
    wr32m(c, 0U);
    x87_set_f64(c, 0, 2.6);
    c->fctrl = 0x037fU;
    CHECK(runb(c, 0xDB, 0x18, -1) == 0);
    CHECK((int32_t)gm_rd32(c, DATA_VA) == 3);
    x87_set_f64(c, 0, 2.6);
    c->fctrl = 0x0f7fU;
    CHECK(runb(c, 0xDB, 0x18, -1) == 0);
    CHECK((int32_t)gm_rd32(c, DATA_VA) == 2);

    /* fld st(1), fxch, fst/fstp st(i) */
    reset_fpu(c);
    CHECK(runb(c, 0xD9, 0xE8, -1) == 0); /* fld1 */
    CHECK(runb(c, 0xD9, 0xEE, -1) == 0); /* fldz */
    CHECK(x87_get_f64(c, 0) == 0.0 && x87_get_f64(c, 1) == 1.0);
    CHECK(runb(c, 0xD9, 0xC1, -1) == 0); /* fld st(1) */
    CHECK(x87_get_f64(c, 0) == 1.0);
    CHECK(runb(c, 0xD9, 0xC9, -1) == 0); /* fxch st(1) */
    CHECK(x87_get_f64(c, 0) == 0.0 && x87_get_f64(c, 1) == 1.0);
    CHECK(runb(c, 0xDD, 0xD1, -1) == 0); /* fst st(1) */
    CHECK(x87_get_f64(c, 1) == 0.0);
    CHECK(runb(c, 0xDD, 0xD9, -1) == 0); /* fstp st(1) */
    CHECK(x87_top(c) == 6U); /* 3 pushes (top 0->5), one pop -> 6 */
    free(c);
}

static void test_arith(int mode80)
{
    i686_ctx_t *c = mkctx(mode80);
    static const double pairs[][2] = {
        {1.0, 2.5}, {0.5, 0.25}, {1.5, 3.75}, {8.0, 0.5},
    };

    /* long double oracle over exact dyadic values (modes agree) */
    for (unsigned k = 0; k < 4; k++) {
        double a = pairs[k][0];
        double b = pairs[k][1];
        long double la = (long double)a;
        long double lb = (long double)b;

        wr32m(c, 0);
        {
            uint32_t fb32;
            float fb = (float)b;

            memcpy(&fb32, &fb, 4);
            wr32m(c, fb32);
        }
        reset_fpu(c);
        x87_set_f64(c, 0, a);
        CHECK(runb(c, 0xD8, 0x00, -1) == 0); /* fadd m32 */
        CHECK(x87_get_f64(c, 0) == (double)(la + lb));

        wr64m(c, b);
        reset_fpu(c);
        x87_set_f64(c, 0, a);
        CHECK(runb(c, 0xDC, 0x20, -1) == 0); /* fsub m64 (/4) */
        CHECK(x87_get_f64(c, 0) == (double)(la - lb));
        reset_fpu(c);
        x87_set_f64(c, 0, a);
        CHECK(runb(c, 0xDC, 0x28, -1) == 0); /* fsubr m64 (/5) */
        CHECK(x87_get_f64(c, 0) == (double)(lb - la));
        reset_fpu(c);
        x87_set_f64(c, 0, a);
        CHECK(runb(c, 0xDC, 0x08, -1) == 0); /* fmul m64 (/1) */
        CHECK(x87_get_f64(c, 0) == (double)(la * lb));
    }

    /* fdiv/fdivr m64: exact both directions */
    reset_fpu(c);
    x87_set_f64(c, 0, 16.0);
    wr64m(c, 2.0);
    CHECK(runb(c, 0xDC, 0x30, -1) == 0); /* fdiv m64: 16/2 */
    CHECK(x87_get_f64(c, 0) == 8.0);
    reset_fpu(c);
    x87_set_f64(c, 0, 16.0);
    CHECK(runb(c, 0xDC, 0x38, -1) == 0); /* fdivr m64: 2/16 */
    CHECK(x87_get_f64(c, 0) == 0.125);

    /* register forms */
    reset_fpu(c);
    CHECK(runb(c, 0xD9, 0xE8, -1) == 0); /* fld1 */
    CHECK(runb(c, 0xD9, 0xE8, -1) == 0); /* fld1 */
    CHECK(runb(c, 0xD8, 0xC1, -1) == 0); /* fadd st, st(1) */
    CHECK(x87_get_f64(c, 0) == 2.0);

    reset_fpu(c);
    x87_set_int(c, 3);
    x87_set_int(c, 4); /* st0=4, st1=3 */
    CHECK(runb(c, 0xDC, 0xC1, -1) == 0); /* fadd st(1), st */
    CHECK(x87_get_f64(c, 1) == 7.0);

    reset_fpu(c);
    x87_set_int(c, 3);
    x87_set_int(c, 4);
    CHECK(runb(c, 0xDE, 0xC1, -1) == 0); /* faddp st(1) */
    CHECK(x87_get_f64(c, 0) == 7.0);

    reset_fpu(c);
    x87_set_int(c, 9);
    x87_set_int(c, 4);
    CHECK(runb(c, 0xDE, 0xE1, -1) == 0); /* DE E0+1: FSUBRP st(1) = st0-st1 */
    CHECK(x87_get_f64(c, 0) == -5.0);

    reset_fpu(c);
    x87_set_int(c, 9);
    x87_set_int(c, 4);
    CHECK(runb(c, 0xDE, 0xE9, -1) == 0); /* DE E8+1: FSUBP st(1) -= st0 */
    CHECK(x87_get_f64(c, 0) == 5.0);

    reset_fpu(c);
    x87_set_int(c, 8);
    x87_set_int(c, 2);
    CHECK(runb(c, 0xDE, 0xF1, -1) == 0); /* DE F0+1: FDIVRP st(1) = st0/st1 */
    CHECK(x87_get_f64(c, 0) == 0.25);

    reset_fpu(c);
    x87_set_int(c, 8);
    x87_set_int(c, 2);
    CHECK(runb(c, 0xDE, 0xF9, -1) == 0); /* DE F8+1: FDIVP st(1) /= st0 */
    CHECK(x87_get_f64(c, 0) == 4.0);

    /* default-mode directed rounding via the exact-residual path */
    if (!mode80) {
        double one = 1.0 + 0x1p-52;
        double half_ulp = 0x1p-53;

        reset_fpu(c);
        c->fctrl = 0x077fU; /* RC=down */
        wr64m(c, half_ulp);
        x87_set_f64(c, 0, one);
        CHECK(runb(c, 0xDC, 0x00, -1) == 0); /* fadd m64 */
        CHECK(x87_get_f64(c, 0) == one);
        reset_fpu(c);
        c->fctrl = 0x0b7fU; /* RC=up */
        x87_set_f64(c, 0, one);
        CHECK(runb(c, 0xDC, 0x00, -1) == 0);
        CHECK(x87_get_f64(c, 0) == 1.0 + 0x1p-51);
    }
    free(c);
}

/* Linux SPEC D10 permits misaligned moves even on the interpreter path. */
static void test_sse_exceptions(void)
{
    i686_ctx_t *c = mkctx(0);
    /* DIVSS must fault even with ZE already sticky. A subsequent ADDSS
     * with the same masks must ignore that old bit. */
    {
        float one = 1.0f;
        c->mxcsr = 0x1d84;
        memcpy(c->xmm[0], &one, sizeof(one));
        CHECK(runb(c, 0xf3, 0x0f, 0x5e, 0xc1, -1) == I686_EXIT_FAULT);
        CHECK(c->exit_arg == 19 && c->eip == CODE_VA && c->mxcsr == 0x1d84);
        CHECK(memcmp(c->xmm[0], &one, sizeof(one)) == 0);
        CHECK(runb(c, 0xf3, 0x0f, 0x58, 0xc1, -1) == 0);
        CHECK(c->mxcsr == 0x1d84);
        c->mxcsr = 0x1e82; /* denormal unmasked, DE sticky */
        c->xmm[1][0] = 1;
        c->eflags = 0x43;
        CHECK(runb(c, 0x0f, 0x2f, 0xc1, -1) == I686_EXIT_FAULT);
        CHECK(c->eflags == 0x43 && c->eip == CODE_VA);
        c->xmm[1][0] = 0;
    }
    /* Only finite nonzero dividends raise ZE when dividing by zero. */
    for (int finite = 0; finite <= 1; finite++) {
        double d = finite ? 1.0 : INFINITY;
        float f = (float)d;
        uint32_t expected = finite ? 0x1f84 : 0x1f80;
        c->mxcsr = 0x1f80;
        memcpy(c->xmm[0], &d, sizeof(d));
        CHECK(runb(c, 0xf2,0x0f,0x5e,0xc1,-1) == 0);
        memcpy(&d, c->xmm[0], sizeof(d));
        CHECK(d == INFINITY && c->mxcsr == expected);
        c->mxcsr = 0x1f80;
        memcpy(c->xmm[0], &f, sizeof(f));
        CHECK(runb(c, 0xf3,0x0f,0x5e,0xc1,-1) == 0);
        memcpy(&f, c->xmm[0], sizeof(f));
        CHECK(f == INFINITY && c->mxcsr == expected);
    }
    /* The same 0x80000000 result can mean INT_MIN or invalid. */
    static const struct {
        double input;
        int opcode;
        uint32_t rc, result, flags;
    } conversions[] = {
        {-2147483648.5, 0x2c, 0, 0x80000000u, 0x20},
        {-2147483649.0, 0x2c, 0, 0x80000000u, 1},
        {-2147483648.5, 0x2d, 0, 0x80000000u, 0x20},
        {-2147483648.5, 0x2d, 1, 0x80000000u, 1},
        { 2147483647.75, 0x2d, 3, 0x7fffffffu, 0x20},
        { 2147483647.75, 0x2d, 2, 0x80000000u, 1}
    };
    for (size_t i = 0; i < sizeof(conversions) / sizeof(conversions[0]); i++) {
        c->mxcsr = 0x1f80 | (conversions[i].rc << 13);
        memcpy(c->xmm[1], &conversions[i].input, sizeof(double));
        CHECK(runb(c, 0xf2,0x0f,conversions[i].opcode,0xc1,-1) == 0);
        CHECK(c->gpr[0] == conversions[i].result);
        CHECK((c->mxcsr & 0x3f) == conversions[i].flags);
    }
    free(c);
}

static void test_linux_alignment(void)
{
    i686_ctx_t *c = mkctx(0);
    c->gpr[0] = DATA_VA + 4;
    memset(c->xmm[0], 0xa5, 16);
    CHECK(runb(c, 0x0f,0x29,0x00,-1) == 0);
    CHECK(!memcmp(c->xmm[0], i686_guest_ptr(c, DATA_VA + 4), 16));
    memset(c->xmm[0], 0x5a, 16);
    CHECK(runb(c, 0x66,0x0f,0x7f,0x00,-1) == 0);
    CHECK(!memcmp(c->xmm[0], i686_guest_ptr(c, DATA_VA + 4), 16));
    memset(c->xmm[0], 0x42, 16);
    CHECK(runb(c, 0x66,0x0f,0xe7,0x00,-1) == 0);
    CHECK(!memcmp(c->xmm[0], i686_guest_ptr(c, DATA_VA + 4), 16));
    free(c);
}

int main(void)
{
    t_win = malloc(WIN_SIZE);
    if (t_win == NULL) {
        printf("FAIL: no window\n");
        return 1;
    }
    memset(t_win, 0, WIN_SIZE);

    i686_interp_init_all();

    test_linux_alignment();
    test_sse_exceptions();
    test_state_core();
    test_conversions();
    for (int mode = 0; mode <= 1; mode++) {
        test_load_store(mode);
        test_arith(mode);
        test_compare(mode);
        test_transcendentals(mode);
        test_env(mode);
        test_declined(mode);
    }

    free(t_win);
    printf("%d checks, %d failed\n", t_pass + t_fail, t_fail);
    if (t_fail != 0) {
        return 1;
    }
    printf("L5C OK\n");
    return 0;
}
