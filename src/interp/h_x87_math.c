/*
 * src/interp/h_x87_math.c — x87 unary/transcendental ops (environment
 * and state images live in h_x87_env.c)
 *
 * Copyright 2026 Moritz Angermann <moritz@zw3rk.com>, zw3rk pte. ltd.
 * SPDX-License-Identifier: Apache-2.0
 */

#include <fenv.h>

#include "interp/h_x87_internal.h"
#include "interp/x87_80_internal.h"

#ifndef M_LOG2E
#define M_LOG2E 1.44269504088896340736
#endif

/* ------------------------------------------------------------------ */
/* Unary / transcendental ops (both modes)                             */
/* ------------------------------------------------------------------ */

void i686_x87_op_fchs(i686_ctx_t *ctx)
{
    /* R7-31: stack sources validated before any read (the
     * fixed-form dispatch returns #MF on an unmasked fault). */
    if (x87_src(ctx, 0)) {
        return;
    }

    if (ctx->x87_80) {
        uint8_t b[10];

        x87_get_ext80(ctx, 0, b);
        b[9] ^= 0x80U;
        x87_set_ext80(ctx, 0, b);
    } else {
        x87_set_f64(ctx, 0, -x87_get_f64(ctx, 0));
    }
}

void i686_x87_op_fabs(i686_ctx_t *ctx)
{
    /* R7-31: stack sources validated before any read (the
     * fixed-form dispatch returns #MF on an unmasked fault). */
    if (x87_src(ctx, 0)) {
        return;
    }

    if (ctx->x87_80) {
        uint8_t b[10];

        x87_get_ext80(ctx, 0, b);
        b[9] &= 0x7fU;
        x87_set_ext80(ctx, 0, b);
    } else {
        x87_set_f64(ctx, 0, fabs(x87_get_f64(ctx, 0)));
    }
}

/* R7-30: checked (an unmasked raise faults; FTST has no
 * store/pop to inhibit). */
int i686_x87_op_ftst(i686_ctx_t *ctx)
{
    int un;

    /* R7-31: stack sources validated before any read (faults
     * with no state change beyond IE/SF when unmasked). */
    if (x87_src(ctx, 0)) {
        return I686_EXIT_FAULT;
    }

    if (ctx->x87_80) {
        uint8_t sa[10];
        uint8_t z[10];
        unsigned c0 = 0;
        unsigned c2 = 0;
        unsigned c3 = 0;

        x87_get_ext80(ctx, 0, sa);
        x87_80_zero(z);
        x87_80_fcom(sa, z, false, &c3, &c2, &c0);
        set_cc(ctx, c0, 0, c2, c3);
        un = (c0 && c2 && c3);
    } else {
        double a = x87_get_f64(ctx, 0);
        double z = 0.0;

        un = cc_of_cmp(a, z, ctx);
    }
    if (un) {
        return x87_exc_raise(ctx, SW_IE);
    }
    return I686_INTERP_CONTINUE;
}

/* FXAM class table (C3 C2 C0, sign in C1): unsupported 000, NaN 001,
 * normal 010, infinity 011, zero 100, empty 101, denormal 110. */
void i686_x87_op_fxam(i686_ctx_t *ctx)
{
    unsigned c3 = 0;
    unsigned c2 = 0;
    unsigned c0 = 0;
    unsigned c1;
    unsigned empty;
    unsigned phys = (unsigned)x87_top(ctx);

    empty = ((ctx->ftag >> (phys * 2U)) & 3U) == 3U;
    if (ctx->x87_80) {
        uint8_t b[10];
        uint16_t se;
        uint64_t m;

        x87_get_ext80(ctx, 0, b);
        m = 0;
        for (unsigned i = 0; i < 8; i++) {
            m |= (uint64_t)b[i] << (8U * i);
        }
        se = (uint16_t)((uint16_t)b[8] | ((uint16_t)b[9] << 8));
        c1 = (se >> 15) & 1U;
        {
            unsigned e = se & 0x7fffU;

            if (empty) {
                c3 = 1;
                c2 = 0;
                c0 = 1;
            } else if (e == 0x7fffU) {
                if (m == 0x8000000000000000ULL) {
                    c3 = 0;
                    c2 = 1;
                    c0 = 1; /* infinity */
                } else {
                    c3 = 0;
                    c2 = 0;
                    c0 = 1; /* NaN */
                }
            } else if (m == 0U) {
                c3 = 1;
                c2 = 0;
                c0 = 0; /* zero */
            } else if (e == 0U) {
                c3 = 1;
                c2 = 1;
                c0 = 0; /* denormal / unsupported */
            } else {
                c3 = 0;
                c2 = 1;
                c0 = 0; /* normal */
            }
        }
    } else {
        uint64_t bits;
        unsigned e;
        double d = x87_get_f64(ctx, 0);

        memcpy(&bits, &d, 8);
        e = (unsigned)((bits >> 52) & 0x7ffU);
        c1 = (unsigned)(bits >> 63);
        if (empty) {
            c3 = 1;
            c2 = 0;
            c0 = 1;
        } else if (e == 0x7ffU) {
            if ((bits & 0x000fffffffffffffULL) == 0U) {
                c3 = 0;
                c2 = 1;
                c0 = 1;
            } else {
                c3 = 0;
                c2 = 0;
                c0 = 1;
            }
        } else if (d == 0.0) {
            c3 = 1;
            c2 = 0;
            c0 = 0;
        } else if (e == 0U) {
            c3 = 1;
            c2 = 1;
            c0 = 0;
        } else {
            c3 = 0;
            c2 = 1;
            c0 = 0;
        }
    }
    set_cc(ctx, c0, c1, c2, c3);
}

/* D9 E8+i constants. Loads round according to RC without raising PE. */
int i686_x87_op_fld_const(i686_ctx_t *ctx, unsigned rm)
{
    static const double dc[7] = {
        1.0,                                   /* FLD1   */
        3.32192809488736234787,                /* FLDL2T */
        1.44269504088896340736,                /* FLDL2E */
        3.14159265358979323846,                /* FLDPI  */
        0.30102999566398119521,                /* FLDLG2 */
        0.69314718055994530942,                /* FLDLN2 */
        0.0,                                   /* FLDZ   */
    };

    if (!ctx->x87_80) {
        return push_f64(ctx, dc[rm]);
    }
    {
        uint8_t b[10];

        switch (rm) {
        case 0:
            x87_80_one(b);
            break;
        case 6:
            x87_80_zero(b);
            break;
        default: {
            /* Positive irrational constants. Store the lower neighbor
             * and increment for upward or nearest (except FLDL2T). */
            static const struct { uint64_t floor; int exp; } table[] = {
                {UINT64_C(0xd49a784bcd1b8afe),  1}, /* log2(10) */
                {UINT64_C(0xb8aa3b295c17f0bb),  0}, /* log2(e) */
                {UINT64_C(0xc90fdaa22168c234),  1}, /* pi */
                {UINT64_C(0x9a209a84fbcff798), -2}, /* log10(2) */
                {UINT64_C(0xb17217f7d1cf79ab), -1}  /* ln(2) */
            };
            unsigned rc = x87_round_mode(ctx);
            uint64_t mant = table[rm - 1].floor;
            if (rc == 2 || (rc == 0 && rm != 1)) mant++;
            xf_out_sig(b, false, mant, table[rm - 1].exp - 63);
            break;
        }
        }
        if (x87_push_checked(ctx)) return x87_es_fault(ctx);
        x87_set_ext80(ctx, 0, b);
    }
    return I686_INTERP_CONTINUE;
}

void i686_x87_op_fsin(i686_ctx_t *ctx, int is_cos)
{
    /* R7-31: stack sources validated before any read (the
     * fixed-form dispatch returns #MF on an unmasked fault). */
    if (x87_src(ctx, 0)) {
        return;
    }

    if (ctx->x87_80) {
        uint8_t a[10];
        uint8_t r[10];
        bool fault;
        unsigned exc;

        x87_get_ext80(ctx, 0, a);
        exc = is_cos ? x87_80_fcos(r, a, &fault) : x87_80_fsin(r, a, &fault);
        if (fault) {
            set_c2(ctx, 1);
        } else {
            set_c2(ctx, 0);
            /* R7-30: an unmasked raise inhibits the store. */
            if (x87_exc_raise(ctx, exc) != I686_INTERP_CONTINUE) {
                return;
            }
            x87_set_ext80(ctx, 0, r);
        }
        return;
    }
    {
        double a = x87_get_f64(ctx, 0);

        if (fabs(a) >= 9223372036854775808.0) {
            set_c2(ctx, 1);
            return;
        }
        set_c2(ctx, 0); /* R7-38: success clears a stale C2 */
        x87_set_f64(ctx, 0, is_cos ? cos(a) : sin(a));
    }
}

void i686_x87_op_fsincos(i686_ctx_t *ctx)
{
    /* R7-31: stack sources validated before any read (the
     * fixed-form dispatch returns #MF on an unmasked fault). */
    if (x87_src(ctx, 0)) {
        return;
    }

    if (ctx->x87_80) {
        uint8_t a[10];
        uint8_t s[10];
        uint8_t c[10];
        bool fault;
        unsigned exc;

        x87_get_ext80(ctx, 0, a);
        exc = x87_80_fsin(s, a, &fault);
        if (fault) {
            set_c2(ctx, 1);
            return;
        }
        set_c2(ctx, 0);
        exc |= x87_80_fcos(c, a, &fault);
        /* R7-30: an unmasked raise inhibits the stores/push
         * (the core reports e.g. SNaN invalid here). */
        if (x87_exc_raise(ctx, exc) != I686_INTERP_CONTINUE) {
            return;
        }
        /* N8/R7-31: overflow validated before ST(0) is modified,
         * so an unmasked stack fault leaves ST(0) untouched. */
        if (x87_push_checked(ctx) != I686_INTERP_CONTINUE) {
            return;
        }
        x87_set_ext80(ctx, 1, s);
        x87_set_ext80(ctx, 0, c); /* after: ST(0)=cos, ST(1)=sin */
        return;
    }
    {
        double a = x87_get_f64(ctx, 0);
        double s;
        double c;

        if (fabs(a) >= 9223372036854775808.0) {
            set_c2(ctx, 1);
            return;
        }
        s = sin(a);
        c = cos(a);
        set_c2(ctx, 0); /* R7-38: success clears a stale C2 */
        /* N8/R7-31: overflow validated before ST(0) is modified. */
        if (x87_push_checked(ctx) != I686_INTERP_CONTINUE) {
            return;
        }
        x87_set_f64(ctx, 1, s);
        x87_set_f64(ctx, 0, c);
    }
}

void i686_x87_op_fsqrt(i686_ctx_t *ctx)
{
    /* R7-31: stack sources validated before any read (the
     * fixed-form dispatch returns #MF on an unmasked fault). */
    if (x87_src(ctx, 0)) {
        return;
    }

    if (ctx->x87_80) {
        uint8_t a[10];
        uint8_t r[10];
        unsigned exc;

        x80_set_mode(ctx, 1);
        x87_get_ext80(ctx, 0, a);
        exc = x87_80_sqrt(r, a);
        /* R7-30: an unmasked raise inhibits the store below. */
        if (x87_exc_raise(ctx, exc) != I686_INTERP_CONTINUE) {
            return;
        }
        x87_set_ext80(ctx, 0, r);
        return;
    }
    {
        double a = x87_get_f64(ctx, 0);

        if (a < 0.0) {
            /* R7-30: an unmasked raise inhibits the store. */
            if (x87_exc_raise(ctx, SW_IE) != I686_INTERP_CONTINUE) {
                return;
            }
            x87_set_f64(ctx, 0, (double)NAN);
            return;
        }
        /* Normalize by a power of four so the fused residual cannot
         * underflow, even at the binary64 subnormal boundary. Its sign
         * distinguishes rounding up from rounding down for C1. */
        static const int modes[] = {FE_TONEAREST, FE_DOWNWARD, FE_UPWARD, FE_TOWARDZERO};
        int exponent = 0;
        double x = a;
        unsigned exc = d_is_snan(a) ? SW_IE : 0;
        if (fpclassify(a) == FP_SUBNORMAL) exc |= SW_DE;
        if (isfinite(a)) {
            x = frexp(a, &exponent);
            if (exponent % 2) {
                x *= 2;
                exponent--;
            }
        }
        fenv_t saved;
        (void)feholdexcept(&saved);
        (void)fesetround(modes[x87_round_mode(ctx)]);
        volatile double source = x;
        volatile double root = sqrt(source);
        double err = isfinite(x) ? fma(-root, root, x) : 0;
        (void)fesetenv(&saved);
        if (err != 0) exc |= SW_PE;
        ctx->fstat = (ctx->fstat & ~SW_C1) | (err < 0 ? SW_C1 : 0);
        if (x87_exc_raise(ctx, exc) != I686_INTERP_CONTINUE) return;
        x87_set_f64(ctx, 0, ldexp(root, exponent / 2));
    }
}

/* Keep the sign separate. The rounded magnitude can be 2^63 even
 * though the original operand still has a fractional bit. */
static unsigned round_ext_int(uint8_t value[10], bool *incremented)
{
    xf_t a;
    xf_decode(value, &a);
    *incremented = false;
    if (a.unsup) {
        xf_out_indef(value);
        return SW_IE;
    }
    if (xf_is_nan_cls(&a)) {
        xf_t quiet;
        unsigned exc = xf_nan_prop(&quiet, &a, NULL);
        xf_encode(&quiet, value);
        return exc;
    }
    if (a.cls != X_NUM || a.exp >= 63) return 0;

    bool inexact;
    uint64_t magnitude;
    if (a.exp < -1) {
        inexact = true;
        magnitude = round_inc(false, false, true, a.sign);
    } else {
        magnitude = rnd_sig(u2_fr(a.mant, 0), false, a.exp + 1, a.sign, &inexact);
    }
    if (!inexact) return 0;
    *incremented = magnitude > (a.exp < 0 ? 0 : a.mant >> (63 - a.exp));
    xf_out_sig(value, a.sign, magnitude, 0);
    return SW_PE | (xf_is_den(&a) ? SW_DE : 0);
}

void i686_x87_op_frndint(i686_ctx_t *ctx)
{
    /* R7-31: stack sources validated before any read (the
     * fixed-form dispatch returns #MF on an unmasked fault). */
    if (x87_src(ctx, 0)) {
        return;
    }

    if (ctx->x87_80) {
        uint8_t a[10];
        bool incremented;
        x80_set_mode(ctx, 0);
        x87_get_ext80(ctx, 0, a);
        unsigned exc = round_ext_int(a, &incremented);
        ctx->fstat = (ctx->fstat & ~SW_C1) | (incremented ? SW_C1 : 0);
        /* R7-30: an unmasked raise inhibits the store below. */
        if (x87_exc_raise(ctx, exc) != I686_INTERP_CONTINUE) {
            return;
        }
        x87_set_ext80(ctx, 0, a);
        return;
    }
    {
        double d = x87_get_f64(ctx, 0);
        double r;
        unsigned rc = x87_round_mode(ctx);

        if (isnan(d) || isinf(d)) {
            return;
        }
        if (rc == 1U) {
            r = floor(d);
        } else if (rc == 2U) {
            r = ceil(d);
        } else if (rc == 3U) {
            r = trunc(d);
        } else {
            r = nearbyint(d);
        }
        /* R7-30: an unmasked raise inhibits the store below. */
        if (r != d && x87_exc_raise(ctx, SW_PE) !=
            I686_INTERP_CONTINUE) {
            return;
        }
        x87_set_f64(ctx, 0, r);
    }
}

/* ------------------------------------------------------------------ */
/* Fixed-form ops reached by sub-dispatch                              */
/* ------------------------------------------------------------------ */

void i686_x87_op_f2xm1(i686_ctx_t *ctx)
{
    /* R7-31: stack sources validated before any read (the
     * fixed-form dispatch returns #MF on an unmasked fault). */
    if (x87_src(ctx, 0)) {
        return;
    }

    if (ctx->x87_80) {
        uint8_t a[10];
        uint8_t r[10];
        unsigned exc;

        x80_set_mode(ctx, 1);
        x87_get_ext80(ctx, 0, a);
        exc = x87_80_f2xm1(r, a);
        /* R7-30: an unmasked raise inhibits the store below
         * (the fixed-form dispatch returns #MF on ES). */
        if (x87_exc_raise(ctx, exc) != I686_INTERP_CONTINUE) {
            return;
        }
        x87_set_ext80(ctx, 0, r);
        return;
    }
    {
        double a = x87_get_f64(ctx, 0);
        double r = expm1(a * 0.693147180559945309417232121458176568);

        x87_set_f64(ctx, 0, r);
    }
}

/* FYL2X/FYL2XP1, FPTAN and FPATAN live in h_x87_trans.c (split
 * for the 900-line gate). */
void i686_x87_op_fxtract(i686_ctx_t *ctx)
{
    /* R7-31: stack sources validated before any read (the
     * fixed-form dispatch returns #MF on an unmasked fault). */
    if (x87_src(ctx, 0)) {
        return;
    }

    if (ctx->x87_80) {
        uint8_t a[10];
        uint8_t sig[10];
        uint8_t ex[10];

        x87_get_ext80(ctx, 0, a);
        /* R7-30: the core reports status (zero/SNaN input); an
         * unmasked raise inhibits the push/stores below. */
        if (x87_exc_raise(ctx, x87_80_fxtract(sig, ex, a)) !=
            I686_INTERP_CONTINUE) {
            return;
        }
        /* R7-31: overflow validated before TOP moves. */
        if (x87_push_checked(ctx) != I686_INTERP_CONTINUE) {
            return;
        }
        x87_set_ext80(ctx, 1, ex); /* after: ST(1)=exponent, ST(0)=sig */
        x87_set_ext80(ctx, 0, sig);
        return;
    }
    {
        double a = x87_get_f64(ctx, 0);

        /* R7-45: zero/NaN/Inf never reach ilogb below (ilogb(0)
         * is INT_MIN, whose negation is undefined).  Push is
         * validated before TOP moves in every arm. */
        if (a == 0.0) {
            if (x87_push_checked(ctx) != I686_INTERP_CONTINUE) {
                return;
            }
            x87_set_f64(ctx, 1, -INFINITY);
            x87_set_f64(ctx, 0, a);
            /* R7-30: an unmasked raise faults (dispatch tail). */
            if (x87_exc_raise(ctx, SW_ZE) != I686_INTERP_CONTINUE) {
                return;
            }
            return;
        }
        if (isnan(a)) {
            if (x87_push_checked(ctx) != I686_INTERP_CONTINUE) {
                return;
            }
            x87_set_f64(ctx, 1, (double)NAN);
            x87_set_f64(ctx, 0, a);
            if (d_is_snan(a) &&
                x87_exc_raise(ctx, SW_IE) != I686_INTERP_CONTINUE) {
                return;
            }
            return;
        }
        if (isinf(a)) {
            if (x87_push_checked(ctx) != I686_INTERP_CONTINUE) {
                return;
            }
            x87_set_f64(ctx, 1, INFINITY);
            x87_set_f64(ctx, 0, a);
            return;
        }
        {
            /* Finite nonzero: e in [-1074, 1023], so -e is safe. */
            int e = ilogb(a);
            double sig = scalbn(a, -e); /* [1,2) */

            /* R7-31: overflow validated before TOP moves. */
            if (x87_push_checked(ctx) != I686_INTERP_CONTINUE) {
                return;
            }
            x87_set_f64(ctx, 1, (double)e);
            x87_set_f64(ctx, 0, sig);
        }
    }
}

void i686_x87_op_fscale(i686_ctx_t *ctx)
{
    /* R7-31: stack sources validated before any read (the
     * fixed-form dispatch returns #MF on an unmasked fault).
     * N8: ST(1) holds the scale factor and must be validated
     * before it is read (empty sets IE+SF / stages indefinite). */
    if (x87_src(ctx, 0) || x87_src(ctx, 1)) {
        return;
    }

    if (ctx->x87_80) {
        uint8_t a[10];
        uint8_t b[10];
        uint8_t r[10];

        x87_get_ext80(ctx, 0, a);
        x87_get_ext80(ctx, 1, b);
        /* R7-30: the core reports status (overflow/underflow); an
         * unmasked raise inhibits the store below. */
        if (x87_exc_raise(ctx, x87_80_fscale(r, a, b)) !=
            I686_INTERP_CONTINUE) {
            return;
        }
        x87_set_ext80(ctx, 0, r);
        return;
    }
    {
        double a = x87_get_f64(ctx, 0);
        double b = x87_get_f64(ctx, 1);

        /* R7-45: the scale factor saturates without host casts —
         * NaN/Inf magnitudes never reach (int)trunc(b), which is
         * undefined for them and for |b| >= 2^31.  Special cases
         * mirror the exact core above. */
        if (isnan(a) || isnan(b)) {
            x87_set_f64(ctx, 0, (double)NAN);
            if ((d_is_snan(a) || d_is_snan(b)) &&
                x87_exc_raise(ctx, SW_IE) != I686_INTERP_CONTINUE) {
                return;
            }
            return;
        }
        if (isinf(a)) {
            if (isinf(b) && signbit(b) != 0) {
                x87_set_f64(ctx, 0, (double)NAN);
            } else {
                x87_set_f64(ctx, 0, a);
            }
            return;
        }
        if (a == 0.0) {
            if (isinf(b)) {
                x87_set_f64(ctx, 0, (double)NAN);
            } else {
                x87_set_f64(ctx, 0, a);
            }
            return;
        }
        if (isinf(b)) {
            if (signbit(b) != 0) {
                x87_set_f64(ctx, 0, copysign(0.0, a));
            } else {
                x87_set_f64(ctx, 0, copysign(INFINITY, a));
            }
            return;
        }
        {
            /* Span every finite binary64 value down to half the
             * smallest subnormal. The bounded cast truncates toward zero. */
            const int span = DBL_MAX_EXP - DBL_MIN_EXP + DBL_MANT_DIG + 1;
            int n = b >= span ? span : b <= -span ? -span : (int)b;
            x87_set_f64(ctx, 0, scalbn(a, n));
        }
    }
}

void i686_x87_op_fprem(i686_ctx_t *ctx, int ieee)
{
    /* R7-31: stack sources validated before any read (the
     * fixed-form dispatch returns #MF on an unmasked fault). */
    if (x87_src(ctx, 0) || x87_src(ctx, 1)) {
        return;
    }

    /* Binary64 operands widen exactly. Reduce the integer significands
     * in both modes so the quotient bits survive even a 63-bit shift.
     * Neither FPREM nor FPREM1 reports a precision exception. */
    uint8_t a[10], b[10], r[10];
    uint32_t qq;
    bool complete;

    x87_get_ext80(ctx, 0, a);
    x87_get_ext80(ctx, 1, b);
    unsigned exc = ieee ? x87_80_fprem1(r, a, b, &qq, &complete)
                        : x87_80_fprem(r, a, b, &qq, &complete);
    if (x87_exc_raise(ctx, exc) != I686_INTERP_CONTINUE) {
        return;
    }
    x87_set_ext80(ctx, 0, r);
    if (!complete) qq = 0;
    set_cc(ctx, (qq >> 2) & 1U, qq & 1U, !complete, (qq >> 1) & 1U);
}
