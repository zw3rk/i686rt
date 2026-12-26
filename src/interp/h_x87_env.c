/*
 * src/interp/h_x87_env.c -- x87 environment/state images (legacy
 * FNSTENV/FLDENV/FNSAVE/FRSTOR plus FXSAVE/FXRSTOR)
 *
 * Split from h_x87_math.c for the 900-line gate; the fixed-form
 * arithmetic stays there.  Registration lives in h_x87.c.
 *
 * Copyright 2026 Moritz Angermann <moritz@zw3rk.com>, zw3rk pte. ltd.
 * SPDX-License-Identifier: Apache-2.0
 */

#include <stdatomic.h>

#include "interp/h_x87_internal.h"
#include "interp/sse.h"

/* ------------------------------------------------------------------ */
/* FPU environment (28-byte protected mode) and FXSAVE m512            */
/* ------------------------------------------------------------------ */

/* R7-29: legacy environment layouts.  op16 selects the 14-byte
 * 16-bit image (FCW@0, FSW@2, full FTW@4, FIP@6, FCS@8, FDP@10,
 * FDS@12); otherwise the 28-byte 32-bit image (FCW@0, FSW@4, full
 * FTW@8, FIP@12, FCS@16, opcode@18, FDP@20, FDS@24). */
static void env_save(i686_ctx_t *ctx, uint32_t va, unsigned op16)
{
    if (op16 != 0U) {
        for (unsigned i = 0; i < 14; i++) {
            mem_wr(ctx, va + i, 1, 0);
        }
        mem_wr(ctx, va + 0, 2, ctx->fctrl);
        mem_wr(ctx, va + 2, 2, ctx->fstat);
        mem_wr(ctx, va + 4, 2, ctx->ftag);
        mem_wr(ctx, va + 6, 2, (uint32_t)ctx->fpu_ip & 0xFFFFu);
        mem_wr(ctx, va + 8, 2, ctx->fpu_cs);
        mem_wr(ctx, va + 10, 2, ctx->fpu_dp & 0xffffU);
        mem_wr(ctx, va + 12, 2, ctx->fpu_ds);
        return;
    }
    for (unsigned i = 0; i < 28; i++) {
        mem_wr(ctx, va + i, 1, 0);
    }
    mem_wr(ctx, va + 0, 2, ctx->fctrl);
    mem_wr(ctx, va + 4, 2, ctx->fstat);
    mem_wr(ctx, va + 8, 2, ctx->ftag);
    mem_wr(ctx, va + 12, 4, ctx->fpu_ip);
    mem_wr(ctx, va + 16, 2, ctx->fpu_cs);
    mem_wr(ctx, va + 18, 2, ctx->fop);
    mem_wr(ctx, va + 20, 4, ctx->fpu_dp);
    mem_wr(ctx, va + 24, 2, ctx->fpu_ds);
}

/* The host fault handler can leave via siglongjmp at any guest byte.
 * Keep all guest reads on the near side of the signal fence. Decode
 * and validate only the staged bytes, never reread guest memory. */
static void read_image(const i686_ctx_t *ctx, uint32_t va, uint8_t *img, size_t len)
{
    memcpy(img, i686_guest_ptr(ctx, va), len);
    atomic_signal_fence(memory_order_seq_cst);
}

static void env_load(i686_ctx_t *ctx, const uint8_t *img, unsigned op16)
{
    ctx->fctrl = img_rd16(img, 0);
    /* ES/B reflect the new exception masks, just as after FLDCW. */
    ctx->fstat = img_rd16(img, op16 ? 2 : 4) & ~(SW_ES | SW_B);
    x87_set_exc(ctx, ctx->fstat);
    ctx->ftag = img_rd16(img, op16 ? 4 : 8);
    ctx->x87_top = (ctx->fstat >> 11) & 7U;
    ctx->fpu_ip = op16 ? img_rd16(img, 6) : img_rd32(img, 12);
    ctx->fpu_cs = img_rd16(img, op16 ? 8 : 16);
    ctx->fop = op16 ? 0 : img_rd16(img, 18) & 0x7ffU;
    ctx->fpu_dp = op16 ? img_rd16(img, 10) : img_rd32(img, 20);
    ctx->fpu_ds = img_rd16(img, op16 ? 12 : 24);
}

void i686_x87_op_fnstenv(i686_ctx_t *ctx, uint32_t va, unsigned op16)
{
    env_save(ctx, va, op16);
    /* FNSTENV masks all floating-point exceptions after saving. */
    ctx->fctrl |= 0x3fU;
    ctx->fstat &= ~(SW_ES | SW_B);
}

void i686_x87_op_fldenv(i686_ctx_t *ctx, uint32_t va, unsigned op16)
{
    uint8_t img[28];

    read_image(ctx, va, img, op16 ? 14 : 28);
    env_load(ctx, img, op16);
}

void i686_x87_op_fxsave(i686_ctx_t *ctx, uint32_t va)
{
    x87_save_fx_image(ctx, i686_guest_ptr(ctx, va));
}

void x87_save_fx_image(const i686_ctx_t *ctx, uint8_t *img)
{
    uint16_t atw = 0;

    memset(img, 0, 464); /* software owns bytes 464..511 */
    img_wr16(img, 0, ctx->fctrl);
    img_wr16(img, 2, ctx->fstat);
    for (unsigned p = 0; p < 8; p++) {
        /* R7-28: FTW polarity is 1 = non-empty (physical order);
         * the old code wrote 1 for empty. */
        if (((ctx->ftag >> (p * 2U)) & 3U) != 3U) {
            atw |= (uint16_t)(1U << p);
        }
    }
    img[4] = (uint8_t)atw; /* abridged tag: 1 = non-empty */
    img_wr16(img, 6, ctx->fop);
    img_wr32(img, 8, ctx->fpu_ip);
    img_wr16(img, 12, ctx->fpu_cs);
    img_wr32(img, 16, ctx->fpu_dp);
    img_wr16(img, 20, ctx->fpu_ds);
    img_wr32(img, 24, ctx->mxcsr);
    img_wr32(img, 28, ctx->mxcsr_mask);
    for (unsigned i = 0; i < 8; i++) {
        uint8_t b[10];

        x87_get_ext80(ctx, i, b); /* stack-relative ST(i) */
        memcpy(&img[32 + 16 * i], b, 10);
        memcpy(&img[160 + 16 * i], ctx->xmm[i], 16);
    }
}

int i686_x87_op_fxrstor(i686_ctx_t *ctx, uint32_t va)
{
    uint8_t img[512];

    read_image(ctx, va, img, sizeof img);
    if ((img_rd32(img, 24) & ~0xFFFFu) != 0U) {
        extern void i686_fault_sig_record(int sig);

        ctx->exit_arg = 13U; /* #GP(0) */
        i686_fault_sig_record(11);
        ctx->exit_dest = 0U;
        ctx->fault_addr = 0U;
        return I686_EXIT_FAULT;
    }

    ctx->fctrl = img_rd16(img, 0);
    ctx->fstat = img_rd16(img, 2);
    ctx->x87_top = (ctx->fstat >> 11) & 7U;
    ctx->fop = img_rd16(img, 6) & 0x7ffU;
    ctx->fpu_cs = img_rd16(img, 12);
    ctx->fpu_ds = img_rd16(img, 20);
    ctx->fpu_ip = img_rd32(img, 8);
    ctx->fpu_dp = img_rd32(img, 16);
    /* R7-37: MXCSR restores through the canonical setter, so DAZ
     * (bit 6) takes effect exactly as for LDMXCSR (applied to
     * subnormal sources via sse_daz); reserved high bits were
     * rejected with #GP(0) before any commit. */
    sse_set_mxcsr(ctx, img_rd32(img, 24));
    ctx->ftag = 0;
    for (unsigned i = 0; i < 8; i++) {
        /* Raw contents restore first (the setter classifies
         * every slot from its value). */
        x87_set_ext80(ctx, i, &img[32 + 16 * i]);
        memcpy(ctx->xmm[i], &img[160 + 16 * i], 16);
    }
    /* R7-28: FTW polarity is 1 = non-empty; empty slots are forced
     * AFTER the value restore so classification cannot resurrect
     * them (an empty save/restore round-trips to empty). */
    for (unsigned p = 0; p < 8; p++) {
        if ((img[4] & (1U << p)) == 0U) {
            ctx->ftag |= (uint16_t)(3U << (p * 2U)); /* empty */
        }
    }
    return I686_INTERP_CONTINUE;
}

/* R7-29: legacy state images reuse the environment header above
 * (status at 4, full tag at 8) with registers in logical ST(i) order
 * after it (94 bytes for op16, 108 otherwise). */
void i686_x87_op_fnsave(i686_ctx_t *ctx, uint32_t va, unsigned op16)
{
    uint32_t rbase = (op16 != 0U) ? 14U : 28U;

    env_save(ctx, va, op16);
    for (unsigned p = 0; p < 8; p++) {
        uint8_t b[10];

        x87_get_ext80(ctx, p, b);
        memcpy((uint8_t *)i686_guest_ptr(ctx, va) + rbase + 10 * p,
               b, 10);
    }
    /* FNSAVE reinitializes (FINIT semantics). */
    i686_x87_reset(ctx);
}

void i686_x87_op_frstor(i686_ctx_t *ctx, uint32_t va, unsigned op16)
{
    uint8_t img[108];
    uint32_t rbase = (op16 != 0U) ? 14U : 28U;
    read_image(ctx, va, img, rbase + 80U);
    env_load(ctx, img, op16);
    uint16_t tag = ctx->ftag;
    for (unsigned p = 0; p < 8; p++) {
        x87_set_ext80(ctx, p, &img[rbase + 10 * p]);
    }
    /* The full tag restores verbatim after the value loop so the
     * setters' classification cannot resurrect empty slots. */
    ctx->ftag = tag;
}
