/*
 * src/interp/h_string.c — string instruction handlers (lane L1c)
 *
 * Copyright 2026 Moritz Angermann <moritz@zw3rk.com>, zw3rk pte. ltd.
 * SPDX-License-Identifier: Apache-2.0
 *
 * MOVS/CMPS/STOS/LODS/SCAS with the REP/REPE/REPNE prefixes and DF-driven
 * direction.  Frozen-contract notes:
 *
 * - Widths: the "b" forms are always 1 byte; the "w" forms are the
 *   operand-size forms (32-bit plain, 16-bit under the 66 prefix).
 * - DF is read straight from ctx->eflags bit 10: DF lives in EFLAGS
 *   permanently and is NOT part of the lazy arith descriptor (D6), so no
 *   materialization is needed before a string op.
 * - Segments: the source side (ESI) defaults to DS and honors pfx_seg;
 *   the destination side (EDI) is always ES and never overridable (x86
 *   rule).  STOS/SCAS touch only the ES side; LODS only the DS side.
 * - REP (F3) / REPNE (F2): the count lives in ECX (CX under the 67
 *   prefix, upper half preserved). A zero count executes nothing.
 *   REPE/REPNE termination conditions apply only to CMPS/SCAS and are
 *   evaluated from the ZF of the just-recorded lazy SUB (computed from
 *   the operands, which is exactly the materialized ZF derivation).
 *   MOVS/STOS/LODS never touch flags.
 * - 0x67 (16-bit addressing): ESI/EDI wrap at 64 KiB and write back
 *   with their upper halves preserved.
 *
 * Handlers return I686_INTERP_CONTINUE and advance ctx->eip by insn->len
 * (frozen interp.h contract).  Registration rides i686_interp_mov_init
 * (h_mov.c): interp.h declares a single init for this module pair.
 */

#include <signal.h>
#include <stdbool.h>
#include <stdint.h>
#include <string.h>

#include "interp/interp.h"
#include "interp/flags.h"
#include "os/host_bridge.h"

/* 0xFF sentinel in the frozen x86_insn_t ("no segment override"). */
#define I686_NONE 0xFFU

static int interp_done(i686_ctx_t *ctx, const x86_insn_t *insn)
{
    ctx->eip += insn->len;
    return I686_INTERP_CONTINUE;
}

/* "w"-form width: operand-size dependent. */
static unsigned str_width(const x86_insn_t *insn)
{
    return (insn->pfx_opsize != 0U) ? 2U : 4U; /* bytes: h_string is byte-unit internal */
}

static uint32_t width_mask(unsigned width)
{
    if (width == 1U) {
        return 0xffU;
    }
    if (width == 2U) {
        return 0xffffU;
    }
    return 0xffffffffU;
}

static uint32_t mem_read(const i686_ctx_t *ctx, uint32_t va, unsigned width)
{
    const uint8_t *p = (const uint8_t *)i686_guest_ptr(ctx, va);
    uint32_t v = 0;

    for (unsigned i = 0; i < width; i++) {
        v |= (uint32_t)p[i] << (8U * i);
    }
    return v;
}

/* The bridge already checks every guest page during the ES check. A
 * native split store must check both pages even when the host maps them
 * together. Report the first denied byte without committing this element. */
static bool mem_write(i686_ctx_t *ctx, uint32_t va, unsigned width, uint32_t val)
{
    extern int i686_fault_region_prot(const i686_ctx_t *, uint32_t, uint32_t *, uint32_t *);
    extern void i686_fault_sig_record(int);
    unsigned first = 4096U - (va & 4095U);
    if (!ctx->bridge && width > first) {
        for (unsigned i = 0; i < 2; ++i) {
            uint32_t addr = i ? va + first : va;
            uint32_t prot;
            if (addr < va || !i686_fault_region_prot(ctx, addr, &prot, NULL) || !(prot & 2U)) {
                ctx->fault_addr = addr;
                ctx->exit_arg = 14U;
                ctx->exit_dest = 0U;
                i686_fault_sig_record(SIGSEGV);
                return false;
            }
        }
    }

    /* Constant-sized copies permit unaligned word and dword stores. */
    uint8_t *p = i686_guest_ptr(ctx, va);
    uint8_t bytes[4] = {(uint8_t)val, (uint8_t)(val >> 8),
                        (uint8_t)(val >> 16), (uint8_t)(val >> 24)};
    if (width == 4U) memcpy(p, bytes, 4);
    else if (width == 2U) memcpy(p, bytes, 2);
    else *p = bytes[0];
    return true;
}

/* Source-side segment: DS default, pfx_seg override. */
static uint8_t src_seg_idx(const x86_insn_t *insn)
{
    return (insn->pfx_seg != I686_NONE) ? insn->pfx_seg : I686_SEG_DS;
}

extern void i686_seg_check_data(i686_ctx_t *ctx, uint8_t seg, uint32_t linear,
                                unsigned bytes, unsigned write);

/* String index register as a linear address component. */
static uint32_t str_addr(const i686_ctx_t *ctx, uint8_t reg, uint32_t seg_base,
                         uint8_t addr16)
{
    uint32_t off = ctx->gpr[reg];

    if (addr16 != 0U) {
        off &= 0xffffU;
    }
    return off + seg_base; /* wraps at 32 bits (D4) */
}

static void str_bump(i686_ctx_t *ctx, uint8_t reg, int32_t delta, uint8_t addr16)
{
    uint32_t v = ctx->gpr[reg] + (uint32_t)delta;

    if (addr16 != 0U) {
        ctx->gpr[reg] = (ctx->gpr[reg] & 0xffff0000U) | (v & 0xffffU);
    } else {
        ctx->gpr[reg] = v;
    }
}

/* REP count and decrement: ECX plain, CX (low half, upper preserved)
 * under the 67 (16-bit address-size) prefix.  Zero count => the loop body never runs. */
static uint32_t rep_count_get(const i686_ctx_t *ctx, const x86_insn_t *insn)
{
    if (insn->pfx_addrsize != 0U) {
        return ctx->gpr[I686_REG_ECX] & 0xffffU;
    }
    return ctx->gpr[I686_REG_ECX];
}

static void rep_count_dec(i686_ctx_t *ctx, const x86_insn_t *insn)
{
    if (insn->pfx_addrsize != 0U) {
        ctx->gpr[I686_REG_ECX] = (ctx->gpr[I686_REG_ECX] & 0xffff0000U) |
                                 ((ctx->gpr[I686_REG_ECX] - 1U) & 0xffffU);
    } else {
        ctx->gpr[I686_REG_ECX] = ctx->gpr[I686_REG_ECX] - 1U;
    }
}

static int32_t str_step(const i686_ctx_t *ctx, unsigned width)
{
    return ((ctx->eflags & I686_EF_DF) != 0U) ? -(int32_t)width : (int32_t)width;
}

static uint32_t iteration_count(i686_ctx_t *ctx, const x86_insn_t *insn)
{
    if (!insn->pfx_rep) return 1U;
    if (ctx->bridge) i686_bridge_begin_rep(ctx);
    return rep_count_get(ctx, insn);
}

/* ------------------------------------------------------------------ */
/* MOVS: [DS:ESI] -> [ES:EDI], both indices advance.  No flags.        */
/* ------------------------------------------------------------------ */

static int movs_core(i686_ctx_t *ctx, const x86_insn_t *insn, unsigned w)
{
    uint8_t addr16 = insn->pfx_addrsize;
    uint8_t src_seg = src_seg_idx(insn);
    uint32_t src_base = ctx->seg_base[src_seg];
    uint32_t dst_base = ctx->seg_base[I686_SEG_ES];
    int32_t step = str_step(ctx, w);
    bool is_rep = insn->pfx_rep != 0U;
    uint32_t remaining = iteration_count(ctx, insn);

    while (remaining > 0U) {
        uint32_t sva = str_addr(ctx, I686_REG_ESI, src_base, addr16);
        uint32_t dva = str_addr(ctx, I686_REG_EDI, dst_base, addr16);
        uint32_t v;

        /* R7-9: string accesses honor segment limits every element. */
        i686_seg_check_data(ctx, src_seg, sva, w, 0u);
        i686_seg_check_data(ctx, I686_SEG_ES, dva, w, 1u);
        v = mem_read(ctx, sva, w);
        if (!mem_write(ctx, dva, w, v)) return I686_EXIT_FAULT;
        str_bump(ctx, I686_REG_ESI, step, addr16);
        str_bump(ctx, I686_REG_EDI, step, addr16);
        if (is_rep) {
            rep_count_dec(ctx, insn);
        }
        remaining--;
    }
    return interp_done(ctx, insn);
}

/* ------------------------------------------------------------------ */
/* CMPS: [DS:ESI] - [ES:EDI], flags via lazy SUB, both indices advance. */
/* ------------------------------------------------------------------ */

static void cmps_core(i686_ctx_t *ctx, const x86_insn_t *insn, unsigned w)
{
    uint8_t addr16 = insn->pfx_addrsize;
    uint8_t src_seg = src_seg_idx(insn);
    uint32_t src_base = ctx->seg_base[src_seg];
    uint32_t dst_base = ctx->seg_base[I686_SEG_ES];
    int32_t step = str_step(ctx, w);
    bool is_rep = insn->pfx_rep != 0U;
    uint32_t mask = width_mask(w);
    uint32_t remaining = iteration_count(ctx, insn);

    /* R7-15: flags publish once, after the last completed element —
     * a fault mid-loop retries with the entry flags while the
     * already-advanced indices/count are retained. */
    uint32_t last_a = 0U;
    uint32_t last_b = 0U;
    bool have = false;

    while (remaining > 0U) {
        uint32_t sva = str_addr(ctx, I686_REG_ESI, src_base, addr16);
        uint32_t dva = str_addr(ctx, I686_REG_EDI, dst_base, addr16);
        uint32_t a, b;

        i686_seg_check_data(ctx, src_seg, sva, w, 0u);
        i686_seg_check_data(ctx, I686_SEG_ES, dva, w, 0u);
        a = mem_read(ctx, sva, w);
        b = mem_read(ctx, dva, w);
        last_a = a;
        last_b = b;
        have = true;
        str_bump(ctx, I686_REG_ESI, step, addr16);
        str_bump(ctx, I686_REG_EDI, step, addr16);
        if (is_rep) {
            rep_count_dec(ctx, insn);
            /* REPE (F3) stops on ZF=0, REPNE (F2) stops on ZF=1; the ZF
             * of the just-computed pair equals (a - b) & mask == 0. */
            bool zf = ((a - b) & mask) == 0U;

            if (insn->pfx_rep == 1U) {
                if (!zf) {
                    break;
                }
            } else { /* pfx_rep == 2 (REPNE) */
                if (zf) {
                    break;
                }
            }
        }
        remaining--;
    }
    if (have) {
        i686_flags_sub(ctx, last_a & mask, last_b & mask, w * 8U);
    }
}

/* ------------------------------------------------------------------ */
/* STOS: AL/eAX -> [ES:EDI], EDI advances.  No flags.                  */
/* ------------------------------------------------------------------ */

static int stos_core(i686_ctx_t *ctx, const x86_insn_t *insn, unsigned w)
{
    uint8_t addr16 = insn->pfx_addrsize;
    uint32_t dst_base = ctx->seg_base[I686_SEG_ES];
    int32_t step = str_step(ctx, w);
    bool is_rep = insn->pfx_rep != 0U;
    uint32_t remaining = iteration_count(ctx, insn);
    /* R7-16: x86_reg_read takes a BIT width; byte counts clobber EAX. */
    uint32_t v = x86_reg_read(ctx, I686_REG_EAX, w * 8U);

    while (remaining > 0U) {
        uint32_t dva = str_addr(ctx, I686_REG_EDI, dst_base, addr16);

        i686_seg_check_data(ctx, I686_SEG_ES, dva, w, 1u);
        if (!mem_write(ctx, dva, w, v)) return I686_EXIT_FAULT;
        str_bump(ctx, I686_REG_EDI, step, addr16);
        if (is_rep) {
            rep_count_dec(ctx, insn);
        }
        remaining--;
    }
    return interp_done(ctx, insn);
}

/* ------------------------------------------------------------------ */
/* LODS: [DS:ESI] -> AL/eAX, ESI advances.  No flags.  REP repeats it  */
/* (architecturally defined; only the last load stays visible).        */
/* ------------------------------------------------------------------ */

static void lods_core(i686_ctx_t *ctx, const x86_insn_t *insn, unsigned w)
{
    uint8_t addr16 = insn->pfx_addrsize;
    uint8_t src_seg = src_seg_idx(insn);
    uint32_t src_base = ctx->seg_base[src_seg];
    int32_t step = str_step(ctx, w);
    bool is_rep = insn->pfx_rep != 0U;
    uint32_t remaining = iteration_count(ctx, insn);

    while (remaining > 0U) {
        uint32_t sva = str_addr(ctx, I686_REG_ESI, src_base, addr16);
        uint32_t v;

        i686_seg_check_data(ctx, src_seg, sva, w, 0u);
        v = mem_read(ctx, sva, w);
        /* R7-16: x86_reg_write takes a BIT width; byte counts zero EAX. */
        x86_reg_write(ctx, I686_REG_EAX, w * 8U, v);
        str_bump(ctx, I686_REG_ESI, step, addr16);
        if (is_rep) {
            rep_count_dec(ctx, insn);
        }
        remaining--;
    }
}

/* ------------------------------------------------------------------ */
/* SCAS: AL/eAX - [ES:EDI], flags via lazy SUB, EDI advances.          */
/* ------------------------------------------------------------------ */

static void scas_core(i686_ctx_t *ctx, const x86_insn_t *insn, unsigned w)
{
    uint8_t addr16 = insn->pfx_addrsize;
    uint32_t dst_base = ctx->seg_base[I686_SEG_ES];
    int32_t step = str_step(ctx, w);
    bool is_rep = insn->pfx_rep != 0U;
    uint32_t mask = width_mask(w);
    uint32_t remaining = iteration_count(ctx, insn);
    /* R7-15: flags publish once, after the last completed element. */
    uint32_t last_a = 0U;
    uint32_t last_b = 0U;
    bool have = false;

    while (remaining > 0U) {
        /* SCAS compares only the width-sized low bits of EAX; the lazy
         * SUB must carry the masked operands (and a BITS width) so a
         * later jcc materializes the width-correct ZF, not a 32-bit one
         * polluted by upper EAX garbage (S2 fix: musl strrchr relies on
         * exactly this after repne scasb). */
        /* R7-16: x86_reg_read takes a BIT width, not bytes. */
        uint32_t dva = str_addr(ctx, I686_REG_EDI, dst_base, addr16);
        uint32_t a = x86_reg_read(ctx, I686_REG_EAX, w * 8U) & mask;
        uint32_t b;

        i686_seg_check_data(ctx, I686_SEG_ES, dva, w, 0u);
        b = mem_read(ctx, dva, w);
        last_a = a;
        last_b = b;
        have = true;

        str_bump(ctx, I686_REG_EDI, step, addr16);
        if (is_rep) {
            rep_count_dec(ctx, insn);
            bool zf = ((a - b) & mask) == 0U;

            if (insn->pfx_rep == 1U) {
                if (!zf) {
                    break;
                }
            } else { /* pfx_rep == 2 (REPNE) */
                if (zf) {
                    break;
                }
            }
        }
        remaining--;
    }
    if (have) {
        i686_flags_sub(ctx, last_a, last_b, w * 8U);
    }
}

/* ------------------------------------------------------------------ */
/* Handlers                                                            */
/* ------------------------------------------------------------------ */

static int h_movsb(i686_ctx_t *ctx, const x86_insn_t *insn)
{
    return movs_core(ctx, insn, 1U);
}

static int h_movsw(i686_ctx_t *ctx, const x86_insn_t *insn)
{
    return movs_core(ctx, insn, str_width(insn));
}

static int h_cmpsb(i686_ctx_t *ctx, const x86_insn_t *insn)
{
    cmps_core(ctx, insn, 1U);
    return interp_done(ctx, insn);
}

static int h_cmpsw(i686_ctx_t *ctx, const x86_insn_t *insn)
{
    cmps_core(ctx, insn, str_width(insn));
    return interp_done(ctx, insn);
}

static int h_stosb(i686_ctx_t *ctx, const x86_insn_t *insn)
{
    return stos_core(ctx, insn, 1U);
}

static int h_stosw(i686_ctx_t *ctx, const x86_insn_t *insn)
{
    return stos_core(ctx, insn, str_width(insn));
}

static int h_lodsb(i686_ctx_t *ctx, const x86_insn_t *insn)
{
    lods_core(ctx, insn, 1U);
    return interp_done(ctx, insn);
}

static int h_lodsw(i686_ctx_t *ctx, const x86_insn_t *insn)
{
    lods_core(ctx, insn, str_width(insn));
    return interp_done(ctx, insn);
}

static int h_scasb(i686_ctx_t *ctx, const x86_insn_t *insn)
{
    scas_core(ctx, insn, 1U);
    return interp_done(ctx, insn);
}

static int h_scasw(i686_ctx_t *ctx, const x86_insn_t *insn)
{
    scas_core(ctx, insn, str_width(insn));
    return interp_done(ctx, insn);
}

/* Called from i686_interp_mov_init (src/interp/h_mov.c): interp.h
 * freezes one init declaration for the mov+string module pair. */
void i686_interp_string_register(void)
{
    i686_interp_register(I686_OP_MOVSb, h_movsb);
    i686_interp_register(I686_OP_MOVSw, h_movsw);
    i686_interp_register(I686_OP_CMPSb, h_cmpsb);
    i686_interp_register(I686_OP_CMPSw, h_cmpsw);
    i686_interp_register(I686_OP_STOSb, h_stosb);
    i686_interp_register(I686_OP_STOSw, h_stosw);
    i686_interp_register(I686_OP_LODSb, h_lodsb);
    i686_interp_register(I686_OP_LODSw, h_lodsw);
    i686_interp_register(I686_OP_SCASb, h_scasb);
    i686_interp_register(I686_OP_SCASw, h_scasw);
}
