/*
 * src/os/sigframe_i386.h — frozen i386 signal-frame ABI (SPEC §3.5, E05)
 *
 * Copyright 2026 Moritz Angermann <moritz@zw3rk.com>, zw3rk pte. ltd.
 * SPDX-License-Identifier: Apache-2.0
 *
 * Layouts are kernel-exact (E05 offsets, double-verified): sigcontext_32
 * 88 B with fpstate*@0x4c, oldmask@0x50, cr2@0x54; _fpstate_32 624 B =
 * 112-byte fsave header + 64-byte-aligned FXSAVE image at +112;
 * FP_XSTATE_MAGIC1 0x46505853 in sw_reserved@+0x240 on every use_fxsr
 * frame; MAGIC2 0x46505845 only with xsave (we always emit fxsr-style:
 * magic1 set, magic2 absent). Lanes must not edit this file.
 */

#ifndef I686RT_OS_SIGFRAME_I386_H
#define I686RT_OS_SIGFRAME_I386_H

#include <stddef.h>
#include <stdint.h>

/* struct sigcontext_32 (kernel arch/x86/include/uapi/asm/sigcontext.h) */
typedef struct __attribute__((packed)) {
    uint16_t gs, __gsh;
    uint16_t fs, __fsh;
    uint16_t es, __esh;
    uint16_t ds, __dsh;
    uint32_t edi;          /* 0x10; esp is 0x1c */
    uint32_t esi;
    uint32_t ebp;
    uint32_t esp;
    uint32_t ebx;
    uint32_t edx;
    uint32_t ecx;
    uint32_t eax;
    uint32_t trapno;
    uint32_t err;
    uint32_t eip;
    uint16_t cs, __csh;
    uint32_t eflags;
    uint32_t esp_at_signal;
    uint16_t ss, __ssh;
    uint32_t fpstate;      /* 0x4c guest pointer to _fpstate_32 */
    uint32_t oldmask;      /* 0x50 */
    uint32_t cr2;          /* 0x54 */
} i686_sigcontext_t;

/* _fpstate_32: 624 B = 112 B fsave header + FXSAVE image at +112. */
typedef struct __attribute__((packed)) {
    uint32_t cwd, swd, twd, fip, fcs, foo, fos;
    uint32_t st_space[20];    /* 8 x 80-bit regs, 10 B each            */
    uint16_t status, magic;   /* SWD and X86_FXSR_MAGIC (0)            */
    uint16_t fctrl;           /* FXSAVE image begins (+112)            */
    uint16_t fstat;
    uint16_t ftag_;
    uint16_t fop;
    uint32_t fpu_ip2;
    uint32_t fpu_cs2;
    uint32_t fpu_dp2;
    uint32_t fpu_ds2;
    uint32_t mxcsr;
    uint32_t mxcsr_mask;
    uint8_t  fxsr_st[8][16];  /* logical ST(0)..ST(7) at 0x90 */
    uint32_t xmm_space[32];   /* XMM0..XMM7 at 0x110 */
    uint8_t  __pad1[176];
    uint32_t sw_reserved[12]; /* _fpx_sw_bytes at 0x240 */
} i686_fpstate_32_t;

/* non-RT sigframe (signal nr < 32 without SA_SIGINFO) */
typedef struct __attribute__((packed)) {
    uint32_t pretcode;        /* guest &retcode                        */
    int32_t  sig;
    i686_sigcontext_t sc;
    i686_fpstate_32_t fpstate_unused; /* historical placeholder only */
    uint32_t extramask;       /* blocked mask upper 32 bits            */
    uint16_t retcode[4];      /* guest-side `pop eax; mov nr,eax;      */
                              /* int $0x80` (119) trampoline           */
} i686_sigframe_t;

/* rt_sigframe (SA_SIGINFO) */
typedef struct __attribute__((packed)) {
    uint32_t pretcode;
    int32_t  sig;
    uint32_t pinfo;           /* guest &siginfo                        */
    uint32_t puc;             /* guest &ucontext (0x90 from frame)     */
    uint8_t  siginfo[128];    /* kernel siginfo layout, zeroed + fill  */
    struct __attribute__((packed)) {
        uint32_t flags, link;
        uint32_t stack_sp, stack_flags, stack_size;
        i686_sigcontext_t mcontext;
        uint64_t sigmask;
    } ucontext;
    uint16_t retcode[4];
} i686_rt_sigframe_t;

_Static_assert(sizeof(i686_sigcontext_t) == 88, "sigcontext_32 88 B");
_Static_assert(sizeof(i686_fpstate_32_t) == 624, "_fpstate_32 624 B");
_Static_assert(sizeof(i686_sigframe_t) == 732, "sigframe 732 B");
_Static_assert(sizeof(i686_rt_sigframe_t) == 268, "rt_sigframe 268 B");

/* Kernel-facing offsets measured in experiments/E05-fpstate/offsets.txt. */
#define I686_FRAME_OFFSET(type, field, offset) \
    _Static_assert(offsetof(type, field) == (offset), #type "." #field)
I686_FRAME_OFFSET(i686_sigcontext_t, gs, 0x0);
I686_FRAME_OFFSET(i686_sigcontext_t, fs, 0x4);
I686_FRAME_OFFSET(i686_sigcontext_t, es, 0x8);
I686_FRAME_OFFSET(i686_sigcontext_t, ds, 0xc);
I686_FRAME_OFFSET(i686_sigcontext_t, edi, 0x10);
I686_FRAME_OFFSET(i686_sigcontext_t, esi, 0x14);
I686_FRAME_OFFSET(i686_sigcontext_t, ebp, 0x18);
I686_FRAME_OFFSET(i686_sigcontext_t, esp, 0x1c);
I686_FRAME_OFFSET(i686_sigcontext_t, ebx, 0x20);
I686_FRAME_OFFSET(i686_sigcontext_t, edx, 0x24);
I686_FRAME_OFFSET(i686_sigcontext_t, ecx, 0x28);
I686_FRAME_OFFSET(i686_sigcontext_t, eax, 0x2c);
I686_FRAME_OFFSET(i686_sigcontext_t, trapno, 0x30);
I686_FRAME_OFFSET(i686_sigcontext_t, err, 0x34);
I686_FRAME_OFFSET(i686_sigcontext_t, eip, 0x38);
I686_FRAME_OFFSET(i686_sigcontext_t, cs, 0x3c);
I686_FRAME_OFFSET(i686_sigcontext_t, eflags, 0x40);
I686_FRAME_OFFSET(i686_sigcontext_t, esp_at_signal, 0x44);
I686_FRAME_OFFSET(i686_sigcontext_t, ss, 0x48);
I686_FRAME_OFFSET(i686_sigcontext_t, fpstate, 0x4c);
I686_FRAME_OFFSET(i686_sigcontext_t, oldmask, 0x50);
I686_FRAME_OFFSET(i686_sigcontext_t, cr2, 0x54);
I686_FRAME_OFFSET(i686_fpstate_32_t, cwd, 0x0);
I686_FRAME_OFFSET(i686_fpstate_32_t, swd, 0x4);
I686_FRAME_OFFSET(i686_fpstate_32_t, twd, 0x8);
I686_FRAME_OFFSET(i686_fpstate_32_t, fip, 0xc);
I686_FRAME_OFFSET(i686_fpstate_32_t, fcs, 0x10);
I686_FRAME_OFFSET(i686_fpstate_32_t, foo, 0x14);
I686_FRAME_OFFSET(i686_fpstate_32_t, fos, 0x18);
I686_FRAME_OFFSET(i686_fpstate_32_t, st_space, 0x1c);
I686_FRAME_OFFSET(i686_fpstate_32_t, status, 0x6c);
I686_FRAME_OFFSET(i686_fpstate_32_t, magic, 0x6e);
I686_FRAME_OFFSET(i686_fpstate_32_t, fctrl, 0x70);
I686_FRAME_OFFSET(i686_fpstate_32_t, fstat, 0x72);
I686_FRAME_OFFSET(i686_fpstate_32_t, ftag_, 0x74);
I686_FRAME_OFFSET(i686_fpstate_32_t, fop, 0x76);
I686_FRAME_OFFSET(i686_fpstate_32_t, fpu_ip2, 0x78);
I686_FRAME_OFFSET(i686_fpstate_32_t, fpu_cs2, 0x7c);
I686_FRAME_OFFSET(i686_fpstate_32_t, fpu_dp2, 0x80);
I686_FRAME_OFFSET(i686_fpstate_32_t, fpu_ds2, 0x84);
I686_FRAME_OFFSET(i686_fpstate_32_t, mxcsr, 0x88);
I686_FRAME_OFFSET(i686_fpstate_32_t, mxcsr_mask, 0x8c);
I686_FRAME_OFFSET(i686_fpstate_32_t, fxsr_st, 0x90);
I686_FRAME_OFFSET(i686_fpstate_32_t, xmm_space, 0x110);
I686_FRAME_OFFSET(i686_fpstate_32_t, sw_reserved, 0x240);
I686_FRAME_OFFSET(i686_fpstate_32_t, sw_reserved[1], 0x244);
I686_FRAME_OFFSET(i686_fpstate_32_t, sw_reserved[2], 0x248);
I686_FRAME_OFFSET(i686_fpstate_32_t, sw_reserved[4], 0x250);
I686_FRAME_OFFSET(i686_sigframe_t, pretcode, 0x0);
I686_FRAME_OFFSET(i686_sigframe_t, sig, 0x4);
I686_FRAME_OFFSET(i686_sigframe_t, sc, 0x8);
I686_FRAME_OFFSET(i686_sigframe_t, fpstate_unused, 0x60);
I686_FRAME_OFFSET(i686_sigframe_t, extramask, 0x2d0);
I686_FRAME_OFFSET(i686_sigframe_t, retcode, 0x2d4);
I686_FRAME_OFFSET(i686_rt_sigframe_t, pretcode, 0x0);
I686_FRAME_OFFSET(i686_rt_sigframe_t, sig, 0x4);
I686_FRAME_OFFSET(i686_rt_sigframe_t, pinfo, 0x8);
I686_FRAME_OFFSET(i686_rt_sigframe_t, puc, 0xc);
I686_FRAME_OFFSET(i686_rt_sigframe_t, siginfo, 0x10);
I686_FRAME_OFFSET(i686_rt_sigframe_t, ucontext, 0x90);
I686_FRAME_OFFSET(i686_rt_sigframe_t, ucontext.flags, 0x90);
I686_FRAME_OFFSET(i686_rt_sigframe_t, ucontext.link, 0x94);
I686_FRAME_OFFSET(i686_rt_sigframe_t, ucontext.stack_sp, 0x98);
I686_FRAME_OFFSET(i686_rt_sigframe_t, ucontext.stack_flags, 0x9c);
I686_FRAME_OFFSET(i686_rt_sigframe_t, ucontext.stack_size, 0xa0);
I686_FRAME_OFFSET(i686_rt_sigframe_t, ucontext.mcontext, 0xa4);
I686_FRAME_OFFSET(i686_rt_sigframe_t, ucontext.sigmask, 0xfc);
I686_FRAME_OFFSET(i686_rt_sigframe_t, retcode, 0x104);
#undef I686_FRAME_OFFSET

/* Frozen frame-builder API (src/os/signals_i386.c, coordinator-owned). */
void i686_signals_i386_init(void);          /* host sigaction registration */
int  i686_sigframe_build(i686_ctx_t *ctx, int sig, uint32_t handler,
                         uint32_t restorer, int sa_siginfo,
                         uint32_t info_va, uint32_t uc_va);
/* Returns 0 after the frame is pushed. The new guest ESP is stored in
 * ctx->gpr[ESP], not in the return value. Returns -1 for SIG_DFL/SIG_IGN.
 * sigcontext is filled from ctx (regs, eip, eflags, cr2, fpstate). */

/* sigreturn entry: called by the engine when the guest's restorer/retcode
 * invokes sigreturn(119)/rt_sigreturn(173). Restores sigcontext into ctx
 * and returns 0, or -1 on bad frame (-> SIGSEGV). */
int i686_sigreturn(i686_ctx_t *ctx, int rt);

#endif /* I686RT_OS_SIGFRAME_I386_H */
