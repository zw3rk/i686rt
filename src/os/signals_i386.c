/*
 * src/os/signals_i386.c — i386 signal delivery core (SPEC §3.5, §3.6)
 *
 * Copyright 2026 Moritz Angermann <moritz@zw3rk.com>, zw3rk pte. ltd.
 * SPDX-License-Identifier: Apache-2.0
 *
 * v1 (interp engine): host signals are routed via the safe-point check
 * (interp loop already reads ctx->pending_signals). Async delivery pops
 * the lowest pending, unblocked sig; sync faults (SIGSEGV/SIGFPE/SIGILL/
 * SIGTRAP from UNDEF/FAULT/HLT exits) deliver immediately with cr2 /
 * trapno / err filled per the kernel's mapping.
 */

#include <errno.h>
#include <signal.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#ifdef __linux__
#include <sys/syscall.h>
long syscall(long, ...);
#endif
#include <unistd.h>

static long sig_host_gettid(void)
{
#ifdef __linux__
    return (long)syscall(SYS_gettid);
#else
    return (long)getpid();
#endif
}

#include "i686rt.h"
#include "interp/flags.h"
#include "interp/interp.h"
#include "interp/x87.h"
#include "os/marshal.h"
#include "os/sigframe_i386.h"
#include "os/threads.h"
#include "os/wake_signal.h"
#include "os/vdso.h"
#include "vm/vm32.h"
#include "vm/vm_file.h"
#include <sys/stat.h>

/* The host bridge below uses sa_sigaction + SA_SIGINFO throughout
 * (matching interp.c and backend_linux.c): portable across Darwin,
 * glibc, and musl under strict POSIX, where sa_handler is a macro on
 * some platforms and absent on others (musl hides it).  The kernel
 * reads the handler value through the SA_SIGINFO-selected union
 * member, so a cast SIG_DFL stores the same zero value either way. */

/* Guest sigaction table (owned by sys_pass.c). Delivery takes a coherent
 * snapshot into caller-owned storage (I686-R4-6): the old static scratch
 * action was overwritten by concurrent deliveries mid-frame-build.
 * i686_gsig_consume_oneshot additionally applies the SA_RESETHAND reset
 * BEFORE the frame is built, returning the pre-reset handler for EIP. */
struct i686_gsigaction {
    uint32_t handler;
    uint32_t flags;
    uint32_t restorer;
    uint32_t mask[2];
};
extern int i686_gsig_snapshot(int signum,
                              struct i686_gsigaction *out); /* sys_pass.c */
extern int i686_gsig_consume_oneshot(int signum,
                                     struct i686_gsigaction *out);

static const uint8_t retcode_nonrt[8] = {
    0x58, 0xb8, 0x77, 0x00, 0x00, 0x00, 0xcd, 0x80
}; /* pop eax; mov 119,eax; int 0x80 */
static const uint8_t retcode_rt[8] = {
    0xb8, 0xad, 0x00, 0x00, 0x00, 0xcd, 0x80, 0x00
}; /* mov 173,eax; int 0x80 */

#define SA_NODEFER_  0x40000000U
#define SA_RESTORER_ 0x04000000U
#define SA_SIGINFO_  0x00000004U

#define SA_ONSTACK_ 0x08000000U /* i386 sa_flags bit (kernel uapi) */

/* The legacy header mirrors FXSR in logical register order but carries
 * full physical tags and the last opcode in the upper half of FCS. */
static void save_fpstate(const i686_ctx_t *ctx, i686_fpstate_32_t *fp)
{
    memset(fp, 0, sizeof(*fp));
    x87_save_fx_image(ctx, (uint8_t *)fp + offsetof(i686_fpstate_32_t, fctrl));
    fp->cwd = ctx->fctrl | 0xffff0000U;
    fp->swd = ctx->fstat | 0xffff0000U;
    fp->twd = ctx->ftag | 0xffff0000U;
    fp->fip = ctx->fpu_ip;
    fp->fcs = ctx->fpu_cs | ((uint32_t)ctx->fop << 16);
    fp->foo = ctx->fpu_dp;
    fp->fos = ctx->fpu_ds;
    fp->status = ctx->fstat;
    for (unsigned i = 0; i < 8; ++i)
        memcpy((uint8_t *)fp->st_space + i * 10, fp->fxsr_st[i], 10);
    fp->sw_reserved[0] = 0x46505853U; /* FP_XSTATE_MAGIC1 */
    fp->sw_reserved[1] = sizeof(*fp) + 4; /* extended_size incl. magic slot */
    fp->sw_reserved[2] = 3;   /* FP + SSE */
    fp->sw_reserved[4] = 512; /* FXSR only, no XSAVE header or magic2 */
}

static void restore_fpstate(i686_ctx_t *ctx, const i686_fpstate_32_t *fp)
{
    /* As on Linux, the legacy header wins for x87 on IA32 sigreturn. */
    ctx->fctrl = (uint16_t)fp->cwd;
    ctx->fstat = (uint16_t)fp->swd;
    ctx->fop = (uint16_t)(fp->fcs >> 16) & 0x7ffU;
    ctx->fpu_ip = fp->fip;
    ctx->fpu_cs = (uint16_t)fp->fcs;
    ctx->fpu_dp = fp->foo;
    ctx->fpu_ds = (uint16_t)fp->fos;
    x87_set_top(ctx, (uint8_t)((fp->swd >> 11) & 7U));
    for (unsigned i = 0; i < 8; ++i)
        x87_set_ext80(ctx, i, (const uint8_t *)fp->st_space + i * 10);
    ctx->ftag = (uint16_t)fp->twd;
    ctx->mxcsr = fp->mxcsr;
    memcpy(ctx->xmm, fp->xmm_space, sizeof(ctx->xmm));
}

/* Snapshot-carrying frame builder (I686-R4-6): the delivery path
 * consumes one action snapshot and this builder uses exactly that copy
 * for handler, flags, mask, and restorer — no re-fetch mid-build. */
static int sigframe_build_snapshot(i686_ctx_t *ctx, int sig,
                                   const struct i686_gsigaction *ga,
                                   int sa_siginfo, uint64_t sender)
{
    i686_sigcontext_t sc;
    i686_fpstate_32_t fp;
    uint32_t sp = ctx->gpr[I686_REG_ESP];
    uint32_t fp_va, frame_va, info_va = 0, uc_va = 0;
    uint32_t frame_size = sa_siginfo ? sizeof(i686_rt_sigframe_t)
                                     : sizeof(i686_sigframe_t);
    int enter_altstack = 0, disarm_altstack = 0;

    if (ga == NULL || ga->handler == 0U || ga->handler == 1U) {
        return -1; /* SIG_DFL: caller terminates */
    }

    uint64_t live_mask = __atomic_load_n(&ctx->sig_mask, __ATOMIC_SEQ_CST);
    uint64_t sig_bit = UINT64_C(1) << (sig - 1);
    uint64_t action_mask = ((uint64_t)ga->mask[1] << 32) | ga->mask[0];
    if (!(ga->flags & SA_NODEFER_)) action_mask |= sig_bit;

    /* A blocked synchronous fault in its own live handler is fatal.
     * SA_NODEFER allows recursion unless the signal was explicitly
     * masked. A longjmp past the recorded frame leaves a stale slot. */
    if (((live_mask | action_mask) & sig_bit) && ctx->sig_last_frame_va != 0U) {
        int32_t live = 0;
        (void)i686_copy_from_guest(ctx, &live, ctx->sig_last_frame_va + 4U,
                                   sizeof(live));
        if (live == sig) {
            if (sp > ctx->sig_last_frame_va) {
                ctx->sig_last_frame_va = 0U; /* unwound via longjmp */
            } else {
                return -1;
            }
        }
    }

    /* SA_ONSTACK delivery (RC7b): wine's fault handlers install an
     * alternative stack precisely so the frame never lands on the
     * faulting (guard-adjacent) stack.  Deliver from its top when
     * active and we are not already inside it. */
    uint64_t alt_top = (uint64_t)ctx->altstack_sp + ctx->altstack_size;
    int on_alt = i686_on_altstack(ctx);
    if ((ga->flags & SA_ONSTACK_) && ctx->altstack_sp &&
        !(ctx->altstack_flags & 2U /* SS_DISABLE */) && !on_alt) {
        if (alt_top > UINT32_MAX) return -1;
        enter_altstack = 1;
        disarm_altstack = (ctx->altstack_flags & 0x80000000U) != 0;
        sp = (uint32_t)alt_top;
    }

    /* E05: align the FXSAVE payload, then place the 112-byte FSAVE
     * header below it. Handler entry must have (ESP + 4) % 16 == 0. */
    uint32_t floor = 0;
    if (on_alt || enter_altstack) floor = ctx->altstack_sp;
    else if (sp >= ctx->stack_base && sp <= ctx->stack_top) floor = ctx->stack_base;
    if (sp < sizeof(fp) + 63U + frame_size + 15U) return -1;
    fp_va = ((sp - 512U) & ~63U) - 112U;
    frame_va = ((fp_va - frame_size + 4U) & ~15U) - 4U;
    if (frame_va < floor) return -1;
    save_fpstate(ctx, &fp);
    if (i686_copy_to_guest(ctx, fp_va, &fp, sizeof(fp)) != 0) return -1;

    /* sigcontext (both frames share the layout). */
    memset(&sc, 0, sizeof(sc));
    sc.gs = ctx->seg_sel[I686_SEG_GS]; sc.fs = ctx->seg_sel[I686_SEG_FS];
    sc.es = ctx->seg_sel[I686_SEG_ES]; sc.ds = ctx->seg_sel[I686_SEG_DS];
    sc.edi = ctx->gpr[I686_REG_EDI]; sc.esi = ctx->gpr[I686_REG_ESI];
    sc.ebp = ctx->gpr[I686_REG_EBP]; sc.esp = ctx->gpr[I686_REG_ESP];
    sc.ebx = ctx->gpr[I686_REG_EBX]; sc.edx = ctx->gpr[I686_REG_EDX];
    sc.ecx = ctx->gpr[I686_REG_ECX]; sc.eax = ctx->gpr[I686_REG_EAX];
    sc.trapno = ctx->exit_arg; /* fault exit stores trapno in arg */
    sc.err = (sig == 11) ? (uint32_t)ctx->exit_dest : 0; /* seg error code */
    sc.eip = ctx->eip;
    sc.cs = ctx->seg_sel[I686_SEG_CS];
    /* R7-19: materialize lazy arithmetic flags — the raw field is stale
     * whenever lazy_op is live (pushed stale ZF/CF/SF/OF/PF/AF). */
    sc.eflags = i686_flags_read(ctx);
    sc.esp_at_signal = ctx->gpr[I686_REG_ESP];
    sc.ss = ctx->seg_sel[I686_SEG_SS];
    sc.fpstate = fp_va;
    sc.cr2 = ctx->fault_addr;

    /* Save the pre-delivery mask in the frame. A pselect temporary
     * override remains live for the handler but not after sigreturn. */
    uint64_t frame_mask = live_mask;
    int stashed = __atomic_load_n(&ctx->sig_pselect_oldmask_valid,
                                  __ATOMIC_SEQ_CST) != 0;
    if (stashed)
        frame_mask = __atomic_load_n(&ctx->sig_pselect_oldmask, __ATOMIC_SEQ_CST);
    sc.oldmask = (uint32_t)frame_mask;
    uint32_t restorer = ga->restorer;
    if (!(ga->flags & SA_RESTORER_)) {
        restorer = i686_vdso_sigreturn_addr(ctx, sa_siginfo);
        if (!restorer) restorer = frame_va + frame_size - 8U;
    }
    if (sa_siginfo) {
        i686_rt_sigframe_t rt;
        memset(&rt, 0, sizeof(rt));
        rt.pretcode = restorer;
        rt.sig = sig;
        info_va = frame_va + offsetof(i686_rt_sigframe_t, siginfo);
        uc_va = frame_va + offsetof(i686_rt_sigframe_t, ucontext);
        rt.pinfo = info_va;
        rt.puc = uc_va;
        rt.ucontext.mcontext = sc;
        rt.ucontext.sigmask = frame_mask;
        rt.ucontext.stack_sp = ctx->altstack_sp;
        rt.ucontext.stack_flags = ctx->altstack_flags;
        rt.ucontext.stack_size = ctx->altstack_size;
        memcpy(rt.retcode, retcode_rt, sizeof(retcode_rt));
        uint32_t info[5] = {(uint32_t)sig, 0, 0, 0, 0};
        if (sender == UINT64_MAX) {
            info[2] = 128; /* SI_KERNEL */
        } else if (sender) {
            info[2] = (uint32_t)-6; /* Linux SI_TKILL */
            info[3] = (uint32_t)sender;
            info[4] = (uint32_t)(sender >> 32);
        } else if (sig == 11 || sig == 7) {
            /* The arena itself is reserved even over guest holes, so
             * host si_code cannot distinguish MAPERR from ACCERR. */
            info[2] = (sig == 7 || (i686_vm_file_flags(sc.cr2) & 0x80u)) ?
                      2u : 1u; /* BUS_ADRERR / SEGV_ACCERR or SEGV_MAPERR */
            info[3] = sc.cr2;
        } else if (sig == 8) {
            info[2] = 1;
        }
        memcpy(rt.siginfo, info, sizeof info);
        if (i686_copy_to_guest(ctx, frame_va, &rt, sizeof(rt)) != 0) return -1;
    } else {
        i686_sigframe_t sf;
        memset(&sf, 0, sizeof(sf));
        sf.pretcode = restorer;
        sf.sig = sig;
        sf.sc = sc;
        sf.extramask = (uint32_t)(frame_mask >> 32);
        memcpy(sf.retcode, retcode_nonrt, sizeof(retcode_nonrt));
        if (i686_copy_to_guest(ctx, frame_va, &sf, sizeof(sf)) != 0) return -1;
    }

    if (stashed)
        __atomic_store_n(&ctx->sig_pselect_oldmask_valid, 0U, __ATOMIC_SEQ_CST);
    uint64_t blocked = live_mask | action_mask;
    __atomic_store_n(&ctx->sig_mask, blocked, __ATOMIC_SEQ_CST);
    if (disarm_altstack) {
        ctx->altstack_sp = 0U;
        ctx->altstack_size = 0U;
        ctx->altstack_flags = 2U; /* SS_DISABLE */
    }

    /* Kernel-contiguous handler entry (i386): esp = frame base;
     * [esp]=pretcode is the handler return address, [esp+4]=sig,
     * [esp+8]=pinfo, [esp+0xc]=puc — the frame fields ARE the args. */
    {
        /* Delivery forensics (RC7b T4b): sig/trapno/eip/cr2 per
         * delivery, env-gated like I686RT_TRACE. */
        extern int i686_sigtrace_on(void);
        if (i686_sigtrace_on()) {
            uint32_t ret = 0U;
            uint32_t sysinfo = 0U;
            uint8_t tcbdump[16];
            uint32_t tcb_w[4];
            memset(tcbdump, 0, sizeof(tcbdump));

            (void)i686_copy_from_guest(ctx, &ret, ctx->gpr[I686_REG_ESP],
                                       sizeof(ret));
            if (ctx->seg_base[I686_SEG_GS] != 0U) {
                (void)i686_copy_from_guest(
                    ctx, &sysinfo, ctx->seg_base[I686_SEG_GS] + 0x10U,
                    sizeof(sysinfo));
                (void)i686_copy_from_guest(ctx, &tcbdump,
                                           ctx->seg_base[I686_SEG_GS], 16U);
            }
            memcpy(tcb_w, tcbdump, sizeof(tcb_w));
            (void)fprintf(stderr,
                          "SIG tid=%ld sig=%d trapno=%u eip=%08x cr2=%08x "
                          "esp=%08x frame=%08x gs=%04x/%08x ret=%08x "
                          "sys=%08x tcb=%08x %08x %08x %08x\n"
                          "SIGGPR ax=%08x bx=%08x cx=%08x dx=%08x "
                          "si=%08x di=%08x bp=%08x\n",
                          sig_host_gettid(), sig, sc.trapno, sc.eip,
                          sc.cr2, ctx->gpr[I686_REG_ESP], frame_va,
                          ctx->seg_sel[I686_SEG_GS],
                          ctx->seg_base[I686_SEG_GS], ret, sysinfo,
                          tcb_w[0], tcb_w[1], tcb_w[2], tcb_w[3],
                          sc.eax, sc.ebx, sc.ecx, sc.edx, sc.esi, sc.edi,
                          sc.ebp);
        }
    }
    /* The saved frame is complete. Handlers start with a clean FPU,
     * independent of the interrupted program's exception masks. */
    ctx->eflags &= ~(I686_EF_DF | I686_EF_TF | I686_EF_RF);
    i686_x87_reset(ctx);
    memset(ctx->x87_st, 0, sizeof ctx->x87_st);
    memset(ctx->xmm, 0, sizeof ctx->xmm);
    ctx->mxcsr = 0x1f80U;
    ctx->gpr[I686_REG_EAX] = (uint32_t)sig;
    ctx->gpr[I686_REG_EDX] = info_va;
    ctx->gpr[I686_REG_ECX] = uc_va;
    ctx->gpr[I686_REG_ESP] = frame_va;
    ctx->sig_last_frame_va = frame_va;
    ctx->sig_last_frame_rt = (uint32_t)sa_siginfo;
    ctx->eip = ga->handler;
    return 0;
}

/* Frozen exported entry (sigframe_i386.h): snapshots the current action
 * and delegates. In-tree delivery uses sigframe_build_snapshot with the
 * already-consumed (possibly RESETHAND-reset) snapshot instead. */
int i686_sigframe_build(i686_ctx_t *ctx, int sig, uint32_t handler,
                        uint32_t restorer, int sa_siginfo, uint32_t info_va,
                        uint32_t uc_va)
{
    struct i686_gsigaction ga;
    (void)handler; (void)restorer; (void)info_va; (void)uc_va;
    if (i686_gsig_snapshot(sig, &ga) != 0) {
        return -1;
    }
    return sigframe_build_snapshot(ctx, sig, &ga, sa_siginfo, 0);
}

int i686_sigreturn(i686_ctx_t *ctx, int rt)
{
    i686_sigcontext_t sc;
    i686_fpstate_32_t fp;
    uint32_t frame;
    uint64_t restored;
    uint32_t saved_sp = 0, saved_flags = 0, saved_size = 0;
    extern int i686_sigtrace_on(void);

    /* The kernel locates the frame from the stack, not from bookkeeping
     * (fs/signal.c): at the restorer's int 0x80 the SA_RESTORER of the
     * guest has already consumed the frame header — musl/glibc's non-rt
     * __restore pops the sig word (esp = frame + 8), the rt __restore_rt
     * does not (esp = frame + 4; kernel rt_sigreturn computes sp - 4).
     * Derived frames make NESTED delivery (the kernel delivers a second
     * unmasked signal inside a running handler) unwind in the right
     * LIFO order — a single recorded frame slot unwound the inner
     * sigreturn and then failed the outer one with EFAULT (musl's
     * __restore crash path).  The recorded frame stays as the fallback
     * for a restorer that shifted esp. */
    frame = ctx->gpr[I686_REG_ESP] - (rt ? 4U : 8U);
    if (ctx->sig_last_frame_va != 0U && frame != ctx->sig_last_frame_va) {
        frame = ctx->sig_last_frame_va;
    }
    /* Stage guest reads before changing live registers or the mask. */
    if (rt) {
        i686_rt_sigframe_t sf;
        if (i686_copy_from_guest(ctx, &sf, frame, sizeof(sf)) != 0) return -1;
        sc = sf.ucontext.mcontext;
        restored = sf.ucontext.sigmask;
        saved_sp = sf.ucontext.stack_sp;
        saved_flags = sf.ucontext.stack_flags;
        saved_size = sf.ucontext.stack_size;
    } else {
        i686_sigframe_t sf;
        if (i686_copy_from_guest(ctx, &sf, frame, sizeof(sf)) != 0) return -1;
        sc = sf.sc;
        restored = sc.oldmask | ((uint64_t)sf.extramask << 32);
    }
    if (sc.fpstate && i686_copy_from_guest(ctx, &fp, sc.fpstate, sizeof(fp)) != 0)
        return -1;
    if (i686_sigtrace_on()) {
        (void)fprintf(stderr,
                      "SIGRET rt=%d esp=%08x frame=%08x rec=%08x "
                      "ax=%08x bp=%08x eip=%08x\n",
                      rt, ctx->gpr[I686_REG_ESP], frame,
                      ctx->sig_last_frame_va, sc.eax, sc.ebp, sc.eip);
    }
    ctx->sig_last_frame_va = 0U;
    if ((saved_flags & 0x80000000U) != 0U) { /* SS_AUTODISARM */
        ctx->altstack_sp = saved_sp;
        ctx->altstack_flags = saved_flags & ~1U;
        ctx->altstack_size = saved_size;
    }
    __atomic_store_n(&ctx->sig_mask, restored, __ATOMIC_SEQ_CST);
    ctx->gpr[I686_REG_EDI] = sc.edi; ctx->gpr[I686_REG_ESI] = sc.esi;
    ctx->gpr[I686_REG_EBP] = sc.ebp; ctx->gpr[I686_REG_ESP] = sc.esp;
    ctx->gpr[I686_REG_EBX] = sc.ebx; ctx->gpr[I686_REG_EDX] = sc.edx;
    ctx->gpr[I686_REG_ECX] = sc.ecx; ctx->gpr[I686_REG_EAX] = sc.eax;
    ctx->eip = sc.eip;
    /* R7-19: the restored eflags are authoritative — drop any stale
     * lazy descriptor, same as the CLI/STI paths. */
    ctx->eflags = sc.eflags;
    ctx->lazy_op = I686_FOP_NONE;
    ctx->fault_addr = sc.cr2;
    /* Segment-register round-trip (phase-7.md freeze): kernel reloads
     * blindly from the sigcontext; invalid selectors fault on next use.
     * i686_seg_sc_decode revalidates bases/cs_d without faulting. */
    {
        uint8_t segs[12];

        memcpy(segs + 0, &sc.gs, 2);
        memcpy(segs + 2, &sc.fs, 2);
        memcpy(segs + 4, &sc.es, 2);
        memcpy(segs + 6, &sc.ds, 2);
        memcpy(segs + 8, &sc.cs, 2);
        memcpy(segs + 10, &sc.ss, 2);
        {
            extern void i686_seg_sc_decode(i686_ctx_t *ctx,
                                           const uint8_t in[12]);
            i686_seg_sc_decode(ctx, segs);
        }
    }
    if (sc.fpstate) {
        restore_fpstate(ctx, &fp);
    } else {
        i686_x87_reset(ctx);
        ctx->mxcsr = 0x1f80;
        memset(ctx->xmm, 0, sizeof(ctx->xmm));
    }
    return 0;
}

/* Async host-signal bridge (Wave C2 p3_torture): the guest arms a real
 * host alarm(2) through sys_alarm. Without a host handler the 1s SIGALRM
 * kills the runner whenever translation runs slower than native (the FP
 * loop beats 1s natively but not under interp). The bridge converts the
 * host SIGALRM into a pending_signals bit on the main ctx, which both
 * engine loops already poll at safe points (interp.c, engine.c) and
 * i686_deliver_pending delivers honoring mask and disposition.
 * One-shot semantics: the armed flag clears at the first fire. With no
 * guest alarm armed (suite perl-alarm watchdog, stray timers) the handler
 * restores SIG_DFL and re-raises so hang protection still kills. */
static _Atomic sig_atomic_t s_alarm_armed = 0;
static _Atomic sig_atomic_t s_alarm_repeat = 0;

static void host_sigalrm_handler(int sig, siginfo_t *info, void *ucontext)
{
    extern i686_ctx_t *i686_thread_registry_main_ctx(void);
    extern uint32_t i686_gsig_handler_raw(int signum);
    i686_ctx_t *target;
    uint32_t disp;

    (void)sig;
    (void)info;
    if (s_alarm_armed == 0) {
        /* Not ours (watchdog): die with the default disposition. */
        (void)signal(SIGALRM, SIG_DFL);
        (void)raise(SIGALRM);
        return;
    }
    if (s_alarm_repeat == 0) {
        s_alarm_armed = 0; /* one-shot consumed */
    } /* interval timers stay armed across fires */
    target = i686_thread_registry_main_ctx();
    if (target == NULL) {
        (void)signal(SIGALRM, SIG_DFL);
        (void)raise(SIGALRM);
        return;
    }
    const uint64_t bit = UINT64_C(1) << 13;
    if (!(__atomic_load_n(&target->sig_mask, __ATOMIC_SEQ_CST) & bit)) {
        disp = i686_gsig_handler_raw(14);
        if (disp == 1U) return; /* SIG_IGN */
        if (disp == 0U) {
            (void)signal(SIGALRM, SIG_DFL);
            (void)raise(SIGALRM);
            return;
        }
    }
    /* A worker can observe a blocked leader just before pselect unmasks
     * the alarm. Publish first, then decide whether a wake is needed. */
    i686_queue_signal(target, 14, UINT64_MAX);
    if (!(__atomic_load_n(&target->sig_mask, __ATOMIC_SEQ_CST) & bit))
        i686_alarm_wake(target, ucontext);
}

/* Host alarm(2) wrapper that tracks the armed state for the bridge.
 * Called by sys_alarm (sys_time.c) instead of alarm() directly. */
unsigned i686_host_alarm(unsigned seconds);
unsigned i686_host_alarm(unsigned seconds)
{
    s_alarm_armed = (seconds != 0U) ? 1 : 0;
    s_alarm_repeat = 0;
    return alarm(seconds);
}

/* ITIMER_REAL arming for the bridge (sys_setitimer path: musl's
 * alarm() uses setitimer, not the alarm syscall).  repeat is nonzero
 * when it_interval is nonzero: interval timers stay armed across
 * fires, one-shot timers disarm at the first fire. */
void i686_host_alarm_set(int armed, int repeat);
void i686_host_alarm_set(int armed, int repeat)
{
    s_alarm_armed = (armed != 0) ? 1 : 0;
    s_alarm_repeat = (repeat != 0) ? 1 : 0;
}

void i686_signals_i386_init(void)
{
    /* Interrupt host waits. Guest restart policy is applied when the
     * interrupted register image is saved in the guest signal frame. */
    struct sigaction sa;
    (void)memset(&sa, 0, sizeof sa);
    sa.sa_sigaction = host_sigalrm_handler;
    (void)sigemptyset(&sa.sa_mask);
    (void)sigaddset(&sa.sa_mask, I686RT_HOST_WAKE_SIG);
    sa.sa_flags = SA_SIGINFO;
    (void)sigaction(SIGALRM, &sa, NULL);
}

/* Delivery/thread forensics gate (RC7b T4b). */
int i686_sigtrace_on(void);
int i686_sigtrace_on(void)
{
    static int s_on = -1;
    if (s_on < 0) {
        s_on = getenv("I686RT_SIGTRACE") != NULL;
    }
    return s_on;
}

/* Darwin reports protection failures as SIGBUS too. Classify the
 * guest mapping, including EOF on a file truncated by another process.
 * The i386 signal numbers are independent of host signal numbering. */
static int guest_memory_signal(uint32_t va, int hsig)
{
    uint8_t flags = i686_vm_file_flags(va);
    if ((flags & (I686_PAGE_EOF | 0x80u)) == (I686_PAGE_EOF | 0x80u))
        return 7;
    if (hsig != SIGBUS) return 11;
#ifdef __APPLE__
    extern void rt32_vm_lock_acquire(void);
    extern void rt32_vm_lock_release(void);
    int fd;
    uint64_t off;
    struct stat st;
    rt32_vm_lock_acquire();
    bool eof = !i686_vm_file_lookup_map(i686_page_down(va), &fd, &off, NULL, NULL) &&
               !fstat(fd, &st) && S_ISREG(st.st_mode) && st.st_size >= 0 &&
               off >= (uint64_t)st.st_size;
    rt32_vm_lock_release();
    return eof ? 7 : 11;
#else
    return 7;
#endif
}

/* Sync-fault delivery hook for the engine exit switch.
 * Classification (C3f): a fault that rode the host-fault checkpoint
 * carries its real host signal (i686_fault_sig) — SIGFPE -> 8,
 * SIGILL -> 4, memory faults -> 7 or 11 — which no longer depends on
 * possibly-stale ctx->exit_arg (the DBT writes exit_arg = 0 on every
 * BRANCH exit, so a plain guest page fault used to arrive as an
 * unhandleable divide error at a stale EIP).  Faults synthesized
 * without a checkpoint (the interpreter's #DE) record their signal
 * via i686_fault_sig_record; the exit_arg==0 convention survives only
 * as the legacy fallback for unrecorded channels.
 * TRAP -> SIGTRAP(5); UNDEF -> SIGILL(4). Returns 0 when a guest
 * handler was installed (frame pushed, eip=handler), -1 otherwise. */
int i686_deliver_sync(i686_ctx_t *ctx, int reason)
{
    int sig;
    extern int i686_fault_sig(void);
    switch (reason) {
    case I686_EXIT_FAULT: {
        int hsig = i686_fault_sig();
        if (hsig == 8 /*SIGFPE*/) {
            sig = 8;
        } else if (hsig == 4 /*SIGILL*/) {
            sig = 4;
        } else if (hsig == SIGSEGV || hsig == SIGBUS) {
            sig = guest_memory_signal(ctx->fault_addr, hsig);
        } else {
            sig = (ctx->exit_arg == 0U) ? 8 : 11; /* legacy convention */
        }
        break;
    }
    case I686_EXIT_TRAP: sig = 5; break;
    default:             sig = 4; break; /* SIGILL */
    }
    {
        /* One consumed snapshot for the whole delivery (I686-R4-6): the
         * IGN/DFL decision, the SA_RESETHAND reset, and the frame below
         * all use this copy, so a concurrent rt_sigaction cannot swap
         * the action mid-delivery. */
        struct i686_gsigaction ga;
        int rt;
        if (i686_gsig_consume_oneshot(sig, &ga) != 0 ||
            ga.handler == 0U || ga.handler == 1U) {
            return -1;
        }
        if (sig == 7) ctx->exit_arg = 14;
        if (sig == 11) {
            /* INTO, BOUND and segment faults (#GP 13 / #NP 11 / #SS 12)
             * carry their trapno in exit_arg and the error code in
             * exit_dest; every other FAULT is a page fault (#PF 14). */
            if (ctx->exit_arg != 4U && ctx->exit_arg != 5U &&
                ctx->exit_arg != 11U && ctx->exit_arg != 12U &&
                ctx->exit_arg != 13U) {
                ctx->exit_arg = 14; /* trapno = #PF: page fault */
            }
        }
        rt = (ga.flags & SA_SIGINFO_) ? 1 : 0;
        return sigframe_build_snapshot(ctx, sig, &ga, rt, 0);
    }
}

/* Deliver the lowest pending, unblocked signal at an engine safe point.
 * Unblock check against the guest mask (ctx->sig_mask, the
 * sys_rt_sigprocmask store).
 *
 * Kernel pending semantics (fix-campaign C1b handoff): a bit stays
 * pending while MASKED and delivers when the mask is lifted — musl's
 * raise() blocks all signals, tkills itself and restores, so the poll
 * runs inside the blocked window and MUST NOT drop the bit.  Only an
 * unblocked signal is consumed from ctx->pending_signals:
 *  - SIG_IGN (handler == 1U): dropped.
 *  - SIG_DFL (ga == NULL || handler == 0U): executes the Linux default
 *    disposition (ignore for SIGCHLD/SIGURG/SIGWINCH, continue for
 *    SIGCONT, stop for SIGSTOP/SIGTSTP/SIGTTIN/SIGTTOU, and process
 *    termination for all other signals).
 *  - Installed handler: builds a guest signal frame and redirects EIP. */
static int deliver_pending(i686_ctx_t *ctx, uint32_t restart_nr)
{
    uint64_t pend =
        __atomic_load_n(&ctx->pending_signals, __ATOMIC_SEQ_CST);
    while (pend != 0ULL) {
        uint64_t bit = pend & (~pend + 1ULL); /* lowest set bit */
        struct i686_gsigaction ga;
        int sig = 1;
        uint64_t scan;
        uint64_t mask;

        pend ^= bit;
        for (scan = bit; scan > 1ULL; scan >>= 1) {
            sig++;
        }
        mask = __atomic_load_n(&ctx->sig_mask, __ATOMIC_SEQ_CST);
        if ((mask & bit) != 0ULL && sig != 9 && sig != 19) {
            continue; /* blocked: stays pending until unmasked */
        }
        __atomic_fetch_and(&ctx->pending_signals, ~bit, __ATOMIC_SEQ_CST);
        uint64_t sender = __atomic_exchange_n(&ctx->sig_sender[sig - 1], 0,
                                              __ATOMIC_SEQ_CST);
        /* One consumed snapshot per signal (I686-R4-6): the IGN/DFL
         * decision, the SA_RESETHAND reset, and the frame below all use
         * this copy. The snapshot's handler is the installed EIP even
         * after the reset flips the table back to SIG_DFL. */
        if (i686_gsig_consume_oneshot(sig, &ga) != 0) {
            continue;
        }
        if (ga.handler == 1U && sig != 9 && sig != 19) {
            /* SIG_IGN: drop */
            continue;
        }
        if (ga.handler == 0U || sig == 9 || sig == 19) {
            if (sig == 17 || sig == 18 || sig == 23 || sig == 28) {
                continue; /* Ign / Cont */
            }
            if (sig == 19 || sig == 20 || sig == 21 || sig == 22) {
                (void)kill(getpid(), SIGSTOP);
                continue;
            }
            if (sig > 0 && sig < 32) {
                (void)signal(sig, SIG_DFL);
                (void)raise(sig);
            }
            _exit(128 + sig);
        }
        ctx->exit_arg = 0; /* no trapno for async */
        /* Linux restarts an untimed wait by retrying the two-byte
         * int 0x80/sysenter after sigreturn. Timed waits report EINTR. */
        if (restart_nr && (ga.flags & 0x10000000U)) {
            ctx->gpr[I686_REG_EAX] = restart_nr;
            ctx->eip -= 2;
        }
        return sigframe_build_snapshot(ctx, sig, &ga,
                                       (ga.flags & SA_SIGINFO_) != 0, sender);
    }
    if (__atomic_load_n(&ctx->sig_pselect_oldmask_valid,
                        __ATOMIC_SEQ_CST) != 0U) {
        /* A stashed pselect mask with no frame built (every pending bit
         * was ignored or took a default disposition): the temporary mask
         * must not leak past the finished wait, so the live mask falls
         * back to the stashed pre-swap mask. */
        uint64_t stashed =
            __atomic_load_n(&ctx->sig_pselect_oldmask,
                            __ATOMIC_SEQ_CST);
        __atomic_store_n(&ctx->sig_pselect_oldmask_valid, 0U,
                         __ATOMIC_SEQ_CST);
        __atomic_store_n(&ctx->sig_mask, stashed, __ATOMIC_SEQ_CST);
    }
    return -1;
}

int i686_deliver_pending(i686_ctx_t *ctx)
{
    return deliver_pending(ctx, 0);
}

void i686_deliver_wait_signal(i686_ctx_t *ctx, uint32_t restart_nr)
{
    (void)deliver_pending(ctx, restart_nr);
}

/* Syscall adapters (registered from syscalls.c). */
int64_t i686_sys_sigreturn(i686_ctx_t *ctx);
int64_t i686_sys_sigreturn(i686_ctx_t *ctx)
{
    return i686_sigreturn(ctx, 0) == 0 ? 0 : -14;
}
int64_t i686_sys_rt_sigreturn(i686_ctx_t *ctx);
int64_t i686_sys_rt_sigreturn(i686_ctx_t *ctx)
{
    return i686_sigreturn(ctx, 1) == 0 ? 0 : -14;
}
