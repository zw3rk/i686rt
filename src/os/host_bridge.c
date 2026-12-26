/*
 * G02-x86 CPU bridge. The host owns the guest image and all service policy.
 * Copyright 2026 Moritz Angermann <moritz@zw3rk.com>, zw3rk pte. ltd.
 * SPDX-License-Identifier: Apache-2.0
 */
#include "os/host_bridge.h"

#include "os/child_context.h"
#include <fcntl.h>
#include <pthread.h>
#include <setjmp.h>
#include <stdlib.h>
#include <string.h>
#include <sys/ioctl.h>
#include <unistd.h>

#include "dbt/aot/aot.h"
#include "interp/flags.h"
#include "interp/interp.h"
#include "interp/seg.h"
#include "interp/x87.h"
#include "rt32/rt32.h"
#include "vm/vm32.h"

extern void i686_host_faults_install(void);
extern void i686_fault_arm(sigjmp_buf *);
extern void i686_fault_disarm(void);
extern uint64_t i686_fault_addr(void);
extern int i686_fault_region_prot(const i686_ctx_t *, uint32_t, uint32_t *, uint32_t *);
#ifndef I686RT_NO_DBT
extern void i686_dbt_invalidate_range(i686_ctx_t *, uint32_t, uint32_t);
extern void i686_dbt_flush_all(void);
extern void i686_dbt_enable_tso(void);
extern void dbt_tcache_fini(void);
#endif

struct i686_bridge {
    a32h_trap_handler_fn handler;
    void *opaque;
    uint32_t tid;
    uint32_t ldt_generation;
    /* The initial binding owns the process, LDT, window and host handle.
     * Serialize execution at instruction/block boundaries so descriptor and
     * protection changes always see stopped CPUs. Never hold this mutex over
     * a trap callback, which may wait for another guest thread. */
    struct i686_bridge *root, *workers, *next;
    pthread_mutex_t lock;
    pthread_cond_t empty;
    int32_t status;
    bool stopping;
    bool child;
    bool repeating;
    sigjmp_buf checkpoint;
    a32h_x86_cpu_state_t cpu;
    a32h_x86_trap_t trap;
};

static int request(i686_ctx_t *ctx, unsigned long op, void *arg)
{
    struct i686_bridge *b = ctx->bridge;
    return b->handler(b->opaque, A32H_ARCH_I686, op, arg);
}

/* Validate the whole batch before committing anything, including REPLACE.
 * A zero-present descriptor is a deliberate hole in an implicit tile. */
static int install(i686_segstate_t *st, const a32h_x86_ldt_sync_t *sync,
                   const a32h_x86_ldt_entry_t *entries)
{
    uint32_t seen[I686_LDT_BM_WORDS] = {0};
    bool low = (st->features & A32H_X86_FEAT_UNRESERVE_LDT_LOW32) != 0;
    if (sync->entries_ptr != (uintptr_t)entries || sync->capacity != I686_LDT_ENTRIES ||
        sync->count > I686_LDT_ENTRIES || (sync->flags & ~A32H_X86_LDT_REPLACE))
        return -1;
    for (unsigned i = 0; i < sync->count; i++) {
        const a32h_x86_ldt_entry_t *e = entries + i;
        unsigned j = e->selector;
        if (j >= I686_LDT_ENTRIES || (!low && j < 32) || e->dpl > 3 ||
            e->type > 15 || e->flags > 15 || (seen[j >> 5] & (1u << (j & 31))))
            return -1;
        seen[j >> 5] |= 1u << (j & 31);
        if (e->flags & A32H_X86_LDT_SYSTEM) {
            if ((e->type != 4 && e->type != 12) || e->base > UINT16_MAX ||
                e->d_bit > 31 || (e->flags & A32H_X86_LDT_GRANULAR) ||
                ((e->flags & A32H_X86_LDT_HOST_GATE) &&
                 !(st->features & A32H_X86_FEAT_OS2_TRAP_GATE))) return -1;
        } else if (e->d_bit > 1 || (e->flags & A32H_X86_LDT_HOST_GATE)) return -1;
    }
    if (sync->flags & A32H_X86_LDT_REPLACE) {
        memset(st->ldt, 0, sizeof(st->ldt));
        memset(st->ldt_bm, 0, sizeof(st->ldt_bm));
        memset(st->gate_id, 0, sizeof(st->gate_id));
        if (!low) st->ldt_bm[0] = UINT32_MAX;
    }
    for (unsigned i = 0; i < sync->count; i++) {
        const a32h_x86_ldt_entry_t *e = entries + i;
        unsigned j = e->selector;
        i686_desc_t *d = st->ldt + j;
        d->base = e->base;
        d->limit = e->limit;
        d->dpl = e->dpl;
        d->type = e->type | ((e->flags & A32H_X86_LDT_SYSTEM) ? 0 : 16);
        d->d_bit = e->d_bit;
        d->flags = e->flags & 7u;
        if (e->flags & A32H_X86_LDT_HOST_GATE) d->flags |= I686_DESC_HOST_GATE;
        st->gate_id[j] = e->gate_id;
        st->ldt_bm[j >> 5] |= 1u << (j & 31);
    }
    if (sync->count || sync->flags) st->gen++;
    st->host_generation = sync->generation;
    return 0;
}

int i686_bridge_sync_ldt(i686_ctx_t *ctx)
{
    if (!ctx || !ctx->bridge || !ctx->ldt ||
        (ctx->has_host_info && !(ctx->host_info.caps & A32H_CAP_X86_SYNC_LDT))) return -1;
    i686_segstate_t *st = ctx->ldt;
    a32h_x86_ldt_entry_t *entries = calloc(I686_LDT_ENTRIES, sizeof(*entries));
    if (!entries) return -1;
    a32h_x86_ldt_sync_t sync = {
        .entries_ptr = (uintptr_t)entries, .capacity = I686_LDT_ENTRIES,
        .generation = st->host_generation
    };
    int rc = request(ctx, A32H_X86_SYNC_LDT, &sync);
    if (!rc) rc = install(st, &sync, entries);
    free(entries);
    return rc;
}

static uint32_t user_flags(uint32_t flags)
{
    return (flags & ~(I686_EF_VM | I686_EF_IOPL)) | 2u; /* VM and IOPL are never imported */
}

static void install_tls(i686_ctx_t *ctx, uint16_t sel, uint32_t base)
{
    unsigned idx = sel >> 3;
    if ((sel & 4) || idx < I686_GDT_TLS_FIRST ||
        idx >= I686_GDT_TLS_FIRST + I686_GDT_TLS_SLOTS) return;
    unsigned slot = idx - I686_GDT_TLS_FIRST;
    i686_desc_t tls = {base, UINT32_MAX, 0x13, 3, 1, I686_DESC_PRESENT | I686_DESC_G};
    memcpy(ctx->tls_desc[slot], &tls, sizeof(tls));
    ctx->gdt_tls_slots[slot] = base;
}

static int set_tls(i686_ctx_t *ctx, uint16_t fs, uint32_t fs_base,
                   uint16_t gs, uint32_t gs_base, bool initial)
{
    /* A base without a selector requests the per-thread default slot. */
    if (fs_base && !(fs & 0xfffcu)) fs = 0x33;
    if (gs_base && !(gs & 0xfffcu)) gs = 0x3b;
    bool edit_fs = fs_base != ctx->seg_base[I686_SEG_FS];
    bool edit_gs = gs_base != ctx->seg_base[I686_SEG_GS];
    bool move_fs = ((fs ^ ctx->seg_sel[I686_SEG_FS]) & 0xfffcu) != 0;
    bool move_gs = ((gs ^ ctx->seg_sel[I686_SEG_GS]) & 0xfffcu) != 0;

    /* FS and GS have independent hidden bases, even when their GDT
     * descriptor is shared. A single edit wins over an unchanged cache.
     * Choose FS for conflicting simultaneous edits or initial aliases.
     * An unedited return must leave the last descriptor edit intact. */
    if (!((fs ^ gs) & 0xfffcu)) {
        if (initial || edit_fs || edit_gs || (move_fs && move_gs))
            install_tls(ctx, fs, !initial && edit_gs && !edit_fs ? gs_base : fs_base);
    } else {
        if (initial || edit_fs || move_fs) install_tls(ctx, fs, fs_base);
        if (initial || edit_gs || move_gs) install_tls(ctx, gs, gs_base);
    }
    if (i686_seg_load(ctx, I686_SEG_FS, fs) || i686_seg_load(ctx, I686_SEG_GS, gs))
        return -1;
    ctx->seg_base[I686_SEG_FS] = fs_base;
    ctx->seg_base[I686_SEG_GS] = gs_base;
    return 0;
}

int i686_bridge_thread(i686_ctx_t *child, const i686_ctx_t *parent,
                       uint32_t tid, uint32_t fs, uint32_t gs)
{
    if (!child || !parent || !parent->bridge || child == parent ||
        tid == parent->bridge->tid || child->bridge || child->ldt) return -1;
    struct i686_bridge *b = calloc(1, sizeof(*b));
    if (!b) return -1;
    b->child = true;
    b->root = parent->bridge->root;
    b->handler = parent->bridge->handler;
    b->opaque = parent->bridge->opaque;
    b->tid = tid;
    i686_child_context(child, parent);
    child->bridge = b;
    /* An absent base means a null selector. Inherited descriptors must
     * not let a later MOV Sreg recover another thread's TLS. */
    memset(child->gdt_tls_slots, 0, sizeof(child->gdt_tls_slots));
    memset(child->tls_desc, 0, sizeof(child->tls_desc));
    memset(child->ibtc, 0, sizeof(child->ibtc));
    memset(child->ras, 0, sizeof(child->ras));
    child->ras_top = 0;
    if (set_tls(child, 0, fs, 0, gs, true)) {
        i686_bridge_close(child);
        return -1;
    }
    return 0;
}

void i686_bridge_close(i686_ctx_t *ctx)
{
    if (!ctx || !ctx->bridge) return;
    bool child = ctx->bridge->child;
    if (!child) {
        struct i686_bridge *root = ctx->bridge;
        pthread_mutex_lock(&root->lock);
        root->stopping = true;
        while (root->workers) pthread_cond_wait(&root->empty, &root->lock);
        pthread_mutex_unlock(&root->lock);
        pthread_cond_destroy(&root->empty);
        pthread_mutex_destroy(&root->lock);
    }
#ifndef I686RT_NO_DBT
    i686_dbt_flush_all();
#endif
    free(ctx->bridge);
    ctx->bridge = NULL;
    if (!child) {
        rt32_vm_forget_image(ctx);
        free(ctx->ldt);
    }
    ctx->ldt = NULL;
    ctx->ldt_entries = 0;
    i686_seg_exec_reset_tls(ctx);
    memset(ctx->seg_base, 0, sizeof(ctx->seg_base));
    memset(ctx->seg_sel, 0, sizeof(ctx->seg_sel));
    ctx->personality = I686_LINUX;
    ctx->aot_personality_hash = 0;
}

int i686_bridge_boot(i686_ctx_t *ctx, a32h_trap_handler_fn fn, void *opaque)
{
    a32h_darwin_vmap_t maps[I686_MAX_REGIONS] = {0};
    if (!ctx || !fn || ctx->bridge || ctx->ldt ||
        ctx->guest_base > UINTPTR_MAX - UINT32_MAX) return -1;
    a32h_x86_boot_t boot = {
        .arch = A32H_ARCH_I686, .abi_minor = A32H_ABI_MINOR_X86_G02,
        .window_base = ctx->guest_base, .entry_eflags = 0x202,
        .vmap_ptr = (uintptr_t)maps, .vmap_cap = I686_MAX_REGIONS
    };
    if (fn(opaque, A32H_ARCH_I686, A32H_X86_BOOT, &boot) ||
        boot.arch != A32H_ARCH_I686 || boot.abi_minor != A32H_ABI_MINOR_X86_G02 ||
        boot.window_base != ctx->guest_base || boot.vmap_ptr != (uintptr_t)maps ||
        boot.vmap_cap != I686_MAX_REGIONS || boot.vmap_count > I686_MAX_REGIONS)
        return -1;
    uint32_t features = boot.x86_features;
    bool haiku = (features & A32H_X86_FEAT_HAIKU_INT63) != 0;
    if ((features & ~15u) || (haiku && features != A32H_X86_FEAT_HAIKU_INT63) ||
        (!haiku && !(features & A32H_X86_FEAT_OS2_TRAP_GATE))) return -1;
    if (features & A32H_X86_FEAT_OS2_TILED_512M)
        features |= A32H_X86_FEAT_UNRESERVE_LDT_LOW32;
    for (unsigned i = 0; i < boot.vmap_count; i++) {
        const a32h_darwin_vmap_t *m = maps + i;
        if (!m->len || ((m->va | m->len) & 4095u) || m->prot > 7 ||
            (uint64_t)m->va + m->len > (1ULL << 32) ||
            (i && m->va < (uint64_t)maps[i-1].va + maps[i-1].len)) return -1;
    }
    ctx->bridge = calloc(1, sizeof(*ctx->bridge));
    if (!ctx->bridge) return -1;
    if (pthread_mutex_init(&ctx->bridge->lock, NULL)) {
        free(ctx->bridge);
        ctx->bridge = NULL;
        return -1;
    }
    if (pthread_cond_init(&ctx->bridge->empty, NULL)) {
        pthread_mutex_destroy(&ctx->bridge->lock);
        free(ctx->bridge);
        ctx->bridge = NULL;
        return -1;
    }
    ctx->bridge->root = ctx->bridge;
    ctx->bridge->handler = fn;
    ctx->bridge->opaque = opaque;
    ctx->bridge->tid = boot.initial_tid;
    ctx->personality = haiku ? I686_HAIKU_X86GCC2 : I686_OS2;
    ctx->aot_personality_hash = boot.aot_personality_hash;
    i686_seg_init(ctx);
    i686_segstate_t *st = ctx->ldt;
    if (!st) goto fail;
    st->features = features;
    if (features & A32H_X86_FEAT_UNRESERVE_LDT_LOW32) st->ldt_bm[0] = 0;
    if ((!ctx->has_host_info || (ctx->host_info.caps & A32H_CAP_X86_SYNC_LDT)) &&
        i686_bridge_sync_ldt(ctx)) goto fail;
    if (set_tls(ctx, boot.initial_fs, boot.initial_fs_base,
                boot.initial_gs, boot.initial_gs_base, true) ||
        i686_seg_load(ctx, I686_SEG_CS, boot.initial_cs ? boot.initial_cs : 0x23) ||
        i686_seg_load(ctx, I686_SEG_SS, boot.initial_ss ? boot.initial_ss : 0x2b) ||
        i686_seg_load(ctx, I686_SEG_DS, boot.initial_ds ? boot.initial_ds : 0x2b) ||
        i686_seg_load(ctx, I686_SEG_ES, boot.initial_es ? boot.initial_es : 0x2b)) goto fail;
    ctx->bridge->ldt_generation = st->gen;
    for (unsigned i = 0; i < boot.vmap_count; i++) {
        const a32h_darwin_vmap_t *m = maps + i;
        if (rt32_vm_record_region(ctx, m->va, (uint64_t)m->va + m->len, m->prot,
                                  m->flags, "[guest]")) goto fail;
    }
    memset(ctx->gpr, 0, sizeof(ctx->gpr));
    memset(ctx->xmm, 0, sizeof(ctx->xmm));
    memset(ctx->x87_st, 0, sizeof(ctx->x87_st));
    ctx->fop = 0;
    ctx->fpu_ip = ctx->fpu_dp = 0;
    __atomic_store_n(&ctx->pending_signals, 0, __ATOMIC_SEQ_CST);
    ctx->eip = boot.entry_eip;
    ctx->gpr[I686_REG_ESP] = boot.entry_esp;
    ctx->eflags = user_flags(boot.entry_eflags);
    ctx->lazy_op = I686_FOP_NONE;
    i686_x87_reset(ctx);
    ctx->mxcsr = 0x1f80;
    ctx->mxcsr_mask = 0xffff;
    i686_interp_init_all();
    i686_host_faults_install();
    return 0;
fail:
    i686_bridge_close(ctx);
    return -1;
}

static void snapshot(i686_ctx_t *ctx)
{
    a32h_x86_cpu_state_t *s = &ctx->bridge->cpu;
    const i686_segstate_t *st = ctx->ldt;
    memcpy(s->gpr, ctx->gpr, sizeof(s->gpr));
    s->eip = ctx->eip;
    s->next_eip = ctx->bridge->trap.exit_reason == A32H_DEXIT_SVC_TRAP ?
                  ctx->exit_dest : ctx->eip;
    s->eflags = user_flags(i686_flags_read(ctx));
    s->state_flags = A32H_DSTATE_FP_VALID | A32H_DSTATE_VEC_VALID;
    if (ctx->v86) s->state_flags |= A32H_X86_F_VM86;
    if (st->features & A32H_X86_FEAT_OS2_TILED_512M) s->state_flags |= A32H_X86_F_TILED;
    s->fcw = ctx->fctrl;
    s->fsw = ctx->fstat;
    s->ftw = ctx->ftag;
    s->fop = ctx->fop;
    s->mxcsr = ctx->mxcsr;
    for (unsigned i = 0; i < 8; i++) x87_get_ext80(ctx, i, s->st[i]);
    memcpy(s->xmm, ctx->xmm, sizeof(s->xmm));
    memcpy(s->seg_sel, ctx->seg_sel, sizeof(s->seg_sel));
    memcpy(s->seg_base, ctx->seg_base, sizeof(s->seg_base));
    for (unsigned i = 0; i < 6; i++) {
        i686_desc_t d;
        if (!i686_seg_lookup(ctx, s->seg_sel[i], &d)) {
            s->seg_limit[i] = d.limit;
            s->seg_flags[i] = d.d_bit | ((d.flags & 1u) << 1) |
                              ((d.type & 15u) << 2) | (d.dpl << 6);
        }
    }
    s->cs_d = ctx->cs_d;
    s->ss_b = ctx->ss_b;
    s->tls_fs_base = ctx->seg_base[I686_SEG_FS];
    s->tls_gs_base = ctx->seg_base[I686_SEG_GS];
}

/* LDT synchronization is process-wide and occurs with all CPUs stopped.
 * Each CPU reloads its own cached descriptors before it runs again. FS
 * and GS use the separate authoritative TLS bases supplied by the host. */
static int reload_segments(i686_ctx_t *ctx, const uint16_t *selectors)
{
    const i686_segstate_t *st = ctx->ldt;
    bool changed = st->gen != ctx->bridge->ldt_generation;
    for (unsigned i = 0; i < I686_SEG_FS; i++) {
        uint16_t sel = selectors[i];
        if ((sel != ctx->seg_sel[i] || (changed && (sel & 4))) &&
            i686_seg_load(ctx, i, sel)) return -1;
    }
    ctx->bridge->ldt_generation = st->gen;
    return 0;
}

static int resume(i686_ctx_t *ctx, uint32_t next)
{
    const a32h_x86_cpu_state_t *s = &ctx->bridge->cpu;
    if (set_tls(ctx, s->seg_sel[I686_SEG_FS], s->tls_fs_base,
                s->seg_sel[I686_SEG_GS], s->tls_gs_base, false) ||
        reload_segments(ctx, s->seg_sel)) return -1;
    memcpy(ctx->gpr, s->gpr, sizeof(s->gpr));
    ctx->eip = s->eip == ctx->eip ? next : s->eip;
    ctx->eflags = user_flags(s->eflags);
    ctx->lazy_op = I686_FOP_NONE;
    if (s->state_flags & A32H_DSTATE_FP_DIRTY) {
        ctx->fctrl = s->fcw;
        ctx->fstat = s->fsw;
        x87_set_top(ctx, (s->fsw >> 11) & 7u);
        ctx->fop = s->fop;
        for (unsigned i = 0; i < 8; i++) x87_set_ext80(ctx, i, s->st[i]);
        ctx->ftag = s->ftw;
    }
    if (s->state_flags & A32H_DSTATE_VEC_DIRTY) {
        ctx->mxcsr = s->mxcsr & 0xffffu;
        memcpy(ctx->xmm, s->xmm, sizeof(s->xmm));
    }
    return 0;
}

static void page_fault(i686_ctx_t *ctx, uint32_t va, unsigned kind, bool prot)
{
    a32h_x86_trap_t *t = &ctx->bridge->trap;
    t->exit_reason = A32H_DEXIT_FAULT;
    t->x86_trapno = 14;
    t->fault_va = va;
    t->fault_kind = kind;
    t->fault_is_prot = prot;
    t->x86_errcode = 4u | (prot ? 1u : 0u) | (kind == A32H_DFAULT_WRITE ? 2u : 0u)
                         | (kind == A32H_DFAULT_EXEC ? 16u : 0u);
}

void i686_bridge_fault(i686_ctx_t *ctx, uint32_t vector, uint16_t sel, uint32_t va)
{
    a32h_x86_trap_t *t = &ctx->bridge->trap;
    t->exit_reason = A32H_DEXIT_FAULT;
    t->x86_trapno = vector;
    t->fault_va = va;
    t->fault_selector = sel;
    t->x86_errcode = sel & 0xfffcu;
    siglongjmp(ctx->bridge->checkpoint, 1);
}

void i686_bridge_access(i686_ctx_t *ctx, uint32_t va, unsigned bytes, unsigned kind)
{
    if (kind == A32H_DFAULT_EXEC)
        i686_seg_check_code(ctx, va - ctx->seg_base[I686_SEG_CS], bytes);
    if ((uint64_t)va + bytes > (1ULL << 32))
        i686_bridge_fault(ctx, 13, 0, va);
    ctx->bridge->trap.fault_kind = kind;
    while (bytes) {
        uint32_t prot = 0;
        bool mapped = i686_fault_region_prot(ctx, va, &prot, NULL) != 0;
        if (!mapped || !(prot & (1u << kind))) {
            page_fault(ctx, va, kind, mapped);
            siglongjmp(ctx->bridge->checkpoint, 1);
        }
        unsigned n = 4096u - (va & 4095u);
        if (bytes <= n) break;
        va += n;
        bytes -= n;
    }
}

int i686_bridge_gate(i686_ctx_t *ctx, uint16_t sel, unsigned bytes, uint32_t next)
{
    const i686_segstate_t *st = ctx->ldt;
    const i686_desc_t *d = &st->ldt[sel >> 3];
    struct i686_bridge *b = ctx->bridge;
    uint32_t mask = ctx->ss_b ? UINT32_MAX : 0xffffu;
    uint8_t args[sizeof(b->cpu.gate_args)];
    if ((bytes != 2 && bytes != 4) || d->d_bit > sizeof(args) / bytes)
        i686_bridge_fault(ctx, 13, sel, 0);
    for (unsigned i = 0; i < d->d_bit; i++) {
        uint32_t sp = (ctx->gpr[I686_REG_ESP] + i * bytes) & mask;
        uint32_t va = ctx->seg_base[I686_SEG_SS] + sp;
        i686_seg_check_data(ctx, I686_SEG_SS, va, bytes, 0);
        memcpy(args + i * bytes, i686_guest_ptr(ctx, va), bytes);
    }
    memcpy(b->cpu.gate_args, args, d->d_bit * bytes);
    b->cpu.gate_arg_bytes = d->d_bit * bytes;
    b->trap.trap_cookie = st->gate_id[sel >> 3];
    ctx->exit_arg = A32H_X86_CALL_GATE;
    ctx->exit_dest = next;
    return I686_EXIT_SVC;
}

void i686_bridge_begin_rep(i686_ctx_t *ctx)
{
    ctx->bridge->repeating = true;
}

/* Keep the checkpoint inside the translator. No callback can jump back
 * into a completed step or accidentally take the Linux signal path. */
static int step(i686_ctx_t *ctx, bool allow_dbt)
{
    struct i686_bridge *b = ctx->bridge;
    uint32_t gpr[8], flags = i686_flags_read(ctx);
    memcpy(gpr, ctx->gpr, sizeof(gpr));
    b->repeating = false;
    ctx->exit_arg = ctx->exit_dest = ctx->fault_addr = 0;
    if (sigsetjmp(b->checkpoint, 1)) {
        i686_fault_disarm();
        i686_vm32_exec_leave();
        i686_split_lock_release_if_held();
        /* REP handlers commit registers only after each element succeeds.
         * Keep that progress (including LODS's accumulator), but restore
         * entry flags for a fault during REPE/REPNE comparisons. */
        if (!b->repeating) memcpy(ctx->gpr, gpr, sizeof(gpr));
        ctx->eflags = flags;
        ctx->lazy_op = I686_FOP_NONE;
        if (!b->trap.exit_reason) {
            uint64_t va = i686_fault_addr() - ctx->guest_base;
            if (va > UINT32_MAX) return -1;
            page_fault(ctx, (uint32_t)va, b->trap.fault_kind,
                       i686_fault_region_prot(ctx, (uint32_t)va, NULL, NULL) != 0);
        }
        return I686_EXIT_FAULT;
    }
#ifndef I686RT_NO_DBT
    if (allow_dbt && ctx->engine == I686_ENGINE_DBT && !ctx->v86 && i686_seg_dbt_eligible(ctx) &&
        (ctx->eip & 4095u) <= 0xff0u) {
        i686_bridge_access(ctx, ctx->eip, 1, A32H_DFAULT_EXEC);
        int r = i686_dbt_run(ctx);
        if (r == I686_EXIT_BRANCH) return 0;
        if (r == I686_EXIT_FAULT)
            page_fault(ctx, ctx->fault_addr, ctx->exit_arg == A32H_DFAULT_WRITE ?
                       A32H_DFAULT_WRITE : A32H_DFAULT_READ,
                       i686_fault_region_prot(ctx, ctx->fault_addr, NULL, NULL) != 0);
        if (r != I686_EXIT_UNDEF) return r;
        /* A compiled prefix may have committed registers before D2. */
        return step(ctx, false);
    }
#endif
    (void)allow_dbt;
    i686_fault_arm(&b->checkpoint);
    int r = i686_interp_step(ctx);
    i686_fault_disarm();
    return r;
}

static int exchange_trap(i686_ctx_t *ctx)
{
    struct i686_bridge *b = ctx->bridge;
    if (request(ctx, A32H_X86_TRAP, &b->trap) ||
        b->trap.arch != A32H_ARCH_I686 || b->trap.tid != b->tid ||
        b->trap.cpu_state_ptr != (uintptr_t)&b->cpu) return -1;
    return 0;
}

static void *worker_main(void *arg);

/* Called with the process mutex held. Publish a detached worker only on
 * success. The list pins every binding until its final host exchange. */
static int spawn(i686_ctx_t *ctx, const a32h_x86_trap_t *t)
{
    struct i686_bridge *root = ctx->bridge->root;
    if (t->spawn_tid == root->tid) return -1;
    for (struct i686_bridge *w = root->workers; w; w = w->next)
        if (w->tid == t->spawn_tid) return -1;

    i686_ctx_t *child = calloc(1, sizeof(*child));
    if (!child) return -1;
    if (i686_bridge_thread(child, ctx, t->spawn_tid, t->spawn_fs_base,
                           t->spawn_gs_base)) {
        free(child);
        return -1;
    }
    child->eip = t->spawn_eip;
    child->gpr[I686_REG_ESP] = t->spawn_esp;
    child->gpr[I686_REG_EAX] = t->spawn_eax;
    child->is_thread_clone = true;
    pthread_attr_t attr;
    pthread_t thread;
    int rc = pthread_attr_init(&attr);
    if (!rc) {
        rc = pthread_attr_setdetachstate(&attr, PTHREAD_CREATE_DETACHED);
#ifndef I686RT_NO_DBT
        i686_dbt_enable_tso();
#endif
        if (!rc) rc = pthread_create(&thread, &attr, worker_main, child);
        pthread_attr_destroy(&attr);
    }
    if (rc) {
        free(child->bridge);
        free(child);
        return -1;
    }
    child->bridge->next = root->workers;
    root->workers = child->bridge;
    return 0;
}

static int run_locked(i686_ctx_t *ctx, int32_t *status)
{
    struct i686_bridge *b = ctx->bridge;
    struct i686_bridge *root = b->root;
    a32h_x86_trap_t *t = &b->trap;
    memset(t, 0, sizeof(*t));
    memset(&b->cpu, 0, sizeof(b->cpu));
    t->arch = A32H_ARCH_I686;
    t->tid = b->tid;
    t->cpu_state_ptr = (uintptr_t)&b->cpu;
    while (!t->exit_reason) {
        if (root->stopping) return 1;
        if (reload_segments(ctx, ctx->seg_sel)) return -1;
        /* Consume the stop before the callback. A new request raised
         * while the host handles this one survives until the next run. */
        if (__atomic_load_n(&ctx->pending_signals, __ATOMIC_SEQ_CST) &&
            __atomic_exchange_n(&ctx->pending_signals, 0, __ATOMIC_SEQ_CST)) {
            t->exit_reason = A32H_DEXIT_INTERRUPT;
            break;
        }
        int r = step(ctx, true);
        if (r == 0 || t->exit_reason) {
            if (root->workers && !t->exit_reason) {
                pthread_mutex_unlock(&root->lock);
                pthread_mutex_lock(&root->lock);
            }
            continue;
        }
        if (r == I686_EXIT_SVC) {
            t->exit_reason = A32H_DEXIT_SVC_TRAP;
            t->trap_vector = ctx->exit_arg;
        } else if (r == I686_EXIT_FAULT) {
            t->exit_reason = A32H_DEXIT_FAULT;
            t->x86_trapno = ctx->exit_arg;
            t->fault_va = ctx->fault_addr;
            t->fault_selector = ctx->exit_dest;
            t->x86_errcode = ctx->exit_dest & 0xfffcu;
        } else if (r == I686_EXIT_TRAP) {
            t->exit_reason = A32H_DEXIT_BKPT;
            t->x86_trapno = ctx->exit_arg;
        } else if (r == I686_EXIT_UNDEF) {
            t->exit_reason = A32H_DEXIT_ILLEGAL;
            t->x86_trapno = 6;
        } else return -1;
    }
    if (t->x86_trapno != 14) t->fault_kind = 0;
    snapshot(ctx);
    /* The callback can edit the reply and another CPU can replace the LDT
     * while the lock is dropped. Keep the retiring CPU's original image. */
    a32h_x86_cpu_state_t stopped = b->cpu;
    uint32_t next = stopped.next_eip;
    pthread_mutex_unlock(&root->lock);
    int rc = exchange_trap(ctx);
    pthread_mutex_lock(&root->lock);
    if (root->stopping) return 1;
    if (rc) return -1;
    uint32_t action = t->reply_action;
    if (action & ~(A32H_DACT_EXIT_PROCESS | A32H_DACT_EXIT_THREAD | A32H_DACT_FLUSH_ICACHE |
                   A32H_DACT_SYNC_VM_PROT | A32H_DACT_DELIVER_SIGNAL | A32H_DACT_SYNC_LDT |
                   A32H_DACT_SPAWN_THREAD))
        return -1;
    if (action & A32H_DACT_EXIT_PROCESS) {
        root->status = t->exit_status;
        root->stopping = true;
        return 1;
    }
    /* Validate both ranges before performing any requested updates. */
    if ((action & A32H_DACT_FLUSH_ICACHE) &&
        (!t->flush_len || (uint64_t)t->flush_va + t->flush_len > (1ULL << 32)))
        return -1;
    if ((action & A32H_DACT_SYNC_VM_PROT) &&
        (!t->prot_len || (uint64_t)t->prot_va + t->prot_len > (1ULL << 32) ||
         t->prot_flags > 7 || ((t->prot_va | t->prot_len) & 4095u))) return -1;
    if ((action & A32H_DACT_SYNC_LDT) && i686_bridge_sync_ldt(ctx)) return -1;
    if ((action & A32H_DACT_SYNC_VM_PROT) &&
        rt32_vm_mprotect(ctx, t->prot_va, t->prot_len, t->prot_flags)) return -1;
#ifndef I686RT_NO_DBT
    if (action & A32H_DACT_FLUSH_ICACHE)
        i686_dbt_invalidate_range(ctx, t->flush_va, t->flush_va + t->flush_len);
#endif
    if (!(action & A32H_DACT_EXIT_THREAD) && resume(ctx, next)) return -1;
    if ((action & A32H_DACT_SPAWN_THREAD) && spawn(ctx, t)) return -1;
    if (!(action & A32H_DACT_EXIT_THREAD)) return 0;
    b->cpu = stopped;
    b->cpu.next_eip = stopped.eip;
    *status = t->exit_status;
    return 1;
}

int i686_bridge_run(i686_ctx_t *ctx, int32_t *status)
{
    if (!ctx || !ctx->bridge || !status) return -1;
    struct i686_bridge *root = ctx->bridge->root;
    pthread_mutex_lock(&root->lock);
    int rc = run_locked(ctx, status);
    /* A raw leader exit leaves the other CPUs running. Keep the caller's
     * stack and its device handle alive until the last worker retires. */
    if (rc == 1 && root == ctx->bridge) {
        while (root->workers) pthread_cond_wait(&root->empty, &root->lock);
    }
    if (root->stopping) *status = root->status;
    pthread_mutex_unlock(&root->lock);
    return rc;
}

static int thread_exit_locked(i686_ctx_t *ctx, int32_t status, bool stopped)
{
    struct i686_bridge *b = ctx->bridge;
    b->trap = (a32h_x86_trap_t){
        .arch = A32H_ARCH_I686, .tid = b->tid, .exit_reason = A32H_DEXIT_THREAD_EXIT,
        .exit_status = status, .cpu_state_ptr = (uintptr_t)&b->cpu
    };
    if (!stopped) {
        memset(&b->cpu, 0, sizeof(b->cpu));
        snapshot(ctx);
    }
    struct i686_bridge *root = b->root;
    pthread_mutex_unlock(&root->lock);
    int rc = exchange_trap(ctx);
    pthread_mutex_lock(&root->lock);
    if (!rc && !root->stopping && (b->trap.reply_action & A32H_DACT_EXIT_PROCESS)) {
        root->stopping = true;
        root->status = b->trap.exit_status;
    }
    return rc;
}

int i686_bridge_thread_exit(i686_ctx_t *ctx, int32_t status)
{
    if (!ctx || !ctx->bridge) return -1;
    struct i686_bridge *root = ctx->bridge->root;
    pthread_mutex_lock(&root->lock);
    int rc = thread_exit_locked(ctx, status, false);
    pthread_mutex_unlock(&root->lock);
    return rc;
}

static void *worker_main(void *arg)
{
    i686_ctx_t *ctx = arg;
    struct i686_bridge *root = ctx->bridge->root;
    int32_t status = 1;
    int rc;
    pthread_mutex_lock(&root->lock);
    do {
        rc = run_locked(ctx, &status);
    } while (!rc);
    if (!root->stopping && rc > 0) rc = thread_exit_locked(ctx, status, true);
    if (!root->stopping && rc) {
        root->stopping = true;
        root->status = 1;
    }
#ifndef I686RT_NO_DBT
    dbt_tcache_fini();
#endif
    struct i686_bridge **link = &root->workers;
    while (*link != ctx->bridge) link = &(*link)->next;
    *link = ctx->bridge->next;
    free(ctx->bridge);
    free(ctx);
    if (!root->workers) pthread_cond_broadcast(&root->empty);
    pthread_mutex_unlock(&root->lock);
    return NULL;
}

static int device(void *opaque, uint32_t arch, unsigned long op, void *arg)
{
    if (arch != A32H_ARCH_I686) return -1;
    return ioctl(*(int *)opaque, op, arg);
}

int i686_bridge_slim(i686_ctx_t *ctx, uint64_t window)
{
    int32_t status = 1;
    if (!ctx) return 1;
    rt32_host_probe(ctx);
    if (!ctx->has_host_info || ctx->host_info.abi_minor < A32H_ABI_MINOR_X86_G02 ||
        !(ctx->host_info.caps & A32H_CAP_X86_G02) || i686_vm32_init(ctx, window))
        return 1;
    int fd = open(A32H_DEV_PATH, O_RDWR | O_CLOEXEC);
    if (fd >= 0) {
        if (!i686_bridge_boot(ctx, device, &fd)) {
            while (i686_bridge_run(ctx, &status) == 0) {}
            i686_bridge_close(ctx);
        }
        close(fd);
    }
    i686_vm32_fini(ctx);
    return status & 255;
}
