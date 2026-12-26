/*
 * src/dbt/aot/aot.h — Series AOT cache with relative dbt_mem_site_t (Wave U3, lane u3-i686)
 *
 * Copyright 2026 Moritz Angermann <moritz@zw3rk.com>, zw3rk pte. ltd.
 * SPDX-License-Identifier: Apache-2.0
 *
 * UNIFICATION-PLAN.md Rev 4, sections 4.3.3 and 7 (Wave U6 cache,
 * seeded here for i686 as the first Class-A serializer): every
 * translated block carries its purely-relative 24-byte dbt_mem_site_t[]
 * recovery table, so a warm cache survives process restart and PIE
 * rebasing: no absolute host addresses are stored, only block-relative
 * code offsets plus the guest PC delta.
 *
 * No-Double-Side-Effect rule (4.3.3): stack/base-register adjustments
 * performed before the faulting access are undone via sp_rollback_delta;
 * multi-transfer spans are pre-validated instead (a32 LDM/STM rule,
 * referenced here for the shared landing pad).
 */

#ifndef I686RT_DBT_AOT_H
#define I686RT_DBT_AOT_H

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

#include "i686rt.h"

/* Guest PC resolution mode for a faulting site. */
typedef enum {
    I686_NPC_SEQUENTIAL = 0,  /* guest_npc = guest_pc + insn_len */
    I686_NPC_STATIC_TARGET = 1, /* guest_npc = block_base + npc_delta */
    I686_NPC_DYNAMIC_CTX = 2  /* guest_npc from ctx delay-target slot */
} i686_npc_mode_t;

/* Site flags. */
#define I686_SITE_STORE 0x01u          /* store (else load) */
#define I686_SITE_SIGNED 0x02u        /* sign-extending load */
#define I686_SITE_BE 0x04u            /* big-endian guest (unused on i686) */
#define I686_SITE_IN_DELAY_SLOT 0x08u /* fault inside a delay slot */
#define I686_SITE_PRE_COMMITTED_SP 0x10u /* SP/base written before access */

/* Purely relative 24-byte site record, serialized into AOT payloads. */
typedef struct {
    uint16_t seq_start_offset;  /* .L_tlb_seq_start (ubfx) rel block base */
    uint16_t host_insn_offset;  /* .L_tlb_mem_insn (ldr/str) rel block base */
    uint16_t cont_insn_offset;  /* .L_tlb_cont rel block base */
    uint16_t guest_pc_delta;    /* faulting guest PC rel block->guest_pc_base */
    int32_t npc_delta;          /* static target delta for NPC_STATIC_TARGET */
    uint32_t insn_word;         /* raw guest word (prefix+op key on i686) */
    int16_t sp_rollback_delta;  /* pre-access SP/base adjust to undo on fault */
    uint8_t npc_mode;           /* i686_npc_mode_t */
    uint8_t width;              /* 1, 2, 4, 8, or 16 */
    uint8_t flags;              /* I686_SITE_* */
    uint8_t val_or_dst_reg;     /* arch reg index: load dst / store value */
    uint8_t addr_base_reg;      /* arch base reg index when rollback != 0 */
    uint8_t reserved;
} dbt_mem_site_t;

_Static_assert(sizeof(dbt_mem_site_t) == 24, "dbt_mem_site_t must be 24 bytes");

/* AOT cache format version (v2 adds a personality and ABI key). */
#define I686_AOT_VERSION 2u
#define I686_AOT_MAGIC 0x49363836414f5401ULL /* "I686AOT\x01" */

/* Serialized block header (all offsets relative, position-independent). */
typedef struct {
    uint64_t magic;        /* I686_AOT_MAGIC */
    uint32_t version;      /* I686_AOT_VERSION */
    uint32_t guest_base;   /* block->guest_pc_base */
    uint32_t code_len;     /* emitted code bytes that follow */
    uint32_t site_count;   /* dbt_mem_site_t records after the code */
    uint32_t insn_len;     /* faulting guest insn length for NPC_SEQUENTIAL */
    uint32_t crc32;        /* integrity over code + sites (IEEE) */
    uint32_t personality; /* I686_LINUX, I686_OS2 or I686_HAIKU_X86GCC2 */
    uint32_t reserved;
    uint64_t abi_hash;
} i686_aot_block_hdr_t;

/* In-memory site ring for the running translator (v1: fixed ring; the
 * per-block indexed table arrives with the Soft-TLB emitter lane). */
/* C2-2: 256 entries recycle within a single thread-test binary (tcg
 * records thousands of sites before its thread-stack stores fault),
 * losing recovery for older blocks (no-site -> eip=block base ->
 * emulate-wrong-insn cascade).  16K entries cover the whole uniform
 * suite with headroom; the per-block indexed table (Wave U6) removes
 * the bound entirely.  24 B * 16K = 384 KiB per thread. */
#define I686_AOT_SITE_RING 16384u

/* Unknown guest_pc_delta at emit time: the translator patches it once
 * the faulting PC is assigned (see i686_aot_patch_pc_delta). */
#define I686_SITE_PC_UNKNOWN 0xFFFFu

/* Record one stack-access site (PUSH/POP/CALL/RET class). The record is
 * copied; later faults resolve ESP via sp_rollback_delta. Returns the
 * ring slot index for a later pc-delta patch. */
size_t i686_aot_note_stack_site(const dbt_mem_site_t *site);

/* Fill in guest_pc_delta for a previously recorded slot. The patch
 * applies only when the slot still holds the same generation (else the
 * ring has wrapped and the patch is dropped, never misapplied). */
void i686_aot_patch_pc_delta(size_t slot, uint64_t generation,
                             uint16_t guest_pc_delta);

/* Generation counter of a ring slot (pairs with the note return). */
uint64_t i686_aot_site_generation(size_t slot);

/* Shared fault landing-pad emitter (implemented in src/dbt/emit_mov.c to
 * stay beside the stack emitters; declared here to keep the frozen
 * src/dbt/emit.h untouched). Spills w0..w7, w21, and NZCV into ctx. */
struct i686_emit_ctx;
void i686_emit_fault_landing(struct i686_emit_ctx *e);

/* Look up the most recent site with the given insn_word key. Returns 1
 * and copies the record on hit, 0 on miss. */
int i686_aot_find_site(uint32_t insn_word, dbt_mem_site_t *out);

/* Serialize one block (header + code + sites) into buf (cap bytes).
 * Returns bytes written, 0 when cap is insufficient. */
size_t i686_aot_write_block(uint8_t *buf, size_t cap, uint32_t guest_base,
                            const uint8_t *code, size_t code_len,
                            const dbt_mem_site_t *sites, size_t site_count,
                            uint32_t insn_len);
size_t i686_aot_write_block_for(const i686_ctx_t *ctx,
                            uint8_t *buf, size_t cap, uint32_t guest_base,
                            const uint8_t *code, size_t code_len,
                            const dbt_mem_site_t *sites, size_t site_count,
                            uint32_t insn_len);

/* Parse + verify one block. Returns bytes consumed, 0 on any error
 * (bad magic/version/crc/truncation: the entry is rejected, never
 * partially applied — mutation rejection per Wave U6). */
size_t i686_aot_read_block(const uint8_t *buf, size_t len,
                           i686_aot_block_hdr_t *out_hdr,
                           const uint8_t **out_code,
                           const dbt_mem_site_t **out_sites);
size_t i686_aot_read_block_for(const i686_ctx_t *ctx,
                            const uint8_t *buf, size_t len,
                           i686_aot_block_hdr_t *out_hdr,
                           const uint8_t **out_code,
                           const dbt_mem_site_t **out_sites);

/* Apply sp_rollback_delta recovery: *sp_reg = *sp_reg - delta undo.
 * Returns the restored SP value (pure helper for the landing pad). */
static inline uint32_t i686_aot_apply_rollback(uint32_t sp, int16_t delta)
{
    return (uint32_t)((int64_t)(int32_t)sp - (int64_t)delta);
}

/* ---- RC-U3 fault-safe split-lock + site lookup (lane rc-u3-i686) ----
 * Unaligned LOCK RMWs and unaligned CMPXCHG8B serialize on one lane
 * split lock with byte-wise access so AArch64 LDXR/STXR never sees an
 * unaligned address.  The interp fault checkpoint releases the lock when
 * a fault strands it mid-section (same thread: the signal longjmps out
 * of the locked region on the faulting thread itself). */

/* Number of ring entries ever recorded (monotonic sequence counter). */
size_t i686_aot_ring_count(void);

/* Copy ring sequence number seq (0 <= seq < ring_count) when its slot
 * still holds that generation (else the ring wrapped: return 0). */
int i686_aot_ring_at(size_t seq, dbt_mem_site_t *out);

/* Lane split lock (fault-safe: see release_if_held). */
void i686_split_lock_acquire(void);
void i686_split_lock_release(void);
void i686_split_lock_release_if_held(void);

/* True when [p, p + width/8) is not naturally aligned (width in bits:
 * 8, 16, or 32).  8-bit accesses are always aligned. */
bool i686_mem_is_unaligned(const void *p, unsigned width);

/* True when every byte of [ea, ea + bytes) is covered by a guest region
 * with PROT_READ | PROT_WRITE (ctx mirror).  Used to pre-validate an
 * unaligned span BEFORE taking the split lock. */
bool i686_span_mapped_writable(const i686_ctx_t *ctx, uint32_t ea,
                               unsigned bytes);

#endif /* I686RT_DBT_AOT_H */
