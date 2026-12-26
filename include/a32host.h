/*
 * include/a32host.h — Versioned host capability handshake ABI (A32H_ABI 1.0–1.3)
 *
 * Copyright 2026 Moritz Angermann <moritz@zw3rk.com>, zw3rk pte. ltd.
 * SPDX-License-Identifier: Apache-2.0
 *
 * Shared header between Class-A 32-bit translators (`a32rt`, `i686rt`,
 * `mips32rt`, `ppc32rt`, `sparc32rt`) and optional host providers such as
 * `hyper-linux` (`/dev/a32host`) or a Linux kernel module.
 *
 * Versioning rule:
 *   - `A32H_ABI_MAJOR` (1) and `sizeof(a32h_info_t) == 256` with `A32H_GET_INFO`
 *     (`0x81006101UL`) are frozen across all 1.x minor revisions.
 *   - `A32H_ABI_MINOR` (0) is the minimum accepted wire-layout minor version;
 *     consumers accept any `info.abi_major == A32H_ABI_MAJOR` (regardless of
 *     whether `info.abi_minor` is 0 or >= 1) and test individual capability
 *     bits in `info.caps`.
 *   - `A32H_ABI_MINOR_TSO` (1) introduces `A32H_CAP_HW_TSO` (bit 9). A host
 *     provider may set `A32H_CAP_HW_TSO` only when hardware TSO is active on
 *     the initial vCPU and preserved across all thread/fork/exec vCPUs.
 *   - When syncing this header into `../a32rt/include/a32host.h`,
 *     `../i686rt/include/a32host.h`, and `../hyper-linux/src/a32host.h`,
 *     update all copies together so `make -C ../a32rt check-headers` passes.
 */

#ifndef A32HOST_H
#define A32HOST_H

#include <stdint.h>

#define A32H_ABI_MAJOR        1U
#define A32H_ABI_MINOR        0U
#define A32H_ABI_MINOR_TSO    1U
#define A32H_ABI_MINOR_DARWIN 2U

#define A32H_ABI_MINOR_X86_G02 3U

#define A32H_DEV_PATH "/dev/a32host"

/*
 * Capability flags advertised in `a32h_info_t.caps`.
 */
#define A32H_CAP_PAGE4K             (1ULL << 0)  /* mmap/mprotect granularity is 4 KiB */
#define A32H_CAP_WX_ENFORCED        (1ULL << 1)  /* W^X enforced; host toggles on fault (hl) or denies */
#define A32H_CAP_ICACHE_TRAP_IALLU  (1ULL << 2)  /* one trapped IC op suffices to invalidate all */
#define A32H_CAP_LOW4G_FREE         (1ULL << 3)  /* [mmap_min_addr, 4G) guaranteed free -> G = 0 */
#define A32H_CAP_DIROFF32           (1ULL << 4)  /* getdents64/lseek dir cookies fit in 31 bits */
#define A32H_CAP_AOT_SOCKET         (1ULL << 5)  /* aot_socket valid */
#define A32H_CAP_COMPAT_IOCTL       (1ULL << 6)  /* A32H_COMPAT_IOCTL supported */
#define A32H_CAP_ROBUST32           (1ULL << 7)  /* A32H_SET_ROBUST_LIST32 supported */
#define A32H_CAP_SET_PROC           (1ULL << 8)  /* A32H_SET_PROC supported */
#define A32H_CAP_HW_TSO             (1ULL << 9)  /* ACTLR_EL1.EnTSO hardware TSO active on all vCPUs (ABI 1.1) */
#define A32H_CAP_FIXADE             (1ULL << 10) /* MIPS unaligned load/store fixup (ABI 1.1) */
#define A32H_CAP_SOFT_TLB_256M      (1ULL << 11) /* 256 MiB Regime A2 Soft-TLB supported (ABI 1.1) */
#define A32H_CAP_DARWIN_PERSONALITY (1ULL << 12) /* Host-driven 32-bit Darwin/XNU personality (ABI 1.2) */

#define A32H_CAP_X86_G02            (1ULL << 13) /* X86_BOOT + X86_TRAP */
#define A32H_CAP_X86_SYNC_LDT       (1ULL << 14) /* X86_SYNC_LDT */

/*
 * Linux-compatible `_IOR('a', 0x01, struct a32h_info)` encoding:
 *   dir  = 2 (read, _IOC_READ) << 30
 *   size = 256 (sizeof(a32h_info_t)) << 16
 *   type = 'a' (0x61) << 8
 *   nr   = 0x01
 *
 * Companion `/dev/a32host` requests (ABI 1.0 / 1.1):
 *   A32H_COMPAT_IOCTL      = _IOWR('a', 0x02, a32h_compat_ioctl_t)  (24 bytes -> 0xc0186102UL)
 *   A32H_SET_ROBUST_LIST32 = _IOW('a',  0x03, a32h_robust_list32_t) (16 bytes -> 0x40106103UL)
 *   A32H_SET_PROC          = _IOW('a',  0x04, a32h_proc_t)          (64 bytes -> 0x40406104UL)
 */
#define A32H_GET_INFO          0x81006101UL
#define A32H_COMPAT_IOCTL      0xc0186102UL
#define A32H_SET_ROBUST_LIST32 0x40106103UL
#define A32H_SET_PROC          0x40406104UL

typedef struct a32h_compat_ioctl {
    int32_t  fd;        /* target guest fd */
    uint32_t cmd;       /* 32-bit guest ioctl command */
    uint64_t arg;       /* guest pointer (host VA G + wArg) or scalar */
    int64_t  result;    /* out: syscall return value or -errno */
} a32h_compat_ioctl_t;

_Static_assert(sizeof(a32h_compat_ioctl_t) == 24, "a32h_compat_ioctl_t must be 24 bytes");

typedef struct a32h_robust_list32 {
    uint64_t head_hva;  /* host VA (G + guest_head_u32) of 32-bit robust_list_head */
    uint32_t len;       /* guest len (12 for 32-bit futex_robust_list_head) */
    uint32_t _pad;      /* reserved, 0 */
} a32h_robust_list32_t;

_Static_assert(sizeof(a32h_robust_list32_t) == 16, "a32h_robust_list32_t must be 16 bytes");

typedef struct a32h_proc {
    uint64_t exe_path_ptr; /* host VA of NUL-terminated guest exe path (0 = unchanged) */
    uint64_t cmdline_ptr;  /* host VA of guest argv NUL-separated buffer (0 = unchanged) */
    uint32_t cmdline_len;  /* byte length of cmdline buffer */
    uint32_t pid;          /* optional guest pid override (0 = unchanged) */
    uint32_t tgid;         /* optional guest tgid override (0 = unchanged) */
    uint32_t ppid;         /* optional guest ppid override (0 = unchanged) */
    uint8_t  _reserved[28];/* pad total size to 64 bytes */
} a32h_proc_t;

_Static_assert(sizeof(a32h_proc_t) == 64, "a32h_proc_t must be 64 bytes");

typedef struct a32h_info {
    uint16_t abi_major;        /* A32H_ABI_MAJOR (1) */
    uint16_t abi_minor;        /* provider minor version */
    uint32_t flags;            /* reserved, 0 */
    uint64_t caps;             /* A32H_CAP_* bitmask */
    uint64_t window_hint;      /* preferred G (e.g. 0x100000000ULL), 0 = none */
    uint32_t page_size;        /* guaranteed mmap granularity (4096) */
    uint32_t _pad;             /* reserved, 0 */
    char     aot_socket[108];  /* AF_UNIX path, "" = none */
    uint8_t  _reserved[116];   /* pad total size to 256 bytes */
} a32h_info_t;

_Static_assert(sizeof(a32h_info_t) == 256, "a32h_info_t must be exactly 256 bytes");

/* --------------------------------------------------------------------------
 * A32H_ABI 1.2 — Narrow Cross-Repo 32-Bit Darwin/XNU Execution Contract (G02)
 *
 * Keeps Class-A translators (`a32rt`, `ppc32rt`) small by delegating Mach-O,
 * dyld, CommPage, BSD/Mach traps, stubs, frameworks, and UI to `hyper-linux`
 * (`hl`) or an in-process mock handler for standalone unit tests.
 *
 *   A32H_DARWIN_BOOT = _IOWR('a', 0x05, a32h_darwin_boot_t) (128 B -> 0xc0806105UL)
 *   A32H_DARWIN_TRAP = _IOWR('a', 0x06, a32h_darwin_trap_t) (128 B -> 0xc0806106UL)
 * -------------------------------------------------------------------------- */
#define A32H_DARWIN_BOOT 0xc0806105UL
#define A32H_DARWIN_TRAP 0xc0806106UL

#define A32H_ARCH_ARM32 1U /* CPU_TYPE_ARM (armv7 / armv7s LE) */
#define A32H_ARCH_PPC32 2U /* CPU_TYPE_POWERPC (7400 / 7450 G4 BE) */

/* Guest exit reasons reported by translator -> host */
#define A32H_DEXIT_NONE        0U
#define A32H_DEXIT_SVC_TRAP    1U /* ARM32 svc #imm / PPC32 sc */
#define A32H_DEXIT_FAULT       2U /* Page / protection / alignment fault */
#define A32H_DEXIT_BKPT        3U /* Breakpoint / Darwin __builtin_trap / PPC trap */
#define A32H_DEXIT_ILLEGAL     4U /* Undefined / illegal instruction */
#define A32H_DEXIT_THREAD_EXIT 5U /* Worker pthread exiting */

#define A32H_DEXIT_INTERRUPT   6U /* Async stop or quiescence */

/* Fault access kind (`fault_kind`) */
#define A32H_DFAULT_READ  0U
#define A32H_DFAULT_WRITE 1U
#define A32H_DFAULT_EXEC  2U

/* Host reply action bitmask (`reply_action`) */
#define A32H_DACT_RESUME         0U
#define A32H_DACT_FLUSH_ICACHE   (1U << 0) /* Invalidate JIT/SMC in [flush_va, +flush_len) */
#define A32H_DACT_SYNC_VM_PROT   (1U << 1) /* Sync guest VMA prot in [prot_va, +prot_len) */
#define A32H_DACT_SPAWN_THREAD   (1U << 2) /* Spawn worker pthread at spawn_pc/sp/r0/tls */
#define A32H_DACT_EXIT_PROCESS   (1U << 3) /* Terminate guest with exit_status */
#define A32H_DACT_DELIVER_SIGNAL (1U << 4) /* Signal frame installed; reload FP/vec if dirty */
#define A32H_DACT_EXIT_THREAD    (1U << 5) /* Terminate this worker; process lives on */

/* `a32h_darwin_cpu_state_t.state_flags` */
#define A32H_DSTATE_FP_VALID  (1U << 0) /* Translator populated fpr[32] */
#define A32H_DSTATE_VEC_VALID (1U << 1) /* Translator populated vr[32] (PPC32 AltiVec) */
#define A32H_DSTATE_FP_DIRTY  (1U << 2) /* Host modified fpr[32] / fpscr */
#define A32H_DSTATE_VEC_DIRTY (1U << 3) /* Host modified vr[32] / vscr / vrsave */
#define A32H_DSTATE_NEED_FULL (1U << 4) /* Host needs full FP/vec snapshot, re-trap once */

/* Initial VMA record populated by `A32H_DARWIN_BOOT` (prot uses POSIX 1/2/4 R/W/X) */
typedef struct a32h_darwin_vmap {
    uint32_t va;
    uint32_t len;
    uint32_t prot;
    uint32_t flags;
} a32h_darwin_vmap_t;

_Static_assert(sizeof(a32h_darwin_vmap_t) == 16, "a32h_darwin_vmap_t must be 16 bytes");

typedef struct a32h_darwin_boot {
    uint32_t arch;                 /* in: A32H_ARCH_ARM32 or A32H_ARCH_PPC32 */
    uint32_t abi_minor;            /* in: A32H_ABI_MINOR_DARWIN (2) */
    uint64_t window_base;          /* in: translator guest window base G */
    uint64_t vmap_ptr;             /* in: host VA of a32h_darwin_vmap_t[vmap_cap] */
    uint32_t vmap_cap;             /* in: capacity of vmap_ptr array */
    uint32_t vmap_count;           /* out: number of initial VMAs written (or required) */
    uint32_t entry_pc;             /* out: initial 32-bit guest PC */
    uint32_t entry_sp;             /* out: initial 32-bit guest SP */
    uint32_t entry_r0;             /* out: initial r0 / arg0 (or main mach_header VA) */
    uint32_t entry_cpsr_or_msr;    /* out: initial CPSR (Thumb bit) or PPC MSR/CR */
    uint32_t commpage_va;          /* out: 0xFFFF4000 (ARM32) or 0xFFFF8000 (PPC32) */
    uint32_t commpage_size;        /* out: mapped CommPage byte length */
    uint64_t aot_personality_hash; /* out: mixed into AOT cache key for isolation */
    uint32_t initial_tid;          /* out: initial Darwin thread ID */
    uint32_t _pad0;                /* reserved, 0 */
    uint8_t  _reserved[56];        /* pad total size to 128 bytes */
} a32h_darwin_boot_t;

_Static_assert(sizeof(a32h_darwin_boot_t) == 128, "a32h_darwin_boot_t must be 128 bytes");

typedef struct __attribute__((aligned(16))) a32h_darwin_cpu_state {
    uint32_t gpr[32];        /* 0x000: r0..r15 (ARM32) or r0..r31 (PPC32) */
    uint32_t pc;             /* 0x080: guest PC at trap/fault */
    uint32_t next_pc;        /* 0x084: next sequential PC (or Thumb flag) */
    uint32_t lr;             /* 0x088: PPC32 LR (mirrored in gpr[14] on ARM32) */
    uint32_t ctr;            /* 0x08c: PPC32 CTR */
    uint32_t cpsr_or_cr;     /* 0x090: ARM32 CPSR (incl. C/T) or PPC32 CR */
    uint32_t xer;            /* 0x094: PPC32 XER (SO/OV/CA) */
    uint32_t fpscr;          /* 0x098: guest FPSCR */
    uint32_t vrsave;         /* 0x09c: PPC32 SPR 256 (VRSAVE) */
    uint32_t vscr;           /* 0x0a0: PPC32 AltiVec VSCR */
    uint32_t tls_tp;         /* 0x0a4: ARM32 TPIDRURO or PPC32 thread-ID word */
    uint32_t state_flags;    /* 0x0a8: A32H_DSTATE_* bitmask */
    uint32_t _pad0;          /* 0x0ac: reserved, 0 */
    uint64_t fpr[32];        /* 0x0b0: ARM32 d0..d31 (q0..q15) or PPC32 f0..f31 */
    uint8_t  vr[32][16];     /* 0x1b0: PPC32 AltiVec v0..v31 (128-bit BE lanes) */
    uint8_t  _reserved[80];  /* 0x3b0..0x3ff: pad total size to 1024 bytes */
} a32h_darwin_cpu_state_t;

_Static_assert(sizeof(a32h_darwin_cpu_state_t) == 1024,
               "a32h_darwin_cpu_state_t must be 1024 bytes");

typedef struct a32h_darwin_trap {
    uint32_t arch;            /* in: A32H_ARCH_ARM32 or A32H_ARCH_PPC32 */
    uint32_t tid;             /* in: Darwin thread ID */
    uint32_t exit_reason;     /* in: A32H_DEXIT_* */
    uint32_t trap_imm;        /* in: immediate (e.g. 0x80/0x81 on ARM32, 0 on PPC32) */
    uint32_t fault_va;        /* in: 32-bit guest fault VA */
    uint32_t fault_kind;      /* in: A32H_DFAULT_READ/WRITE/EXEC */
    uint32_t fault_is_prot;   /* in: 1 = protection fault (SIGBUS), 0 = unmapped (SIGSEGV) */
    uint32_t fault_syndrome;  /* in: arch syndrome (PPC DSISR / ARM FSR) */
    uint64_t cpu_state_ptr;   /* in: translator VA of a32h_darwin_cpu_state_t */
    uint32_t reply_action;    /* out: A32H_DACT_* bitmask */
    int32_t  exit_status;     /* out: process exit code when A32H_DACT_EXIT_PROCESS */
    uint32_t flush_va;        /* out: guest VA start for A32H_DACT_FLUSH_ICACHE */
    uint32_t flush_len;       /* out: byte length for A32H_DACT_FLUSH_ICACHE */
    uint32_t prot_va;         /* out: guest VA start for A32H_DACT_SYNC_VM_PROT */
    uint32_t prot_len;        /* out: byte length for A32H_DACT_SYNC_VM_PROT */
    uint32_t prot_flags;      /* out: POSIX PROT_* mask for A32H_DACT_SYNC_VM_PROT */
    uint32_t spawn_tid;       /* out: new Darwin tid for A32H_DACT_SPAWN_THREAD */
    uint32_t spawn_pc;        /* out: new thread start PC */
    uint32_t spawn_sp;        /* out: new thread SP */
    uint32_t spawn_r0;        /* out: new thread arg0 */
    uint32_t spawn_tls;       /* out: new thread TLS / TSD base */
    uint8_t  _reserved[40];   /* pad total size to 128 bytes */
} a32h_darwin_trap_t;

_Static_assert(sizeof(a32h_darwin_trap_t) == 128, "a32h_darwin_trap_t must be 128 bytes");

/* Optional in-process handler hook for standalone host unit-testing of G02
 * without requiring `/dev/a32host` or Hypervisor.framework. */
typedef int (*a32h_darwin_handler_fn)(void *opaque, unsigned long req, void *arg);

/* A32H_ABI 1.3 — G02-x86. Reuses DEXIT, DFAULT and DACT above. */
#define A32H_ARCH_I686         3U /* EM_386 / i386 32-bit + 16-bit protected mode */

#define A32H_X86_BOOT          0xc0806107UL /* _IOWR('a', 0x07, a32h_x86_boot_t) (128 B) */
#define A32H_X86_TRAP          0xc0806108UL /* _IOWR('a', 0x08, a32h_x86_trap_t) (128 B) */
#define A32H_X86_SYNC_LDT      0xc0406109UL /* _IOWR('a', 0x09, a32h_x86_ldt_sync_t) (64 B) */

/* Feature flags in a32h_x86_boot_t.x86_features. */
#define A32H_X86_FEAT_UNRESERVE_LDT_LOW32 (1U << 0) /* Allow LDT slots 0..31 (OS/2) */
#define A32H_X86_FEAT_OS2_TILED_512M      (1U << 1) /* Synthesize LDT ((flat>>13)|7) on demand */
#define A32H_X86_FEAT_HAIKU_INT63         (1U << 2) /* Route INT 0x63 / commpage sysenter as SVC_TRAP */
#define A32H_X86_FEAT_OS2_TRAP_GATE       (1U << 3) /* Route INT 0x81 & host call-gate descriptors as SVC_TRAP */

#define A32H_X86_F_VM86  (1U << 5) /* state_flags, above A32H_DSTATE_* */
#define A32H_X86_F_TILED (1U << 6)
#define A32H_X86_LDT_PRESENT   1U
#define A32H_X86_LDT_GRANULAR  2U
#define A32H_X86_LDT_SYSTEM    4U
#define A32H_X86_LDT_HOST_GATE 8U
#define A32H_X86_LDT_REPLACE   1U /* sync.flags */
#define A32H_DACT_SYNC_LDT (1U << 6) /* pull changed entries before resuming */
#define A32H_X86_CALL_GATE 0xffU
#define A32H_X86_INT_HAIKU 0x63U /* Haiku INT 0x63 (vector 99) / commpage sysenter */
#define A32H_X86_INT_OS2 0x81U   /* OS/2 INT 0x81 */

typedef struct a32h_x86_ldt_entry {
    /* Gates encode target selector in base, offset in limit and 0..31
     * words (type 4) or dwords (type 12) in d_bit. */
    uint32_t base;
    uint32_t limit;   /* byte limit (post-G expansion) */
    uint8_t  type;    /* 4-bit SDM type (code/data, or 0x4/0xC call gate when system=1) */
    uint8_t  dpl;
    uint8_t  d_bit;   /* 1 = 32-bit (D/B=1), 0 = 16-bit (D/B=0); param_count for call gates */
    uint8_t  flags;   /* bit0=present, bit1=granularity, bit2=system, bit3=host_gate_trap */
    uint16_t selector;/* LDT index (0..8191) */
    uint16_t gate_id; /* host gate/ordinal dispatch cookie when host_gate_trap=1 */
} a32h_x86_ldt_entry_t; /* 16 bytes */

typedef struct a32h_x86_ldt_sync {
    uint64_t entries_ptr; /* host/translator VA of a32h_x86_ldt_entry_t[count] */
    uint32_t count;
    uint32_t flags;       /* bit0 = replace_all, 0 = incremental upsert */
    uint32_t capacity;    /* in: translator-owned buffer length in entries */
    uint32_t generation;  /* in/out: last applied / new host generation */
    uint8_t  _reserved[40];
} a32h_x86_ldt_sync_t; /* 64 bytes */

typedef struct a32h_x86_boot {
    uint32_t arch;                 /* A32H_ARCH_I686 (3) */
    uint32_t abi_minor;            /* A32H_ABI_MINOR_X86_G02 (3) */
    uint64_t window_base;          /* in: translator guest window base G */
    uint64_t vmap_ptr;             /* in: VA of a32h_darwin_vmap_t[vmap_cap] */
    uint32_t vmap_cap;
    uint32_t vmap_count;           /* out */
    uint32_t entry_eip;            /* out */
    uint32_t entry_esp;            /* out */
    uint32_t entry_eflags;         /* out (default 0x202) */
    uint32_t x86_features;         /* out: A32H_X86_FEAT_* */
    uint32_t initial_fs_base;      /* out: OS/2 TIB linear VA (or 0) */
    uint32_t initial_gs_base;      /* out: Haiku TLS linear VA (or 0) */
    uint16_t initial_cs;           /* out: 0 = default flat 32-bit CS */
    uint16_t initial_ss;           /* out: 0 = default flat 32-bit SS */
    uint16_t initial_ds;           /* out */
    uint16_t initial_es;           /* out */
    uint16_t initial_fs;           /* out */
    uint16_t initial_gs;           /* out */
    uint32_t initial_tid;          /* out (offset 68..71) */
    uint64_t aot_personality_hash; /* out (offset 72..79) */
    uint8_t  _reserved[48];        /* offset 80..127: total 128 bytes */
} a32h_x86_boot_t;

typedef struct a32h_x86_cpu_state {
    _Alignas(16) uint32_t gpr[8];         /* 0x000..0x01f: EAX, ECX, EDX, EBX, ESP, EBP, ESI, EDI */
    uint32_t eip;            /* 0x020: edit to redirect execution */
    uint32_t next_eip;       /* 0x024: default resume address */
    uint32_t eflags;         /* 0x028 */
    uint16_t seg_sel[6];     /* 0x02c..0x037: ES, CS, SS, DS, FS, GS */
    uint32_t seg_base[6];    /* 0x038..0x04f */
    uint32_t seg_limit[6];   /* 0x050..0x067 */
    uint8_t  seg_flags[6];   /* 0x068..0x06d: D/B, P, type[5:2], DPL[7:6] */
    uint8_t  cs_d;           /* 0x06e */
    uint8_t  ss_b;           /* 0x06f */
    uint32_t tls_fs_base; /* 0x070: authoritative FS base */
    uint32_t tls_gs_base; /* 0x074: authoritative GS base */
    uint16_t fcw;            /* 0x078 */
    uint16_t fsw;            /* 0x07a */
    uint16_t ftw;            /* 0x07c */
    uint16_t fop;            /* 0x07e */
    uint32_t mxcsr;          /* 0x080 */
    uint32_t state_flags;    /* 0x084: A32H_DSTATE_FP_VALID / VEC_VALID / DIRTY */
    uint64_t _pad_simd;      /* 0x088..0x08f: 16-byte align st/xmm */
    uint8_t  st[8][16];      /* 0x090..0x10f: 80-bit x87 regs padded to 16 B */
    uint8_t  xmm[8][16];     /* 0x110..0x18f: SSE XMM0..XMM7 */
    uint32_t gate_arg_bytes; /* input only, little-endian caller stack image */
    uint8_t  gate_args[124];
    uint8_t  _reserved[496]; /* 0x210..0x3ff: total 1024 bytes */
} a32h_x86_cpu_state_t;

typedef struct a32h_x86_trap {
    uint32_t arch;            /* 0x00: A32H_ARCH_I686 */
    uint32_t tid;             /* 0x04 */
    uint32_t exit_reason;     /* 0x08: A32H_DEXIT_* */
    uint32_t trap_vector;     /* 0x0c: INT vector (0x81 OS/2, 0x63 Haiku, 0xFF call-gate) */
    uint32_t trap_cookie;     /* 0x10: ordinal / gate_id cookie */
    uint32_t fault_va;        /* 0x14: linear fault VA (#PF CR2 or faulting EA) */
    uint32_t fault_kind;      /* 0x18: A32H_DFAULT_READ/WRITE/EXEC */
    uint32_t fault_is_prot;   /* 0x1c: 1 = protection/guard page, 0 = unmapped */
    uint32_t x86_trapno;      /* 0x20: 0=#DE, 6=#UD, 11=#NP, 12=#SS, 13=#GP, 14=#PF */
    uint32_t x86_errcode;     /* 0x24: selector error code or #PF error bits */
    uint64_t cpu_state_ptr;   /* 0x28..0x2f: VA of a32h_x86_cpu_state_t */
    uint32_t reply_action;    /* 0x30: A32H_DACT_* bitmask */
    int32_t  exit_status;     /* 0x34 */
    uint32_t flush_va;        /* 0x38 */
    uint32_t flush_len;       /* 0x3c */
    uint32_t prot_va;         /* 0x40 */
    uint32_t prot_len;        /* 0x44 */
    uint32_t prot_flags;      /* 0x48 */
    uint32_t spawn_tid;       /* 0x4c */
    uint32_t spawn_eip;       /* 0x50 */
    uint32_t spawn_esp;       /* 0x54 */
    uint32_t spawn_eax;       /* 0x58 */
    uint32_t spawn_fs_base;   /* 0x5c */
    uint32_t spawn_gs_base;   /* 0x60 */
    uint32_t fault_selector;       /* 0x64: full selector (error code omits RPL) */
    uint8_t  _reserved[24];   /* 0x68..0x7f: total 128 bytes */
} a32h_x86_trap_t;

_Static_assert(sizeof(a32h_x86_ldt_entry_t) == 16, "x86 LDT entry must be 16 bytes");
_Static_assert(sizeof(a32h_x86_ldt_sync_t) == 64, "x86 LDT sync must be 64 bytes");
_Static_assert(sizeof(a32h_x86_boot_t) == 128, "x86 boot must be 128 bytes");
_Static_assert(sizeof(a32h_x86_cpu_state_t) == 1024, "x86 cpu state must be 1024 bytes");
_Static_assert(sizeof(a32h_x86_trap_t) == 128, "x86 trap must be 128 bytes");
_Static_assert(_Alignof(a32h_x86_cpu_state_t) == 16, "x86 cpu state must be 16-byte aligned");

/* Same synchronous buffer lifetime as G02. The caller owns every
 * pointed-to array and passes the architecture even for SYNC_LDT. */
typedef int (*a32h_trap_handler_fn)(void *opaque, uint32_t arch,
                                    unsigned long req, void *arg);

#endif /* A32HOST_H */
