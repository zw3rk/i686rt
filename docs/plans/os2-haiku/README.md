# `i686rt` Slice of OS/2 & Haiku (`docs/plans/os2-haiku/`)

**Architectural Boundary (`i686rt` + `hyper-linux`):**
`i686rt` remains **small**: a 5-module Class-A translator — `src/x86/`
decode, `src/interp/` (correctness oracle), `src/dbt/` (x86→A64),
`src/rt32/` (copied-first AArch64 emitter/cache skeleton), `src/os/`
(Linux `i686` syscalls) — plus CPU/segment/descriptor state, the 4 GiB
guest window, persistent AOT cache isolation, and the **narrow versioned
cross-repo execution & trap callback contract (`G02-x86`)** shared with
`hl`.

All OS/2 and Haiku guest OS personality and UI code — `LX`/`NE`
admission and fixups, `.RES`/`.hpkg` readers, `DOSCALLS`/`PMWIN` ordinals
and thunks, `_kern_*` 32↔64 struct marshaling, `VIO`/`KBD`/`MOU`/`GPI`/
`PM` windowing, Dive/audio/MediaKit, `runtime_loader` policy, registrar,
app_server, and any framework bundles — lives in **`../hyper-linux`**
(`../hyper-linux/docs/plans/os2/` and
`../hyper-linux/docs/plans/haiku/`), gated on `hl` Android & iOS work
concluding. `i686rt` never routes `EM_386` through `hl`'s Rosetta path
(D14, E03); `I686RT_HOST=none` opts out of `/dev/a32host` entirely.

## What `i686rt` Already Implements (grounded)

The Linux baseline and the external CPU bridge share the same segment model.

| Capability | Location | Status |
|---|---|---|
| 8192-entry LDT shadow + free bitmap, entries `0..31` pre-reserved under Linux (Wine policy) | [`seg.c`](/Users/angerman/Projects/zw3rk/i686rt/src/interp/seg.c), [`seg.h`](/Users/angerman/Projects/zw3rk/i686rt/src/interp/seg.h) | Done |
| `i686_segstate_t` (`ldt[8192]`, 3 GDT TLS slots 6/7/8, `gen`) | [`seg.h`](/Users/angerman/Projects/zw3rk/i686rt/src/interp/seg.h) | Done |
| Selector decode + `i686_seg_load` validation (null, CS/SS/data classes, DPL/RPL); system descriptors fault | [`seg.c`](/Users/angerman/Projects/zw3rk/i686rt/src/interp/seg.c) | Done |
| `CS.D=0` 16-bit decode (`cs_d` defaults, `66`/`67` XOR normalize), CS-relative fetch, 16-bit EA wraps mod 64K before `seg_base` is added | [`decode.c`](/Users/angerman/Projects/zw3rk/i686rt/src/x86/decode.c) | Done |
| `seg_limit_check` on the EA path: LDT-only data-limit enforcement, `#GP(sel)`/`#NP(sel)` trapnos + selector-bits error code | [`decode.c`](/Users/angerman/Projects/zw3rk/i686rt/src/x86/decode.c), [`seg.c`](/Users/angerman/Projects/zw3rk/i686rt/src/interp/seg.c) | Done |
| `CALL FAR` / `JMP FAR` / `RETF` / `IRET` with the 16-bit cross-size matrix, staged fault-safe pushes, `SS.B` 16-bit `SP` wrap helpers | [`h_seg.c`](/Users/angerman/Projects/zw3rk/i686rt/src/interp/h_seg.c) | Done |
| `modify_ldt(123)`, `set_thread_area(243)`, `get_thread_area(244)` | `src/os/ldt.c` via [`seg.h`](/Users/angerman/Projects/zw3rk/i686rt/src/interp/seg.h) | Done |
| DBT dispatch gate: `i686_seg_dbt_eligible()` (flat `CS==0x23`, GDT-only data, non-null stack/data, `ss_b!=0`) + `v86==0` | [`engine.c`](/Users/angerman/Projects/zw3rk/i686rt/src/dbt/engine.c) | Done |
| Inline AArch64 DBT `FS`/`GS` flat bases: runtime-loaded from `ctx->seg_base[]`, never folded at emit time (late `set_thread_area` stays correct) | `src/dbt/emit_exit.c`, `src/dbt/emit_mov_ext.c` | Done |
| Unknown opcodes decode INVALID → `UNDEF`, never assert (D2) | [`decode.c`](/Users/angerman/Projects/zw3rk/i686rt/src/x86/decode.c) | Done |

## Running the CPU bridge

On AArch64 Linux with a musl toolchain, `make i686rt-slim CC=gcc` builds
`_build/i686rt-slim` as an entry point to the static PIE. It takes no
guest pathname. The equivalent explicit invocation is `_build/i686rt --g02-x86`.
Both use the negotiated `/dev/a32host` BOOT image. Set `I686RT_ENGINE`
to `interp` or `dbt`. A missing provider, a missing G02 capability or
`I686RT_HOST=none` makes the external entry point fail closed.

`make test-g02` needs no device. It links the runtime against the synchronous
mock in `tests/unit/test_g02.c`. On AArch64 the harness uses `--difftest`
to compare the two engines at service exits. Guest calls through 386 and
286 gates stay at CPL 3. The host receives checked copies of up to 31
words or dwords for host-marked gates. Other vectors cover `FS` and `GS`,
`INT 0x81`, `INT 0x63`, `SYSENTER`, descriptor queries, stack wrap, faults,
SMC invalidation and AOT block isolation. The x86_64 host target is
interpreter-only.

Use `sh tests/parity_suite.sh` on Darwin with the existing Linux fixtures.
It runs `make check build-darwin` in one invocation so the U3 checks run once.

## Goal Cards Touching `i686rt`

| Goal | File | `i686rt` Scope |
|---|---|---|
| `G02-x86` | [`G02-x86-cross-repo-execution-contract.goal`](G02-x86-cross-repo-execution-contract.goal) | Versioned `A32H_ABI 1.3` execution/trap contract, `i686rt-slim`, mock-handler hook, AOT personality-key isolation. |
| `OS2-07` | [`OS2-07-x86-32-fs-tib-selector-bridge.goal`](OS2-07-x86-32-fs-tib-selector-bridge.goal) | Wire existing inline DBT/interp `FS:[disp]` base into `G02-x86` per-thread state (`TIB`/`TIB2`/`PIB` populated by `hl`/mock). |
| `OS2-08` | [`OS2-08-software-gdt-ldt-descriptor-table-model.goal`](OS2-08-software-gdt-ldt-descriptor-table-model.goal) | Expose `i686_segstate_t` across `G02-x86`, unreserve LDT `0..31` in external-personality mode, optional O(1) 512 MB tiled-selector synthesis (`OS2-09` CPU hook); implement `LAR`/`LSL`/`VERR`/`VERW`. |
| `OS2-10` | [`OS2-10-16-bit-protected-mode-decoder-limit-checker.goal`](OS2-10-16-bit-protected-mode-decoder-limit-checker.goal) | Audit & complete `SS.B==0` 16-bit stack wrap (`PUSH`/`POP`/`CALL`/`RET`/`ENTER`/`LEAVE`/implicit `[BP]`) next to existing `CS.D==0` + `seg_limit_check`; export exact `#GP`/`#SS`/`#NP`/`#PF` syndromes (`OS2-12` SEH hook). |
| `OS2-11` | [`OS2-11-far-call-gates-and-stack-thunking.goal`](OS2-11-far-call-gates-and-stack-thunking.goal) | 80286/386 call gates (`type 0x4`/`0xC`, param copy, `A32H_DEXIT_SVC_TRAP` for host-handled 16-bit API gates) + 100k `0:32 <-> 16:16` thunk torture under `--difftest`. |
| `HKU-34` | [`HKU-34-x86-gcc2-hybrid-abi-and-tls-bridge.goal`](HKU-34-x86-gcc2-hybrid-abi-and-tls-bridge.goal) | `GS:[disp]` Haiku `x86_gcc2`/BeOS R5 TLS descriptor + `INT 0x63` (`SYSCALL_VECTOR=99`)/commpage `sysenter` exit into `G02-x86`; `32 <-> 64` `_kern_*` marshaling stays in `hl`. |

`LX`/`NE`/`.RES`/`.hpkg`/`DOSCALLS`/`PMWIN`/`_kern_*`/UI/audio goals
(`OS2-01..06`, `OS2-09` minus the CPU hook, `OS2-12..40`,
`HKU-01..33`, `HKU-35..40`) are `hl`-only and tracked in
`../hyper-linux/docs/plans/os2/` and `../hyper-linux/docs/plans/haiku/`.
