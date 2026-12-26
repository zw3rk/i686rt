/*
 * G02-x86 external execution, one binding per guest thread.
 * Copyright 2026 Moritz Angermann <moritz@zw3rk.com>, zw3rk pte. ltd.
 * SPDX-License-Identifier: Apache-2.0
 */
#ifndef I686_HOST_BRIDGE_H
#define I686_HOST_BRIDGE_H

#include "i686rt.h"

/* Caller reserves the window and owns the handler and its opaque data.
 * BOOT supplies mappings already installed in that window. After a SPAWN
 * reply the handler may be called concurrently, once per active CPU. */
int i686_bridge_boot(i686_ctx_t *, a32h_trap_handler_fn, void *);
/* Clone a stopped CPU into fresh storage. The parent owns the shared LDT
 * and must outlive its children. Synchronize it only with all CPUs stopped. */
int i686_bridge_thread(i686_ctx_t *child, const i686_ctx_t *parent,
                       uint32_t tid, uint32_t fs, uint32_t gs);
int i686_bridge_sync_ldt(i686_ctx_t *);
int i686_bridge_thread_exit(i686_ctx_t *, int32_t status);
void i686_bridge_close(i686_ctx_t *);
/* Run to one host exchange. Returns 0 to continue, 1 on exit, -1 on error.
 * A worker's EXIT_THREAD retires just its CPU. The boot thread waits for all
 * workers on exit, returning the EXIT_PROCESS status if any CPU requested it. */
int i686_bridge_run(i686_ctx_t *, int32_t *status);
int i686_bridge_slim(i686_ctx_t *, uint64_t window);

/* Interpreter hooks. Checked accesses unwind to the current step on fault. */
void i686_bridge_begin_rep(i686_ctx_t *);
void i686_bridge_access(i686_ctx_t *, uint32_t va, unsigned bytes, unsigned kind);
void i686_bridge_fault(i686_ctx_t *, uint32_t vector, uint16_t sel, uint32_t va);
int i686_bridge_gate(i686_ctx_t *, uint16_t sel, unsigned bytes, uint32_t next);
#endif
