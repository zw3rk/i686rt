/* Copyright 2026 Moritz Angermann <moritz@zw3rk.com>, zw3rk pte. ltd.
 * SPDX-License-Identifier: Apache-2.0 */
#ifndef TEST_L3_JIT_H
#define TEST_L3_JIT_H
#include "os/backend.h"

static uint8_t *test_jit_begin(size_t cap)
{
    uint8_t *code = rt_host_jit_alloc(cap);
    if (!code) exit(2);
    rt_host_jit_begin_write(code, cap);
    return code;
}

static void test_jit_run(i686_ctx_t *ctx, uint8_t *code, size_t cap, const void *epoch)
{
    if (rt_host_jit_seal_rx(code, cap)) exit(2);
    (void)i686_jit_run_block(ctx, code, NULL, epoch);
    rt_host_jit_free(code, cap);
}

/* Preserve the architectural trap number so tests can distinguish the
 * HLT sentinel from a premature exception in the instruction stream. */
static inline int test_through_hlt(i686_ctx_t *ctx)
{
    for (unsigned i = 0; i < 32; ++i) {
        int rc = i686_interp_step(ctx);
        if (rc != I686_INTERP_CONTINUE) return rc;
    }
    return -1;
}
#endif
