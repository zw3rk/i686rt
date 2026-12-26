/* Copyright 2026 Moritz Angermann <moritz@zw3rk.com>, zw3rk pte. ltd.
 * SPDX-License-Identifier: Apache-2.0 */
#ifndef I686_VM_SHARED_H
#define I686_VM_SHARED_H

#include "vm/vm32.h"

/* A2 mixed host pages. Prepare all aliases before overwriting a host
 * mapping. The caller holds both the VM and subpage locks. */
struct i686_shared_alias;
int i686_shared_prepare(struct i686_shared_alias **pending, i686_ctx_t *ctx,
                        uint32_t start, uint64_t end, bool add_shared,
                        int fd, uint64_t file_off);
int i686_shared_remap(i686_ctx_t *ctx, uint32_t src, size_t old_len,
                      uint32_t dst, size_t len);
void i686_shared_cancel(struct i686_shared_alias *pending);
void i686_shared_commit(struct i686_shared_alias *pending,
                        uint32_t start, uint64_t end);
void i686_shared_open(uint32_t va, uint8_t *page);
void i686_shared_close(uint32_t va, const uint8_t *page);

void i686_vm_file_set_extent(uint32_t va, size_t len, uint64_t off, uint64_t size);

#endif
