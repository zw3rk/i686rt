/* Copyright 2026 Moritz Angermann <moritz@zw3rk.com>, zw3rk pte. ltd.
 * SPDX-License-Identifier: Apache-2.0 */
#ifndef I686_CLONE_RESOURCES_H
#define I686_CLONE_RESOURCES_H
#include "os/marshal.h"

struct clone_resources {
    struct guest_files *files;
    struct guest_fs *fs;
};

int i686_resources_thread(struct clone_resources *out, uint32_t flags);
void i686_resources_enter(struct clone_resources child);
void i686_resources_release(struct clone_resources child);
int i686_resources_prepare(uint32_t flags);
void i686_resources_child(void);
void i686_resources_parent(void);
int64_t i686_resources_call(i686_ctx_t *ctx, long nr, i686_sys_fn fn);
int i686_resource_fd(int fd);
#endif
