/* Copyright 2026 Moritz Angermann <moritz@zw3rk.com>, zw3rk pte. ltd.
 * SPDX-License-Identifier: Apache-2.0 */
#ifndef I686_OS_CLONE_VM_H
#define I686_OS_CLONE_VM_H

#include "i686rt.h"
#include <sys/types.h>

/* A waitable process with shared guest storage and private host state. */
pid_t i686_clone_vm(i686_ctx_t *ctx);
int i686_clone_vm_attach(void);
void i686_clone_vm_sync(i686_ctx_t *ctx);
void i686_clone_vm_detach(void);

/* The common atfork handlers enclose the inheritance change with the
 * VM lock so a concurrent fork cannot inherit the wrong guest pages. */
void i686_clone_vm_fork_prepare(void);
void i686_clone_vm_fork_finish(i686_ctx_t *ctx, bool child);

#endif
