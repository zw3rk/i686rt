/* Copyright 2026 Moritz Angermann <moritz@zw3rk.com>, zw3rk pte. ltd.
 * SPDX-License-Identifier: Apache-2.0 */
#ifndef I686RT_VFORK_H
#define I686RT_VFORK_H

#include "i686rt.h"
#include <sys/types.h>

pid_t i686_vfork_start(i686_ctx_t *ctx, bool share_vm);
void i686_vfork_release(i686_ctx_t *ctx);

#endif
