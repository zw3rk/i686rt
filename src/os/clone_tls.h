/* Copyright 2026 Moritz Angermann <moritz@zw3rk.com>, zw3rk pte. ltd.
 * SPDX-License-Identifier: Apache-2.0 */
#ifndef I686_CLONE_TLS_H
#define I686_CLONE_TLS_H
#include "i686rt.h"

/* Capture the guest record once, before creating a runnable child. */
struct clone_tls { uint8_t bytes[16]; };
int i686_clone_tls_read(i686_ctx_t *ctx, uint32_t va, struct clone_tls *tls);
void i686_clone_tls_apply(i686_ctx_t *ctx, const struct clone_tls *tls);
#endif
