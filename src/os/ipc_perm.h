/* Host SysV IPC member names under strict POSIX and GNU feature sets.
 * Copyright 2026 Moritz Angermann <moritz@zw3rk.com>, zw3rk pte. ltd.
 * SPDX-License-Identifier: Apache-2.0 */
#ifndef I686_IPC_PERM_H
#define I686_IPC_PERM_H
#include <sys/ipc.h>

#if defined(__APPLE__)
#define I686_HPERM_KEY(p) ((p)->_key)
#define I686_HPERM_SEQ(p) ((p)->_seq)
#else
/* musl defines these as aliases when GNU/BSD names are enabled. */
#define I686_HPERM_KEY(p) ((p)->__key)
#define I686_HPERM_SEQ(p) ((p)->__seq)
#endif
#endif
