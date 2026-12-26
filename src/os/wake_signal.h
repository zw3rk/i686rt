/* Host interrupt shared by the guest signal sender and blocking waits.
 * Copyright 2026 Moritz Angermann <moritz@zw3rk.com>, zw3rk pte. ltd.
 * SPDX-License-Identifier: Apache-2.0 */
#ifndef I686RT_WAKE_SIGNAL_H
#define I686RT_WAKE_SIGNAL_H

#include <signal.h>

#define I686RT_HOST_WAKE_SIG SIGUSR1

#endif
