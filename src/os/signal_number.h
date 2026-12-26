/* Copyright 2026 Moritz Angermann <moritz@zw3rk.com>, zw3rk pte. ltd.
 * SPDX-License-Identifier: Apache-2.0 */
#ifndef I686RT_SIGNAL_NUMBER_H
#define I686RT_SIGNAL_NUMBER_H
#include <signal.h>

#ifdef __APPLE__
/* Indexed by Linux i386 signal number. Darwin has no counterpart for
 * SIGSTKFLT, SIGPWR or the real-time signals. */
static const int host_signals[32] = {
    0, SIGHUP, SIGINT, SIGQUIT, SIGILL, SIGTRAP, SIGABRT, SIGBUS,
    SIGFPE, SIGKILL, SIGUSR1, SIGSEGV, SIGUSR2, SIGPIPE, SIGALRM, SIGTERM,
    0, SIGCHLD, SIGCONT, SIGSTOP, SIGTSTP, SIGTTIN, SIGTTOU, SIGURG,
    SIGXCPU, SIGXFSZ, SIGVTALRM, SIGPROF, SIGWINCH, SIGIO, 0, SIGSYS
};

static inline int i686_host_signal(int sig)
{
    if (sig == 0) return 0; /* existence probe */
    return sig > 0 && sig < 32 && host_signals[sig] ? host_signals[sig] : -1;
}

#else
static inline int i686_host_signal(int sig)
{
    return sig >= 0 && sig <= 64 ? sig : -1;
}
#endif
#endif
