/* Deterministic pthread error injection for both host backends.
 * Copyright 2026 Moritz Angermann <moritz@zw3rk.com>, zw3rk pte. ltd.
 * SPDX-License-Identifier: Apache-2.0 */
#if defined(__linux__)
#define _GNU_SOURCE
#endif
#include <errno.h>
#include <pthread.h>
#include <signal.h>
#include <stdio.h>

static int fail_create(pthread_t *thread, const pthread_attr_t *attr,
                       void *(*start)(void *), void *arg)
{
    (void)thread; (void)attr; (void)start; (void)arg;
    errno = 0;
    return EAGAIN;
}

static int fail_mask(int how, const sigset_t *set, sigset_t *old)
{
    (void)how; (void)set; (void)old;
    errno = ENOMEM;
    return EINVAL;
}

#define pthread_create fail_create
#define pthread_sigmask fail_mask
#ifdef __linux__
#include "os/backend_linux.c"
#else
#include "os/backend_darwin.c"
#endif

static void *unused(void *arg)
{
    return arg;
}

int main(void)
{
    int spawn = rt_host_spawn_worker(unused, NULL, NULL);
    int mask = rt_host_sigprocmask(0, NULL, NULL);
    if (spawn != -11 || mask != -22) {
        fprintf(stderr, "pthread errors: create=%d mask=%d, expected -11 and -22\n",
                spawn, mask);
        return 1;
    }
    puts("PTHREAD-ERRORS OK");
    return 0;
}
