/*
 * Normalize timed backend waits to one deadline on the selected clock.
 * Copyright 2026 Moritz Angermann <moritz@zw3rk.com>, zw3rk pte. ltd.
 * SPDX-License-Identifier: Apache-2.0
 */
#ifndef I686_BACKEND_FUTEX_TIME_H
#define I686_BACKEND_FUTEX_TIME_H

#include "os/host_errno.h"
#include <errno.h>
#include <stdint.h>
#include <time.h>

/* All supported hosts use signed 64-bit time_t. Saturate long durations
 * before addition so even the largest valid time64 timeout stays finite. */
static inline int futex_deadline(const struct timespec *timeout, int absolute,
                                 clockid_t clock_id, struct timespec *deadline)
{
    if (timeout->tv_sec < 0 || timeout->tv_nsec < 0 ||
        timeout->tv_nsec >= 1000000000L)
        return -EINVAL;
    if (absolute) {
        *deadline = *timeout;
        return 0;
    }
    struct timespec now;
    if (clock_gettime(clock_id, &now) != 0) return i686_host_error(errno);
    long ns = now.tv_nsec + timeout->tv_nsec;
    int carry = ns >= 1000000000L;
    if (now.tv_sec > INT64_MAX - timeout->tv_sec - carry) {
        *deadline = (struct timespec){INT64_MAX, 999999999L};
    } else {
        deadline->tv_sec = now.tv_sec + timeout->tv_sec + carry;
        deadline->tv_nsec = ns - carry * 1000000000L;
    }
    return 0;
}

#endif
