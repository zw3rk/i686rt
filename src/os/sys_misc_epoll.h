/*
 * Native epoll records shared by syscall conversion and backend tests.
 * Copyright 2026 Moritz Angermann <moritz@zw3rk.com>, zw3rk pte. ltd.
 * SPDX-License-Identifier: Apache-2.0
 */
#ifndef I686_SYS_MISC_EPOLL_H
#define I686_SYS_MISC_EPOLL_H

#include <stddef.h>
#include <stdint.h>

#ifdef __linux__
#include <sys/epoll.h>
typedef struct epoll_event i686_host_epoll_event_t;
#else
/* Darwin's kqueue adapter exposes the aligned Linux arm64 layout. */
typedef struct {
    uint32_t events;
    uint32_t pad;
    union { uint64_t u64; } data;
} i686_host_epoll_event_t;
_Static_assert(sizeof(i686_host_epoll_event_t) == 16, "Darwin epoll stride");
_Static_assert(offsetof(i686_host_epoll_event_t, data) == 8, "Darwin epoll cookie");
#endif

#endif
