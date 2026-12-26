/*
 * src/os/backend_darwin_net.c - Darwin net, epoll, futex, clocks (contract sections 6-7) (Wave U3, lane u3-i686)
 *
 * Copyright 2026 Moritz Angermann <moritz@zw3rk.com>, zw3rk pte. ltd.
 * SPDX-License-Identifier: Apache-2.0
 *
 * Split from backend_darwin.c for the <= 900-line rule; same guard.
 * Curated C11, no VLAs, no x18 (pure C11 file).
 */

#if defined(__APPLE__)

#if !defined(_DARWIN_C_SOURCE)
#define _DARWIN_C_SOURCE 1
#endif

#include "i686rt.h"
#include "os/host_errno.h"
#include "os/backend.h"
#include "os/backend_futex_time.h"
#include "os/darwin_futex.h"

#include <errno.h>
#include <fcntl.h>
#include <limits.h>
#include <pthread.h>
#include <signal.h>
#include <stdlib.h>
#include <string.h>
#include <sys/event.h>
#include <sys/mman.h>
#include <sys/socket.h>
#include <sys/stat.h>
#include <sys/time.h>
#include <sys/types.h>
#include <sys/uio.h>
#include <sys/wait.h>
#include <time.h>
#include <unistd.h>
#include <poll.h>
#include <netinet/in.h>
#include <netinet/tcp.h>
#include "os/darwin_socket.h"

/* libSystem ulock SPI (no public header; signatures verified by probe). */
extern int __ulock_wait(uint32_t operation, void *addr, uint64_t value,
                        uint32_t timeout);
extern int __ulock_wake(uint32_t operation, void *addr, uint64_t wake_value);

#define I686_UL_COMPARE_AND_WAIT 1u

/* Lease check: bail out before sleeping when a signal already landed.
 * (One static copy per backend TU; see backend.h section 4.) */
static bool lease_valid(const rt_worker_sync_t *ws, uint32_t expected_seq)
{
    return ws == NULL || atomic_load(&ws->sig_seq) == expected_seq;
}

/* I686-R5-10: readiness wait shared from backend_darwin_io.c
 * (i686_darwin_wait_fd, declared in backend.h). */

int64_t rt_host_socket(int linux_domain, int linux_type, int protocol)
{
    int domain = darwin_domain(linux_domain);
    if (domain < 0) return domain;
    int fd = socket(domain, linux_type & 0xff, protocol);
    if (fd < 0) {
        return (int64_t)i686_host_error(errno);
    }
    if ((linux_type & 02000000) != 0) { /* SOCK_CLOEXEC */
        (void)fcntl(fd, F_SETFD, FD_CLOEXEC);
    }
    if ((linux_type & 04000) != 0) { /* SOCK_NONBLOCK */
        (void)fcntl(fd, F_SETFL, O_NONBLOCK);
    }
    return (int64_t)fd;
}

int64_t rt_host_socketpair(int linux_domain, int linux_type, int protocol,
                           int sv[2])
{
    int domain = darwin_domain(linux_domain);
    if (domain < 0) return domain;
    if (socketpair(domain, linux_type & 0xff, protocol, sv) != 0) {
        return (int64_t)i686_host_error(errno);
    }
    /* I686-R12-4: mirror the SOCK_CLOEXEC/SOCK_NONBLOCK handling of
     * rt_host_socket on both ends of the pair. */
    if ((linux_type & 02000000) != 0) { /* SOCK_CLOEXEC */
        (void)fcntl(sv[0], F_SETFD, FD_CLOEXEC);
        (void)fcntl(sv[1], F_SETFD, FD_CLOEXEC);
    }
    if ((linux_type & 04000) != 0) { /* SOCK_NONBLOCK */
        int f0 = fcntl(sv[0], F_GETFL);
        int f1 = fcntl(sv[1], F_GETFL);
        (void)fcntl(sv[0], F_SETFL, ((f0 < 0) ? 0 : f0) | O_NONBLOCK);
        (void)fcntl(sv[1], F_SETFL, ((f1 < 0) ? 0 : f1) | O_NONBLOCK);
    }
    return 0;
}

int64_t rt_host_bind(int fd, const void *linux_addr, uint32_t addrlen)
{
    struct sockaddr_storage addr;
    int err = darwin_address(&addr, linux_addr, addrlen);
    if (err) return err;
    return (bind(fd, (struct sockaddr *)&addr, (socklen_t)addrlen) == 0) ? 0 : (int64_t)i686_host_error(errno);
}

int64_t rt_host_connect(int fd, const void *linux_addr, uint32_t addrlen,
                        rt_worker_sync_t *ws, uint32_t expected_seq)
{
    struct sockaddr_storage addr;
    int err = darwin_address(&addr, linux_addr, addrlen);
    if (err) return err;
    if (!lease_valid(ws, expected_seq)) return -EINTR;
    int rc = connect(fd, (struct sockaddr *)&addr, (socklen_t)addrlen);
    return (rc == 0) ? 0 : (int64_t)i686_host_error(errno);
}

int64_t rt_host_listen(int fd, int backlog)
{
    return (listen(fd, backlog) == 0) ? 0 : (int64_t)i686_host_error(errno);
}

static int export_address(void *dst, uint32_t *capacity,
                          struct sockaddr_storage *addr, socklen_t len)
{
    if (!capacity || (!dst && *capacity)) return -EFAULT;
    if (len > sizeof *addr) return -EINVAL;
    linux_address(addr, len);
    size_t n = *capacity < len ? *capacity : len;
    if (n) memcpy(dst, addr, n);
    *capacity = len;
    return 0;
}

int64_t rt_host_accept4(int fd, void *linux_addr_out, uint32_t *addrlen_inout,
                        int linux_flags, rt_worker_sync_t *ws,
                        uint32_t expected_seq)
{
    int w = i686_darwin_wait_fd(fd, 0, ws, expected_seq, 30000);
    int cfd;
    struct sockaddr_storage addr = {0};
    socklen_t len = sizeof addr;
    if (w < 0) {
        return (int64_t)w;
    }
    if (w == 0) {
        return -EINTR;
    }
    cfd = accept(fd, linux_addr_out ? (struct sockaddr *)&addr : NULL, linux_addr_out ? &len : NULL);
    if (cfd < 0) {
        return (int64_t)i686_host_error(errno);
    }
    /* I686-R12-4: mirror the SOCK_CLOEXEC/SOCK_NONBLOCK handling of
     * rt_host_socket on the accepted fd. */
    if ((linux_flags & 02000000) != 0) { /* SOCK_CLOEXEC */
        (void)fcntl(cfd, F_SETFD, FD_CLOEXEC);
    }
    if ((linux_flags & 04000) != 0) { /* SOCK_NONBLOCK */
        int fl = fcntl(cfd, F_GETFL);
        (void)fcntl(cfd, F_SETFL, ((fl < 0) ? 0 : fl) | O_NONBLOCK);
    }
    if (linux_addr_out) {
        int rc = export_address(linux_addr_out, addrlen_inout, &addr, len);
        if (rc) {
            close(cfd);
            return rc;
        }
    }
    return (int64_t)cfd;
}

int64_t rt_host_sendto(int fd, const void *buf, size_t len, int linux_flags,
                       const void *linux_dest_addr, uint32_t addrlen,
                       rt_worker_sync_t *ws, uint32_t expected_seq)
{
    struct sockaddr_storage addr;
    if (linux_dest_addr) {
        int rc = darwin_address(&addr, linux_dest_addr, addrlen);
        if (rc) return rc;
    }
    if (!lease_valid(ws, expected_seq)) return -EINTR;
    int w = (linux_flags & 0x40) ? 1 : i686_darwin_wait_fd(fd, 1, ws, expected_seq, 30000);
    ssize_t n;
    if (w < 0) {
        return (int64_t)w;
    }
    if (w == 0) {
        return -EINTR;
    }
    n = sendto(fd, buf, len, darwin_message_flags(linux_flags),
               linux_dest_addr ? (struct sockaddr *)&addr : NULL, linux_dest_addr ? addrlen : 0);
    return (n < 0) ? (int64_t)i686_host_error(errno) : (int64_t)n;
}

int64_t rt_host_recvfrom(int fd, void *buf, size_t len, int linux_flags,
                         void *linux_src_addr_out, uint32_t *addrlen_inout,
                         rt_worker_sync_t *ws, uint32_t expected_seq)
{
    if (!lease_valid(ws, expected_seq)) return -EINTR;
    int w = (linux_flags & 0x40) ? 1 : i686_darwin_wait_fd(fd, 0, ws, expected_seq, 30000);
    ssize_t n;
    struct sockaddr_storage addr = {0};
    socklen_t len2 = sizeof addr;
    if (w < 0) {
        return (int64_t)w;
    }
    if (w == 0) {
        return -EINTR;
    }
    n = recvfrom(fd, buf, len, darwin_message_flags(linux_flags),
                 linux_src_addr_out ? (struct sockaddr *)&addr : NULL,
                 linux_src_addr_out ? &len2 : NULL);
    if (n < 0) {
        return (int64_t)i686_host_error(errno);
    }
    if (linux_src_addr_out) {
        int rc = export_address(linux_src_addr_out, addrlen_inout, &addr, len2);
        if (rc) return rc;
    }
    return (int64_t)n;
}

int64_t rt_host_getsockname(int fd, void *linux_addr_out, uint32_t *addrlen_inout)
{
    struct sockaddr_storage addr = {0};
    socklen_t len = sizeof addr;
    if (getsockname(fd, (struct sockaddr *)&addr, &len)) return i686_host_error(errno);
    return export_address(linux_addr_out, addrlen_inout, &addr, len);
}

int64_t rt_host_getpeername(int fd, void *linux_addr_out, uint32_t *addrlen_inout)
{
    struct sockaddr_storage addr = {0};
    socklen_t len = sizeof addr;
    if (getpeername(fd, (struct sockaddr *)&addr, &len)) return i686_host_error(errno);
    return export_address(linux_addr_out, addrlen_inout, &addr, len);
}

/* Only pass options with a known native layout. Old timeouts have already
 * been widened by the compat syscall layer. New ones carry two i64s. */
static int socket_option(int *level, int name)
{
    switch (*level) {
    case 1:
        *level = SOL_SOCKET;
        switch (name) {
        case 1: return SO_DEBUG;
        case 2: return SO_REUSEADDR;
        case 3: return SO_TYPE;
        case 4: return SO_ERROR;
        case 5: return SO_DONTROUTE;
        case 6: return SO_BROADCAST;
        case 7: return SO_SNDBUF;
        case 8: return SO_RCVBUF;
        case 9: return SO_KEEPALIVE;
        case 10: return SO_OOBINLINE;
        case 13: return SO_LINGER;
        case 15: return SO_REUSEPORT;
        case 18: return SO_RCVLOWAT;
        case 19: return SO_SNDLOWAT;
        case 20: case 66: return SO_RCVTIMEO;
        case 21: case 67: return SO_SNDTIMEO;
        case 30: return SO_ACCEPTCONN;
        }
        break;
    case 0:
        *level = IPPROTO_IP;
        switch (name) {
        case 1: return IP_TOS;
        case 2: return IP_TTL;
        case 8: return IP_PKTINFO;
        case 32: return IP_MULTICAST_IF;
        case 35: return IP_ADD_MEMBERSHIP;
        case 36: return IP_DROP_MEMBERSHIP;
        }
        break;
    case 6:
        *level = IPPROTO_TCP;
        switch (name) {
        case 1: return TCP_NODELAY;
        case 2: return TCP_MAXSEG;
        case 4: return TCP_KEEPALIVE;
        case 5: return TCP_KEEPINTVL;
        case 6: return TCP_KEEPCNT;
        }
        break;
    case 41:
        *level = IPPROTO_IPV6;
        switch (name) {
        case 16: return IPV6_UNICAST_HOPS;
        case 17: return IPV6_MULTICAST_IF;
        case 18: return IPV6_MULTICAST_HOPS;
        case 19: return IPV6_MULTICAST_LOOP;
        case 20: return IPV6_JOIN_GROUP;
        case 21: return IPV6_LEAVE_GROUP;
        case 26: return IPV6_V6ONLY;
        }
        break;
    }
    return -92; /* ENOPROTOOPT */
}

int64_t rt_host_setsockopt(int fd, int level, int name, const void *value, uint32_t len)
{
    int opt = socket_option(&level, name);
    if (opt < 0) return opt;
    struct timeval tv = {0};
    if (level == SOL_SOCKET && (name == 66 || name == 67)) {
        int64_t pair[2];
        if (!value || len < sizeof pair) return -EINVAL;
        memcpy(pair, value, sizeof pair);
        if (pair[1] < 0 || pair[1] >= 1000000) return -EDOM;
        tv.tv_sec = pair[0] < 0 ? 0 : pair[0];
        tv.tv_usec = (suseconds_t)pair[1];
        value = &tv;
        len = sizeof tv;
    }
    return setsockopt(fd, level, opt, value, len) ? i686_host_error(errno) : 0;
}

int64_t rt_host_getsockopt(int fd, int level, int name, void *value, uint32_t *capacity)
{
    int opt = socket_option(&level, name);
    if (opt < 0) return opt;
    if (!capacity || (!value && *capacity)) return -EFAULT;
    union { int number; struct timeval tv; int64_t pair[2]; } data = {0};
    socklen_t len = sizeof data;
    if (getsockopt(fd, level, opt, &data, &len)) return i686_host_error(errno);
    if (level == SOL_SOCKET && opt == SO_ERROR) data.number = -i686_host_error(data.number);
    if (level == SOL_SOCKET && (name == 66 || name == 67)) {
        struct timeval tv = data.tv;
        data.pair[0] = tv.tv_sec;
        data.pair[1] = tv.tv_usec;
    }
    if (len > sizeof data) return -EINVAL;
    if (len > *capacity) len = *capacity;
    if (len) memcpy(value, &data, len);
    *capacity = len;
    return 0;
}

int64_t rt_host_shutdown(int fd, int how)
{
    return (shutdown(fd, how) == 0) ? 0 : (int64_t)i686_host_error(errno);
}

/* ppoll scratch: bounded copy so the wake pipe can join the set
 * without a VLA (Curated C11) and without touching caller memory. */
#define I686_PPOLL_MAX 64

int64_t rt_host_ppoll(void *linux_pollfds, size_t nfds,
                      const struct timespec *rel_timeout,
                      const uint64_t *linux_sigmask, rt_worker_sync_t *ws,
                      uint32_t expected_seq)
{
    /* Darwin has no atomic sigmask-swap poll; swap around poll instead
     * (documented approximation; the wake pipe still breaks the wait). */
    struct pollfd copy[I686_PPOLL_MAX + 1];
    struct pollfd *pf = linux_pollfds;
    nfds_t n = (nfds_t)nfds;
    uint64_t old;
    int have_mask = 0;
    int ms = -1;
    int rc;
    size_t i;
    if (linux_sigmask != NULL) {
        rc = rt_host_sigprocmask(2, linux_sigmask, &old);
        if (rc < 0) return rc;
        have_mask = 1;
    }
    if (rel_timeout != NULL) {
        uint64_t us = (uint64_t)rel_timeout->tv_sec * 1000000u +
                      (uint64_t)rel_timeout->tv_nsec / 1000u;
        ms = (us > (uint64_t)INT_MAX) ? INT_MAX : (int)(us / 1000u);
    }
    if (ws != NULL && ws->wake_pipe_rd >= 0 && nfds <= I686_PPOLL_MAX) {
        for (i = 0u; i < nfds; i++) {
            copy[i] = pf[i];
        }
        copy[nfds].fd = ws->wake_pipe_rd;
        copy[nfds].events = POLLIN;
        copy[nfds].revents = 0;
        pf = copy;
        n = (nfds_t)(nfds + 1u);
    }
    rc = poll(pf, n, ms);
    if (pf == copy) {
        for (i = 0u; i < nfds; i++) {
            ((struct pollfd *)linux_pollfds)[i].revents = copy[i].revents;
        }
        if (rc > 0 && (copy[nfds].revents & POLLIN) != 0) {
            rc--; /* the wake pipe itself is not a guest event */
        }
    }
    if (have_mask != 0) {
        int saved = errno;
        (void)rt_host_sigprocmask(2, &old, NULL);
        errno = saved;
    }
    if (rc < 0) {
        return (int64_t)i686_host_error(errno);
    }
    if (!lease_valid(ws, expected_seq)) {
        return -EINTR;
    }
    return (int64_t)rc;
}

/* A zero ulock duration means forever. Distinguish expiry before the
 * syscall and round every positive fraction up to a full microsecond. */
static int futex_remaining_us(clockid_t clk, const struct timespec *deadline,
                              uint32_t *us)
{
    struct timespec now;
    if (clock_gettime(clk, &now) != 0) return i686_host_error(errno);
    if (deadline->tv_sec < now.tv_sec ||
        (deadline->tv_sec == now.tv_sec && deadline->tv_nsec <= now.tv_nsec))
        return i686_host_error(ETIMEDOUT);
    uint64_t sec = (uint64_t)deadline->tv_sec - (uint64_t)now.tv_sec;
    long ns = deadline->tv_nsec - now.tv_nsec;
    if (ns < 0) {
        --sec;
        ns += 1000000000L;
    }
    if (sec > UINT32_MAX / 1000000U) {
        *us = UINT32_MAX;
    } else {
        uint64_t duration = sec * 1000000U + (uint64_t)(ns + 999L) / 1000U;
        *us = duration > UINT32_MAX ? UINT32_MAX : (uint32_t)duration;
    }
    return 0;
}

/* One private wait word per sleeper. Queue membership, comparison and
 * changes of key are serialized. A wake that wins before __ulock_wait
 * changes the word, so the subsequent sleep cannot miss it. */
struct darwin_waiter {
    struct darwin_waiter *next;
    rt_futex_key_t key;
    uint32_t mask;
    _Atomic uint32_t signaled;
};

static _Atomic uint32_t queue_lock;
static struct darwin_waiter *waiters;

void i686_darwin_futex_fork_child(void)
{
    /* Other threads' stack records no longer exist in the child. */
    waiters = NULL;
    atomic_store(&queue_lock, 0);
}

static rt_futex_key_t futex_key(_Atomic uint32_t *addr, const rt_futex_key_t *key)
{
    rt_futex_key_t k = key ? *key : (rt_futex_key_t){.kind = RT_FUTEX_KEY_PRIVATE};
    if (k.kind == RT_FUTEX_KEY_PRIVATE) k.offset = (uintptr_t)addr;
    return k;
}

static bool same_futex(rt_futex_key_t a, rt_futex_key_t b)
{
    return a.kind == b.kind && a.owner_id == b.owner_id &&
           a.mount_id == b.mount_id && a.offset == b.offset;
}

int64_t rt_host_futex_wait_bitset(_Atomic uint32_t *addr, const rt_futex_key_t *key,
                                  uint32_t value, const struct timespec *timeout,
                                  int is_abs_timeout, int clock_realtime,
                                  uint32_t bitset, rt_worker_sync_t *ws,
                                  uint32_t expected_seq)
{
    struct timespec deadline;
    clockid_t clk = clock_realtime ? CLOCK_REALTIME : CLOCK_MONOTONIC;
    if (!bitset) return -EINVAL;
    if (timeout) {
        int err = futex_deadline(timeout, is_abs_timeout, clk, &deadline);
        if (err) return err;
    }
    if (key && key->kind != RT_FUTEX_KEY_PRIVATE)
        return i686_shared_wait(addr, NULL, key, value, bitset, clk,
                                timeout ? &deadline : NULL, ws, expected_seq);
    struct darwin_waiter w = {.key = futex_key(addr, key), .mask = bitset};
    i686_spin_lock(&queue_lock);
    if (atomic_load(addr) != value) {
        i686_spin_unlock(&queue_lock);
        return i686_host_error(EAGAIN);
    }
    struct darwin_waiter **link = &waiters;
    while (*link) link = &(*link)->next;
    *link = &w;
    i686_spin_unlock(&queue_lock);

    int result = 0;
    if (ws) atomic_store(&ws->ulock_wait_addr, (uintptr_t)&w.signaled);
    while (!atomic_load(&w.signaled)) {
        uint32_t us = 0;
        if (timeout) {
            result = futex_remaining_us(clk, &deadline, &us);
            if (result) break;
        }
        if (!lease_valid(ws, expected_seq)) break;
        if (__ulock_wait(I686_UL_COMPARE_AND_WAIT, &w.signaled, 0, us) < 0) {
            if (timeout && errno == ETIMEDOUT) continue;
            result = i686_host_error(errno);
            break;
        }
    }
    if (ws) atomic_store(&ws->ulock_wait_addr, 0);
    i686_spin_lock(&queue_lock);
    link = &waiters;
    while (*link != &w) link = &(*link)->next;
    *link = w.next;
    if (atomic_load(&w.signaled)) result = 0;
    i686_spin_unlock(&queue_lock);
    return lease_valid(ws, expected_seq) ? result : -EINTR;
}

static int64_t wake_or_move(_Atomic uint32_t *addr, rt_futex_key_t from,
                            uint32_t mask, int wakes, const rt_futex_key_t *to,
                            int moves, const uint32_t *cmp)
{
    if (!mask || wakes < 0 || moves < 0) return -EINVAL;
    if (from.kind != RT_FUTEX_KEY_PRIVATE)
        return i686_shared_wake(addr, NULL, &from, mask, wakes, to, moves, cmp);
    int64_t count = 0;
    i686_spin_lock(&queue_lock);
    if (cmp && atomic_load(addr) != *cmp) {
        i686_spin_unlock(&queue_lock);
        return i686_host_error(EAGAIN);
    }
    for (struct darwin_waiter *w = waiters; w && (wakes || moves); w = w->next) {
        if (!same_futex(w->key, from) || !(mask & w->mask) ||
            atomic_load(&w->signaled)) continue;
        if (wakes) {
            --wakes;
            atomic_store(&w->signaled, 1);
            /* ENOENT means the waiter has not entered the kernel yet. */
            while (__ulock_wake(I686_UL_COMPARE_AND_WAIT, &w->signaled, 0) < 0 &&
                   errno == EINTR) {}
        } else {
            --moves;
            w->key = *to;
        }
        ++count;
    }
    i686_spin_unlock(&queue_lock);
    return count;
}

int64_t rt_host_futex_wake_bitset(_Atomic uint32_t *addr, const rt_futex_key_t *key,
                                  int count, uint32_t bitset)
{
    return wake_or_move(addr, futex_key(addr, key), bitset, count, NULL, 0, NULL);
}

int64_t rt_host_futex_requeue(_Atomic uint32_t *src, const rt_futex_key_t *key1,
                              int wake_count, _Atomic uint32_t *dst,
                              const rt_futex_key_t *key2, int requeue_count,
                              const uint32_t *cmp)
{
    rt_futex_key_t to = futex_key(dst, key2);
    return wake_or_move(src, futex_key(src, key1), UINT32_MAX, wake_count,
                        &to, requeue_count, cmp);
}

int64_t rt_host_clock_gettime(int linux_clk_id, struct timespec *tp)
{
    clockid_t clk = CLOCK_REALTIME;
    if (linux_clk_id == 1) { /* CLOCK_MONOTONIC */
        clk = CLOCK_MONOTONIC;
    }
    return (clock_gettime(clk, tp) == 0) ? 0 : (int64_t)i686_host_error(errno);
}

int64_t rt_host_clock_getres(int linux_clk_id, struct timespec *res)
{
    clockid_t clk = CLOCK_REALTIME;
    if (linux_clk_id == 1) {
        clk = CLOCK_MONOTONIC;
    }
    return (clock_getres(clk, res) == 0) ? 0 : (int64_t)i686_host_error(errno);
}

int64_t rt_host_clock_nanosleep(int linux_clk_id, int linux_flags,
                                const struct timespec *req, struct timespec *rem,
                                rt_worker_sync_t *ws, uint32_t expected_seq)
{
    int kq;
    struct kevent kev;
    struct kevent out;
    struct timespec ts;
    int rc;
    (void)linux_clk_id;
    (void)linux_flags;
    (void)rem;
    if (!lease_valid(ws, expected_seq)) {
        return -EINTR;
    }
    kq = (ws != NULL && ws->kqueue_fd >= 0) ? ws->kqueue_fd : kqueue();
    ts = *req;
    EV_SET(&kev, 1, EVFILT_TIMER, EV_ADD | EV_ONESHOT, NOTE_NSECONDS,
           (intptr_t)((int64_t)ts.tv_sec * 1000000000L + (int64_t)ts.tv_nsec),
           NULL);
    if (ws != NULL && ws->wake_pipe_rd >= 0) {
        struct kevent kev2;
        EV_SET(&kev2, (uintptr_t)ws->wake_pipe_rd, EVFILT_READ, EV_ADD, 0, 0,
               NULL);
        (void)kevent(kq, &kev2, 1, NULL, 0, NULL);
    }
    rc = kevent(kq, &kev, 1, &out, 1, NULL);
    if (kq != ((ws != NULL) ? ws->kqueue_fd : -1)) {
        (void)close(kq);
    }
    if (rc < 0) {
        return (int64_t)i686_host_error(errno);
    }
    if (!lease_valid(ws, expected_seq)) {
        return -EINTR;
    }
    return 0;
}

int64_t rt_host_getrandom(void *buf, size_t buflen, unsigned int linux_flags)
{
    (void)linux_flags;
    arc4random_buf(buf, buflen);
    return (int64_t)buflen;
}


#else /* !defined(__APPLE__) */

typedef int i686_rt_darwin_absent;

#endif
