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
#include "os/sys_misc_epoll.h"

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

/* libSystem ulock SPI (no public header; signatures verified by probe). */
extern int __ulock_wait(uint32_t operation, void *addr, uint64_t value,
                        uint32_t timeout);
extern int __ulock_wake(uint32_t operation, void *addr, uint64_t wake_value);

#define I686_UL_COMPARE_AND_WAIT 1u

/* Linux epoll constants mirrored for the kqueue emulation. */
#define I686_EPOLLIN 0x001u
#define I686_EPOLLOUT 0x004u
#define I686_EPOLLERR 0x008u
#define I686_EPOLLHUP 0x010u
#define I686_EPOLL_CTL_ADD 1
#define I686_EPOLL_CTL_DEL 2
#define I686_EPOLL_CTL_MOD 3
#define I686_EPOLL_MAX 64

typedef struct {
    int used;
    int fd;
    uint32_t events;
    uint64_t data;
} i686_epoll_slot_t;

typedef struct {
    int kq;
    unsigned refs;
    _Atomic uint32_t lock;
    unsigned cursor;
    i686_epoll_slot_t slots[I686_EPOLL_MAX];
} i686_epoll_set_t;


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
    int fd = socket(linux_domain, linux_type & 0xff, protocol);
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
    if (socketpair(linux_domain, linux_type & 0xff, protocol, sv) != 0) {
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
    return (bind(fd, linux_addr, (socklen_t)addrlen) == 0) ? 0 : (int64_t)i686_host_error(errno);
}

int64_t rt_host_connect(int fd, const void *linux_addr, uint32_t addrlen,
                        rt_worker_sync_t *ws, uint32_t expected_seq)
{
    int w = i686_darwin_wait_fd(fd, 1, ws, expected_seq, 30000);
    int rc;
    if (w < 0) {
        return (int64_t)w;
    }
    if (w == 0) {
        return -EINTR;
    }
    rc = connect(fd, linux_addr, (socklen_t)addrlen);
    return (rc == 0) ? 0 : (int64_t)i686_host_error(errno);
}

int64_t rt_host_listen(int fd, int backlog)
{
    return (listen(fd, backlog) == 0) ? 0 : (int64_t)i686_host_error(errno);
}

int64_t rt_host_accept4(int fd, void *linux_addr_out, uint32_t *addrlen_inout,
                        int linux_flags, rt_worker_sync_t *ws,
                        uint32_t expected_seq)
{
    int w = i686_darwin_wait_fd(fd, 0, ws, expected_seq, 30000);
    int cfd;
    socklen_t len = (addrlen_inout != NULL) ? (socklen_t)*addrlen_inout : 0u;
    if (w < 0) {
        return (int64_t)w;
    }
    if (w == 0) {
        return -EINTR;
    }
    cfd = accept(fd, linux_addr_out, (addrlen_inout != NULL) ? &len : NULL);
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
    if (addrlen_inout != NULL) {
        *addrlen_inout = (uint32_t)len;
    }
    return (int64_t)cfd;
}

int64_t rt_host_sendto(int fd, const void *buf, size_t len, int linux_flags,
                       const void *linux_dest_addr, uint32_t addrlen,
                       rt_worker_sync_t *ws, uint32_t expected_seq)
{
    int w = i686_darwin_wait_fd(fd, 1, ws, expected_seq, 30000);
    ssize_t n;
    if (w < 0) {
        return (int64_t)w;
    }
    if (w == 0) {
        return -EINTR;
    }
    n = sendto(fd, buf, len, linux_flags, linux_dest_addr, (socklen_t)addrlen);
    return (n < 0) ? (int64_t)i686_host_error(errno) : (int64_t)n;
}

int64_t rt_host_recvfrom(int fd, void *buf, size_t len, int linux_flags,
                         void *linux_src_addr_out, uint32_t *addrlen_inout,
                         rt_worker_sync_t *ws, uint32_t expected_seq)
{
    int w = i686_darwin_wait_fd(fd, 0, ws, expected_seq, 30000);
    ssize_t n;
    socklen_t len2 = (addrlen_inout != NULL) ? (socklen_t)*addrlen_inout : 0u;
    if (w < 0) {
        return (int64_t)w;
    }
    if (w == 0) {
        return -EINTR;
    }
    n = recvfrom(fd, buf, len, linux_flags, linux_src_addr_out,
                 (addrlen_inout != NULL) ? &len2 : NULL);
    if (n < 0) {
        return (int64_t)i686_host_error(errno);
    }
    if (addrlen_inout != NULL) {
        *addrlen_inout = (uint32_t)len2;
    }
    return (int64_t)n;
}

int64_t rt_host_getsockname(int fd, void *linux_addr_out, uint32_t *addrlen_inout)
{
    socklen_t len = (socklen_t)*addrlen_inout;
    int rc = getsockname(fd, linux_addr_out, &len);
    if (rc != 0) {
        return (int64_t)i686_host_error(errno);
    }
    *addrlen_inout = (uint32_t)len;
    return 0;
}

int64_t rt_host_getpeername(int fd, void *linux_addr_out, uint32_t *addrlen_inout)
{
    socklen_t len = (socklen_t)*addrlen_inout;
    int rc = getpeername(fd, linux_addr_out, &len);
    if (rc != 0) {
        return (int64_t)i686_host_error(errno);
    }
    *addrlen_inout = (uint32_t)len;
    return 0;
}

int64_t rt_host_setsockopt(int fd, int linux_level, int linux_optname,
                           const void *optval, uint32_t optlen)
{
    int rc = setsockopt(fd, linux_level, linux_optname, optval, (socklen_t)optlen);
    return (rc == 0) ? 0 : (int64_t)i686_host_error(errno);
}

int64_t rt_host_getsockopt(int fd, int linux_level, int linux_optname,
                           void *optval, uint32_t *optlen_inout)
{
    socklen_t len = (socklen_t)*optlen_inout;
    int rc = getsockopt(fd, linux_level, linux_optname, optval, &len);
    if (rc != 0) {
        return (int64_t)i686_host_error(errno);
    }
    *optlen_inout = (uint32_t)len;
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

int64_t rt_host_epoll_create1(int linux_flags)
{
    i686_epoll_set_t *set;
    (void)linux_flags;
    set = calloc(1u, sizeof(*set));
    if (set == NULL) {
        return -ENOMEM;
    }
    set->kq = kqueue();
    if (set->kq < 0) {
        int e = errno;
        free(set);
        return i686_host_error(e);
    }
    return (int64_t)(intptr_t)set; /* opaque handle, not a host fd */
}

/* The backing descriptor is never exposed as an integer cast of a
 * pointer. Each guest alias owns a reference, as does each active ctl
 * or wait. The descriptor mutex is never held across kevent. */
typedef struct epoll_fd {
    int fd;
    i686_epoll_set_t *set;
    struct epoll_fd *next;
} epoll_fd_t;

static pthread_mutex_t fd_lock = PTHREAD_MUTEX_INITIALIZER;
static epoll_fd_t *epoll_fds;

static epoll_fd_t **lookup_fd(int fd)
{
    epoll_fd_t **p = &epoll_fds;
    while (*p && (*p)->fd != fd) p = &(*p)->next;
    return p;
}

static void drop_ref(i686_epoll_set_t *set)
{
    if (--set->refs == 0) {
        (void)close(set->kq);
        free(set);
    }
}

static void drop_alias(int fd)
{
    epoll_fd_t **p = lookup_fd(fd);
    if (*p) {
        epoll_fd_t *old = *p;
        *p = old->next;
        drop_ref(old->set);
        free(old);
    }
}

int64_t i686_epoll_acquire(int fd)
{
    pthread_mutex_lock(&fd_lock);
    epoll_fd_t *slot = *lookup_fd(fd);
    int64_t handle;
    if (slot) {
        ++slot->set->refs;
        handle = (int64_t)(intptr_t)slot->set;
    } else {
        handle = fcntl(fd, F_GETFD) < 0 ? -EBADF : -EINVAL;
    }
    pthread_mutex_unlock(&fd_lock);
    return handle;
}

void i686_epoll_release(int64_t handle)
{
    pthread_mutex_lock(&fd_lock);
    drop_ref((i686_epoll_set_t *)(intptr_t)handle);
    pthread_mutex_unlock(&fd_lock);
}

int i686_fd_close(int fd)
{
    pthread_mutex_lock(&fd_lock);
    drop_alias(fd);
    int rc = close(fd) ? i686_host_error(errno) : 0;
    pthread_mutex_unlock(&fd_lock);
    return rc;
}

int i686_fd_dup(int from, int to, int command)
{
    pthread_mutex_lock(&fd_lock);
    epoll_fd_t *src = *lookup_fd(from);
    epoll_fd_t *copy = src ? malloc(sizeof *copy) : NULL;
    int result;
    if (src && !copy) result = -ENOMEM;
    else {
        result = command < 0 ? dup2(from, to) : fcntl(from, command, to);
        if (result < 0) result = i686_host_error(errno);
        else if (result != from) {
            drop_alias(result);
            if (copy) {
                ++src->set->refs;
                *copy = (epoll_fd_t){result, src->set, epoll_fds};
                epoll_fds = copy;
                copy = NULL;
            }
        }
    }
    free(copy);
    pthread_mutex_unlock(&fd_lock);
    return result;
}

int i686_epoll_open(int flags)
{
    int64_t handle = rt_host_epoll_create1(flags);
    if (handle < 0) return (int)handle;
    i686_epoll_set_t *set = (i686_epoll_set_t *)(intptr_t)handle;
    epoll_fd_t *slot = malloc(sizeof *slot);
    if (!slot) {
        close(set->kq);
        free(set);
        return -ENOMEM;
    }
    pthread_mutex_lock(&fd_lock);
    int fd = fcntl(set->kq, flags ? F_DUPFD_CLOEXEC : F_DUPFD, 0);
    if (fd < 0) {
        fd = i686_host_error(errno);
        close(set->kq);
        free(set);
        free(slot);
    } else {
        set->refs = 1;
        *slot = (epoll_fd_t){fd, set, epoll_fds};
        epoll_fds = slot;
    }
    pthread_mutex_unlock(&fd_lock);
    return fd;
}

static i686_epoll_slot_t *epoll_find(i686_epoll_set_t *set, int fd)
{
    size_t i;
    for (i = 0u; i < I686_EPOLL_MAX; i++) {
        if (set->slots[i].used != 0 && set->slots[i].fd == fd) {
            return &set->slots[i];
        }
    }
    return NULL;
}

static int epoll_filter(int kq, int fd, i686_epoll_slot_t *slot,
                        uint32_t bit, uint32_t mask)
{
    struct kevent change;
    int filter = bit == I686_EPOLLIN ? EVFILT_READ : EVFILT_WRITE;
    EV_SET(&change, (uintptr_t)fd, filter, (mask & bit) ? EV_ADD : EV_DELETE,
           0, 0, slot);
    if (!kevent(kq, &change, 1, NULL, 0, NULL)) return 0;
    if (!(mask & bit) && errno == ENOENT) return 0;
    return i686_host_error(errno);
}

static int epoll_update(i686_epoll_set_t *set, int op, int fd,
                        const i686_host_epoll_event_t *ev)
{
    i686_epoll_slot_t *slot = epoll_find(set, fd);
    if (op == I686_EPOLL_CTL_ADD) {
        if (slot) return -EEXIST;
        for (unsigned i = 0; i < I686_EPOLL_MAX; ++i) {
            if (!set->slots[i].used) {
                slot = &set->slots[i];
                break;
            }
        }
        if (!slot) return -ENOSPC;
    } else if (op == I686_EPOLL_CTL_MOD || op == I686_EPOLL_CTL_DEL) {
        if (!slot) return -ENOENT;
    } else return -EINVAL;

    uint32_t mask = op == I686_EPOLL_CTL_DEL ? 0 : ev->events;
    uint32_t changed = mask ^ slot->events;
    if (changed & I686_EPOLLIN) {
        int rc = epoll_filter(set->kq, fd, slot, I686_EPOLLIN, mask);
        if (rc) return rc;
    }
    if (changed & I686_EPOLLOUT) {
        int rc = epoll_filter(set->kq, fd, slot, I686_EPOLLOUT, mask);
        if (rc) {
            if (changed & I686_EPOLLIN)
                (void)epoll_filter(set->kq, fd, slot, I686_EPOLLIN, slot->events);
            return rc;
        }
    }
    if (op == I686_EPOLL_CTL_DEL) memset(slot, 0, sizeof *slot);
    else *slot = (i686_epoll_slot_t){1, fd, mask, ev->data.u64};
    return 0;
}

int64_t rt_host_epoll_ctl(int64_t epfd, int op, int fd,
                          const void *linux_epoll_event)
{
    i686_epoll_set_t *set = (i686_epoll_set_t *)(intptr_t)epfd;
    const i686_host_epoll_event_t *ev = linux_epoll_event;
    if (!set || (op != I686_EPOLL_CTL_DEL && !ev)) return -EINVAL;
    i686_spin_lock(&set->lock);
    int rc = epoll_update(set, op, fd, ev);
    i686_spin_unlock(&set->lock);
    return rc;
}

int64_t rt_host_epoll_pwait(int64_t epfd, void *linux_epoll_events_out,
                            int maxevents, int timeout_ms,
                            const uint64_t *linux_sigmask,
                            rt_worker_sync_t *ws, uint32_t expected_seq)
{
    i686_epoll_set_t *set = (i686_epoll_set_t *)(intptr_t)epfd;
    i686_host_epoll_event_t *out = linux_epoll_events_out;
    /* A registration can produce two filters, even with maxevents == 1. */
    struct kevent evts[2 * I686_EPOLL_MAX];
    uint32_t ready[I686_EPOLL_MAX] = {0};
    struct timespec ts;
    struct timespec *tsp = NULL;
    int n;
    int got = 0;
    int i;
    (void)linux_sigmask;
    if (set == NULL || out == NULL || maxevents <= 0) {
        return -EINVAL;
    }
    if (maxevents > (int)I686_EPOLL_MAX) {
        maxevents = (int)I686_EPOLL_MAX;
    }
    if (timeout_ms >= 0) {
        ts.tv_sec = timeout_ms / 1000;
        ts.tv_nsec = (long)(timeout_ms % 1000) * 1000000L;
        tsp = &ts;
    }
    n = kevent(set->kq, NULL, 0, evts, 2 * I686_EPOLL_MAX, tsp);
    if (n < 0) {
        return (int64_t)i686_host_error(errno);
    }
    /* Never hold the registration lock across a blocking kevent. */
    i686_spin_lock(&set->lock);
    for (i = 0; i < n; i++) {
        i686_epoll_slot_t *slot = (i686_epoll_slot_t *)evts[i].udata;
        uint32_t re = 0u;
        if (!slot || !slot->used || (uintptr_t)slot->fd != evts[i].ident) {
            continue;
        }
        if (evts[i].filter == EVFILT_READ) {
            re |= I686_EPOLLIN;
        }
        if (evts[i].filter == EVFILT_WRITE) {
            re |= I686_EPOLLOUT;
        }
        if ((evts[i].flags & EV_ERROR) != 0) {
            re |= I686_EPOLLERR;
        }
        if ((evts[i].flags & EV_EOF) != 0) {
            re |= I686_EPOLLHUP;
        }
        ready[slot - set->slots] |= re & (slot->events | I686_EPOLLERR | I686_EPOLLHUP);
    }
    /* Rotate among level-triggered registrations when the buffer fills. */
    unsigned start = set->cursor;
    for (unsigned j = 0; j < I686_EPOLL_MAX && got < maxevents; ++j) {
        unsigned index = (start + j) % I686_EPOLL_MAX;
        if (!ready[index]) continue;
        out[got].events = ready[index];
        out[got].pad = 0;
        out[got++].data.u64 = set->slots[index].data;
        set->cursor = (index + 1) % I686_EPOLL_MAX;
    }
    i686_spin_unlock(&set->lock);
    if (!lease_valid(ws, expected_seq)) {
        return -EINTR;
    }
    return (int64_t)got;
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
