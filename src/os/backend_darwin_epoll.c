/* Linux epoll on Darwin kqueue.
 * Copyright 2026 Moritz Angermann <moritz@zw3rk.com>, zw3rk pte. ltd.
 * SPDX-License-Identifier: Apache-2.0 */
#ifdef __APPLE__
#include "os/backend.h"
#include "os/host_errno.h"
#include "os/sys_misc_epoll.h"
#include <errno.h>
#include <fcntl.h>
#include <pthread.h>
#include <stdlib.h>
#include <string.h>
#include <sys/event.h>
#include <sys/select.h>
#include <unistd.h>

#define EP_IN 1U
#define EP_OUT 4U
#define EP_ERR 8U
#define EP_HUP 16U
#define EP_ONESHOT 0x40000000U
#define EP_EDGE 0x80000000U
#define EP_MAX 64

/* Registrations belong to (descriptor number, open file description).
 * Pin a separate descriptor per registration so kqueue continues watching
 * the same object after the first alias closes or its number is reused. */
struct description {
    unsigned aliases;
};
struct watch {
    struct description *file;
    int fd, pin;
    uint32_t mask, pending;
    uint64_t cookie;
    bool disabled;
};
struct epoll_set {
    int kq;
    unsigned refs, cursor;
    struct watch slots[EP_MAX];
    struct epoll_set *next;
};
struct descriptor {
    int fd;
    struct description *file;
    struct epoll_set *set;
    struct descriptor *next;
};

/* One lock covers aliases, interest lists and nonblocking event drains.
 * A blocking wait pins the set and drops this lock. */
static pthread_mutex_t fd_lock = PTHREAD_MUTEX_INITIALIZER;
static struct descriptor *fds;
static struct epoll_set *sets;

static void lock_descriptors(void) { (void)pthread_mutex_lock(&fd_lock); }
static void unlock_descriptors(void) { (void)pthread_mutex_unlock(&fd_lock); }

static pthread_once_t fork_once = PTHREAD_ONCE_INIT;
static int fork_error;
static void install_fork_handlers(void)
{
    fork_error = pthread_atfork(lock_descriptors, unlock_descriptors, unlock_descriptors);
}

static struct descriptor **lookup(int fd)
{
    struct descriptor **p = &fds;
    while (*p && (*p)->fd != fd) p = &(*p)->next;
    return p;
}

static struct descriptor *track(int fd)
{
    struct descriptor *d = *lookup(fd);
    if (d) return d;
    if (fcntl(fd, F_GETFD) < 0) return NULL;
    d = malloc(sizeof *d);
    if (!d) return NULL;
    struct description *file = malloc(sizeof *file);
    if (!file) {
        free(d);
        return NULL;
    }
    file->aliases = 1;
    *d = (struct descriptor){fd, file, NULL, fds};
    fds = d;
    return d;
}

static void retire(struct watch *w)
{
    if (w->file && !w->disabled) (void)close(w->pin); /* drops both filters */
    memset(w, 0, sizeof *w);
}

static void drop_ref(struct epoll_set *set)
{
    if (--set->refs) return;
    struct epoll_set **p = &sets;
    while (*p != set) p = &(*p)->next;
    *p = set->next;
    for (unsigned i = 0; i < EP_MAX; ++i) retire(&set->slots[i]);
    (void)close(set->kq);
    free(set);
}

static void drop_alias(int fd)
{
    struct descriptor **p = lookup(fd);
    struct descriptor *d = *p;
    if (!d) return;
    *p = d->next;
    if (d->set) drop_ref(d->set);
    if (!--d->file->aliases) {
        for (struct epoll_set *s = sets; s; s = s->next)
            for (unsigned i = 0; i < EP_MAX; ++i)
                if (s->slots[i].file == d->file) retire(&s->slots[i]);
        free(d->file);
    }
    free(d);
}

static int install(struct epoll_set *set, struct watch *w, int pin, uint32_t mask)
{
    int mode = fcntl(pin, F_GETFL);
    if (mode < 0) {
        int error = i686_host_error(errno);
        close(pin);
        return error;
    }
    mode &= O_ACCMODE;
    for (unsigned bit = EP_IN; bit <= EP_OUT; bit *= 4) {
        /* EV_CLEAR prevents ordinary unrequested readiness from spinning
         * the wait loop. EOF remains reportable even with no interest. */
        if ((bit == EP_IN && mode == O_WRONLY) || (bit == EP_OUT && mode == O_RDONLY))
            continue;
        struct kevent change;
        int filter = bit == EP_IN ? EVFILT_READ : EVFILT_WRITE;
        int flags = EV_ADD | ((mask & EP_EDGE) || !(mask & bit) ? EV_CLEAR : 0);
        EV_SET(&change, (uintptr_t)pin, filter, flags, 0, 0, w);
        if (kevent(set->kq, &change, 1, NULL, 0, NULL)) {
            int rc = i686_host_error(errno);
            (void)close(pin);
            return rc;
        }
    }
    return 0;
}

/* A hidden pin occupies a number the guest still considers available.
 * Move it before dup2 overwrites that number. Reinstall on the new pin
 * first, so a failed move preserves the registration. */
static int internal_fd(int fd, bool move)
{
    for (struct epoll_set *s = sets; s; s = s->next) {
        if (s->kq == fd) {
            if (!move) return -EBADF;
            int copy = dup(fd);
            if (copy < 0) return i686_host_error(errno);
            s->kq = copy;
            (void)close(fd);
            return 0;
        }
        for (unsigned i = 0; i < EP_MAX; ++i) {
            struct watch *w = s->slots + i;
            if (!w->file || w->disabled || w->pin != fd) continue;
            if (!move) return -EBADF;
            int copy = dup(fd);
            if (copy < 0) return i686_host_error(errno);
            int rc = install(s, w, copy, w->mask);
            if (rc) return rc;
            w->pin = copy;
            (void)close(fd);
            return 0;
        }
    }
    return 0;
}

int i686_fd_close(int fd)
{
    pthread_mutex_lock(&fd_lock);
    int rc = internal_fd(fd, false);
    if (!rc) {
        rc = close(fd) ? i686_host_error(errno) : 0;
        drop_alias(fd);
    }
    pthread_mutex_unlock(&fd_lock);
    return rc;
}

int i686_fd_dup(int from, int to, int command)
{
    pthread_mutex_lock(&fd_lock);
    if (internal_fd(from, false)) {
        pthread_mutex_unlock(&fd_lock);
        return -EBADF;
    }
    struct descriptor *src = track(from);
    struct descriptor *copy = src ? malloc(sizeof *copy) : NULL;
    int result = copy ? 0 : i686_host_error(errno);
    if (!result && command < 0) result = internal_fd(to, true);
    if (!result) {
        result = command < 0 ? dup2(from, to) : fcntl(from, command, to);
        if (result < 0) result = i686_host_error(errno);
        else if (result != from) {
            drop_alias(result);
            ++src->file->aliases;
            if (src->set) ++src->set->refs;
            *copy = (struct descriptor){result, src->file, src->set, fds};
            fds = copy;
            copy = NULL;
        }
    }
    free(copy);
    pthread_mutex_unlock(&fd_lock);
    return result;
}

int64_t rt_host_epoll_create1(int flags)
{
    (void)flags;
    pthread_once(&fork_once, install_fork_handlers);
    if (fork_error) return i686_host_error(fork_error);
    struct epoll_set *set = calloc(1, sizeof *set);
    if (!set) return -ENOMEM;
    set->kq = kqueue();
    if (set->kq < 0) {
        int rc = i686_host_error(errno);
        free(set);
        return rc;
    }
    set->refs = 1;
    pthread_mutex_lock(&fd_lock);
    set->next = sets;
    sets = set;
    pthread_mutex_unlock(&fd_lock);
    return (int64_t)(intptr_t)set;
}

int i686_epoll_open(int flags)
{
    int64_t handle = rt_host_epoll_create1(flags);
    if (handle < 0) return (int)handle;
    struct epoll_set *set = (struct epoll_set *)(intptr_t)handle;
    pthread_mutex_lock(&fd_lock);
    int fd = fcntl(set->kq, flags ? F_DUPFD_CLOEXEC : F_DUPFD, 0);
    struct descriptor *d = fd < 0 ? NULL : track(fd);
    if (!d) {
        int rc = i686_host_error(errno);
        if (fd >= 0) (void)close(fd);
        drop_ref(set);
        fd = rc;
    } else d->set = set;
    pthread_mutex_unlock(&fd_lock);
    return fd;
}

int64_t i686_epoll_acquire(int fd)
{
    pthread_mutex_lock(&fd_lock);
    struct descriptor *d = *lookup(fd);
    int64_t handle;
    if (d && d->set) {
        ++d->set->refs;
        handle = (int64_t)(intptr_t)d->set;
    } else handle = fcntl(fd, F_GETFD) < 0 ? -EBADF : -EINVAL;
    pthread_mutex_unlock(&fd_lock);
    return handle;
}

void i686_epoll_release(int64_t handle)
{
    pthread_mutex_lock(&fd_lock);
    drop_ref((struct epoll_set *)(intptr_t)handle);
    pthread_mutex_unlock(&fd_lock);
}

/* MOD replaces both filters, including a change of EV_CLEAR semantics.
 * Stage on a new pin so failure leaves the old registration intact. */
static int update(struct epoll_set *set, int op, int fd,
                  const i686_host_epoll_event_t *ev)
{
    if (op < 1 || op > 3 || (op != 2 && !ev)) return -EINVAL;
    if (internal_fd(fd, false)) return -EBADF;
    struct descriptor *d = track(fd);
    if (!d) return i686_host_error(errno);
    if (d->set == set) return -EINVAL;
    struct watch *w = NULL, *empty = NULL;
    for (unsigned i = 0; i < EP_MAX; ++i) {
        struct watch *slot = &set->slots[i];
        if (!slot->file) empty = slot;
        else if (slot->fd == fd && slot->file == d->file) w = slot;
    }
    if (op == 1) {
        if (w) return -EEXIST;
        if (!(w = empty)) return -ENOSPC;
    } else if (!w) return -ENOENT;
    if (op == 2) {
        retire(w);
        return 0;
    }
    int pin = dup(fd);
    if (pin < 0) return i686_host_error(errno);
    int rc = install(set, w, pin, ev->events);
    if (rc) return rc;
    retire(w);
    *w = (struct watch){.file = d->file, .fd = fd, .pin = pin,
                        .mask = ev->events, .cookie = ev->data.u64};
    return 0;
}

int64_t rt_host_epoll_ctl(int64_t epfd, int op, int fd, const void *event)
{
    if (epfd <= 0) return -EINVAL;
    pthread_mutex_lock(&fd_lock);
    int rc = update((struct epoll_set *)(intptr_t)epfd, op, fd, event);
    pthread_mutex_unlock(&fd_lock);
    return rc;
}

static int drain(struct epoll_set *s, i686_host_epoll_event_t *out, int max)
{
    struct kevent events[2 * EP_MAX];
    struct timespec zero = {0};
    int n = kevent(s->kq, NULL, 0, events, 2 * EP_MAX, &zero);
    if (n < 0) return i686_host_error(errno);
    for (int i = 0; i < n; ++i) {
        struct watch *w = events[i].udata;
        if (!w || !w->file || w->disabled || (uintptr_t)w->pin != events[i].ident)
            continue;
        w->pending |= w->mask & (events[i].filter == EVFILT_READ ? EP_IN : EP_OUT);
        if (events[i].flags & EV_ERROR) w->pending |= EP_ERR;
        if (events[i].flags & EV_EOF) w->pending |= EP_HUP;
    }
    int got = 0;
    unsigned start = s->cursor;
    for (unsigned i = 0; i < EP_MAX; ++i) {
        unsigned index = (start + i) % EP_MAX;
        struct watch *w = &s->slots[index];
        if (!w->pending) continue;
        if (got == max) {
            /* Keep undelivered edges. Level readiness is resampled. */
            if (!(w->mask & EP_EDGE)) w->pending &= EP_HUP;
            continue;
        }
        out[got++] = (i686_host_epoll_event_t){.events = w->pending, .data.u64 = w->cookie};
        s->cursor = (index + 1) % EP_MAX;
        w->pending &= (w->mask & (EP_EDGE | EP_ONESHOT)) ? 0 : EP_HUP;
        if (w->mask & EP_ONESHOT) {
            (void)close(w->pin);
            w->pin = -1;
            w->disabled = true;
        }
    }
    return got;
}

/* A kqueue is itself readable when events are pending. pselect installs
 * the saved host mask atomically with sleep. Never block in the drain. */
int64_t i686_darwin_epoll_wait(int64_t epfd, void *out, int max, int ms,
                                const sigset_t *mask)
{
    struct epoll_set *s = (struct epoll_set *)(intptr_t)epfd;
    if (!s || !out || max <= 0) return -EINVAL;
    struct timespec end;
    if (ms > 0) {
        if (clock_gettime(CLOCK_MONOTONIC, &end)) return i686_host_error(errno);
        end.tv_nsec += (ms % 1000) * 1000000L;
        end.tv_sec += ms / 1000 + end.tv_nsec / 1000000000L;
        end.tv_nsec %= 1000000000L;
    }
    for (;;) {
        pthread_mutex_lock(&fd_lock);
        int got = drain(s, out, max);
        int kq = s->kq;
        pthread_mutex_unlock(&fd_lock);
        if (got || !ms) return got;
        struct timespec left;
        if (ms > 0) {
            if (clock_gettime(CLOCK_MONOTONIC, &left)) return i686_host_error(errno);
            left.tv_sec = end.tv_sec - left.tv_sec;
            left.tv_nsec = end.tv_nsec - left.tv_nsec;
            if (left.tv_nsec < 0) {
                --left.tv_sec;
                left.tv_nsec += 1000000000L;
            }
            if (left.tv_sec < 0) return 0;
        }
        if (kq >= FD_SETSIZE) return -EINVAL;
        fd_set reads;
        FD_ZERO(&reads);
        FD_SET(kq, &reads);
        int rc = pselect(kq + 1, &reads, NULL, NULL, ms < 0 ? NULL : &left, mask);
        if (rc <= 0) return rc ? i686_host_error(errno) : 0;
    }
}

int64_t rt_host_epoll_pwait(int64_t epfd, void *out, int max, int ms,
                            const uint64_t *linux_mask, rt_worker_sync_t *ws,
                            uint32_t seq)
{
    (void)linux_mask;
    if (ws && atomic_load(&ws->sig_seq) != seq) return -EINTR;
    int64_t rc = i686_darwin_epoll_wait(epfd, out, max, ms, NULL);
    return ws && atomic_load(&ws->sig_seq) != seq ? -EINTR : rc;
}
#else
typedef int i686_darwin_epoll_absent;
#endif
