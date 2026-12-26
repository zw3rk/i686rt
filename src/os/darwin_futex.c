/* Darwin process-shared futex queues.
 * Copyright 2026 Moritz Angermann <moritz@zw3rk.com>, zw3rk pte. ltd.
 * SPDX-License-Identifier: Apache-2.0 */
#ifdef __APPLE__
#include "os/darwin_futex.h"
#include "os/host_errno.h"
#include "os/wake_signal.h"
#include <errno.h>
#include <fcntl.h>
#include <stdio.h>
#include <sched.h>
#include <sys/mman.h>
#include <sys/stat.h>
#include <unistd.h>

extern int __ulock_wait(uint32_t, void *, uint64_t, uint32_t);
extern int __ulock_wake(uint32_t, void *, uint64_t);
#define UL_COMPARE_AND_WAIT_SHARED 3U
#define SLOTS 1024

/* One word per sleeper permits precise bitset selection and requeue.
 * A ulock on the guest word itself cannot express either operation.
 * The queue contains no pointers. Its owner PID permits recovery when
 * another process dies during admission. No descriptor survives entry. */
struct sleeper {
    rt_futex_key_t key;
    uint32_t mask;
    _Atomic uint32_t wake;
    pid_t pid;
};
struct table {
    _Atomic uint32_t owner;
    struct sleeper slots[SLOTS];
};
struct queue {
    char name[32];
    struct table *table;
};

static void unlock(struct table *table)
{
    atomic_store(&table->owner, 0);
    (void)__ulock_wake(UL_COMPARE_AND_WAIT_SHARED, &table->owner, 0);
}

static bool lock(struct table *table)
{
    uint32_t me = (uint32_t)getpid();
    for (;;) {
        uint32_t owner = 0;
        if (atomic_compare_exchange_strong(&table->owner, &owner, me)) return true;
        if (owner == UINT32_MAX) return false;
        if (owner <= INT32_MAX && kill((pid_t)owner, 0) && errno == ESRCH) {
            if (atomic_compare_exchange_strong(&table->owner, &owner, me)) return true;
            continue;
        }
        (void)__ulock_wait(UL_COMPARE_AND_WAIT_SHARED, &table->owner, owner, 20000);
    }
}

/* Waiters create the per-user rendezvous. A racing wake may see no
 * object yet, which orders it before the comparison in shared_wait.
 * Openers that raced the final unlink retry on the next generation. */
static int queue_open(struct queue *q, bool create)
{
    int n = snprintf(q->name, sizeof q->name, "/i686rt-fx1-%u", (unsigned)geteuid());
    if (n < 0 || (size_t)n >= sizeof q->name) return -EIO;
    for (;;) {
        int fd = shm_open(q->name, O_RDWR, 0600);
        if (fd < 0 && errno == ENOENT) {
            if (!create) return 1;
            fd = shm_open(q->name, O_CREAT | O_EXCL | O_RDWR, 0600);
            if (fd < 0 && errno == EEXIST) continue;
        }
        if (fd < 0) return i686_host_error(errno);
        struct stat st;
        int rc = fstat(fd, &st);
        if (!rc && (st.st_uid != geteuid() || (st.st_mode & 077))) {
            (void)close(fd);
            return -EACCES;
        }
        if (!rc && !st.st_size) {
            /* Darwin allows exactly one resize. A concurrent creator
             * may have completed it since fstat. */
            if (ftruncate(fd, sizeof *q->table)) rc = fstat(fd, &st);
            else st.st_size = sizeof *q->table;
        }
        if (rc || st.st_size < (off_t)sizeof *q->table) {
            int err = rc ? i686_host_error(errno) : -EIO;
            (void)close(fd);
            return err;
        }
        q->table = mmap(NULL, sizeof *q->table, PROT_READ | PROT_WRITE, MAP_SHARED, fd, 0);
        int err = errno;
        (void)close(fd);
        if (q->table == MAP_FAILED) return i686_host_error(err);
        if (lock(q->table)) break;
        (void)munmap(q->table, sizeof *q->table);
    }
    for (int i = 0; i < SLOTS; ++i) {
        struct sleeper *w = q->table->slots + i;
        if (w->pid > 0 && kill(w->pid, 0) && errno == ESRCH) w->pid = 0;
    }
    return 0;
}

static void queue_close(struct queue *q)
{
    int i = 0;
    while (i < SLOTS && !q->table->slots[i].pid) ++i;
    if (i == SLOTS && !shm_unlink(q->name))
        atomic_store(&q->table->owner, UINT32_MAX);
    else unlock(q->table);
    (void)munmap(q->table, sizeof *q->table);
}

static int compare(_Atomic uint32_t *addr, const i686_futex_guest_t *guest,
                   uint32_t value)
{
    uint32_t cur;
    if (guest) {
        if (guest->load(guest->ctx, guest->va, &cur)) return -EFAULT;
    } else cur = atomic_load(addr);
    return cur == value ? 0 : i686_host_error(EAGAIN);
}

long i686_shared_wait(_Atomic uint32_t *addr, const i686_futex_guest_t *guest,
                      const rt_futex_key_t *key, uint32_t value, uint32_t mask,
                      clockid_t clock, const struct timespec *end,
                      rt_worker_sync_t *ws, uint32_t seq)
{
    if (!mask) return -EINVAL;
    struct queue q;
    int rc = queue_open(&q, true);
    if (rc) return rc;
    rc = compare(addr, guest, value);
    int i = 0;
    while (i < SLOTS && q.table->slots[i].pid) ++i;
    if (rc || i == SLOTS) {
        queue_close(&q);
        return rc ? rc : -ENOMEM;
    }
    struct sleeper *w = q.table->slots + i;
    w->key = *key;
    w->mask = mask;
    atomic_store(&w->wake, 0);
    w->pid = getpid();
    unlock(q.table);
    /* Keep membership across signal checks. A wake before kernel entry
     * changes the compared word, so this waiter cannot sleep past it. */
    while (!rc && !atomic_load(&w->wake)) {
        if ((guest && i686_wait_interrupted(guest->ctx)) ||
            (ws && atomic_load(&ws->sig_seq) != seq)) {
            rc = -EINTR;
            break;
        }
        uint32_t us = 20000;
        if (end) {
            struct timespec now;
            if (clock_gettime(clock, &now)) {
                rc = i686_host_error(errno);
                break;
            }
            if (end->tv_sec - now.tv_sec <= 1) {
                int64_t ns = (end->tv_sec - now.tv_sec) * INT64_C(1000000000) +
                             end->tv_nsec - now.tv_nsec;
                if (ns <= 0) {
                    rc = i686_host_error(ETIMEDOUT);
                    break;
                }
                if (ns < 20000000) us = (uint32_t)((ns + 999) / 1000);
            }
        }
        if (__ulock_wait(UL_COMPARE_AND_WAIT_SHARED, &w->wake, 0, us) < 0 &&
            errno != ETIMEDOUT && !(guest && errno == EINTR))
            rc = i686_host_error(errno);
    }
    if (!lock(q.table)) {
        (void)munmap(q.table, sizeof *q.table);
        return -EIO;
    }
    if (atomic_load(&w->wake)) rc = 0;
    w->pid = 0;
    queue_close(&q);
    return rc;
}

long i686_shared_wake(_Atomic uint32_t *addr, const i686_futex_guest_t *guest,
                      const rt_futex_key_t *from, uint32_t mask, int wakes,
                      const rt_futex_key_t *to, int moves, const uint32_t *cmp)
{
    if (!mask || wakes < 0 || moves < 0 || (moves && !to)) return -EINVAL;
    struct queue q;
    int rc = queue_open(&q, false);
    if (rc == 1) return cmp ? compare(addr, guest, *cmp) : 0;
    if (rc) return rc;
    if (cmp) rc = compare(addr, guest, *cmp);
    for (int i = 0; rc >= 0 && i < SLOTS && (wakes || moves); ++i) {
        struct sleeper *w = q.table->slots + i;
        if (!w->pid || !(w->mask & mask) || atomic_load(&w->wake) ||
            w->key.kind != from->kind || w->key.owner_id != from->owner_id ||
            w->key.mount_id != from->mount_id || w->key.offset != from->offset)
            continue;
        if (wakes) {
            --wakes;
            atomic_store(&w->wake, 1);
            while (__ulock_wake(UL_COMPARE_AND_WAIT_SHARED, &w->wake, 0) < 0 &&
                   errno == EINTR) {}
        } else {
            --moves;
            w->key = *to;
        }
        ++rc;
    }
    queue_close(&q);
    return rc;
}
#else
typedef int i686_darwin_futex_absent;
#endif
