/* File tables and filesystem contexts have independent clone lifetimes.
 * The normal pthread group uses native fds and cwd. Private pthread
 * tables own duplicates. Waitable processes publish changed descriptors
 * through an inherited rights queue so an opener can exit before use.
 * Copyright 2026 Moritz Angermann <moritz@zw3rk.com>, zw3rk pte. ltd.
 * SPDX-License-Identifier: Apache-2.0 */
#ifndef _GNU_SOURCE
#define _GNU_SOURCE
#endif
#include "os/clone_resources.h"
#include "os/threads.h"
#include "os/host_errno.h"
#include "os/backend.h"
#include <dirent.h>
#include <errno.h>
#include <fcntl.h>
#include <limits.h>
#include <pthread.h>
#include <stdlib.h>
#include <string.h>
#include <sys/mman.h>
#include <sys/socket.h>
#include <sys/stat.h>
#include <unistd.h>

struct fs_image {
    _Atomic uint32_t lock;
    mode_t mask;
    char cwd[PATH_MAX];
};

struct guest_fs {
    unsigned refs;
    struct fs_image *image;
};

/* Slot numbers are guest descriptors. A nonzero revision marks a slot
 * changed since the first shared fork. Each live changed slot owns one
 * reference in the queue. Never retain a historical log of closed fds. */
struct slot {
    uint64_t revision;
    int flags; /* -1 if closed */
};

struct changes {
    _Atomic uint32_t lock;
    uint64_t revision;
    unsigned queued, limit;
    struct slot slots[];
};

struct guest_files {
    unsigned refs;
    int channel[2];
    struct changes *changes;
    uint64_t seen;
    int *map; /* null for the native descriptor namespace */
    size_t capacity;
};

static struct guest_fs initial_fs;
static struct guest_files initial_files;
static _Thread_local struct clone_resources current = {&initial_files, &initial_fs};
static _Thread_local uint32_t fork_flags;
static pthread_mutex_t fs_lock = PTHREAD_MUTEX_INITIALIZER;
static pthread_mutex_t files_lock = PTHREAD_MUTEX_INITIALIZER;

static int close_fd(int fd)
{
#ifdef __APPLE__
    return i686_fd_close(fd);
#else
    return close(fd) ? i686_host_error(errno) : 0;
#endif
}

static int copy_fd(int fd, int min, int flags)
{
    int command = flags & FD_CLOEXEC ? F_DUPFD_CLOEXEC : F_DUPFD;
#ifdef __APPLE__
    return i686_fd_dup(fd, min, command);
#else
    int n = fcntl(fd, command, min);
    return n < 0 ? i686_host_error(errno) : n;
#endif
}

static int lookup(const struct guest_files *f, int fd)
{
    if (fd < 0) return fd;
    if (f->changes && (fd == f->channel[0] || fd == f->channel[1])) return -1;
    if (!f->map) return fd;
    return (size_t)fd < f->capacity ? f->map[fd] : -1;
}

int i686_resource_fd(int fd)
{
    pthread_mutex_lock(&files_lock);
    int result = lookup(current.files, fd);
    pthread_mutex_unlock(&files_lock);
    return result;
}

static int grow(struct guest_files *f, int fd)
{
    if (fd < 0 || fd >= sysconf(_SC_OPEN_MAX)) return -EBADF;
    if ((size_t)fd < f->capacity) return 0;
    size_t n = (size_t)fd + 32;
    int *p = realloc(f->map, n * sizeof *p);
    if (!p) return -ENOMEM;
    f->map = p;
    while (f->capacity < n) p[f->capacity++] = -1;
    return 0;
}

static void free_table(struct guest_files *f)
{
    for (size_t i = 0; i < f->capacity; ++i)
        if (f->map[i] >= 0) close_fd(f->map[i]);
    free(f->map);
    free(f);
}

/* Enumerate before duplicating so new pins cannot become guest slots. */
static int snapshot_table(struct guest_files *dst, struct guest_files *src)
{
    int rc = grow(dst, 0);
    if (rc) return rc;
    if (src->map) {
        for (size_t i = 0; i < src->capacity; ++i) {
            if (src->map[i] < 0) continue;
            if ((rc = grow(dst, (int)i))) break;
            dst->map[i] = src->map[i];
        }
    } else {
#ifdef __APPLE__
        DIR *dir = opendir("/dev/fd");
#else
        DIR *dir = opendir("/proc/self/fd");
#endif
        if (!dir) return i686_host_error(errno);
        struct dirent *entry;
        while ((entry = readdir(dir))) {
            char *end;
            long fd = strtol(entry->d_name, &end, 10);
            if (*end || fd < 0 || fd > INT_MAX || fd == dirfd(dir) ||
                lookup(src, (int)fd) < 0 || fcntl((int)fd, F_GETFD) < 0) continue;
            if ((rc = grow(dst, (int)fd))) break;
            dst->map[fd] = (int)fd;
        }
        closedir(dir);
    }
    for (size_t i = 0; i < dst->capacity; ++i) {
        int fd = dst->map[i];
        if (fd < 0) continue;
        int flags = fcntl(fd, F_GETFD);
        int copy = rc || flags < 0 ? -1 : copy_fd(fd, 0, flags);
        /* Darwin epoll pins are deliberately inaccessible to guest dup. */
        if (!rc && copy < 0 && copy != -EBADF) rc = copy;
        dst->map[i] = copy < 0 ? -1 : copy;
    }
    return rc;
}

static int make_fs(struct guest_fs *fs, const struct guest_fs *parent)
{
    struct fs_image *img = mmap(NULL, sizeof *img, PROT_READ | PROT_WRITE,
                                MAP_SHARED | MAP_ANONYMOUS, -1, 0);
    if (img == MAP_FAILED) return i686_host_error(errno);
    if (parent && parent->image) {
        i686_spin_lock(&parent->image->lock);
        memcpy(img->cwd, parent->image->cwd, sizeof img->cwd);
        img->mask = parent->image->mask;
        i686_spin_unlock(&parent->image->lock);
    } else {
        if (!getcwd(img->cwd, sizeof img->cwd)) {
            int e = errno;
            munmap(img, sizeof *img);
            return i686_host_error(e);
        }
        img->mask = umask(0);
        umask(img->mask);
    }
    fs->image = img;
    return 0;
}

static int rights(int sock, bool send, int *slot, int *fd)
{
    struct iovec iov = {slot, sizeof *slot};
    _Alignas(struct cmsghdr) unsigned char control[CMSG_SPACE(sizeof(int))] = {0};
    struct msghdr msg = {.msg_iov = &iov, .msg_iovlen = 1,
        .msg_control = control, .msg_controllen = sizeof control};
    struct cmsghdr *c = CMSG_FIRSTHDR(&msg);
    if (send) {
        c->cmsg_level = SOL_SOCKET;
        c->cmsg_type = SCM_RIGHTS;
        c->cmsg_len = CMSG_LEN(sizeof(int));
        memcpy(CMSG_DATA(c), fd, sizeof *fd);
    }
    ssize_t n;
    do {
        n = send ? sendmsg(sock, &msg, MSG_DONTWAIT) : recvmsg(sock, &msg, MSG_DONTWAIT);
    } while (n < 0 && errno == EINTR);
    if (n < 0) return i686_host_error(errno);
    if (n != sizeof *slot) return -EIO;
    if (!send) {
        c = CMSG_FIRSTHDR(&msg);
        if (!c || c->cmsg_level != SOL_SOCKET || c->cmsg_type != SCM_RIGHTS ||
            c->cmsg_len != CMSG_LEN(sizeof(int))) return -EIO;
        memcpy(fd, CMSG_DATA(c), sizeof *fd);
    }
    return 0;
}

/* Rotate one complete queue under the interprocess lock. Copies remain
 * available to other peers, including those created by a later clone. */
static int rotate(struct guest_files *f, int discard)
{
    struct changes *g = f->changes;
    unsigned count = g->queued;
    for (unsigned i = 0; i < count; ++i) {
        int slot = -1, fd = -1;
        int rc = rights(f->channel[1], false, &slot, &fd);
        if (rc) return rc;
        --g->queued;
        if (slot == discard) {
            close(fd);
            continue;
        }
        rc = rights(f->channel[0], true, &slot, &fd);
        if (!rc) ++g->queued;
        if (!rc && discard < 0 && g->slots[slot].revision > f->seen) {
            int flags = g->slots[slot].flags;
            if (f->map) {
                rc = grow(f, slot);
                if (!rc) {
                    if (f->map[slot] >= 0) close_fd(f->map[slot]);
                    f->map[slot] = fd;
                }
            } else if (fd != slot && dup2(fd, slot) < 0) rc = i686_host_error(errno);
            if (!rc) {
                int target = lookup(f, slot);
                if (target == fd) fd = -1;
                if (fcntl(target, F_SETFD, flags)) rc = i686_host_error(errno);
            }
        }
        if (fd >= 0) close(fd);
        if (rc) return rc;
    }
    return 0;
}

static int sync_files(struct guest_files *f)
{
    struct changes *g = f->changes;
    if (!g || g->revision == f->seen) return 0;
    for (unsigned i = 0; i < g->limit; ++i) {
        if (g->slots[i].revision <= f->seen || g->slots[i].flags >= 0) continue;
        int fd = lookup(f, (int)i);
        if (fd >= 0) close_fd(fd);
        if (fd >= 0 && f->map) f->map[i] = -1;
    }
    int rc = rotate(f, -1);
    if (!rc) f->seen = g->revision;
    return rc;
}

static int publish(struct guest_files *f, int slot, int fd)
{
    struct changes *g = f->changes;
    if (!g) return 0;
    if ((unsigned)slot >= g->limit) return -EMFILE;
    struct slot *s = &g->slots[slot];
    int flags = fd < 0 ? -1 : fcntl(fd, F_GETFD);
    if (fd >= 0 && flags < 0) return i686_host_error(errno);
    if (s->revision && s->flags >= 0) {
        int rc = rotate(f, slot);
        if (rc) return rc;
    }
    if (fd >= 0) {
        int rc = rights(f->channel[0], true, &slot, &fd);
        if (rc) return rc;
        ++g->queued;
    }
    s->flags = flags;
    f->seen = s->revision = ++g->revision;
    return 0;
}

static int share_files(struct guest_files *f)
{
    long limit = sysconf(_SC_OPEN_MAX);
    if (limit <= 0 || limit > INT_MAX) return -EMFILE;
    size_t size = sizeof(struct changes) + (size_t)limit * sizeof(struct slot);
    struct changes *g = mmap(NULL, size, PROT_READ | PROT_WRITE,
                             MAP_SHARED | MAP_ANONYMOUS, -1, 0);
    if (g == MAP_FAILED) return i686_host_error(errno);
    if (socketpair(AF_UNIX, SOCK_DGRAM, 0, f->channel)) {
        int rc = i686_host_error(errno);
        munmap(g, size);
        return rc;
    }
    for (int i = 0; i < 2; i++) {
        int fd = fcntl(f->channel[i], F_DUPFD_CLOEXEC, limit > 256 ? 192 : limit / 2);
        if (fd < 0) {
            int rc = i686_host_error(errno);
            close(f->channel[0]);
            close(f->channel[1]);
            munmap(g, size);
            return rc;
        }
        close(f->channel[i]);
        f->channel[i] = fd;
    }
    g->limit = (unsigned)limit;
    f->changes = g;
    return 0;
}

static void detach(struct guest_files *f)
{
    struct changes *g = f->changes;
    if (!g) return;
    close(f->channel[0]);
    close(f->channel[1]);
    munmap(g, sizeof *g + (size_t)g->limit * sizeof(struct slot));
    f->changes = NULL;
    f->seen = 0;
}

void i686_resources_release(struct clone_resources child)
{
    pthread_mutex_lock(&files_lock);
    if (child.files && child.files != &initial_files && !--child.files->refs) {
        detach(child.files);
        free_table(child.files);
    }
    pthread_mutex_unlock(&files_lock);
    pthread_mutex_lock(&fs_lock);
    if (child.fs && child.fs != &initial_fs && !--child.fs->refs) {
        munmap(child.fs->image, sizeof *child.fs->image);
        free(child.fs);
    }
    pthread_mutex_unlock(&fs_lock);
}

int i686_resources_thread(struct clone_resources *child, uint32_t flags)
{
    *child = (struct clone_resources){0};
    int rc = 0;
    pthread_mutex_lock(&files_lock);
    if (flags & I686_CLONE_FILES) {
        child->files = current.files;
        if (child->files != &initial_files) ++child->files->refs;
    } else {
        struct guest_files *f = calloc(1, sizeof *f);
        if (!f) rc = -ENOMEM;
        else {
            child->files = f;
            f->refs = 1;
            rc = snapshot_table(f, current.files);
        }
    }
    pthread_mutex_unlock(&files_lock);
    pthread_mutex_lock(&fs_lock);
    if (!rc && (flags & I686_CLONE_FS)) {
        child->fs = current.fs;
        if (child->fs != &initial_fs) ++child->fs->refs;
    } else if (!rc) {
        struct guest_fs *fs = calloc(1, sizeof *fs);
        if (!fs) rc = -ENOMEM;
        else if ((rc = make_fs(fs, current.fs))) free(fs);
        else {
            child->fs = fs;
            fs->refs = 1;
        }
    }
    pthread_mutex_unlock(&fs_lock);
    if (rc) i686_resources_release(*child);
    return rc;
}

void i686_resources_enter(struct clone_resources child) { current = child; }

int i686_resources_prepare(uint32_t flags)
{
    int rc = 0;
    pthread_mutex_lock(&fs_lock);
    if ((flags & I686_CLONE_FS) && !current.fs->image)
        rc = make_fs(current.fs, NULL);
    pthread_mutex_unlock(&fs_lock);
    pthread_mutex_lock(&files_lock);
    if (!rc && (flags & I686_CLONE_FILES) && !current.files->changes)
        rc = share_files(current.files);
    pthread_mutex_unlock(&files_lock);
    fork_flags = rc ? 0 : flags;
    return rc;
}

void i686_resources_parent(void) { fork_flags = 0; }

void i686_resources_child(void)
{
    files_lock = (pthread_mutex_t)PTHREAD_MUTEX_INITIALIZER;
    fs_lock = (pthread_mutex_t)PTHREAD_MUTEX_INITIALIZER;
    if (!(fork_flags & I686_CLONE_FILES)) detach(current.files);
    if (!(fork_flags & I686_CLONE_FS) && current.fs->image) {
        struct fs_image *old = current.fs->image;
        if (make_fs(current.fs, current.fs)) _exit(127);
        munmap(old, sizeof *old);
    }
    current.fs->refs = current.files->refs = 1;
    fork_flags = 0;
}

/* Only pathname and umask operations need the ambient filesystem state.
 * Do not serialize unrelated blocking calls, especially wait and futex. */
static bool uses_fs(long nr)
{
    switch (nr) {
    case 5: case 8: case 9: case 10: case 11: case 12: case 14: case 15:
    case 16: case 33: case 38: case 39: case 40: case 60: case 83: case 85:
    case 106: case 107: case 133: case 182: case 183: case 195: case 196:
    case 198: case 212: case 295: case 296: case 298: case 300: case 301:
    case 302: case 303: case 304: case 305: case 306: case 307: case 320:
        return true;
    default: return false;
    }
}

static int64_t filesystem_call(i686_ctx_t *ctx, long nr, i686_sys_fn fn)
{
    if (!uses_fs(nr)) return fn(ctx);
    pthread_mutex_lock(&fs_lock);
    struct fs_image *img = current.fs->image;
    int64_t rc;
    if (!img) rc = fn(ctx);
    else {
        i686_spin_lock(&img->lock);
        int saved = open(".", O_RDONLY | O_DIRECTORY | O_CLOEXEC);
        if (saved < 0 || chdir(img->cwd)) rc = i686_host_error(errno);
        else {
            mode_t mask = umask(img->mask);
            rc = fn(ctx);
            if (rc >= 0 && (nr == 12 || nr == 133) && !getcwd(img->cwd, sizeof img->cwd))
                rc = i686_host_error(errno);
            img->mask = umask(mask);
            if (fchdir(saved)) rc = i686_host_error(errno);
        }
        if (saved >= 0) close(saved);
        i686_spin_unlock(&img->lock);
    }
    pthread_mutex_unlock(&fs_lock);
    return rc;
}

static bool fd_argument(long nr)
{
    switch (nr) {
    case 3: case 4: case 6: case 19: case 41: case 54: case 55: case 63:
    case 93: case 94: case 95: case 108: case 133: case 140: case 143:
    case 145: case 146: case 180: case 181: case 194: case 197: case 207:
    case 221: case 255: case 256: case 295: case 296: case 298: case 300:
    case 301: case 302: case 303: case 305: case 306: case 307: case 319:
    case 320: case 330: case 337: case 345: case 361: case 362: case 363:
    case 364: case 365: case 366: case 367: case 368: case 369: case 370:
    case 371: case 372: case 373:
        return true;
    default: return false;
    }
}

static int put_fd(struct guest_files *f, int fd, int minimum)
{
    int slot = fd;
    if (f->map) {
        slot = minimum;
        while (slot >= 0 && (size_t)slot < f->capacity && f->map[slot] >= 0) ++slot;
        int rc = grow(f, slot);
        if (rc) {
            close_fd(fd);
            return rc;
        }
        f->map[slot] = fd;
    }
    int rc = publish(f, slot, fd);
    if (rc) {
        if (f->map) f->map[slot] = -1;
        close_fd(fd);
        return rc;
    }
    return slot;
}

static int private_dup(struct guest_files *f, int src, int dst, uint32_t flags)
{
    if (flags & ~02000000u) return -EINVAL;
    if (src == dst) return dst;
    int rc = grow(f, dst);
    if (rc) return rc;
    int fd = copy_fd(lookup(f, src), 0, flags ? FD_CLOEXEC : 0);
    if (fd < 0) return fd;
    rc = publish(f, dst, fd);
    if (rc) {
        close_fd(fd);
        return rc;
    }
    if (f->map[dst] >= 0) close_fd(f->map[dst]);
    f->map[dst] = fd;
    return dst;
}

int64_t i686_resources_call(i686_ctx_t *ctx, long nr, i686_sys_fn fn)
{
    struct guest_files *f = current.files;
    pthread_mutex_lock(&files_lock);
    struct changes *g = f->changes;
    if (!g && !f->map) {
        pthread_mutex_unlock(&files_lock);
        return filesystem_call(ctx, nr, fn);
    }
    if (g) i686_spin_lock(&g->lock);
    int64_t rc = sync_files(f);
    uint32_t *r = ctx->gpr;
    int a = (int)r[I686_REG_EBX], b = (int)r[I686_REG_ECX], d = (int)r[I686_REG_EDX];
    int host = lookup(f, a);
    bool fcntl_dup = (nr == 55 || nr == 221) && (b == 0 || b == 1030);
    bool gives_fd = nr == 5 || nr == 8 || nr == 41 || nr == 254 || nr == 295 ||
                    nr == 329 || nr == 359 || nr == 364 || fcntl_dup;
    bool pair = nr == 42 || nr == 331 || nr == 360;
    bool replace = nr == 63 || nr == 330;
    bool setfd = (nr == 55 || nr == 221) && b == 2;
    bool change = gives_fd || pair || replace || nr == 6 || setfd;
    if (rc) goto out;
    if (fd_argument(nr) && a >= 0 && host < 0) {
        rc = -EBADF;
        goto out;
    }
    if (replace && f->map) {
        rc = nr == 330 && a == b ? -EINVAL : private_dup(f, a, b, nr == 330 ? (uint32_t)d : 0);
        goto out;
    }
    if (replace && g && (b == f->channel[0] || b == f->channel[1])) {
        rc = -EBADF;
        goto out;
    }
    if (fd_argument(nr)) r[I686_REG_EBX] = (uint32_t)host;
    if (nr == 255) r[I686_REG_EDX] = (uint32_t)lookup(f, d);
    if (fcntl_dup && f->map) r[I686_REG_EDX] = 0;
    uint32_t edi = r[I686_REG_EDI];
    if (nr == 192) r[I686_REG_EDI] = (uint32_t)lookup(f, (int)edi);
    /* Never hold a descriptor lock across a read, wait, fork or exit. */
    if (!change) {
        if (g) i686_spin_unlock(&g->lock);
        pthread_mutex_unlock(&files_lock);
    }
    rc = filesystem_call(ctx, nr, fn);
    if (fd_argument(nr)) r[I686_REG_EBX] = (uint32_t)a;
    if (nr == 255 || fcntl_dup) r[I686_REG_EDX] = (uint32_t)d;
    if (nr == 192) r[I686_REG_EDI] = edi;
    if (!change) return rc;
    if (rc < 0) goto out;
    if (nr == 6) {
        if (f->map) f->map[a] = -1;
        rc = publish(f, a, -1);
    } else if (setfd) {
        rc = publish(f, a, host);
    } else if (gives_fd || replace) {
        rc = put_fd(f, (int)rc, fcntl_dup ? d : 0);
    } else if (pair) {
        int pairfd[2];
        uint32_t va = nr == 360 ? r[I686_REG_ESI] : (uint32_t)a;
        rc = i686_copy_from_guest(ctx, pairfd, va, sizeof pairfd);
        if (!rc) {
            pairfd[0] = put_fd(f, pairfd[0], 0);
            pairfd[1] = put_fd(f, pairfd[1], 0);
            rc = pairfd[0] < 0 ? pairfd[0] : pairfd[1] < 0 ? pairfd[1] :
                 i686_copy_to_guest(ctx, va, pairfd, sizeof pairfd);
        }
    }
out:
    if (g) i686_spin_unlock(&g->lock);
    pthread_mutex_unlock(&files_lock);
    return rc;
}
