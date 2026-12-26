/*
 * src/os/sys_misc_conv.c — Pure ABI converters for sys_misc (L2e)
 *
 * Copyright 2026 Moritz Angermann <moritz@zw3rk.com>, zw3rk pte. ltd.
 * SPDX-License-Identifier: Apache-2.0
 */

#ifndef _GNU_SOURCE
#define _GNU_SOURCE
#endif
#include "sys_misc_internal.h"

/* fd_set re-pack: guest 32-bit words -> host 64-bit words, bits >= n
 * dropped (kernel get_fd_set reads only the words covering n). */
void i686_fdset_g2h(uint8_t *host128, const uint8_t *guest, uint32_t n)
{
    memset(host128, 0, I686_FD_BYTES);
    for (uint32_t fd = 0U; fd < n && fd < I686_FD_SETSIZE; fd++) {
        uint32_t word = rd_le32(guest + (fd / 32u) * 4u);
        if ((word & (1u << (fd % 32u))) != 0u) {
            uint64_t hw = rd_le64(host128 + (fd / 64u) * 8u);
            wr_le64(host128 + (fd / 64u) * 8u, hw | (UINT64_C(1) << (fd % 64u)));
        }
    }
}

/* Host -> guest fd_set: writes exactly ceil(n/32) 32-bit guest words;
 * bits >= n are cleared (kernel set_fd_set writes whole guest words
 * covering n with host bits that were zeroed above n). */
void i686_fdset_h2g(uint8_t *guest, const uint8_t *host128, uint32_t n)
{
    uint32_t words = (n + 31u) / 32u;
    memset(guest, 0, words * 4u);
    for (uint32_t fd = 0U; fd < n && fd < I686_FD_SETSIZE; fd++) {
        uint64_t hw = rd_le64(host128 + (fd / 64u) * 8u);
        if ((hw & (UINT64_C(1) << (fd % 64u))) != 0u) {
            uint32_t word = rd_le32(guest + (fd / 32u) * 4u);
            wr_le32(guest + (fd / 32u) * 4u, word | (1u << (fd % 32u)));
        }
    }
}

/* Linux packs epoll_event on x86_64 and aligns data on arm64.
 * Use the native cookie offset and stride together in both directions. */
#define EPOLL_DATA_OFFSET offsetof(i686_host_epoll_event_t, data)
void i686_epoll_pack_guest(uint8_t *dst, const uint8_t *src, int n)
{
    for (int i = 0; i < n; i++) {
        const uint8_t *h = src + (size_t)i * I686_HOST_EPOLL_SZ;
        uint8_t *g = dst + (size_t)i * 12u;
        wr_le32(g, rd_le32(h));
        wr_le64(g + 4, rd_le64(h + EPOLL_DATA_OFFSET));
    }
}

/* Do not leak padding when constructing the host record. */
void i686_epoll_unpack_guest(uint8_t *dst, const uint8_t *src, int n)
{
    for (int i = 0; i < n; i++) {
        const uint8_t *g = src + (size_t)i * 12u;
        uint8_t *h = dst + (size_t)i * I686_HOST_EPOLL_SZ;
        memset(h, 0, I686_HOST_EPOLL_SZ);
        wr_le32(h, rd_le32(g));
        wr_le64(h + EPOLL_DATA_OFFSET, rd_le64(g + 4));
    }
}

/* Keep native padding and lock type values out of both i386 layouts. */
static void unpack_lock(uint8_t *host, const uint8_t *g, bool wide)
{
    static const short types[] = {F_RDLCK, F_WRLCK, F_UNLCK};
    uint16_t type = rd_le16(g);
    struct flock fl = {0};
    fl.l_type = type < 3 ? types[type] : -1;
    fl.l_whence = (short)rd_le16(g + 2);
    fl.l_start = wide ? (int64_t)rd_le64(g + 4) : (int32_t)rd_le32(g + 4);
    fl.l_len = wide ? (int64_t)rd_le64(g + 12) : (int32_t)rd_le32(g + 8);
    fl.l_pid = (int32_t)rd_le32(g + (wide ? 20 : 12));
    memcpy(host, &fl, sizeof fl);
}

static void pack_lock(uint8_t *g, const uint8_t *host, bool wide)
{
    struct flock fl;
    memcpy(&fl, host, sizeof fl);
    wr_le16(g, fl.l_type == F_RDLCK ? 0 : fl.l_type == F_WRLCK ? 1 : 2);
    wr_le16(g + 2, (uint16_t)fl.l_whence);
    if (wide) {
        wr_le64(g + 4, (uint64_t)fl.l_start);
        wr_le64(g + 12, (uint64_t)fl.l_len);
    } else {
        wr_le32(g + 4, (uint32_t)fl.l_start);
        wr_le32(g + 8, (uint32_t)fl.l_len);
    }
    wr_le32(g + (wide ? 20 : 12), (uint32_t)fl.l_pid);
}

void i686_flock32_to_host(uint8_t *h, const uint8_t *g) { unpack_lock(h, g, false); }
void i686_flock32_from_host(uint8_t *g, const uint8_t *h) { pack_lock(g, h, false); }
void i686_flock64_to_host(uint8_t *h, const i686_flock64_t *g)
{
    unpack_lock(h, (const uint8_t *)g, true);
}
void i686_flock64_from_host(i686_flock64_t *g, const uint8_t *h)
{
    pack_lock((uint8_t *)g, h, true);
}

/* rlimit u32 pair <-> u64 pair with the kernel compat infinity mapping:
 * guest 0xFFFFFFFF -> host RLIM_INFINITY; host > 0xFFFFFFFF -> guest
 * 0xFFFFFFFF (COMPAT_RLIM_INFINITY clamp). */
void i686_rlimit_g2h(const i686_rlimit_t *g, uint64_t *cur, uint64_t *max)
{
    *cur = (g->rlim_cur == I686_GRLIM_INFINITY) ? I686_HRLIM_INFINITY
                                                : (uint64_t)g->rlim_cur;
    *max = (g->rlim_max == I686_GRLIM_INFINITY) ? I686_HRLIM_INFINITY
                                                : (uint64_t)g->rlim_max;
}

void i686_rlimit_h2g(i686_rlimit_t *g, uint64_t cur, uint64_t max)
{
    g->rlim_cur = (cur > I686_GRLIM_INFINITY) ? I686_GRLIM_INFINITY
                                              : (uint32_t)cur;
    g->rlim_max = (max > I686_GRLIM_INFINITY) ? I686_GRLIM_INFINITY
                                              : (uint32_t)max;
}

/* Both open and F_GETFL/F_SETFL use the compiler target's constants.
 * Separate composite flags from their shared bits (SYNC includes DSYNC,
 * TMPFILE includes DIRECTORY). LP64 hosts need no LARGEFILE flag. */
static const struct { uint32_t guest, host; } oflags[] = {
    {I686_O_CREAT, O_CREAT}, {I686_O_EXCL, O_EXCL},
    {I686_O_NOCTTY, O_NOCTTY}, {I686_O_TRUNC, O_TRUNC},
    {I686_O_APPEND, O_APPEND}, {I686_O_NONBLOCK, O_NONBLOCK},
    {I686_O_DSYNC, O_DSYNC}, {I686_O_FASYNC, O_ASYNC},
    {I686_O_DIRECTORY, O_DIRECTORY}, {I686_O_NOFOLLOW, O_NOFOLLOW},
    {I686_O_CLOEXEC, O_CLOEXEC}, {I686_O__SYNC, O_SYNC & ~O_DSYNC},
#ifdef __linux__
    {I686_O_DIRECT, O_DIRECT}, {I686_O_NOATIME, O_NOATIME},
    {I686_O_PATH, O_PATH}, {I686_O__TMPFILE, O_TMPFILE & ~O_DIRECTORY},
#endif
};

uint32_t i686_oflags_g2h(uint32_t g)
{
    uint32_t h = g & I686_O_ACCMODE;
    for (size_t i = 0; i < sizeof oflags / sizeof *oflags; ++i)
        if (g & oflags[i].guest) h |= oflags[i].host;
    return h;
}

long i686_open_flags_to_host(uint32_t g)
{
    if (g & ~(uint32_t)I686_O_KNOWN) return -EINVAL;
#ifdef __APPLE__
    if (g & (I686_O_DIRECT | I686_O_PATH | I686_O__TMPFILE)) return -95;
#endif
    return i686_oflags_g2h(g);
}

uint32_t i686_oflags_h2g(uint32_t h)
{
    uint32_t g = h & O_ACCMODE;
    for (size_t i = 0; i < sizeof oflags / sizeof *oflags; ++i)
        if (h & oflags[i].host) g |= oflags[i].guest;
    return g;
}

uint32_t i686_setfl_to_host(uint32_t g)
{
    return i686_oflags_g2h(g & I686_SETFL_ALLOWED);
}

int i686_fcntl_cmd_to_host(uint32_t cmd, int wide, int *bytes)
{
    static const int locks[] = {F_GETLK, F_SETLK, F_SETLKW};
    *bytes = 0;
    switch (cmd) {
    case I686_FC_DUPFD: return F_DUPFD;
    case I686_FC_DUPFD_CLOEXEC: return F_DUPFD_CLOEXEC;
    case I686_FC_GETFD: return F_GETFD;
    case I686_FC_SETFD: return F_SETFD;
    case I686_FC_GETFL: return F_GETFL;
    case I686_FC_SETFL: return F_SETFL;
    case I686_FC_GETOWN: return F_GETOWN;
    case I686_FC_SETOWN: return F_SETOWN;
    case I686_FC_GETLK:
    case I686_FC_SETLK:
    case I686_FC_SETLKW:
        *bytes = 16;
        return locks[cmd - I686_FC_GETLK];
    case I686_FC_GETLK64:
    case I686_FC_SETLK64:
    case I686_FC_SETLKW64:
        if (!wide) return -1;
        *bytes = 24;
        return locks[cmd - I686_FC_GETLK64];
#ifdef F_OFD_GETLK
    case I686_FC_OFD_GETLK:
    case I686_FC_OFD_SETLK:
    case I686_FC_OFD_SETLKW:
        if (!wide) return -1;
        *bytes = 24;
        return cmd == I686_FC_OFD_GETLK ? F_OFD_GETLK :
               cmd == I686_FC_OFD_SETLK ? F_OFD_SETLK : F_OFD_SETLKW;
#endif
#ifdef __linux__
    case I686_FC_SETSIG:
    case I686_FC_GETSIG:
    case I686_FC_SETOWN_EX:
    case I686_FC_GETOWN_EX:
    case I686_FC_GETOWNER_UIDS:
    case I686_FC_SETPIPE_SZ:
    case I686_FC_GETPIPE_SZ:
        return (int)cmd;
#endif
    default: return -1;
    }
}

/* sysinfo: 112-byte LP64 host struct -> 64-byte i686_sysinfo_t with the
 * kernel compat scaling (kernel/sys.c COMPAT_SYSCALL_DEFINE1(sysinfo)):
 * when totalram or totalswap exceeds 32 bits, mem_unit is shifted up to
 * PAGE_SIZE and the eight counters follow. */
void i686_sysinfo_to_guest(i686_sysinfo_t *g, const uint8_t *host112)
{
    uint64_t totalram = rd_le64(host112 + 32);
    uint64_t freeram = rd_le64(host112 + 40);
    uint64_t sharedram = rd_le64(host112 + 48);
    uint64_t bufferram = rd_le64(host112 + 56);
    uint64_t totalswap = rd_le64(host112 + 64);
    uint64_t freeswap = rd_le64(host112 + 72);
    uint64_t totalhigh = rd_le64(host112 + 88);
    uint64_t freehigh = rd_le64(host112 + 96);
    uint32_t mem_unit = rd_le32(host112 + 104);

    if ((totalram >> 32) != 0u || (totalswap >> 32) != 0u) {
        unsigned bitcount = 0u;
        while ((uint64_t)mem_unit < (uint64_t)I686_PAGE_SIZE) {
            mem_unit <<= 1;
            bitcount++;
        }
        totalram >>= bitcount;
        freeram >>= bitcount;
        sharedram >>= bitcount;
        bufferram >>= bitcount;
        totalswap >>= bitcount;
        freeswap >>= bitcount;
        totalhigh >>= bitcount;
        freehigh >>= bitcount;
    }

    memset(g, 0, sizeof(*g));
    g->uptime = (int32_t)rd_le64(host112);
    g->loads[0] = (uint32_t)rd_le64(host112 + 8);
    g->loads[1] = (uint32_t)rd_le64(host112 + 16);
    g->loads[2] = (uint32_t)rd_le64(host112 + 24);
    g->totalram = (uint32_t)totalram;
    g->freeram = (uint32_t)freeram;
    g->sharedram = (uint32_t)sharedram;
    g->bufferram = (uint32_t)bufferram;
    g->totalswap = (uint32_t)totalswap;
    g->freeswap = (uint32_t)freeswap;
    g->procs = rd_le16(host112 + 80);
    g->totalhigh = (uint32_t)totalhigh;
    g->freehigh = (uint32_t)freehigh;
    g->mem_unit = mem_unit;
}
