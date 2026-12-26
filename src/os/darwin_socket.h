/* Copyright 2026 Moritz Angermann <moritz@zw3rk.com>, zw3rk pte. ltd.
 * SPDX-License-Identifier: Apache-2.0 */
#ifndef I686_DARWIN_SOCKET_H
#define I686_DARWIN_SOCKET_H
#ifdef __APPLE__
#include <sys/socket.h>
#include <stdint.h>
#include <string.h>
#include <errno.h>

static inline int darwin_domain(int family)
{
    switch (family) {
    case 0: return AF_UNSPEC;
    case 1: return AF_UNIX;
    case 2: return AF_INET;
    case 10: return AF_INET6;
    default: return -97; /* Linux EAFNOSUPPORT */
    }
}

/* Linux stores a little-endian u16 family where Darwin stores len/family.
 * Convert in scratch storage, including for one-byte guest output buffers. */
static inline int darwin_address(void *dst, const void *src, uint32_t n)
{
    if (!src) return -EFAULT;
    if (n < 2 || n > sizeof(struct sockaddr_storage)) return -EINVAL;
    uint16_t family;
    memcpy(&family, src, 2);
    int native = darwin_domain(family);
    if (native < 0) return native;
    if (dst != src) memcpy(dst, src, n);
    uint8_t *bytes = dst;
    bytes[0] = (uint8_t)n;
    bytes[1] = (uint8_t)native;
    return 0;
}

static inline void linux_address(void *addr, uint32_t n)
{
    if (n < 2) return;
    uint8_t *p = addr;
    p[0] = p[1] == AF_INET6 ? 10 : p[1];
    p[1] = 0;
}

static inline int darwin_message_flags(unsigned flags)
{
    int native = 0;
    if (flags & 1) native |= MSG_OOB;
    if (flags & 2) native |= MSG_PEEK;
    if (flags & 4) native |= MSG_DONTROUTE;
    if (flags & 0x40) native |= MSG_DONTWAIT;
    if (flags & 0x80) native |= MSG_EOR;
    if (flags & 0x100) native |= MSG_WAITALL;
    if (flags & 0x4000) native |= MSG_NOSIGNAL;
    return native;
}

static inline unsigned linux_message_flags(int flags)
{
    return ((flags & MSG_OOB) ? 1u : 0u) | ((flags & MSG_CTRUNC) ? 8u : 0u) |
           ((flags & MSG_TRUNC) ? 32u : 0u) | ((flags & MSG_EOR) ? 128u : 0u);
}
#endif
#endif
