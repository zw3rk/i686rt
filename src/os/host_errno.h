/* Copyright 2026 Moritz Angermann <moritz@zw3rk.com>, zw3rk pte. ltd.
 * SPDX-License-Identifier: Apache-2.0 */
#ifndef I686_HOST_ERRNO_H
#define I686_HOST_ERRNO_H

#include <errno.h>

/* Only for positive host errno values. Backend returns and marshal
 * failures are already encoded for Linux, as are guest addresses. */
static inline int i686_host_error(int e)
{
#ifdef __APPLE__
    /* Darwin 1..34 agree except for the EDEADLK/EAGAIN swap. */
    if (e <= 34) return e == EDEADLK ? -35 : -e;
    switch (e) {
    case EAGAIN: return -11;
    case EINPROGRESS: return -115;
    case EALREADY: return -114;
    case ENOTSOCK: return -88;
    case EDESTADDRREQ: return -89;
    case EMSGSIZE: return -90;
    case EPROTOTYPE: return -91;
    case ENOPROTOOPT: return -92;
    case EPROTONOSUPPORT: return -93;
    case ESOCKTNOSUPPORT: return -94;
    case ENOTSUP:
#if EOPNOTSUPP != ENOTSUP
    case EOPNOTSUPP:
#endif
        return -95;
    case EPFNOSUPPORT: return -96;
    case EAFNOSUPPORT: return -97;
    case EADDRINUSE: return -98;
    case EADDRNOTAVAIL: return -99;
    case ENETDOWN: return -100;
    case ENETUNREACH: return -101;
    case ENETRESET: return -102;
    case ECONNABORTED: return -103;
    case ECONNRESET: return -104;
    case ENOBUFS: return -105;
    case EISCONN: return -106;
    case ENOTCONN: return -107;
    case ESHUTDOWN: return -108;
    case ETOOMANYREFS: return -109;
    case ETIMEDOUT: return -110;
    case ECONNREFUSED: return -111;
    case ELOOP: return -40;
    case ENAMETOOLONG: return -36;
    case EHOSTDOWN: return -112;
    case EHOSTUNREACH: return -113;
    case ENOTEMPTY: return -39;
    case EUSERS: return -87;
    case EDQUOT: return -122;
    case ESTALE: return -116;
    case EREMOTE: return -66;
    case ENOLCK: return -37;
    case ENOSYS: return -38;
    case EOVERFLOW: return -75;
    case ECANCELED: return -125;
    case EIDRM: return -43;
    case ENOMSG: return -42;
    case EILSEQ: return -84;
    case ENOATTR:
    case ENODATA: return -61;
    case EBADMSG: return -74;
    case EMULTIHOP: return -72;
    case ENOLINK: return -67;
    case ENOSR: return -63;
    case ENOSTR: return -60;
    case EPROTO: return -71;
    case ETIME: return -62;
    case ENOTRECOVERABLE: return -131;
    case EOWNERDEAD: return -130;
    case EPROCLIM: return -11;
    case EAUTH:
    case ENEEDAUTH: return -13;
    case EBADEXEC:
    case EBADARCH:
    case EBADMACHO: return -8;
    default: return -5; /* EIO for Darwin-only device / RPC failures */
    }
#else
    return -e;
#endif
}
#endif
