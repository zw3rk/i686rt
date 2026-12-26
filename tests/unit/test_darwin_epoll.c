/* Copyright 2026 Moritz Angermann <moritz@zw3rk.com>, zw3rk pte. ltd.
 * SPDX-License-Identifier: Apache-2.0 */
#include "os/backend.h"
#include "os/sys_misc_epoll.h"
#include <fcntl.h>
#include <stdio.h>
#include <unistd.h>
#include <sys/socket.h>
#include <signal.h>
#include <string.h>

#define CHECK(c) do { if (!(c)) { fprintf(stderr, "%d: %s\n", __LINE__, #c); ++failed; } } while (0)
int main(void)
{
    int failed = 0;
    int ep = i686_epoll_open(0);
    int64_t h = i686_epoll_acquire(ep);
    int pipe1[2], pipe2[2];
    if (h < 0 || pipe(pipe1) || pipe(pipe2)) return 1;
    i686_host_epoll_event_t interest = {.events = 0x80000001U, .data.u64 = 42}, out[2];
    int fd = pipe1[0];
    int alias = i686_fd_dup(fd, 0, F_DUPFD);
    CHECK(alias >= 0);
    /* dup2 can target a descriptor that was unused before EPOLL_CTL_ADD.
     * The backend must move a hidden kqueue pin out of the way. */
    int target = dup(fd);
    CHECK(target >= 0 && !close(target));
    CHECK(!rt_host_epoll_ctl(h, 1, fd, &interest));
    CHECK(i686_fd_dup(pipe2[0], target, -1) == target);
    CHECK(write(pipe1[1], "a", 1) == 1);
    CHECK(rt_host_epoll_pwait(h, out, 1, 100, NULL, NULL, 0) == 1);
    CHECK(!rt_host_epoll_pwait(h, out, 1, 0, NULL, NULL, 0));
    char c;
    CHECK(read(fd, &c, 1) == 1);
    CHECK(write(pipe1[1], "b", 1) == 1);
    CHECK(rt_host_epoll_pwait(h, out, 1, 100, NULL, NULL, 0) == 1);
    CHECK(!i686_fd_close(fd));
    CHECK(i686_fd_dup(pipe2[0], fd, -1) == fd);
    interest.events = 0x40000001U;
    interest.data.u64 = 43;
    CHECK(!rt_host_epoll_ctl(h, 1, fd, &interest));
    CHECK(read(alias, &c, 1) == 1);
    CHECK(write(pipe1[1], "c", 1) == 1);
    CHECK(rt_host_epoll_pwait(h, out, 1, 100, NULL, NULL, 0) == 1 && out[0].data.u64 == 42);
    CHECK(!i686_fd_close(alias));
    CHECK(fcntl(target, F_GETFD) >= 0);
    CHECK(!i686_fd_close(target));
    CHECK(write(pipe2[1], "d", 1) == 1);
    CHECK(rt_host_epoll_pwait(h, out, 1, 100, NULL, NULL, 0) == 1 && out[0].data.u64 == 43);
    CHECK(!rt_host_epoll_pwait(h, out, 1, 0, NULL, NULL, 0));
    CHECK(!rt_host_epoll_ctl(h, 3, fd, &interest));
    CHECK(rt_host_epoll_pwait(h, out, 1, 100, NULL, NULL, 0) == 1);
    CHECK(!i686_fd_close(pipe2[0]));
    for (unsigned i = 0; i < 70; ++i) {
        CHECK(!i686_fd_close(fd));
        int pair[2];
        if (pipe(pair)) return 1;
        fd = pair[0];
        if (rt_host_epoll_ctl(h, 1, fd, &interest)) {
            CHECK(0 && "registration leaked");
            close(pair[1]);
            break;
        }
        close(pair[1]);
    }
    CHECK(!i686_fd_close(fd));
    close(pipe1[1]);
    close(pipe2[1]);
    i686_epoll_release(h);
    CHECK(!i686_fd_close(ep));
    int zero[2];
    if (pipe(zero)) return 1;
    ep = i686_epoll_open(0);
    h = i686_epoll_acquire(ep);
    interest.events = 0;
    CHECK(!rt_host_epoll_ctl(h, 1, zero[0], &interest));
    CHECK(write(zero[1], "a", 1) == 1);
    CHECK(!rt_host_epoll_pwait(h, out, 1, 0, NULL, NULL, 0));
    close(zero[1]);
    for (int i = 0; i < 2; ++i)
        CHECK(rt_host_epoll_pwait(h, out, 1, 100, NULL, NULL, 0) == 1 &&
              out[0].events == 16 && out[0].data.u64 == 43);
    CHECK(!i686_fd_close(zero[0]));
    i686_epoll_release(h);
    CHECK(!i686_fd_close(ep));

    for (int family = 2; family <= 10; family += 8) {
        int sock = (int)rt_host_socket(family, 2, 0);
        CHECK(sock >= 0);
        if (sock < 0) continue;
        int one = 1, got = 0;
        uint32_t len = sizeof got;
        CHECK(!rt_host_setsockopt(sock, 1, 2, &one, sizeof one));
        CHECK(!rt_host_getsockopt(sock, 1, 2, &got, &len) && got && len == 4);
        uint8_t addr[28] = {0};
        addr[0] = (uint8_t)family;
        if (family == 2) addr[4] = 127;
        addr[family == 2 ? 7 : 23] = 1;
        len = family == 2 ? 16 : 28;
        CHECK(!rt_host_bind(sock, addr, len));
        memset(addr, 0xff, sizeof addr);
        CHECK(!rt_host_getsockname(sock, addr, &len) && addr[0] == family && !addr[1]);
        CHECK(len == (family == 2 ? 16u : 28u));
        CHECK(!close(sock));
    }
    int pair[2];
    if (socketpair(AF_UNIX, SOCK_STREAM, 0, pair)) return 1;
    rt_worker_sync_t ws = {.wake_pipe_rd = -1};
    alarm(2);
    CHECK(rt_host_recvfrom(pair[0], &c, 1, 0x40, NULL, NULL, &ws, 0) == -11);
    alarm(0);
    close(pair[0]);
    close(pair[1]);
    if (failed) return 1;
    puts("DARWIN EPOLL OK");
    return 0;
}
