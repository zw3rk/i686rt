/* Copyright 2026 Moritz Angermann <moritz@zw3rk.com>, zw3rk pte. ltd.
 * SPDX-License-Identifier: Apache-2.0 */
static int files[2];

static void change_resources(i686_ctx_t *ctx)
{
    REQUIRE(!invoke(ctx, 6, files[0], 0, 0, 0));
    REQUIRE(!invoke(ctx, 12, 0x2400, 0, 0, 0));
    REQUIRE(invoke(ctx, 60, 0077, 0, 0, 0) == 0022);
    REQUIRE(invoke(ctx, 63, files[1], 75, 0, 0) == 75);
    REQUIRE(invoke(ctx, 55, 75, 2, 1, 0) == 0);
}

static void check_resources(uint32_t flags)
{
    REQUIRE(!pipe(files));
    memcpy(window + 0x2400 / 4, "_build", 7);
    REQUIRE(invoke(&leader, 183, 0x3000, 4096, 0, 0) > 0);
    (void)invoke(&leader, 60, 0022, 0, 0, 0);
    bool thread = which == PRIVATE_FILES || which == PRIVATE_FS;
    if (!thread) flags = 17;
    if (which == SHARE_FILES || which == PRIVATE_FS) flags |= I686_CLONE_FILES;
    if (which == SHARE_FS || which == PRIVATE_FILES) flags |= I686_CLONE_FS;
    long pid = invoke(&leader, 120, flags, 0x7000, 0, 0);
    REQUIRE(pid >= 0);
    if (!pid) {
        change_resources(&leader);
        _exit(0);
    }
    if (thread) REQUIRE(!pthread_join(worker, NULL));
    else {
        int status;
        REQUIRE(waitpid((pid_t)pid, &status, 0) == pid && !status);
    }
    bool shared = (flags & I686_CLONE_FILES) != 0;
    REQUIRE(invoke(&leader, 55, files[0], 1, 0, 0) == (shared ? -EBADF : 0));
    REQUIRE(invoke(&leader, 55, 75, 1, 0, 0) == (shared ? 1 : -EBADF));
    shared = (flags & I686_CLONE_FS) != 0;
    REQUIRE(invoke(&leader, 60, 0022, 0, 0, 0) == (shared ? 0077 : 0022));
    REQUIRE(invoke(&leader, 183, 0x4000, 4096, 0, 0) > 0);
    REQUIRE((strcmp((char *)window + 0x3000, (char *)window + 0x4000) != 0) == shared);
}

static void check_tls_clone(uint32_t flags)
{
    if (which == NULL_TLS) {
        REQUIRE(invoke(&leader, 120, flags | I686_CLONE_SETTLS, 0, 0, 0) == -EFAULT);
        return;
    }
    uint32_t tls[] = {6, 0x12340000, 0xfffff, 0x51};
    memcpy(window + 0x2400 / 4, tls, sizeof tls);
    long pid = invoke(&leader, 120, 17 | I686_CLONE_SETTLS, 0, 0, 0x2400);
    REQUIRE(pid >= 0);
    if (!pid) _exit(leader.gdt_tls_slots[0] != tls[1]);
    int status;
    REQUIRE(waitpid((pid_t)pid, &status, 0) == pid && !status);
    REQUIRE(!leader.gdt_tls_slots[0]);
    window[0x2400 / 4] = 9;
    pid = invoke(&leader, 120, 17 | I686_CLONE_SETTLS, 0, 0, 0x2400);
    if (!pid) _exit(1);
    REQUIRE(pid == -EINVAL);
}
