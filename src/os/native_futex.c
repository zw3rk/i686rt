/* Interruptible native Linux FUTEX_WAIT and FUTEX_WAIT_BITSET.
 * Copyright 2026 Moritz Angermann <moritz@zw3rk.com>, zw3rk pte. ltd.
 * SPDX-License-Identifier: Apache-2.0 */
#ifndef _GNU_SOURCE
#define _GNU_SOURCE
#endif
#include "os/wake_signal.h"

#ifdef __linux__
#include <errno.h>
#include <sys/syscall.h>
#include <sys/ucontext.h>

/* Linux has no futex equivalent of pselect's atomic mask swap. Before
 * the trap, a signal either sets the flag before its load or diverts
 * the interrupted PC to the EINTR return. Once the kernel returns,
 * including at the very first instruction, its result wins. In
 * particular, never turn a successful wake into a restarted wait.
 *
 * Keep a single kernel wait for the original address and bitset so
 * FUTEX_REQUEUE can move the sleeper without losing queue membership.
 * The C ABI's fifth argument holds the flag in place of unused uaddr2. */
static _Thread_local volatile sig_atomic_t wake_seen;
_Static_assert(sizeof(sig_atomic_t) == 4 && EINTR == 4, "Linux wait ABI");
extern long i686_wait_trap(void *, uint32_t, uint32_t, const struct timespec *,
                           const volatile sig_atomic_t *, uint32_t);
extern const char i686_wait_begin[], i686_wait_done[], i686_wait_eintr[];

#if defined(__aarch64__)
_Static_assert(SYS_futex == 98, "AArch64 futex number");
#define WAIT_PC(uc) ((uc)->uc_mcontext.pc)
__asm__(".text\n"
        ".p2align 2\n"
        ".global i686_wait_trap, i686_wait_begin, i686_wait_done, i686_wait_eintr\n"
        ".hidden i686_wait_trap, i686_wait_begin, i686_wait_done, i686_wait_eintr\n"
        "i686_wait_trap:\n"
        "i686_wait_begin:\n"
        "ldar w7, [x4]\n"
        "cbnz w7, i686_wait_eintr\n"
        "mov x4, xzr\n"
        "mov x8, #98\n"
        "svc #0\n"
        "i686_wait_done:\n"
        "ret\n"
        "i686_wait_eintr:\n"
        "mov x0, #-4\n"
        "ret\n");
#elif defined(__x86_64__)
_Static_assert(SYS_futex == 202, "x86_64 futex number");
#define WAIT_PC(uc) ((uc)->uc_mcontext.gregs[REG_RIP])
__asm__(".text\n"
        ".global i686_wait_trap, i686_wait_begin, i686_wait_done, i686_wait_eintr\n"
        ".hidden i686_wait_trap, i686_wait_begin, i686_wait_done, i686_wait_eintr\n"
        "i686_wait_trap:\n"
        "i686_wait_begin:\n"
        "cmpl $0, (%r8)\n"
        "jne i686_wait_eintr\n"
        "xor %r8d, %r8d\n"
        "mov %rcx, %r10\n"
        "mov $202, %eax\n"
        "syscall\n"
        "i686_wait_done:\n"
        "ret\n"
        "i686_wait_eintr:\n"
        "mov $-4, %rax\n"
        "ret\n");
#endif

void i686_interrupt_native_futex(void *context)
{
    ucontext_t *uc = context;
    wake_seen = 1;
    uintptr_t pc = (uintptr_t)WAIT_PC(uc);
    if (pc >= (uintptr_t)i686_wait_begin && pc < (uintptr_t)i686_wait_done)
        WAIT_PC(uc) = (uintptr_t)i686_wait_eintr;
}

long i686_native_wait_once(i686_ctx_t *ctx, void *addr, uint32_t op,
                           uint32_t val, const struct timespec *timeout,
                           uint32_t bitset)
{
    wake_seen = 0;
    if (i686_wait_interrupted(ctx)) return -EINTR;
    return i686_wait_trap(addr, op, val, timeout, &wake_seen, bitset);
}
#endif
