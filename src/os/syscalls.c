/*
 * src/os/syscalls.c — minimal i386 (int 0x80) syscall layer (Phase 1, L1f)
 *
 * Copyright 2026 Moritz Angermann <moritz@zw3rk.com>, zw3rk pte. ltd.
 * SPDX-License-Identifier: Apache-2.0
 *
 * i386 syscall ABI (SPEC §3.4): the syscall number travels in EAX and the
 * six arguments in EBX, ECX, EDX, ESI, EDI, EBP (in that order).  The
 * result goes back to EAX: success values and guest addresses as unsigned
 * 32-bit patterns, errors as negative errno (-38 = -ENOSYS), i.e. the
 * kernel's -4095..-1 window that guest libcs probe with IS_ERR_VALUE().
 *
 * Implemented in Phase 1 (smoke set): read(3), write(4), exit(1),
 * exit_group(252), brk(45), mmap2(192), uname(122), getpid(20);
 * set_thread_area(243) delegates to src/os/ldt.c (RC7b T4c).  Phase 2
 * L2f adds fork(2)/vfork(190)/wait4(114)/waitpid(7)
 * (rusage converted to the kernel i386 layout); the layout-neutral set
 * lives in src/os/sys_pass.c.  Every other number returns -ENOSYS in EAX.
 *
 * Exit contract (for the engine loop in src/interp/interp.c): exit(1) and
 * exit_group(252) never return to the guest.  The loop checks
 * i686_syscall_is_exit(nr) — nr taken from EAX before dispatch (or from
 * ctx->exit_arg where the dispatcher parks the syscall number) — and
 * treats the dispatch as terminal instead of resuming at EIP.  The guest
 * exit status (first argument, EBX) is returned from i686_handle_syscall
 * and mirrored into EAX, so the loop can propagate it to the host exit
 * status.  i686_syscall_name(nr) is provided for tracing/diagnostics.
 */

#include <errno.h>
#include <stdio.h>
#include <stddef.h>
#include <stdint.h>
#include <string.h>
#include <sys/resource.h>
#include <sys/types.h>
#include <sys/wait.h>
#include <unistd.h>

#include "i686rt.h"
#include "os/syscalls_i386.h"
#include "interp/interp.h"
#include "os/marshal.h"
#include "os/threads.h"
#include <dirent.h>
#include <fcntl.h>
#include <stdlib.h>

#include "rt32/rt32.h"

/* i386 GDT TLS entries GDT_ENTRY_TLS_MIN..+2 (6..8); selectors with RPL 3,
 * so entry 6 -> selector 0x33, entry 7 -> 0x3b, entry 8 -> 0x43. */
#define I686_GDT_ENTRY_TLS_MIN 6U
#define I686_TLS_SLOTS         3U
#define I686_TLS_SELECTOR(entry) ((uint16_t)((((uint32_t)(entry)) << 3) | 3U))

/* struct utsname (i386): six NUL-padded fields of 65 bytes each. */
#define I686_UTS_FIELD  65U
#define I686_UTS_FIELDS 6U
#define I686_UTS_TOTAL  (I686_UTS_FIELD * I686_UTS_FIELDS)

/* Guest memory is little-endian x86; encode exactly rather than casting. */
static void guest_store_le32(uint8_t *p, uint32_t v)
{
    p[0] = (uint8_t)(v & 0xFFU);
    p[1] = (uint8_t)((v >> 8) & 0xFFU);
    p[2] = (uint8_t)((v >> 16) & 0xFFU);
    p[3] = (uint8_t)((v >> 24) & 0xFFU);
}

/* Host syscall result -> guest convention: negative errno, else the value.
 * Short (partial) read/write counts are genuine syscall results. */
static long host_ret(ssize_t n)
{
    return (n < 0) ? -(long)errno : (long)n;
}

/* Guest u32 result as the kernel would leave it in EAX: vm_mmap2 returns
 * addresses and (uint32_t)-errno in one u32; sign-extend so errors read as
 * negative errno here, and the EAX truncation at the bottom of
 * i686_handle_syscall restores the exact 32-bit pattern either way. */
static long ret_guest_u32(uint32_t v)
{
    return (long)(int32_t)v;
}

static long sys_read(i686_ctx_t *ctx, uint32_t fd, uint32_t buf_va, uint32_t count)
{
    extern int i686_subpage_range_ok(const i686_ctx_t *, uint32_t, uint64_t, uint8_t);
    if (count > 0U && buf_va < 0x1000U) {
        return -EFAULT;
    }
    if (count > 0U && ctx != NULL && ctx->vm_regime == I686_VM_REGIME_A2 &&
        ctx->vm_host_page > 4096U) {
        uint8_t sbuf[4096];
        uint8_t *tmp;
        ssize_t n;
        int rc;
        if (!i686_subpage_range_ok(ctx, buf_va, count, 0x02u)) {
            return -EFAULT;
        }
        tmp = (count <= sizeof(sbuf)) ? sbuf : (uint8_t *)malloc(count);
        if (tmp == NULL) {
            return -ENOMEM;
        }
        n = read((int)fd, tmp, (size_t)count);
        if (n < 0) {
            long err = -(long)errno;
            if (tmp != sbuf) {
                free(tmp);
            }
            return err;
        }
        rc = (n > 0) ? i686_copy_to_guest(ctx, buf_va, tmp, (size_t)n) : 0;
        if (tmp != sbuf) {
            free(tmp);
        }
        return (rc != 0) ? (long)rc : (long)n;
    }
    return host_ret(read((int)fd, i686_guest_ptr(ctx, buf_va), (size_t)count));
}

static long sys_write(i686_ctx_t *ctx, uint32_t fd, uint32_t buf_va, uint32_t count)
{
    extern int i686_subpage_range_ok(const i686_ctx_t *, uint32_t, uint64_t, uint8_t);
    if (count > 0U && buf_va < 0x1000U) {
        return -EFAULT;
    }
    if (count > 0U && ctx != NULL && ctx->vm_regime == I686_VM_REGIME_A2 &&
        ctx->vm_host_page > 4096U) {
        uint8_t sbuf[4096];
        uint8_t *tmp;
        ssize_t n;
        int rc;
        if (!i686_subpage_range_ok(ctx, buf_va, count, 0x01u)) {
            return -EFAULT;
        }
        tmp = (count <= sizeof(sbuf)) ? sbuf : (uint8_t *)malloc(count);
        if (tmp == NULL) {
            return -ENOMEM;
        }
        rc = i686_copy_from_guest(ctx, tmp, buf_va, (size_t)count);
        if (rc != 0) {
            if (tmp != sbuf) {
                free(tmp);
            }
            return (long)rc;
        }
        n = write((int)fd, tmp, (size_t)count);
        if (n < 0) {
            long err = -(long)errno;
            if (tmp != sbuf) {
                free(tmp);
            }
            return err;
        }
        if (tmp != sbuf) {
            free(tmp);
        }
        return (long)n;
    }
    return host_ret(write((int)fd, i686_guest_ptr(ctx, buf_va), (size_t)count));
}

static long sys_brk(i686_ctx_t *ctx, uint32_t new_brk)
{
    /* rt32_vm_brk: new_brk == 0 reads out the current break; otherwise it
     * grows/shrinks the guest heap and returns the new break (the old one
     * when the request is invalid), matching Linux brk semantics. */
    return ret_guest_u32(rt32_vm_brk(ctx, new_brk));
}

static long sys_mmap2(i686_ctx_t *ctx, uint32_t addr, uint32_t len, uint32_t prot,
                      uint32_t flags, uint32_t fd, uint32_t pgoff)
{
    /* i386 mmap2(addr, len, prot, flags, fd, pgoff): fd in EDI, the page
     * offset (not bytes) in EBP; (int)fd keeps -1 anonymous maps. */
    uint32_t r = rt32_vm_mmap2(ctx, addr, len, prot, flags, (int)fd, pgoff);
    return ret_guest_u32(r);
}

static long sys_getpid(const i686_ctx_t *ctx)
{
    return (ctx->host_tid > 0) ? (long)ctx->host_tid : 1000L;
}

static long sys_uname(i686_ctx_t *ctx, uint32_t buf_va)
{
    static const char *const uts_fields[I686_UTS_FIELDS] = {
        "Linux", "i686rt", "6.1.0", "#1 SMP i686rt", "i686", "(none)",
    };

    /* Checked guest write (I686-R9-2): build locally, then copy so
     * unmapped/PROT_NONE/read-only destinations return -EFAULT instead
     * of host-faulting. Wrap is rejected by i686_copy_to_guest. */
    uint8_t ubuf[I686_UTS_TOTAL];
    for (size_t i = 0U; i < I686_UTS_FIELDS; i++) {
        uint8_t *field = ubuf + i * I686_UTS_FIELD;
        memset(field, 0, I686_UTS_FIELD);
        for (size_t j = 0U; uts_fields[i][j] != '\0' && j < I686_UTS_FIELD - 1U; j++) {
            field[j] = (uint8_t)uts_fields[i][j];
        }
    }
    return i686_copy_to_guest(ctx, buf_va, ubuf, sizeof(ubuf));
}

/*
 * set_thread_area(243): DELEGATES to the kernel-faithful per-thread
 * implementation in src/os/ldt.c (i686_sys_set_thread_area: full desc
 * into ctx->tls_desc[slot], kernel tls_array semantics, RC7b triage-6).
 * The registration of 243 by either init path (the v1 list here, or the
 * lazy i686_syscalls_ldt_init from h_seg.c) therefore cannot choose the
 * implementation — both resolve to the same handler (RC7b T4c).
 */
static long sys_set_thread_area(i686_ctx_t *ctx, uint32_t ud_va)
{
    if (ud_va > UINT32_MAX - 15U) {
        return -EFAULT; /* user_desc would wrap the 32-bit guest space */
    }
    {
        extern long i686_sys_set_thread_area(i686_ctx_t *ctx, uint32_t ua);

        return i686_sys_set_thread_area(ctx, ud_va);
    }
}

/* Cross-module by-nr re-entry (clone.c uses fork). */
int64_t i686_sys_call_nr(long nr, i686_ctx_t *ctx)
{
    i686_syscalls_init_once();
    return i686_sys_dispatch(ctx, nr);
}

int i686_syscall_is_exit(long nr)
{
    return (nr == (long)I686__NR_exit || nr == (long)I686__NR_exit_group) ? 1 : 0;
}

const char *i686_syscall_name(long nr)
{
    if (nr < 0L || nr >= (long)I686_NR_MAX) {
        return NULL;
    }
    return i686_sysent[(size_t)nr].name;
}

/* Registry adapters: i686_sys_fn handlers take only ctx; args come from
 * the i386 register block (EBX..EBP) exactly as the old switch did. */
static int64_t r_read(i686_ctx_t *ctx)
{
    return sys_read(ctx, ctx->gpr[I686_REG_EBX], ctx->gpr[I686_REG_ECX],
                    ctx->gpr[I686_REG_EDX]);
}

static int64_t r_write(i686_ctx_t *ctx)
{
    return sys_write(ctx, ctx->gpr[I686_REG_EBX], ctx->gpr[I686_REG_ECX],
                     ctx->gpr[I686_REG_EDX]);
}

static int64_t r_exit(i686_ctx_t *ctx)
{
    /* Terminal: the engine loop stops via i686_syscall_is_exit(); the
     * guest exit status rides back in EAX and our return value.
     * C2/C10: for a CLONED thread this syscall IS the thread's do_exit
     * — the kernel-shaped teardown (robust walk, cleartid clear + wake)
     * completes HERE, inside the dying thread's last syscall.  musl's
     * exit path wakes the joiner in guest code before SYS_enter, so any
     * teardown the thread performs after this syscall returns can write
     * into the stack range the woken joiner already munmapped and
     * re-mapped (the C2 rt32 stack-overlap defect).  The main thread's
     * SYS_exit stays a plain process exit. */
    if (!i686_thread_is_main(ctx)) {
        i686_thread_exit_teardown(ctx);
    }
    return (int64_t)(int32_t)ctx->gpr[I686_REG_EBX];
}

static int64_t r_brk(i686_ctx_t *ctx)
{
    return sys_brk(ctx, ctx->gpr[I686_REG_EBX]);
}

static int64_t r_mmap2(i686_ctx_t *ctx)
{
    return sys_mmap2(ctx, ctx->gpr[I686_REG_EBX], ctx->gpr[I686_REG_ECX],
                     ctx->gpr[I686_REG_EDX], ctx->gpr[I686_REG_ESI],
                     ctx->gpr[I686_REG_EDI], ctx->gpr[I686_REG_EBP]);
}

static int64_t r_set_thread_area(i686_ctx_t *ctx)
{
    return sys_set_thread_area(ctx, ctx->gpr[I686_REG_EBX]);
}

static int64_t r_uname(i686_ctx_t *ctx)
{
    return sys_uname(ctx, ctx->gpr[I686_REG_EBX]);
}

static int64_t r_getpid(i686_ctx_t *ctx)
{
    return sys_getpid(ctx);
}

/* Phase 2 L2f additions — process creation and reaping.  Numbers from
 * the generated table in os/syscalls_i386.h. */
#define NR_waitpid 7U /* [7]   {"waitpid"} */
#define NR_fork     2U /* [2]   {"fork"}    */
#define NR_wait4  114U /* [114] {"wait4"}   */
#define NR_vfork  190U /* [190] {"vfork"}   */

/* wait4(2) is a BSD extension hidden from strict _POSIX_C_SOURCE
 * builds; declare the (musl) prototype verbatim. */
pid_t wait4(pid_t, int *, int, struct rusage *);

/*
 * i686_rusage_to_guest (src/os/sys_pass.c): converts the host 64-bit
 * struct rusage into the 72-byte kernel i386 layout (2 x {u32 sec, u32
 * usec} + 14 x u32, arch/x86/include/uapi/asm/resource.h).  Declared
 * here rather than in frozen marshal.h; unit-tested via test_l2f.c.
 */
int i686_rusage_to_guest(i686_ctx_t *ctx, uint32_t ru_va, const struct rusage *ru);

/*
 * fork(2) and vfork(190) both map onto host fork().
 *
 * The whole guest state lives in the [G, G+4 GiB) window, which rt32
 * maps MAP_PRIVATE anonymous: the host fork's copy-on-write duplication
 * of that mapping IS fork semantics for the guest — parent and child
 * see identical guest memory, stack, and fd table, and diverge page by
 * page on write, exactly like a native i386 fork.  In the child the
 * syscall returns 0 (EAX), in the parent the child pid, and both simply
 * CONTINUE in the interpreter loop from the instruction after int 0x80:
 * no guest re-init, no re-exec, nothing is duplicated except memory.
 *
 * Double-cleanup is not an issue in v1: the runtime registers no host
 * atexit handlers and keeps no stdio buffers that the child could
 * flush again (trace output uses write(2)); the child eventually calls
 * exit/exit_group, which is terminal in the engine loop, so parent and
 * child never both run the host cleanup path — each exits exactly once.
 * Region teardown (/proc/self/maps bookkeeping) is likewise per-process
 * host memory, and the COW window means neither side corrupts the other.
 *
 * vfork(190) is served by the same host fork(): the kernel contract
 * (parent suspended until the child execs or exits) is relaxed in v1 —
 * the parent races ahead instead.  Guests that vfork precisely to
 * execve immediately still behave acceptably, and execve itself is the
 * coordinator's S2 work.  clone(120) stays -ENOSYS until Phase 4.
 */
static int64_t r_fork(i686_ctx_t *ctx)
{
    pid_t pid = fork();

    if (pid < 0) {
        return -errno;
    }
    if (pid == 0) {
        /* Child: a fresh host pid, reported by getpid(20) from now on. */
        ctx->host_tid = (int)getpid();
        return 0;
    }
    return (int64_t)pid;
}

static long sys_wait4(i686_ctx_t *ctx, int32_t pid, uint32_t status_va,
                      uint32_t options, uint32_t ru_va)
{
    int status = 0;
    struct rusage ru;
    struct rusage *rup = (ru_va != 0U) ? &ru : NULL;
    pid_t r = wait4((pid_t)pid, &status, (int)options, rup);

    if (r < 0) {
        return -errno;
    }
    if (status_va != 0U) {
        if (status_va < 0x1000U) {
            return -EFAULT; /* null-page guard, Phase 1 convention */
        }
        uint8_t le[4];
        guest_store_le32(le, (uint32_t)status);
        int rc = i686_copy_to_guest(ctx, status_va, le, sizeof le);
        if (rc != 0) {
            return rc;
        }
    }
    if (rup != NULL) {
        int rc = i686_rusage_to_guest(ctx, ru_va, rup);
        if (rc != 0) {
            return rc;
        }
    }
    return (long)r;
}

static int64_t r_wait4(i686_ctx_t *ctx)
{
    return sys_wait4(ctx, (int32_t)ctx->gpr[I686_REG_EBX], ctx->gpr[I686_REG_ECX],
                     ctx->gpr[I686_REG_EDX], ctx->gpr[I686_REG_ESI]);
}

static int64_t r_waitpid(i686_ctx_t *ctx)
{
    /* waitpid(7): wait4 with no rusage pointer. */
    return sys_wait4(ctx, (int32_t)ctx->gpr[I686_REG_EBX], ctx->gpr[I686_REG_ECX],
                     ctx->gpr[I686_REG_EDX], 0U);
}

extern int64_t i686_sys_execve(i686_ctx_t *ctx);

long i686_handle_syscall(i686_ctx_t *ctx)
{
    long nr = (long)(int32_t)ctx->gpr[I686_REG_EAX];
    long ret;
    static int s_systrace = -1;

    if (s_systrace < 0) {
        s_systrace = getenv("I686RT_SYSTRACE") != NULL;
    }

    ctx->syscalls_executed++;

    i686_syscalls_init_once();
    ret = (long)i686_sys_dispatch(ctx, nr);
    if (s_systrace) {
        (void)fprintf(stderr,
                      "SYS %ld %ld -> %ld (bx=%08x cx=%08x dx=%08x si=%08x)\n",
                      (long)getpid(), nr, ret, ctx->gpr[I686_REG_EBX],
                      ctx->gpr[I686_REG_ECX], ctx->gpr[I686_REG_EDX],
                      ctx->gpr[I686_REG_ESI]);
    }
    /* R7-20: a successful sigreturn (119/173) restores EAX from the
     * sigcontext (like the kernel) — storing the handler's return code
     * would clobber it.  Only failed restores (-EFAULT) set EAX. */
    if (!(((long)I686__NR_sigreturn == nr || (long)I686__NR_rt_sigreturn == nr) &&
          ret == 0L)) {
        ctx->gpr[I686_REG_EAX] = (uint32_t)ret;
    }
    return ret;
}

int i686_systrace_on(void)
{
    return getenv("I686RT_SYSTRACE") != NULL;
}

void i686_syscalls_init_once(void)
{
    static int s_done;
    if (s_done) {
        return;
    }
    s_done = 1;
    i686_sys_register(I686__NR_read, r_read);
    i686_sys_register(I686__NR_write, r_write);
    i686_sys_register(I686__NR_exit, r_exit);
    i686_sys_register(I686__NR_exit_group, r_exit);
    i686_sys_register(I686__NR_brk, r_brk);
    i686_sys_register(I686__NR_mmap2, r_mmap2);
    i686_sys_register(I686__NR_set_thread_area, r_set_thread_area);
    i686_sys_register(I686__NR_uname, r_uname);
    i686_sys_register(I686__NR_getpid, r_getpid);
    i686_sys_register(I686__NR_execve, i686_sys_execve);
    {
        extern int64_t i686_sys_sigreturn(i686_ctx_t *);
        extern int64_t i686_sys_rt_sigreturn(i686_ctx_t *);
        i686_sys_register(I686__NR_sigreturn, i686_sys_sigreturn);
        i686_sys_register(I686__NR_rt_sigreturn, i686_sys_rt_sigreturn);
    }
    i686_sys_register(NR_fork, r_fork);
    i686_sys_register(NR_vfork, r_fork);
    i686_sys_register(NR_wait4, r_wait4);
    i686_sys_register(NR_waitpid, r_waitpid);
    i686_syscalls_stat_init();
    i686_syscalls_sock_init();
    i686_syscalls_ipc_init();
    i686_syscalls_time_init();
    i686_syscalls_misc_init();
    i686_syscalls_pass_init();
    i686_syscalls_thread_init(); /* tkill/tgkill/sched/robust-list class
                                  * (src/os/sys_thread.c, C1b seam) */
    /* Phase 7/8 module registrations run LAST: registration is
     * last-wins, and ldt.c's full set_thread_area(243) supersedes the
     * flat-model v1 stub registered above (S7 wiring). */
    {
        extern void i686_syscalls_ldt_init(void);   /* 123, 243, 244 */
        extern void i686_sys_vm86_init(void);       /* 113, 166 */
        i686_syscalls_ldt_init();
        i686_sys_vm86_init();
    }
}
