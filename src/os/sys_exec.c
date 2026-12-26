/* In-process execve. Stage the image before publishing new guest state.
 * Copyright 2026 Moritz Angermann <moritz@zw3rk.com>, zw3rk pte. ltd.
 * SPDX-License-Identifier: Apache-2.0 */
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

#define I686_EXEC_MAX_ARGS 4096U

static char **marshal_strv(i686_ctx_t *ctx, uint32_t va, size_t *out_n)
{
    char **v;
    size_t n = 0U;
    size_t i;
    uint32_t elem;

    *out_n = 0U;
    if (va == 0U) {
        v = malloc(sizeof(char *));
        if (v != NULL) {
            v[0] = NULL;
        }
        return v;
    }
    for (i = 0U; i < I686_EXEC_MAX_ARGS; i++) {
        if (i686_copy_from_guest(ctx, &elem, va + (uint32_t)(4U * i), 4U) != 0) {
            return NULL;
        }
        if (elem == 0U) {
            break;
        }
        n++;
    }
    if (n == I686_EXEC_MAX_ARGS) {
        return NULL; /* -E2BIG */
    }
    v = malloc(sizeof(char *) * (n + 1U));
    if (v == NULL) {
        return NULL;
    }
    for (i = 0U; i < n; i++) {
        char buf[4096];
        (void)i686_copy_from_guest(ctx, &elem, va + (uint32_t)(4U * i), 4U);
        if (i686_fetch_cstr(ctx, elem, buf, sizeof(buf)) != 0) {
            size_t j;
            for (j = 0U; j < i; j++) {
                free(v[j]);
            }
            free(v);
            return NULL;
        }
        v[i] = malloc(strlen(buf) + 1U);
        if (v[i] == NULL) {
            size_t j;
            for (j = 0U; j < i; j++) {
                free(v[j]);
            }
            free(v);
            return NULL;
        }
        memcpy(v[i], buf, strlen(buf) + 1U);
    }
    v[n] = NULL;
    *out_n = n;
    return v;
}

static void free_strv(char **v)
{
    size_t i;
    if (v == NULL) {
        return;
    }
    for (i = 0U; v[i] != NULL; i++) {
        free(v[i]);
    }
    free(v);
}

/* Kernel exec semantics (RC7b T4b): execve closes every fd >= 3 that
 * carries FD_CLOEXEC.  There is no host exec in the translator, so the
 * guest's execve must do it here — wineserver fork/spawn children
 * otherwise inherit the server's whole fd table (pipes, sockets, the
 * epoll), and request/reply routing deadlocks with both ends of a
 * request pipe resident in the wrong process. */
static void exec_close_cloexec_fds(void)
{
    DIR *d;
    struct dirent *de;

    d = opendir("/proc/self/fd");
    if (d == NULL) {
        return;
    }
    while ((de = readdir(d)) != NULL) {
        const char *n = de->d_name;
        int fd = 0;
        int fl;

        for (const char *p = n; *p != '\0'; p++) {
            if (*p < '0' || *p > '9') {
                fd = -1;
                break;
            }
            fd = fd * 10 + (*p - '0');
        }
        if (fd <= 2 || fd == dirfd(d)) {
            continue;
        }
        fl = fcntl(fd, F_GETFD);
        if (fl >= 0 && (fl & FD_CLOEXEC) != 0) {
            (void)close(fd);
        }
    }
    (void)closedir(d);
}

/* sysroot-aware execve open (RC7b): guest absolute paths resolve under
 * --sysroot first, then the plain path — same model as open_guest in
 * sys_pass.c.  The SCRIPT/ELF fd is read here; argv keeps the guest's
 * original path strings (the interpreter re-opens the script through
 * the normal sysroot-aware sys_open path). */
int i686_exec_open(const i686_ctx_t *ctx, const char *path)
{
    char buf[4096];

    /* I686-R12-3: /proc/self/exe and own-pid /proc/<pid>/exe -> exec_path. */
    if (ctx != NULL && ctx->exec_path != NULL && ctx->exec_path[0] != '\0') {
        if (strcmp(path, "/proc/self/exe") == 0) {
            path = ctx->exec_path;
        } else if (strncmp(path, "/proc/", 6) == 0) {
            char *end = NULL;
            long pid = strtol(path + 6, &end, 10);
            if (end != path + 6 && !strcmp(end, "/exe") && pid == (long)getpid()) {
                path = ctx->exec_path;
            }
        }
    }
    if (path[0] == '/' && ctx->sysroot != NULL && ctx->sysroot[0] != '\0') {
        size_t n = strlen(ctx->sysroot);
        size_t pl = strlen(path);
        if (n + pl < sizeof buf) {
            int fd;

            memcpy(buf, ctx->sysroot, n);
            memcpy(buf + n, path, pl + 1U);
            fd = open(buf, O_RDONLY | O_CLOEXEC);
            if (fd >= 0) {
                return fd;
            }
        }
    }
    return open(path, O_RDONLY | O_CLOEXEC);
}

/* binfmt_script reinterpretation (kernel semantics): `#! interp [arg]`
 * re-execs the interpreter with argv = {interp, [arg], script_path,
 * orig argv[1:]}, orig argv[0] dropped.  The optional argument is the
 * rest of the line after the interpreter token (trimmed).  Rewrites
 * *path_buf (interp) and returns the rebuilt argv (caller frees the
 * old array + argv[0]); NULL on malformed lines (-ENOEXEC territory).
 * script_path must be a heap copy: it is stored into the new argv. */
char **i686_exec_script_reinterp(const i686_ctx_t *ctx, char *path_buf,
                              size_t path_sz, char *script_path,
                              char **argv)
{
    char line[128];
    char interp[96];
    char sarg[24];
    char **na;
    size_t i, j = 0U, k, argc;
    int in = -1;
    ssize_t got;

    for (argc = 0U; argv[argc] != NULL; argc++) {
    }

    in = i686_exec_open(ctx, path_buf); /* peek at the first line only */
    if (in < 0) {
        return NULL;
    }
    got = read(in, line, sizeof line - 1U);
    close(in);
    if (got < 3 || line[0] != '#' || line[1] != '!') {
        errno = ENOEXEC;
        return NULL;
    }
    line[got] = '\0';
    { /* token 1: interpreter path */
        char *p = line + 2;
        while (*p == ' ' || *p == '\t') p++;
        if (*p == '\0' || *p == '\n') { errno = ENOEXEC; return NULL; }
        while (*p != '\0' && *p != ' ' && *p != '\t' && *p != '\n' && j < sizeof interp - 1U)
            interp[j++] = *p++;
        interp[j] = '\0';
        while (*p == ' ' || *p == '\t') p++;
        /* token 2 (optional): rest of line, trimmed */
        k = 0U;
        while (*p != '\0' && *p != '\n' && k < sizeof sarg - 1U)
            sarg[k++] = *p++;
        while (k > 0U && (sarg[k-1U] == ' ' || sarg[k-1U] == '\t')) k--;
        sarg[k] = '\0';
    }
    if (snprintf(path_buf, path_sz, "%s", interp) >= (int)path_sz) {
        errno = ENOEXEC;
        return NULL;
    }
    na = malloc(sizeof(char *) * (argc + 4U));
    if (na == NULL) {
        errno = ENOMEM;
        return NULL;
    }
    j = 0U;
    na[j] = malloc(strlen(interp) + 1U);
    if (na[j] == NULL) goto oom;
    memcpy(na[j++], interp, strlen(interp) + 1U);
    if (sarg[0] != '\0') {
        na[j] = malloc(strlen(sarg) + 1U);
        if (na[j] == NULL) goto oom1;
        memcpy(na[j++], sarg, strlen(sarg) + 1U);
    }
    na[j++] = script_path; /* takes ownership */
    for (i = 1U; i < argc; i++) {
        na[j++] = argv[i];
    }
    na[j] = NULL;
    return na;
oom1:
    free(na[0]);
oom:
    free(na);
    errno = ENOMEM;
    return NULL;
}

int64_t i686_sys_execve(i686_ctx_t *ctx)
{
    char path[4096];
    char *path_copy;
    char **argv;
    char **envp;
    size_t argc = 0U;
    size_t envc = 0U;
    uint32_t sp = 0U;
    int fd;
    unsigned depth;

    /* I686-R10-2: reject while sibling threads are registered; with only
     * the caller present the registry is pruned to the caller. */
    {
        extern int i686_thread_exec_begin(i686_ctx_t *);
        int erc = i686_thread_exec_begin(ctx);
        if (erc != 0) {
            return (int64_t)erc;
        }
    }

    if (i686_fetch_cstr(ctx, ctx->gpr[I686_REG_EBX], path, sizeof(path)) != 0) {
        return -EFAULT;
    }
    argv = marshal_strv(ctx, ctx->gpr[I686_REG_ECX], &argc);
    if (argv == NULL) {
        return -E2BIG;
    }
    envp = marshal_strv(ctx, ctx->gpr[I686_REG_EDX], &envc);
    if (envp == NULL) {
        free_strv(argv);
        return -E2BIG;
    }

    /* binfmt_script: reinterpret `#!` lines before the ELF gate; the
     * kernel re-enters execve with the interpreter, so loop (bounded
     * like the kernel's recursion cap of 5). */
    for (depth = 0U; depth < 5U; depth++) {
        char *script_copy;
        char **na;

        fd = i686_exec_open(ctx, path);
        if (fd < 0) {
            int e = errno;

            free_strv(argv);
            free_strv(envp);
            return -e;
        }
        {
            char magic[2];

            if (read(fd, magic, 2) == 2 && magic[0] == '#' && magic[1] == '!') {
                (void)close(fd);
                script_copy = malloc(strlen(path) + 1U);
                if (script_copy == NULL) {
                    free_strv(argv);
                    free_strv(envp);
                    return -ENOMEM;
                }
                memcpy(script_copy, path, strlen(path) + 1U);
                na = i686_exec_script_reinterp(ctx, path, sizeof path, script_copy,
                                     argv);
                if (na == NULL) {
                    int e = errno;

                    free(script_copy);
                    free_strv(argv);
                    free_strv(envp);
                    return (e == ENOMEM || e == ENOEXEC) ? -e : -ENOEXEC;
                }
                free(argv[0]); /* script's own argv[0] is dropped */
                free(argv);    /* array only; argv[1:] moved to na */
                argv = na;
                argc += (na[1] == script_copy) ? 1U : 2U;
                continue;
            }
            (void)lseek(fd, 0, SEEK_SET);
        }
        break; /* ELF (or ENOEXEC below) */
    }
    if (depth == 5U) {
        free_strv(argv);
        free_strv(envp);
        return -ELOOP;
    }
    /* I686-R10-1: heap-duplicate the exec path — path[] is stack-local
     * and post-exec readers outlive this frame. */
    path_copy = strdup(path);
    if (path_copy == NULL) {
        (void)close(fd);
        free_strv(argv);
        free_strv(envp);
        return -ENOMEM;
    }
    int rc = rt32_exec_replace(ctx, fd, path_copy, (int)argc, argv, envp, &sp);
    (void)close(fd);
    if (rc) {
        free(path_copy);
        free_strv(argv);
        free_strv(envp);
        return rc;
    }
    exec_close_cloexec_fds();
    extern void i686_vm32_futex_reset(void);
    i686_vm32_futex_reset();
    if (ctx->owns_exec_args) {
        free((void *)ctx->exec_path);
        free_strv(ctx->guest_argv);
        free_strv(ctx->host_envp);
    }
    ctx->owns_exec_args = true;
    ctx->exec_path = path_copy;
    ctx->guest_argc = (int)argc;
    ctx->guest_argv = argv;      /* ownership moves to ctx */
    ctx->host_envp = envp;
    /* argv[0] preserved verbatim (busybox applet dispatch). */

    memset(ctx->gpr, 0, sizeof(ctx->gpr));
    ctx->gpr[I686_REG_ESP] = sp;
    ctx->eip = ctx->elf_entry; /* interp entry when PT_INTERP */
    ctx->eflags = 0x202U;
    ctx->lazy_op = I686_FOP_NONE;
    ctx->seg_sel[I686_SEG_CS] = 0x23U;
    ctx->seg_sel[I686_SEG_DS] = 0x2bU;
    ctx->seg_sel[I686_SEG_ES] = 0x2bU;
    ctx->seg_sel[I686_SEG_SS] = 0x2bU;
    ctx->seg_sel[I686_SEG_FS] = 0U;
    ctx->seg_sel[I686_SEG_GS] = 0U;
    memset(ctx->seg_base, 0, sizeof(ctx->seg_base));
    ctx->cs_d = 1U; /* exec reloads flat segment regs; LDT persists */
    ctx->ss_b = 1U; /* R7-11: flat stack is 32-bit */
    i686_x87_reset(ctx); /* FNINIT state, as Linux starts every process */
    ctx->mxcsr = 0x1F80U;
    ctx->mxcsr_mask = 0xFFFFU;
    {
        extern void i686_seg_exec_reset_tls(i686_ctx_t *ctx);
        i686_seg_exec_reset_tls(ctx);
    }
    {
        extern void i686_gsig_exec_reset(void);
        i686_gsig_exec_reset();
    }
    ctx->altstack_sp = 0U;
    ctx->altstack_size = 0U;
    ctx->altstack_flags = 0x2U;
    ctx->altstack_onstack = 0U;
    ctx->sig_last_frame_va = 0U;
    ctx->sig_last_frame_rt = 0U;
    return 0;
}
