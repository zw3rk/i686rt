/* Prepare the incoming image without changing the live guest window.
 * Copyright 2026 Moritz Angermann <moritz@zw3rk.com>, zw3rk pte. ltd.
 * SPDX-License-Identifier: Apache-2.0 */
#define _GNU_SOURCE
#include "rt32_vm_internal.h"
#include "os/threads.h"
#include "os/clone_vm.h"
#include "os/vfork.h"
#include <errno.h>
#include <signal.h>
#include <stdlib.h>
#include <string.h>
#include <sys/mman.h>
#include <unistd.h>

/* Replay loader order, including shared PT_LOAD boundary pages, only
 * when the whole image is ready. */
int rt32_image_record(i686_ctx_t *ctx, uint32_t start, uint32_t end,
                      uint32_t prot, uint32_t flags, const char *name)
{
    if (!ctx->staging_image)
        return rt32_vm_record_region(ctx, start, end, prot, flags, name);
    if (start >= end || ctx->region_count >= I686_MAX_REGIONS) return -1;
    i686_region_t *r = &ctx->regions[ctx->region_count++];
    r->start = start;
    r->end = end;
    r->prot = prot;
    r->flags = flags;
    size_t len = strnlen(name, sizeof r->name - 1);
    memcpy(r->name, name, len);
    r->name[len] = 0;
    return 0;
}

/* No return to the old EIP is possible after replacement begins. */
static _Noreturn void exec_fatal(void)
{
    signal(SIGSEGV, SIG_DFL);
    raise(SIGSEGV);
    _exit(128 + SIGSEGV);
}

static void install(i686_ctx_t *ctx, const i686_ctx_t *next)
{
    i686_clone_vm_detach();
    if (rt32_vm_reset_for_exec(ctx)) exec_fatal();
#ifndef I686RT_NO_DBT
    extern void i686_dbt_flush_all(void);
    i686_dbt_flush_all();
#endif
    ctx->brk_base = next->brk_base;
    ctx->brk_curr = next->brk_curr;
    ctx->elf_base = next->elf_base;
    ctx->elf_entry = next->elf_entry;
    ctx->interp_base = next->interp_base;
    ctx->vdso_base = next->vdso_base;
    ctx->stack_base = next->stack_base;
    ctx->stack_top = next->stack_top;
    ctx->auxv_bytes = next->auxv_bytes;
    memcpy(ctx->auxv_data, next->auxv_data, next->auxv_bytes);

    uint64_t mask = ctx->vm_host_page - 1U;
    for (size_t i = 0; i < next->region_count; i++) {
        const i686_region_t *r = next->regions + i;
        uint32_t lo = r->start & ~(uint32_t)mask;
        size_t len = ((r->end + mask) & ~mask) - lo;
        if (mprotect(i686_guest_ptr(ctx, lo), len, PROT_READ | PROT_WRITE))
            exec_fatal();
        memcpy(i686_guest_ptr(ctx, r->start), i686_guest_ptr(next, r->start),
               r->end - r->start);
        if (rt32_vm_record_region(ctx, r->start, r->end, r->prot, r->flags, r->name))
            exec_fatal();
    }
    /* Record all sub-page neighbours before applying the cover. */
    for (size_t i = 0; i < ctx->region_count; i++) {
        const i686_region_t *r = ctx->regions + i;
        if (ctx->vm_host_page > I686_PAGE_SIZE) {
            if (i686_vm32_widen_prot(ctx, r->start, r->end)) exec_fatal();
        } else if (mprotect(i686_guest_ptr(ctx, r->start), r->end - r->start,
                            i686_host_prot(ctx, r->prot))) exec_fatal();
    }
}

int rt32_exec_replace(i686_ctx_t *ctx, int fd, const char *path, int argc,
                      char **argv, char **envp, uint32_t *sp)
{
    i686_ctx_t *next = calloc(1, sizeof *next);
    if (!next) return -ENOMEM;
    void *arena = mmap(NULL, RT32_WINDOW_SIZE, PROT_NONE,
                       MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
    if (arena == MAP_FAILED) {
        free(next);
        return -ENOMEM;
    }
    next->staging_image = true;
    next->guest_base = (uintptr_t)arena;
    next->vm_host_page = ctx->vm_host_page;
    next->vm_regime = ctx->vm_regime;
    next->linux_personality = ctx->linux_personality;
    next->exec_path = path;
    next->sysroot = ctx->sysroot;
    rt32_elf_info_t info;
    errno = 0;
    int rc = rt32_elf_load(next, fd, path, &info);
    if (!rc) {
        rc = -ENOMEM;
        if (!rt32_stack_setup(next, &info, argc, argv, envp, sp) && next->vdso_base) {
            rc = i686_thread_exec_begin(ctx);
            if (!rc) {
                i686_vfork_release(ctx);
                install(ctx, next);
            }
        }
    }
    if (munmap(arena, RT32_WINDOW_SIZE)) exec_fatal();
    free(next);
    return rc;
}
