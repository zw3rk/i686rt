/* G02 services at the window boundary and on spawned CPUs.
 * Copyright 2026 Moritz Angermann <moritz@zw3rk.com>, zw3rk pte. ltd.
 * SPDX-License-Identifier: Apache-2.0 */
#include <pthread.h>

typedef struct {
    uint32_t top_len, protection;
    bool exit_parent, exit_process;
    pthread_t owner;
    pthread_mutex_t lock;
    pthread_cond_t done;
    bool started, exited, retire_ldt, tls_alias;
} service_t;

static int service(void *opaque, uint32_t arch, unsigned long op, void *arg)
{
    service_t *m = opaque;
    CHECK(arch == A32H_ARCH_I686);
    if (op == A32H_X86_BOOT) {
        a32h_x86_boot_t *b = arg;
        a32h_darwin_vmap_t *v = (void *)(uintptr_t)b->vmap_ptr;
        CHECK(b->vmap_cap >= 3);
        v[0] = (a32h_darwin_vmap_t){CODE, 0x4000, 5, 0};
        v[1] = (a32h_darwin_vmap_t){STACK, 0x30000, 3, 0};
        v[2] = (a32h_darwin_vmap_t){0xffffc000, m->top_len, 3, 0};
        b->vmap_count = m->top_len ? 3 : 2;
        b->initial_tid = 100;
        if (m->retire_ldt) b->initial_ds = SEL(32);
        if (m->tls_alias) {
            b->initial_ds = b->initial_fs = 0x33;
            b->initial_fs_base = FS;
        }
        b->entry_eip = CODE;
        b->entry_esp = SP;
        b->x86_features = A32H_X86_FEAT_HAIKU_INT63;
        return 0;
    }
    if (op == A32H_X86_SYNC_LDT) {
        if (m->retire_ldt) {
            a32h_x86_ldt_sync_t *sync = arg;
            sync->flags = A32H_X86_LDT_REPLACE;
            if (!sync->generation++) {
                a32h_x86_ldt_entry_t *entry = (void *)(uintptr_t)sync->entries_ptr;
                *entry = (a32h_x86_ldt_entry_t){STACK, 0xffff, 2, 3, 1, 1, 32, 0};
                sync->count = 1;
            }
        }
        return 0;
    }
    CHECK(op == A32H_X86_TRAP);
    a32h_x86_trap_t *t = arg;
    a32h_x86_cpu_state_t *s = (void *)(uintptr_t)t->cpu_state_ptr;
    if (m->tls_alias) {
        CHECK(s->seg_base[I686_SEG_DS] == FS);
        s->seg_sel[I686_SEG_DS] = s->seg_sel[I686_SEG_FS] = 0x43;
        s->tls_fs_base = GS;
    } else if (m->top_len) {
        CHECK(t->exit_reason == A32H_DEXIT_SVC_TRAP);
        t->reply_action = A32H_DACT_SYNC_VM_PROT;
        t->prot_va = 0xfffff000;
        t->prot_len = 4096;
        t->prot_flags = m->protection;
    } else if (t->tid == 100 && s->eip == CODE) {
        CHECK(t->exit_reason == A32H_DEXIT_SVC_TRAP);
        t->reply_action = A32H_DACT_SPAWN_THREAD;
        if (m->exit_parent) t->reply_action |= A32H_DACT_EXIT_THREAD;
        t->spawn_tid = 101;
        t->spawn_eip = CODE + 32;
        t->spawn_eax = 0x12345678;
        t->spawn_esp = SP - 128;
        t->spawn_fs_base = FS;
        t->spawn_gs_base = GS;
    } else if (t->tid == 100) {
        CHECK(t->exit_reason == A32H_DEXIT_SVC_TRAP && s->eip == CODE + 2);
        CHECK(!s->tls_fs_base && !s->tls_gs_base && s->gpr[4] == SP);
        CHECK(!pthread_mutex_lock(&m->lock));
        while (!m->exited) CHECK(!pthread_cond_wait(&m->done, &m->lock));
        CHECK(!pthread_mutex_unlock(&m->lock));
        t->reply_action = A32H_DACT_EXIT_PROCESS;
        t->exit_status = 77;
    } else {
        CHECK(t->tid == 101 && !pthread_equal(m->owner, pthread_self()));
        CHECK(!pthread_mutex_lock(&m->lock));
        if (t->exit_reason == A32H_DEXIT_THREAD_EXIT) {
            CHECK(m->started && !m->exited && t->exit_status == 19);
            if (m->retire_ldt) {
                CHECK(s->seg_sel[I686_SEG_DS] == SEL(32));
                CHECK(s->seg_limit[I686_SEG_DS] == 0xffff && s->seg_base[I686_SEG_DS] == STACK);
                t->reply_action = A32H_DACT_EXIT_PROCESS;
                t->exit_status = 77;
            }
            m->exited = true;
            CHECK(!pthread_cond_signal(&m->done));
        } else {
            CHECK(!m->started && t->exit_reason == A32H_DEXIT_SVC_TRAP);
            CHECK(s->eip == CODE + 32 && s->gpr[0] == 0x12345678 && s->gpr[4] == SP - 128);
            CHECK(s->tls_fs_base == FS && s->tls_gs_base == GS);
            m->started = true;
            t->reply_action = m->exit_process ? A32H_DACT_EXIT_PROCESS : A32H_DACT_EXIT_THREAD;
            if (m->retire_ldt) t->reply_action |= A32H_DACT_SYNC_LDT;
            t->exit_status = 19;
        }
        CHECK(!pthread_mutex_unlock(&m->lock));
    }
    return 0;
}

static void lifecycle(i686_ctx_t *c)
{
    static i686_ctx_t local;
    int32_t status = 0;
    unsigned errors = 0;
    if (i686_span_mapped_writable(&local, 0xfffffffc, 4)) {
        fprintf(stderr, "unmapped last word accepted\n");
        errors++;
    }
    service_t m = {.top_len = 0x5000, .owner = pthread_self(),
                   .lock = PTHREAD_MUTEX_INITIALIZER, .done = PTHREAD_COND_INITIALIZER};
    PUT(c, CODE, 0xcd,0x63,0xcd,0x63);
    PUT(c, CODE + 32, 0xcd,0x63);
    CHECK(i686_bridge_boot(c, service, &m) < 0);
    m.top_len = 0x4000;
    CHECK(!mprotect(i686_guest_ptr(c, 0xffffc000), 0x4000, PROT_READ | PROT_WRITE));
    if (i686_bridge_boot(c, service, &m)) {
        fprintf(stderr, "valid top mapping rejected\n");
        errors++;
    } else {
        CHECK(i686_span_mapped_writable(c, 0xfffffffc, 4));
        local.regions[0] = c->regions[c->region_count - 1];
        local.region_count = 1;
        CHECK(i686_span_mapped_writable(&local, 0xfffffffc, 4));
        CHECK(!i686_span_mapped_writable(&local, 0xfffffffc, 5));
        m.protection = 1;
        CHECK(!i686_bridge_run(c, &status));
        CHECK(!i686_span_mapped_writable(c, 0xfffffffc, 4));
        CHECK(i686_span_mapped_writable(c, 0xffffeffc, 4));
        local.regions[0] = c->regions[c->region_count - 1];
        CHECK(!i686_span_mapped_writable(&local, 0xfffffffc, 4));
        m.protection = 3;
        CHECK(!i686_bridge_run(c, &status));
        CHECK(i686_span_mapped_writable(c, 0xfffffffc, 4));
        i686_bridge_close(c);
        CHECK(!i686_span_mapped_writable(c, 0xfffffffc, 4));
    }
    m.top_len = 0;
    for (unsigned i = 0; i < 3; ++i) {
        m.exit_parent = i == 1;
        m.exit_process = i != 0;
        m.exited = m.started = false;
        /* The third parent spins in guest code until its worker stops the process. */
        if (i == 2) {
            PUT(c, CODE + 2, 0xeb,0xfe);
#ifndef I686RT_NO_DBT
            c->engine = I686_ENGINE_DBT;
#endif
        }
        CHECK(!i686_bridge_boot(c, service, &m));
#ifndef I686RT_NO_DBT
        if (i == 2) {
            /* A warm self-loop must yield even before the worker starts. */
            c->eip = CODE + 2;
            CHECK(i686_dbt_run(c) == I686_EXIT_BRANCH && c->eip == CODE + 2);
            c->eip = CODE;
        }
#endif
        int rc = i686_bridge_run(c, &status);
        if (m.exit_parent) CHECK(rc == 1);
        else {
            CHECK(rc == 0);
            CHECK(i686_bridge_run(c, &status) == 1);
        }
        CHECK(status == (i ? 19 : 77));
        i686_bridge_close(c);
        CHECK(m.started && m.exited == (i == 0));
    }
    c->engine = I686_ENGINE_INTERP;
    m.exit_parent = m.retire_ldt = true;
    m.exit_process = m.started = m.exited = false;
    CHECK(!i686_bridge_boot(c, service, &m));
    CHECK(i686_bridge_run(c, &status) == 1 && status == 77 && m.exited);
    i686_bridge_close(c);
    m.retire_ldt = false;
    m.tls_alias = true;
    CHECK(!i686_bridge_boot(c, service, &m));
    CHECK(!i686_bridge_run(c, &status));
    CHECK(c->seg_base[I686_SEG_DS] == GS && c->seg_sel[I686_SEG_DS] == 0x43);
    i686_bridge_close(c);
    CHECK(!mprotect(i686_guest_ptr(c, CODE), 0x4000, PROT_READ | PROT_WRITE));
    CHECK(!pthread_cond_destroy(&m.done));
    CHECK(!pthread_mutex_destroy(&m.lock));
    CHECK(!errors);
}
