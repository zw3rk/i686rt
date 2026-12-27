/* Round 7 string and bit instructions through the production decoder.
 * Copyright 2026 Moritz Angermann <moritz@zw3rk.com>, zw3rk pte. ltd.
 * SPDX-License-Identifier: Apache-2.0 */
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/mman.h>

#include "interp/flags.h"
#include "interp/interp.h"
#include "interp/seg.h"
#include "rt32/rt32.h"
#include "vm/vm32.h"

extern void i686_host_faults_install(void);

enum { CODE = 0x20000, SRC = 0x23000, SPLIT = 0x28000, END = 0x30000 };
static unsigned failures;
#define CHECK(expr) do { if (!(expr)) { \
    fprintf(stderr, "%s:%d: %s\n", __func__, __LINE__, #expr); ++failures; \
} } while (0)

static int step(i686_ctx_t *c, const uint8_t *code, size_t len)
{
    memcpy(i686_guest_ptr(c, CODE), code, len);
    c->eip = CODE;
    c->exit_arg = 0;
    return i686_interp_step(c);
}

static void strings(i686_ctx_t *c, bool movs, unsigned width, unsigned prefix)
{
    uint8_t code[] = {0x66, 0xf3, movs ? 0xa5 : 0xab};
    unsigned skip = width == 4;
    uint8_t *dst = i686_guest_ptr(c, SPLIT - prefix - width);
    uint8_t *src = i686_guest_ptr(c, SRC);
    const uint8_t pattern[] = {0x12, 0x34, 0x56, 0x78};
    uint8_t expected[8];
    memset(dst, 0xcc, 8);
    memcpy(src, pattern, width);
    memcpy(src + width, pattern, width);
    if (movs) src[width] = 0x99;
    memcpy(expected, src, 2 * width);

    /* The host page stays writable. Only the guest map denies the tail. */
    CHECK(rt32_vm_record_region(c, SPLIT, END, PROT_READ, 0, "tail") >= 0);
    c->gpr[I686_REG_EAX] = 0x78563412;
    c->gpr[I686_REG_ESI] = SRC;
    c->gpr[I686_REG_EDI] = SPLIT - prefix - width;
    c->gpr[I686_REG_ECX] = 2;
    c->eflags = 0x203;
    c->lazy_op = 0;
    CHECK(step(c, code + skip, sizeof code - skip) == I686_EXIT_FAULT);
    CHECK(c->exit_arg == 14 && c->fault_addr == SPLIT && c->eip == CODE);
    CHECK(c->gpr[I686_REG_ECX] == 1 && c->gpr[I686_REG_EDI] == SPLIT - prefix);
    CHECK(c->gpr[I686_REG_ESI] == SRC + (movs ? width : 0));
    CHECK(!memcmp(dst, expected, width));
    for (unsigned i = width; i < 2 * width; ++i) CHECK(dst[i] == 0xcc);

    /* Retry the same REP, including a valid unaligned cross-page store. */
    CHECK(rt32_vm_record_region(c, SPLIT, END, PROT_READ | PROT_WRITE, 0, "tail") >= 0);
    CHECK(!i686_interp_step(c));
    CHECK(c->eip == CODE + sizeof code - skip && c->eflags == 0x203);
    CHECK(!c->gpr[I686_REG_ECX] && c->gpr[I686_REG_EDI] == SPLIT - prefix + width);
    CHECK(c->gpr[I686_REG_ESI] == SRC + (movs ? 2 * width : 0));
    CHECK(!memcmp(dst, expected, 2 * width));

    /* A real unmapped tail must fault before the first byte changes. */
    uint8_t *last = i686_guest_ptr(c, END - prefix);
    memset(last, 0xdd, prefix);
    c->gpr[I686_REG_EDI] = END - prefix;
    c->gpr[I686_REG_ECX] = 1;
    CHECK(step(c, code + skip, sizeof code - skip) == I686_EXIT_FAULT);
    CHECK(c->eip == CODE && c->fault_addr == END && c->gpr[I686_REG_ECX] == 1);
    for (unsigned i = 0; i < prefix; ++i) CHECK(last[i] == 0xdd);
}

static void bit_strings(i686_ctx_t *c)
{
    /* BT/BTS/BTR/BTC [eax],ecx. Check exact bytes and old-bit CF. */
    static const struct {
        uint32_t index;
        int32_t byte;
        unsigned bit;
        bool word;
    } cases[] = {
        {35, 4, 3, false}, {19, 2, 3, true},
        {UINT32_MAX, -1, 7, false}, {0xbeefffff, -1, 7, true},
        {-32, -4, 0, false}, {-33, -5, 7, false},
        {0x1234fff0, -2, 0, true}, {0x1234ffef, -3, 7, true},
        {0x80000000, -268435456, 0, false}, {0x8000, -4096, 0, true}
    };
    uint8_t *target = i686_guest_ptr(c, SRC);
    for (unsigned i = 0; i < sizeof cases / sizeof cases[0]; ++i) {
        for (unsigned op = 0; op < 4; ++op) {
            uint8_t code[] = {0x66, 0x0f, (uint8_t)(0xa3 + 8 * op), 0x08};
            unsigned skip = !cases[i].word;
            uint8_t mask = (uint8_t)(1U << cases[i].bit);
            bool old = op != 1;
            *target = old ? mask : 0;
            c->gpr[I686_REG_EAX] = SRC - (uint32_t)cases[i].byte;
            c->gpr[I686_REG_ECX] = cases[i].index;
            c->eflags = 0x242 | !old;
            c->lazy_op = 0;
            CHECK(!step(c, code + skip, sizeof code - skip));
            CHECK(c->eip == CODE + sizeof code - skip);
            CHECK(i686_flags_read(c) == (0x242U | old));
            CHECK(*target == (op < 2 ? mask : 0));
        }
    }
    /* An immediate index is unsigned and wraps within the addressed unit. */
    static const uint8_t imm[] = {0x0f, 0xba, 0x28, 0xff};
    c->gpr[I686_REG_EAX] = SRC;
    target[3] = 0;
    CHECK(!step(c, imm, sizeof imm) && target[3] == 0x80);
}

int main(void)
{
    static i686_ctx_t c;
    if (i686_vm32_init(&c, UINT64_MAX)) return 1;
    if (mprotect(i686_guest_ptr(&c, CODE), END - CODE, PROT_READ | PROT_WRITE)) return 1;
    if (rt32_vm_record_region(&c, CODE, END, PROT_READ | PROT_WRITE, 0, "data") < 0) return 1;
    i686_interp_init_all();
    i686_host_faults_install();
    i686_seg_init(&c);
    CHECK(c.ldt && !i686_seg_load(&c, I686_SEG_CS, 0x23) &&
          !i686_seg_load(&c, I686_SEG_DS, 0x2b) && !i686_seg_load(&c, I686_SEG_ES, 0x2b));
    for (unsigned movs = 0; movs <= 1; ++movs) {
        strings(&c, movs != 0, 2, 1);
        for (unsigned n = 1; n < 4; ++n) strings(&c, movs != 0, 4, n);
    }
    bit_strings(&c);
    free(c.ldt);
    i686_vm32_fini(&c);
    CHECK(!munmap(i686_guest_ptr(&c, 0), UINT64_C(1) << 32));
    if (failures) return 1;
    puts("R7 MOVS/STOS and bit strings OK");
    return 0;
}
