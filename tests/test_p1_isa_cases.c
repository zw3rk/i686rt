/*
 * tests/test_p1_isa_cases.c — Helpers and macros for test_p1_isa.c
 *
 * Copyright 2026 Moritz Angermann <moritz@zw3rk.com>, zw3rk pte. ltd.
 * SPDX-License-Identifier: Apache-2.0
 */

#include "test_p1_isa_internal.h"

/* ------------------------------------------------------------------ */
/* raw int 0x80 syscalls                                              */
/* ------------------------------------------------------------------ */

long sys_write(int fd, const void *buf, unsigned long len)
{
    long r;
    __asm__ volatile ("int $0x80"
                      : "=a"(r)
                      : "a"(4L), "b"((long)fd), "c"(buf), "d"((long)len)
                      : "memory");
    return r;
}

__attribute__((noreturn))
void sys_exit(long code)
{
    __asm__ volatile ("int $0x80" : : "a"(1L), "b"(code));
    __builtin_unreachable();
}

/* ------------------------------------------------------------------ */
/* print helpers                                                      */
/* ------------------------------------------------------------------ */

void put(const char *s, unsigned n)
{
    sys_write(1, s, (unsigned long)n);
}

void puts_(const char *s)
{
    unsigned n = 0u;
    while (s[n] != '\0') {
        n++;
    }
    put(s, n);
}

void phex(uint32_t v)
{
    static const char hx[] = "0123456789abcdef";
    char b[8];
    int i;
    for (i = 7; i >= 0; i--) {
        b[i] = hx[v & 0xfu];
        v >>= 4;
    }
    put(b, 8);
}


/* ------------------------------------------------------------------ */
/* flag helpers                                                       */
/* ------------------------------------------------------------------ */

#define F_CF   0x0001u
#define F_PF   0x0004u
#define F_AF   0x0010u
#define F_ZF   0x0040u
#define F_SF   0x0080u
#define F_OF   0x0800u
#define F_CC    (F_CF | F_PF | F_AF | F_ZF | F_SF | F_OF)
#define F_NOCF  (F_CC & ~F_CF)
#define F_NOAF  (F_CC & ~F_AF)
#define F_CCOF  (F_CF | F_OF)
#define F_CPSZ  (F_CF | F_PF | F_ZF | F_SF)

uint32_t f_add(uint32_t a, uint32_t b, uint32_t *r)
{
    uint32_t f;
    __asm__ ("add %k[b], %k[a]\n\tpushfl\n\tpop %k[f]"
             : [a] "+r"(a), [f] "=r"(f)
             : [b] "r"(b)
             : "cc");
    *r = a;
    return f & F_CC;
}

uint32_t f_sub(uint32_t a, uint32_t b, uint32_t *r)
{
    uint32_t f;
    __asm__ ("sub %k[b], %k[a]\n\tpushfl\n\tpop %k[f]"
             : [a] "+r"(a), [f] "=r"(f)
             : [b] "r"(b)
             : "cc");
    *r = a;
    return f & F_CC;
}

uint32_t f_cmp(uint32_t a, uint32_t b)
{
    uint32_t f;
    __asm__ ("cmp %k[b], %k[a]\n\tpushfl\n\tpop %k[f]"
             : [f] "=r"(f)
             : [a] "r"(a), [b] "r"(b)
             : "cc");
    return f & F_CC;
}

uint32_t f_adc(uint32_t a, uint32_t b, int cf, uint32_t *r)
{
    uint32_t f;
    if (cf != 0) {
        __asm__ ("stc\n\tadc %k[b], %k[a]\n\tpushfl\n\tpop %k[f]"
                 : [a] "+r"(a), [f] "=r"(f)
                 : [b] "r"(b)
                 : "cc");
    } else {
        __asm__ ("clc\n\tadc %k[b], %k[a]\n\tpushfl\n\tpop %k[f]"
                 : [a] "+r"(a), [f] "=r"(f)
                 : [b] "r"(b)
                 : "cc");
    }
    *r = a;
    return f & F_CC;
}

uint32_t f_sbb(uint32_t a, uint32_t b, int cf, uint32_t *r)
{
    uint32_t f;
    if (cf != 0) {
        __asm__ ("stc\n\tsbb %k[b], %k[a]\n\tpushfl\n\tpop %k[f]"
                 : [a] "+r"(a), [f] "=r"(f)
                 : [b] "r"(b)
                 : "cc");
    } else {
        __asm__ ("clc\n\tsbb %k[b], %k[a]\n\tpushfl\n\tpop %k[f]"
                 : [a] "+r"(a), [f] "=r"(f)
                 : [b] "r"(b)
                 : "cc");
    }
    *r = a;
    return f & F_CC;
}

uint32_t f_inc(uint32_t a, uint32_t *r)
{
    uint32_t f;
    __asm__ ("inc %k[a]\n\tpushfl\n\tpop %k[f]"
             : [a] "+r"(a), [f] "=r"(f)
             :
             : "cc");
    *r = a;
    return f & F_CC;
}

uint32_t f_inc_stc(uint32_t a, uint32_t *r)
{
    uint32_t f;
    __asm__ ("stc\n\tinc %k[a]\n\tpushfl\n\tpop %k[f]"
             : [a] "+r"(a), [f] "=r"(f)
             :
             : "cc");
    *r = a;
    return f & F_CC;
}

uint32_t f_dec_clc(uint32_t a, uint32_t *r)
{
    uint32_t f;
    __asm__ ("clc\n\tdec %k[a]\n\tpushfl\n\tpop %k[f]"
             : [a] "+r"(a), [f] "=r"(f)
             :
             : "cc");
    *r = a;
    return f & F_CC;
}

uint32_t f_neg(uint32_t a, uint32_t *r)
{
    uint32_t f;
    __asm__ ("neg %k[a]\n\tpushfl\n\tpop %k[f]"
             : [a] "+r"(a), [f] "=r"(f)
             :
             : "cc");
    *r = a;
    return f & F_CC;
}

#define LOGIC_OP(op)                                                     \
    uint32_t f_##op(uint32_t a, uint32_t b, uint32_t *r)          \
    {                                                                    \
        uint32_t f;                                                      \
        __asm__ (#op " %k[b], %k[a]\n\tpushfl\n\tpop %k[f]"              \
                 : [a] "+r"(a), [f] "=r"(f)                              \
                 : [b] "r"(b)                                            \
                 : "cc");                                                \
        *r = a;                                                          \
        return f & F_CC;                                                 \
    }

LOGIC_OP(and)
LOGIC_OP(or)
LOGIC_OP(xor)

uint32_t f_test(uint32_t a, uint32_t b)
{
    uint32_t f;
    __asm__ ("test %k[b], %k[a]\n\tpushfl\n\tpop %k[f]"
             : [f] "=r"(f)
             : [a] "r"(a), [b] "r"(b)
             : "cc");
    return f & F_CC;
}

/* ------------------------------------------------------------------ */
/* shifts/rotates                                                     */
/* ------------------------------------------------------------------ */

#define SHIFT_OP(op)                                                     \
    uint32_t f_##op(uint32_t v, uint32_t cnt, uint32_t *r)        \
    {                                                                    \
        uint32_t f;                                                      \
        __asm__ (#op " %b[c], %k[v]\n\tpushfl\n\tpop %k[f]"              \
                 : [v] "+r"(v), [f] "=r"(f)                              \
                 : [c] "c"(cnt)                                          \
                 : "cc");                                                \
        *r = v;                                                          \
        return f & F_CC;                                                 \
    }

SHIFT_OP(shl)
SHIFT_OP(shr)
SHIFT_OP(sar)
SHIFT_OP(rol)
SHIFT_OP(ror)

#define RC_OP(op)                                                        \
    uint32_t f_##op(uint32_t v, uint32_t cnt, int cf, uint32_t *r) \
    {                                                                    \
        uint32_t f;                                                      \
        if (cf != 0) {                                                   \
            __asm__ ("stc\n\t" #op " %b[c], %k[v]\n\tpushfl\n\tpop %k[f]" \
                     : [v] "+r"(v), [f] "=r"(f)                          \
                     : [c] "c"(cnt)                                      \
                     : "cc");                                            \
        } else {                                                         \
            __asm__ ("clc\n\t" #op " %b[c], %k[v]\n\tpushfl\n\tpop %k[f]" \
                     : [v] "+r"(v), [f] "=r"(f)                          \
                     : [c] "c"(cnt)                                      \
                     : "cc");                                            \
        }                                                                \
        *r = v;                                                          \
        return f & F_CC;                                                 \
    }

RC_OP(rcl)
RC_OP(rcr)

/* ------------------------------------------------------------------ */
/* mul/div                                                             */
/* ------------------------------------------------------------------ */

uint32_t f_mul32(uint32_t a, uint32_t b, uint32_t *lo, uint32_t *hi)
{
    uint32_t f, h;
    __asm__ ("mul %k[b]\n\tpushfl\n\tpop %k[f]"
             : [a] "+a"(a), [h] "=d"(h), [f] "=r"(f)
             : [b] "r"(b)
             : "cc");
    *lo = a;
    *hi = h;
    return f & F_CC;
}

uint32_t f_mul16(uint16_t a, uint16_t b, uint16_t *lo, uint16_t *hi)
{
    uint32_t f;
    uint16_t h;
    __asm__ ("mul %w[b]\n\tpushfl\n\tpop %k[f]"
             : [a] "+a"(a), [h] "=d"(h), [f] "=r"(f)
             : [b] "r"(b)
             : "cc");
    *lo = a;
    *hi = h;
    return f & F_CC;
}

uint32_t f_imul1(uint32_t a, uint32_t b, uint32_t *lo, uint32_t *hi)
{
    uint32_t f, h;
    __asm__ ("imul %k[b]\n\tpushfl\n\tpop %k[f]"
             : [a] "+a"(a), [h] "=d"(h), [f] "=r"(f)
             : [b] "r"(b)
             : "cc");
    *lo = a;
    *hi = h;
    return f & F_CC;
}

uint32_t f_imul2(uint32_t a, uint32_t b, uint32_t *r)
{
    uint32_t f;
    __asm__ ("imul %k[b], %k[a]\n\tpushfl\n\tpop %k[f]"
             : [a] "+r"(a), [f] "=r"(f)
             : [b] "r"(b)
             : "cc");
    *r = a;
    return f & F_CC;
}

void do_div(uint32_t b, uint32_t *eax, uint32_t *edx)
{
    __asm__ ("div %k[b]"
             : [a] "+a"(*eax), [h] "+d"(*edx)
             : [b] "r"(b)
             : "cc");
}

void do_idiv(uint32_t b, uint32_t *eax, uint32_t *edx)
{
    __asm__ ("idiv %k[b]"
             : [a] "+a"(*eax), [h] "+d"(*edx)
             : [b] "r"(b)
             : "cc");
}

uint32_t do_cdq(uint32_t a)
{
    uint32_t d;
    __asm__ ("cdq" : [d] "=d"(d) : [a] "a"(a));
    return d;
}

uint32_t do_cwde(uint32_t a)
{
    __asm__ ("cwde" : [a] "+a"(a));
    return a;
}
