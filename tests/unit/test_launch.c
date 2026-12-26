/* Startup diagnostics must work even with missing argv or low memory.
 * Copyright 2026 Moritz Angermann <moritz@zw3rk.com>, zw3rk pte. ltd.
 * SPDX-License-Identifier: Apache-2.0 */
#include <string.h>
#include <sys/wait.h>
#include <unistd.h>
#include <stdio.h>
#include <stdlib.h>
#include <errno.h>
static char *fail_dup(const char *s)
{
    (void)s;
    _exit(4); /* startup must reuse the checked interpreter path */
}
#define strdup fail_dup
#define main translator_main
#include "../../src/main.c"
#undef main
#undef strdup

static int probe(int argc, char **argv, const char *env, int expected)
{
    pid_t pid = fork();
    if (pid < 0) return 1;
    if (!pid) {
        if (env && setenv("I686RT_WINDOW", env, 1)) _exit(3);
        _exit(translator_main(argc, argv));
    }
    int status;
    if (waitpid(pid, &status, 0) == pid && WIFEXITED(status) &&
        WEXITSTATUS(status) == expected) return 0;
    fprintf(stderr, "bad launch result for %s\n", env ? env : argc > 2 ? argv[2] : "argc=0");
    return 1;
}

int main(int argc, char **argv)
{
    (void)fail_dup;
    if (argc != 2) return 1;
    char *empty[] = {NULL};
    char *args[] = {"i686rt", "--window", NULL, "--", argv[1], NULL};
    char *script[] = {"i686rt", "--", argv[1], NULL};
    char *bad[] = {"-0xffffffff00000000", " \t-0xffffffff00000000", "18446744073709551616"};
    int failures = probe(0, empty, NULL, 2);
    for (size_t i = 0; i < sizeof bad / sizeof bad[0]; ++i) {
        args[2] = bad[i];
        failures += probe(5, args, NULL, 2);
        failures += probe(3, script, bad[i], 2);
    }
    failures += probe(3, script, NULL, 0);
    if (failures) return 1;
    puts("LAUNCH OK");
    return 0;
}
