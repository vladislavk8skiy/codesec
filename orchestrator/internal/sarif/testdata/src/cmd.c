/* Учебный пример для тестов разбора SARIF (не из Juliet). */
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

void run_from_env(void)
{
    char cmd[100] = "ls ";
    char *arg = getenv("DIR");
    if (arg != NULL) {
        strncat(cmd, arg, sizeof(cmd) - strlen(cmd) - 1);
    }
    system(cmd);
}

void run_direct(void)
{
    char *arg = getenv("CMD");
    system(arg);
}

void run_fixed(void)
{
    char cmd[100] = "ls ";
    strcat(cmd, "-l");
    system(cmd);
}

int deref(int *p, int flag)
{
    if (flag) {
        p = NULL;
    }
    return *p;
}
