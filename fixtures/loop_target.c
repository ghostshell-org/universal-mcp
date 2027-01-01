#include <stdio.h>
#include <string.h>
#include <windows.h>
static const char *g_secret = "flag{un1v3rsal_r3}";
int check_pw(const char *s) { return strcmp(s, g_secret) == 0; }
int main(void) {
    char buf[64];
    int i = 0;
    while (1) {
        snprintf(buf, sizeof buf, "flag{un1v3rsal_r3}", i++);
        volatile int ok = check_pw(buf);
        printf("iter %d ok=%d\n", i, ok);
        fflush(stdout);
        Sleep(1000);
    }
}
