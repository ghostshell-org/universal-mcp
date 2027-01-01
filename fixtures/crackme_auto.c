#include <stdio.h>
#include <string.h>
static const char *g_secret = "flag{un1v3rsal_r3}";
int check_pw(const char *s) { return strcmp(s, g_secret) == 0; }
int main(void) {
    volatile int ok = check_pw("flag{un1v3rsal_r3}");
    printf(ok ? "correct\n" : "wrong\n");
    return ok ? 0 : 1;
}
