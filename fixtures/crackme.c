#include <stdio.h>
#include <string.h>
static const char *g_secret = "flag{un1v3rsal_r3}";
int check_pw(const char *s) {
    return strcmp(s, g_secret) == 0;
}
int main(void) {
    char buf[64];
    printf("password: ");
    if (!fgets(buf, sizeof buf, stdin)) return 1;
    buf[strcspn(buf, "\r\n")] = 0;
    if (check_pw(buf)) { puts("correct"); return 0; }
    puts("wrong");
    return 1;
}
