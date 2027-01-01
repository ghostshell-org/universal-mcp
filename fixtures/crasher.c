#include <stdio.h>
#include <string.h>
int vuln(char *s) { char buf[8]; strcpy(buf, s); return buf[0]; }
void caller2(char *s) { vuln(s); }
void caller1(char *s) { caller2(s); }
int main(void) { caller1("AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA"); return 0; }
