/* Small: a password check with strings and a few editable numbers.
   usage: small <password> <age> */
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#ifdef _MSC_VER
#define NOINLINE __declspec(noinline)
#else
#define NOINLINE __attribute__((noinline))
#endif

NOINLINE int check_age(int age) { return age >= 18; }

NOINLINE int check_password(const char *p) { return strcmp(p, "secret") == 0; }

NOINLINE int bonus(int age) { return age + 1000; }

int main(int argc, char **argv) {
    const char *password = argc > 1 ? argv[1] : "";
    int age = argc > 2 ? atoi(argv[2]) : 0;
    puts("== Members Club ==");
    if (!check_password(password)) {
        puts("Wrong password");
        return 1;
    }
    if (!check_age(age)) {
        puts("Too young");
        return 2;
    }
    printf("Welcome! Points: %d\n", bonus(age));
    return 0;
}
