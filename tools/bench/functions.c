/* Held-out functions for measuring decompilation. Every one takes ints and returns int. */
int add3(int a, int b, int c) { return a + b + c; }
int bonus(int age) { return age + 1000; }
int adult(int age) { return age > 17; }
int absdiff(int a, int b) { return a > b ? a - b : b - a; }
int max3(int a, int b, int c) { int m = a; if (b > m) m = b; if (c > m) m = c; return m; }
int clamp(int v, int lo, int hi) { if (v < lo) return lo; if (v > hi) return hi; return v; }
int sign(int x) { return (x > 0) - (x < 0); }
int check_key(int k) { return (k ^ 0x5a5a) == 1337; }
int in_range(int x) { return x >= 10 && x <= 99; }
int is_even(int x) { return (x & 1) == 0; }
int times10(int x) { return x * 10; }
int div7(int x) { return x / 7; }
int mod13(int x) { return x % 13; }
int udiv10(int x) { return (int)((unsigned)x / 10u); }
int sum_to(int n) { int s = 0; for (int i = 1; i <= n && i < 1000; i++) s += i; return s; }
int fact(int n) { int r = 1; for (int i = 2; i <= n && i <= 12; i++) r *= i; return r; }
int popcount32(int v) { unsigned x = (unsigned)v; int c = 0; while (x) { c += x & 1; x >>= 1; } return c; }
int gcd(int a, int b) { unsigned x = a, y = b; while (y) { unsigned t = x % y; x = y; y = t; } return (int)x; }
int fib(int n) { int a = 0, b = 1; for (int i = 0; i < n && i < 40; i++) { int t = a + b; a = b; b = t; } return a; }
int is_prime(int n) { if (n < 2) return 0; for (int i = 2; i * i <= n && i < 4000; i++) if (n % i == 0) return 0; return 1; }
int digits_sum(int n) { unsigned x = n; int s = 0; while (x) { s += x % 10; x /= 10; } return s; }
int reverse_bits8(int v) { int r = 0; for (int i = 0; i < 8; i++) r |= ((v >> i) & 1) << (7 - i); return r; }
int hash_mix(int a, int b) { unsigned h = 2166136261u; h = (h ^ (unsigned)a) * 16777619u; h = (h ^ (unsigned)b) * 16777619u; return (int)h; }
int grade(int s) { if (s >= 90) return 4; if (s >= 80) return 3; if (s >= 70) return 2; if (s >= 60) return 1; return 0; }
int day_kind(int d) { switch (d) { case 0: case 6: return 2; case 5: return 1; case 1: return 7; default: return 0; } }
int leap(int y) { return (y % 4 == 0 && y % 100 != 0) || y % 400 == 0; }
int collatz(int n) { int steps = 0; unsigned x = n; while (x > 1 && steps < 500) { x = x & 1 ? 3 * x + 1 : x / 2; steps++; } return steps; }
int power_mod(int b, int e) { unsigned r = 1, x = (unsigned)b % 1000u; for (int i = 0; i < (e & 31); i++) r = r * x % 1000u; return (int)r; }
int isqrt(int n) { int r = 0; while (r < 46340 && (r + 1) * (r + 1) <= n) r++; return r; }
int array_max(int seed) { int v[8]; for (int i = 0; i < 8; i++) v[i] = (seed * (i + 3)) % 101; int m = v[0]; for (int i = 1; i < 8; i++) if (v[i] > m) m = v[i]; return m; }
int rotl(int x, int n) { unsigned u = x; n &= 31; return (int)((u << n) | (u >> ((32 - n) & 31))); }
int ticket(int age, int member) { int price = 20; if (age < 12) price = 8; else if (age >= 65) price = 12; if (member) price -= 3; return price; }
