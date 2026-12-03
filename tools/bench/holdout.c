/* Second test set, written separately from the training-data generator. Never used for training. */
int perimeter(int w, int h) { return 2 * (w + h); }
int to_fahrenheit(int c) { return c * 9 / 5 + 32; }
int average(int a, int b, int c) { return (a + b + c) / 3; }
int seconds(int h, int m, int s) { return h * 3600 + m * 60 + s; }
int last_digit(int n) { return (n < 0 ? -n : n) % 10; }
int min2(int a, int b) { return b < a ? b : a; }
int median3(int a, int b, int c) { if (a > b) { int t = a; a = b; b = t; } if (b > c) b = c; return a > b ? a : b; }
int shipping(int weight) { if (weight <= 0) return 0; if (weight <= 5) return 7; return 7 + (weight - 5) * 2; }
int both_positive(int a, int b) { return a > 0 && b > 0; }
int same_sign(int a, int b) { return (a ^ b) >= 0; }
int next_pow2(int n) { unsigned p = 1; while (p < (unsigned)n && p < 0x40000000u) p <<= 1; return (int)p; }
int count_digits(int n) { int d = 1; unsigned x = n; while (x >= 10) { x /= 10; d++; } return d; }
int trailing_zeros(int n) { unsigned x = n; int z = 0; if (!x) return 32; while (!(x & 1)) { x >>= 1; z++; } return z; }
int sum_squares(int n) { int t = 0; for (int k = 1; k <= n && k <= 100; k++) { t += k * k; } return t; }
int count_multiples(int n, int d) { int c = 0; if (d <= 0) return -1; for (int i = d; i <= n && i < 5000; i += d) c++; return c; }
int triangular_index(int n) { int i = 0, total = 0; while (total < n && i < 2000) { i++; total += i; } return i; }
int month_days(int m) { switch (m) { case 2: return 28; case 4: case 6: case 9: case 11: return 30; default: return 31; } }
int op(int kind, int a, int b) { switch (kind) { case 0: return a + b; case 1: return a - b; case 2: return a * b; case 3: return b ? (int)((unsigned)a / (unsigned)b) : 0; default: return -1; } }
int swap_halves(int v) { unsigned u = v; return (int)((u << 16) | (u >> 16)); }
int checksum(int a, int b) { unsigned s = (a & 0xff) + ((a >> 8) & 0xff) + (b & 0xff); return (int)(s & 0xff); }
int is_palindrome(int n) { int r = 0, x = n; if (n < 0) return 0; while (x) { r = r * 10 + x % 10; x /= 10; } return r == n; }
int table_sum(int n) { int t[5] = {3, 1, 4, 1, 5}; int s = 0; for (int i = 0; i < 5; i++) s += t[i] * n; return s; }
int lcm_small(int a, int b) { if (a <= 0 || b <= 0 || a > 1000 || b > 1000) return 0; int m = a; while (m % b) m += a; return m; }
int tax(int income) { int t = 0; if (income > 50000) { t += (income - 50000) * 3 / 10; income = 50000; } if (income > 10000) t += (income - 10000) / 5; return t; }
