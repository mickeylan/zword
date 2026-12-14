/* System V AMD64 floating-point arguments and results at calls, and the
   alignment pushes of RAX that clang makes around them (see README.md).
   Analysed only, never run. */
#define NOINLINE __attribute__((noinline))
extern void sink(long);
NOINLINE double blend(double a, long n, float b) { return a * n + b; }
NOINLINE long ints_only(long a, long b) { return a * 3 + b; }
double call_blend(long n) { return blend(0.75, n, 2.0f) + 1.0; }
long call_ints(long a) { return ints_only(a, 9) + 1; }
long keep(long a) { sink(a); sink(a + 1); return a; }
NOINLINE double third(double a, double b, double c) { return a - b * c; }
double call_third(double x) { return third(1.0, x, 4.0); }
NOINLINE double hyp(double a, double b) { return __builtin_sqrt(a * a + b * b); }
double use_hyp(double a) { return hyp(a, 3.0) * 2.0; }
