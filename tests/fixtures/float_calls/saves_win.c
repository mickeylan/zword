/* Microsoft x64 saves of XMM6-XMM15 in a frame whose address a callee is
   given (see README.md). Analysed only, never run. */
#define NOINLINE __attribute__((noinline))
NOINLINE double take(double *p) { return p[0] + p[1]; }
double keep6(double a, double b) { double t[2] = {a, b}; double r = take(t); return r * a + b; }
double keep67(double a, double b, double c) { double t[2] = {a, c}; double r = take(t); double s = take(t); return r * a + s * b + c; }
int entry(void) { return 0; }
