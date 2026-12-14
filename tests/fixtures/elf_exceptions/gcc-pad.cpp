// Read-only inspection fixture. The callee can unwind past each guard.
extern "C" int take_sample(int);
static volatile unsigned long recorded;
static volatile double adjustment;

template <int Probe> struct Guard {
    bool armed = true;
    ~Guard() {
        if (!armed) return;
        if (Probe == 0) {
            // The unwinder supplies the exception object in RAX.
            asm volatile("movq %%rax, %0" : "=m"(recorded));
        } else if (Probe == 1) {
            // Deliberately inspect a register with no unwinder contract.
            asm volatile("movq %%rcx, %0" : "=m"(recorded));
        } else {
            adjustment = adjustment + 0.75;
        }
    }
};

template <int Probe> static int measure(int index) {
    Guard<Probe> guard;
    int result = take_sample(index);
    guard.armed = false;
    return result;
}

extern "C" int defined_pad(int index) { return measure<0>(index); }
extern "C" int undefined_pad(int index) { return measure<1>(index); }
extern "C" int float_pad(int index) { return measure<2>(index); }
