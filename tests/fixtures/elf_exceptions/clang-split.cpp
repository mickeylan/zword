// A call can unwind past the destructor on either path. All runtime
// references remain unresolved in this inspection-only shared object.
extern "C" int take_sample(int);
extern "C" __attribute__((cold)) int retry_sample(int);
static volatile int discarded;

struct Guard {
    bool armed = true;
    ~Guard() {
        if (armed) discarded = 1;
    }
};

extern "C" int split_sample(int index) {
    Guard guard;
    int result = take_sample(index);
    if (result < 0)
        result = retry_sample(index);
    guard.armed = false;
    return result;
}
