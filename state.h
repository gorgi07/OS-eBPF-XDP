#include <linux/types.h>
struct counters {
    __u64 start, used, passed, dropped;
};
#define CAPACITY 256
