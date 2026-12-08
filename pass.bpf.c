#include <linux/bpf.h>
__attribute__((section("xdp"), used))
int pass(struct xdp_md *ctx)
{
    (void)ctx;
    return XDP_PASS;
}
