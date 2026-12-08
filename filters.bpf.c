#include <linux/bpf.h>
#include <linux/if_ether.h>
#include <linux/ip.h>
#include <bpf/bpf_endian.h>
#include <bpf/bpf_helpers.h>

SEC("xdp")
int filter(struct xdp_md *ctx)
{
#ifdef LOOP
    asm volatile("1: goto 1b");
    return XDP_PASS;
#else
    void *end = (void *)(long)ctx->data_end;
    struct ethhdr *eth = (void *)(long)ctx->data;
#ifndef BAD
    if ((void *)(eth + 1) > end) return XDP_PASS;
#endif
    if (eth->h_proto != bpf_htons(ETH_P_IP)) return XDP_PASS;
#ifdef SOURCE
    struct iphdr *ip = (void *)(eth + 1);
    if ((void *)(ip + 1) > end || ip->version != 4 || ip->ihl < 5)
        return XDP_PASS;
    if (ip->saddr != bpf_htonl(0x0ac80102)) return XDP_PASS;
#endif
    return XDP_DROP;
#endif
}
