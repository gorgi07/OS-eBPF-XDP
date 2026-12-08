#include <linux/bpf.h>
#include <linux/if_ether.h>
#include <linux/ip.h>
#include <bpf/bpf_helpers.h>
#include <bpf/bpf_endian.h>
#include "state.h"

struct {
    __uint(type, BPF_MAP_TYPE_HASH);
    __uint(max_entries, CAPACITY);
    __type(key, __u32);
    __type(value, struct counters);
} rates SEC(".maps");

SEC("xdp")
int limit(struct xdp_md *ctx)
{
    void *end = (void *)(long)ctx->data_end;
    struct ethhdr *eth = (void *)(long)ctx->data;
    if ((void *)(eth + 1) > end || eth->h_proto != bpf_htons(ETH_P_IP))
        return XDP_PASS;
    struct iphdr *ip = (void *)(eth + 1);
    if ((void *)(ip + 1) > end || ip->version != 4 || ip->ihl < 5)
        return XDP_PASS;
    __u32 key = ip->saddr;
    __u64 now = bpf_ktime_get_ns();
    struct counters *s = bpf_map_lookup_elem(&rates, &key);
    if (!s) {
        struct counters init = {.start = now, .used = 1, .passed = 1};
        if (bpf_map_update_elem(&rates, &key, &init, BPF_NOEXIST))
            return XDP_DROP;
        return XDP_PASS;
    }
    if (now - s->start >= 1000000000ULL) {
        s->start = now;
        s->used = 0;
    }
    if (s->used >= 5) {
        s->dropped++;
        return XDP_DROP;
    }
    s->used++;
    s->passed++;
    return XDP_PASS;
}
char _license[] SEC("license") = "GPL";
