#include <arpa/inet.h>
#include <unistd.h>
#include <stdio.h>
#include <sys/syscall.h>
#include <linux/bpf.h>
#include "state.h"
#define PTR(p) ((__u64)(unsigned long)(p))
static void watch(int fd)
{
    if (fd < 0) for (;;) pause();
    for (;;) {
        __u32 key, next;
        union bpf_attr a = {.map_fd = fd, .next_key = PTR(&next)};
        while (syscall(SYS_bpf, BPF_MAP_GET_NEXT_KEY, &a, sizeof a) == 0) {
            key = next;
            a.key = PTR(&key);
            struct counters s;
            union bpf_attr b = {.map_fd = fd, .key = PTR(&key), .value = PTR(&s)};
            if (!syscall(SYS_bpf, BPF_MAP_LOOKUP_ELEM, &b, sizeof b)) {
                char ip[INET_ADDRSTRLEN];
                printf("%s window=%llu pass=%llu drop=%llu\n",
                       inet_ntop(AF_INET, &key, ip, sizeof ip),
                       s.used, s.passed, s.dropped);
            }
        }
        fflush(stdout);
        sleep(1);
    }
}
