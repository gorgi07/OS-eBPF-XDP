#include "watch.h"
#include <net/if.h>
#include <stdlib.h>
#include <err.h>
#include <errno.h>

static int call(enum bpf_cmd cmd, union bpf_attr *a)
{
    return syscall(SYS_bpf, cmd, a, sizeof *a);
}

int main(int argc, char **argv)
{
    if (argc < 2) errx(1, "usage: load_xdp file.bin [interface [hex_offsets...]]");
    FILE *f = fopen(argv[1], "rb");
    if (!f || fseek(f, 0, SEEK_END)) err(1, "open/seek");
    long n = ftell(f);
    if (n <= 0 || n > 8000000 || n % sizeof(struct bpf_insn))
        errx(1, "invalid bytecode size");
    rewind(f);
    struct bpf_insn *p = malloc(n);
    if (!p || fread(p, 1, n, f) != (size_t)n) errx(1, "read failed");
    fclose(f);
    int map = -1;
    if (argc > 3) {
        union bpf_attr m = {.map_type = BPF_MAP_TYPE_HASH, .key_size = 4,
            .value_size = sizeof(struct counters), .max_entries = CAPACITY};
        map = call(BPF_MAP_CREATE, &m);
        if (map < 0) err(1, "MAP_CREATE");
        for (int i = 3; i < argc; i++) {
            char *end;
            errno = 0;
            unsigned long off = strtoul(argv[i], &end, 16);
            if (errno || end == argv[i] || *end || off % 8 ||
                off >= (unsigned long)n || n - off < 16)
                errx(1, "invalid offset");
            struct bpf_insn *ins = &p[off / 8];
            if (ins->code != (BPF_LD | BPF_DW | BPF_IMM) ||
                ins->src_reg || ins[1].code) errx(1, "expected ldimm64");
            ins->src_reg = BPF_PSEUDO_MAP_FD;
            ins->imm = map;
            ins[1].imm = 0;
        }
    }
    static char logbuf[262144];
    union bpf_attr a = {.prog_type = BPF_PROG_TYPE_XDP, .insns = PTR(p),
        .insn_cnt = n / sizeof(*p), .license = PTR("GPL"),
        .log_level = 1, .log_size = sizeof logbuf, .log_buf = PTR(logbuf)};
    int fd = call(BPF_PROG_LOAD, &a);
    if (fd < 0) err(1, "PROG_LOAD\n%s", logbuf);
    free(p);
    if (argc == 2) {
        unsigned char pkt[64] = {[12]=8, [14]=0x45, [17]=50,
                                 [26]=10, [27]=200, [28]=1, [29]=2};
        union bpf_attr t = {};
        t.test.prog_fd = fd;
        t.test.data_in = PTR(pkt);
        t.test.data_size_in = sizeof pkt;
        t.test.repeat = 1;
        if (call(BPF_PROG_TEST_RUN, &t)) err(1, "TEST_RUN");
        printf("retval=%u duration=%u ns\n", t.test.retval, t.test.duration);
        return 0;
    }
    unsigned idx = if_nametoindex(argv[2]);
    if (!idx) err(1, "interface");
    union bpf_attr l = {};
    l.link_create.prog_fd = fd;
    l.link_create.target_ifindex = idx;
    l.link_create.attach_type = BPF_XDP;
    int linkfd = call(BPF_LINK_CREATE, &l);
    if (linkfd < 0) err(1, "LINK_CREATE");
    printf("attached to %s, Ctrl+C to detach\n", argv[2]);
    watch(map);
}
