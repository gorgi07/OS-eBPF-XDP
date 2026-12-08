#include "watch.h"
#include <net/if.h>
#include <bpf/libbpf.h>
#include <err.h>
int main(int argc, char **argv)
{
    if (argc != 2) errx(1, "usage: lib_xdp interface");
    unsigned idx = if_nametoindex(argv[1]);
    if (!idx) err(1, "interface");
    struct bpf_object *obj = bpf_object__open_file("rpc.bpf.o", NULL);
    if (!obj || libbpf_get_error(obj)) err(1, "open");
    if (bpf_object__load(obj)) err(1, "load");
    struct bpf_program *prog = bpf_object__find_program_by_name(obj, "limit");
    int fd = bpf_object__find_map_fd_by_name(obj, "rates");
    if (!prog || fd < 0) errx(1, "missing limit/rates");
    struct bpf_link *link = bpf_program__attach_xdp(prog, idx);
    if (!link || libbpf_get_error(link)) err(1, "attach");
    puts("attached, Ctrl+C to detach");
    watch(fd);
}
