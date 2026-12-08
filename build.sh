#!/bin/bash
set -eu
flags=(-target bpf -I/usr/include/"$(gcc -print-multiarch)")
clang "${flags[@]}" -O0 -c pass.bpf.c -o plain.o
build() {
    local name=$1
    shift
    clang "${flags[@]}" -O2 -g -c "$@" -o "$name.bpf.o"
    llvm-objcopy --dump-section "xdp=$name.bpf.bin" "$name.bpf.o" "$name.copy.o"
}
build pass pass.bpf.c
build bad filters.bpf.c -DBAD
build loop filters.bpf.c -DLOOP
build ipv4 filters.bpf.c
build source filters.bpf.c -DSOURCE
build rpc rpc.bpf.c
gcc -O2 -Wall -Wextra load_xdp.c -o load_xdp
gcc -O2 -Wall -Wextra lib_xdp.c -o lib_xdp -lbpf -lelf -lz
llvm-readelf -rW rpc.bpf.o | awk '
/^Relocation section/ {active = ($3 == "\047.relxdp\047")}
active && $3 == "R_BPF_64_64" && $5 == "rates" {print $1}
' > offsets.txt
test -s offsets.txt || { echo "Check .relxdp"; exit 1; }
cat offsets.txt
