// Package datapath loads the eBPF programs, attaches them to pods' interfaces and keeps their maps.
package datapath

// The compiled programs are in git (fqdn_bpfel.o, fqdn_bpfel.go), so that building the agent
// needs no C compiler. `make generate` rebuilds them in the toolchain image; CI checks that
// what is in git is what that gives.

//go:generate go run github.com/cilium/ebpf/cmd/bpf2go -cc clang -strip llvm-strip -cflags "-O2 -g -Wall -Werror -mcpu=v3" -target bpfel -type name_key -type name_val -type allow_key -type allow_val -type flow_key -type flow_val -type query_key -type query_val -type live_key -type live_val -type cidr_key -type owner_val fqdn ../../bpf/fqdn_egress.c -- -I/usr/include/x86_64-linux-gnu -I/usr/include/aarch64-linux-gnu
