# Everything that needs clang or a Linux kernel runs in the toolchain image, so the same
# commands work on a laptop and in CI.

IMAGE     ?= ghcr.io/nirnx/fqdn-egress
VERSION   ?= $(shell git describe --tags --always --dirty 2>/dev/null || echo dev)
TOOLCHAIN ?= fqdn-egress-toolchain
RUN        = docker run --rm -v $(CURDIR):/src -v fqdn-egress-go:/go -w /src

.PHONY: toolchain generate test bench lint image chart

toolchain:
	docker build --target toolchain -t $(TOOLCHAIN) .

# Compile bpf/fqdn_egress.c into internal/datapath/fqdn_bpfel.{o,go}.
generate: toolchain
	$(RUN) $(TOOLCHAIN) go generate ./internal/datapath

# The datapath tests load the programs into the kernel and run them on hand-made packets:
# they need privileges and the host's BPF file system. Linux 6.6 or newer. Here they have
# all of that, so a test that would skip for the lack of it fails instead.
test: toolchain
	$(RUN) --privileged -v /sys/fs/bpf:/sys/fs/bpf -e FQDN_EGRESS_KERNEL_TESTS=required $(TOOLCHAIN) go test -count=1 -race ./...

# What a run of each program costs by the kind of packet, timed by the kernel itself: the
# column kernel-ns/op (see internal/datapath/bench_test.go).
bench: toolchain
	$(RUN) --privileged -v /sys/fs/bpf:/sys/fs/bpf -e FQDN_EGRESS_KERNEL_TESTS=required $(TOOLCHAIN) go test -run '^$$' -bench . ./internal/datapath

# GitHub refuses a workflow file with a mistake in it before any job runs, so the file is
# checked here, where a pull request sees the result.
ACTIONLINT ?= rhysd/actionlint@sha256:b1934ee5f1c509618f2508e6eb47ee0d3520686341fec936f3b79331f9315667

lint: toolchain
	$(RUN) $(TOOLCHAIN) sh -c 'test -z "$$(gofmt -l .)" || { gofmt -l .; exit 1; } && go vet ./...'
	helm lint deploy/chart/fqdn-egress
	docker run --rm -v $(CURDIR):/repo -w /repo $(ACTIONLINT) -color=false

image:
	docker buildx build --platform linux/amd64,linux/arm64 --build-arg VERSION=$(VERSION) -t $(IMAGE):$(VERSION) .

chart:
	helm package deploy/chart/fqdn-egress --destination dist
