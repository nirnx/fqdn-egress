# syntax=docker/dockerfile:1

# toolchain: Go and clang, for compiling the eBPF programs and running the tests.
#   docker build --target toolchain -t fqdn-egress-toolchain .
FROM --platform=$BUILDPLATFORM docker.io/library/golang:1.27.5-trixie AS toolchain
RUN apt-get update \
 && apt-get install -y --no-install-recommends clang-19 llvm-19 libbpf-dev iproute2 \
 && rm -rf /var/lib/apt/lists/* \
 && ln -s /usr/bin/clang-19 /usr/local/bin/clang \
 && ln -s /usr/bin/llvm-strip-19 /usr/local/bin/llvm-strip
# The build cache sits beside the module cache, in the volume the Makefile mounts at /go.
ENV GOFLAGS=-buildvcs=false GOCACHE=/go/build-cache
WORKDIR /src

FROM toolchain AS build
COPY go.mod go.sum ./
RUN go mod download
COPY . .
# The programs are compiled from bpf/ here, whatever object is checked in beside them.
RUN go generate ./internal/datapath
ARG TARGETOS TARGETARCH
ARG VERSION=dev
RUN CGO_ENABLED=0 GOOS=$TARGETOS GOARCH=$TARGETARCH \
    go build -trimpath -ldflags "-s -w -X main.version=$VERSION" -o /out/ ./cmd/fqdn-egress ./cmd/fqdn-egress-cni

# The agent runs as root with three capabilities and nothing else: no shell, no libc.
FROM gcr.io/distroless/static-debian12:latest
COPY --from=build /out/fqdn-egress /usr/local/bin/fqdn-egress
# The CNI plugin, which the agent copies to the host when it is told to keep it there.
COPY --from=build /out/fqdn-egress-cni /usr/local/bin/fqdn-egress-cni
ENTRYPOINT ["/usr/local/bin/fqdn-egress"]
CMD ["agent"]
