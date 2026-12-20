# Develop

Everything that needs clang or a Linux kernel runs in a toolchain container:

```sh
make generate   # compile bpf/fqdn_egress.c into internal/datapath
make test       # runs the programs in the kernel on hand-made packets; needs Linux 6.6+
make bench      # what a run of each program costs, timed by the kernel
make lint
make image
```

## Where things are

| Path | What |
|---|---|
| `bpf/fqdn_egress.c` | The two programs |
| `internal/datapath` | Loads and attaches them, keeps their maps |
| `internal/policy`, `internal/dnsname` | The policy and what one pod gets from it |
| `internal/agent` | Pods, policies and interfaces of one node |
| `internal/cni` | The CNI plugin's side on the node: installing it, its place in the CNI configuration, the agent's answers to it |
| `cmd/fqdn-egress` | The agent: `agent`, `status`, `cleanup`, `version` |
| `cmd/fqdn-egress-cni` | The CNI plugin's binary |
| `deploy/chart/fqdn-egress` | The Helm chart and the CRD |
| `docs` | What the README points to |
