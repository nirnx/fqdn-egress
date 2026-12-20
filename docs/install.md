# Install

```sh
helm install fqdn-egress oci://ghcr.io/nirnx/charts/fqdn-egress \
  --namespace kube-system --version <version>
```

The chart installs the CRD, a DaemonSet on every node and its RBAC. The image is built for
`linux/amd64` and `linux/arm64`.

Check the [Requirements](requirements.md) first. Upgrading and uninstalling are in
[Operate](operations.md).

## What the agent runs as

The agent runs on the host's network as root with the capabilities `BPF`, `NET_ADMIN` and
`PERFMON`. It is not privileged, has a read-only root file system and mounts only the
host's BPF file system.

With `cni.enabled` it also mounts, and writes to, the host's directory of CNI plugins, the
one of the CNI configurations and a directory under `/run` that it shares with its plugin:
see [The CNI plugin](cni-plugin.md#privileges-and-the-hosts-directories).

## The SELinux level

Every agent pod runs at the SELinux level `s0` (`securityContext.seLinuxOptions`): a map
or program has the level of the process that pinned it, and on a host whose policy holds
BPF objects to it (Bottlerocket) an agent pod with categories of its own could not open
what the pod before it left.

Keep one level for all of them; what an agent of another level pinned is deleted by a
privileged process or goes with the node.

## Values worth knowing

`deploy/chart/fqdn-egress/values.yaml` has all of them, with comments.

### What a name may open

| Value | Default | |
|---|---|---|
| `resolvers` | the cluster's DNS | Addresses whose answers are believed |
| `deniedCIDRs` | none | More ranges no answer can open, besides the four built-in ones (link-local, loopback, this host, multicast), which nothing listed here takes away. Private ranges are open unless listed here |
| `allowedCIDRs` | none | Exceptions inside denied ranges, such as VPC endpoint subnets when the private ranges are denied. An exception that is exactly one of the built-in ranges takes that range off the list. A range in both lists is an error. At most 128 ranges and exceptions together, the built-in ones included |

What these mean for a pod is in [What it guarantees](guarantees.md#where-a-name-may-lead).

### How long things are kept

| Value | Default | |
|---|---|---|
| `hold.min` | `2m` | How long an address stays after its last answer, at least |
| `flows.idle` | `15m` | How long a silent connection is remembered |
| `stalePoliciesAfter` | `0s` (never) | How long policies that can no longer be read stay in force |

### The CNI plugin

| Value | Default | |
|---|---|---|
| `cni.enabled` | `false` | The agent keeps a CNI plugin on every node, and a pod's start waits for the programs: see [The CNI plugin](cni-plugin.md) |
| `cni.timeout` | `10s` | The longest a pod's start waits for the agent; after that the pod starts without the agent's word |
| `cni.remove` | `false` | With `cni.enabled: false`, for one rollout: every agent takes the plugin off its node and is ready when it is off. The way to turn the plugin off |

### The node

| Value | Default | |
|---|---|---|
| `vethPrefix` | `eni` | The VPC CNI's interface prefix (`AWS_VPC_K8S_CNI_VETHPREFIX`) |
| `limits.*` | 16384 names, 65536 addresses, 65536 flows | Per node. Changing one replaces the maps: open connections end |
| `port` | `9647` | Metrics and probes on the node's addresses; status for the node itself |
