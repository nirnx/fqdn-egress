# fqdn-egress

Egress by DNS name for Kubernetes pods, on clusters whose network policy engine only knows
addresses.

A `NetworkPolicy` allows egress to address ranges. Services such as S3, GitHub or Google's
APIs answer every DNS lookup with different addresses, so a controller that resolves names
on the side and writes the addresses into a policy is always a step behind what the pod
itself was told. fqdn-egress closes that gap from the other end: it reads the DNS answers
**each pod itself receives**, in the kernel, and lets that pod connect to exactly those
addresses.

```yaml
apiVersion: fqdn-egress.nirnx.github.io/v1alpha1
kind: FQDNEgressPolicy
metadata:
  name: builder
  namespace: build
spec:
  podSelector:
    matchLabels:
      app: builder
  egress:
    - to:
        - fqdns:
            - github.com
            - "*.githubusercontent.com"
            - "*.s3.us-east-1.amazonaws.com"
      ports:
        - port: 443
```

It was written for Amazon EKS with the AWS VPC CNI and its network policy agent, where
policies by DNS name exist only on Auto Mode nodes.

## How it works

One agent runs on every node. For each pod that an `FQDNEgressPolicy` selects it attaches
two small eBPF programs to the host's end of the pod's veth pair, through `tcx`.

1. The pod asks the cluster's resolver for a name. The first program notes the query.
2. The answer comes back. The second program reads it before the pod has it: if the
   question is a name of the pod's policy, the A records become addresses this pod may
   connect to, on the ports the policy gives, for as long as the record's TTL says.
3. The pod connects. The first program finds the address and passes the packet, and
   remembers the connection so that its replies are passed too.

Programs attached through `tcx` run before classic `tc` filters, and a verdict of theirs
ends the hook. The VPC CNI's network policy agent attaches classic filters, so a packet
that fqdn-egress passes never reaches it, and everything fqdn-egress does not pass goes on
to it exactly as before.

That gives the two properties the design rests on:

- **It only adds.** The programs pass packets or step aside. A pod's NetworkPolicies stay
  as closed as they are; nothing has to be opened "for the proxy" or "to 0.0.0.0/0".
- **It fails closed.** Without the programs, or without the agent, a pod has what its
  NetworkPolicies give it and nothing more.

The learning happens in the kernel. The agent's part is to keep rules and programs in
place: it watches the pods of its node and the policies, and it is not on the path of any
packet. While it restarts, pods keep their rules, their learned addresses and their open
connections, and go on learning; only pods that start in that time wait for it.

## What a policy means

- `podSelector` selects pods of the policy's own namespace, as in a `NetworkPolicy`.
  Policies add up.
- A name allows that name. A wildcard `*.example.com` allows every name below
  `example.com`, at any depth, and not `example.com` itself. Both need at least two labels.
- Only TCP. A name can have eight ports for one pod.
- The pod must be allowed to reach the cluster's DNS by its NetworkPolicies, as before.
- A name or port that leaves a pod's rules takes along the addresses learned for it and
  cuts the connections opened through it, within about a second. Connections through the
  pod's other names go on.

Pods on the host's network have no interface of their own and cannot be covered; the agent
puts a warning event on such a pod if a policy selects it.

## What it does and does not guarantee

fqdn-egress enforces **addresses that a trusted resolver gave this pod for an allowed
name**. It does not look at TLS or HTTP.

- Another site behind the same address and port (a shared CDN or load balancer address) is
  reachable too, for as long as the address is held. If the name itself has to be
  enforced, use a proxy that checks SNI or `CONNECT`.
- An answer is believed only when it comes from a trusted resolver (by default the
  cluster's), answers a query this pod sent from that port with that id, and arrived over
  UDP. Truncated answers, DNS over TCP, DNS over HTTPS and other resolvers teach nothing,
  so those connections are not passed.
- Addresses in private, link-local and other non-public ranges are never learned
  (`deniedCIDRs`), so a name that resolves into the cluster or the VPC cannot get a pod
  past the NetworkPolicies that govern them. Exceptions can be listed (`allowedCIDRs`).
- A pod cannot teach itself addresses: a packet it sends from port 53 under a resolver's
  address is dropped (the only thing these programs drop), and an answer that entered the
  host through the pod's own interface is ignored. What remains: another pod **on the same
  node** that is not covered by any `FQDNEgressPolicy`, is allowed by NetworkPolicy to send
  UDP to the victim, and can forge source addresses (which needs `CAP_NET_RAW`, absent
  under the restricted Pod Security Standard) could feed it an answer for one of its
  allowed names.
- A client that keeps an address longer than its TTL will find it expired. Addresses are
  held at least `hold.min` (two minutes by default) after the last answer that held them.
- A connection that is silent for `flows.idle` (15 minutes) is forgotten, like a
  connection-tracking entry.
- IPv4 only.

## Requirements

- Linux 6.6 or newer on the nodes (`tcx`), with a BPF file system at `/sys/fs/bpf`.
- A CNI that gives every pod a veth pair with one end on the host, and a policy engine
  that sits behind `tcx` on that interface: classic `tc` filters, as the AWS VPC CNI's
  network policy agent uses, or nothing at all. A CNI that enforces policy with its own
  `tcx` or XDP programs, or inside the pod's namespace, is out of scope.
- The agent finds a pod's interface by the name the AWS VPC CNI gives it (known before the
  pod has an address), or else by the host's route to the pod's address.

Tested on Amazon EKS 1.37 with Bottlerocket nodes (kernel 6.18), the VPC CNI's network
policy agent 1.5 in strict mode and a default-deny NetworkPolicy in every namespace. Not
tested: security groups for pods, IPv6 clusters, NodeLocal DNSCache (set `resolvers` to
the cache's address), other CNIs.

Check after every upgrade of the CNI that its policy engine still attaches classic `tc`
filters: `tc filter show dev <pod interface> ingress` on a node.

## Install

```sh
helm install fqdn-egress oci://ghcr.io/nirnx/charts/fqdn-egress \
  --namespace kube-system --version <version>
```

The chart installs the CRD, a DaemonSet on every node and its RBAC. The agent runs on the
host's network as root with the capabilities `BPF`, `NET_ADMIN` and `PERFMON`; it is not
privileged, has a read-only root file system and mounts only the host's BPF file system.
The image is built for `linux/amd64` and `linux/arm64`.

Values worth knowing (`deploy/chart/fqdn-egress/values.yaml` has all of them):

| Value | Default | |
|---|---|---|
| `resolvers` | the cluster's DNS | Addresses whose answers are believed |
| `deniedCIDRs` | every non-public range | Ranges no answer can open |
| `allowedCIDRs` | none | Exceptions inside them, such as VPC endpoint subnets |
| `vethPrefix` | `eni` | The VPC CNI's interface prefix; empty to find interfaces by route only |
| `hold.min` | `2m` | How long an address stays after its last answer, at least |
| `flows.idle` | `15m` | How long a silent connection is remembered |
| `limits.*` | 16384 names, 65536 addresses, 65536 flows | Per node. Changing one replaces the maps: open connections end |
| `port` | `9647` | Metrics, probes and status, on the node's addresses |

## Operate

```sh
# What is in force on a node, and what one pod has learned
kubectl -n kube-system exec <agent pod> -- fqdn-egress status
kubectl -n kube-system exec <agent pod> -- fqdn-egress status -pod <namespace>/<name>
```

`/metrics` has the programs' own counters (`fqdn_egress_datapath_events_total`:
connections passed, DNS answers seen, matched, unparsed, truncated, forged packets
dropped), the maps' fill against their capacity, the number of pods covered, reconcile
results and the time from a pod's interface appearing to the programs being on it.

Worth an alert: `fqdn_egress_policies{state="invalid"} > 0` (a policy that cannot be read
is not in force), the address or flow map near its capacity (a full map evicts its least
recently used entry, which ends a connection), and a rising
`dns_answers_truncated` or `dns_answers_unparsed` (lookups the programs could not learn
from).

**Upgrades** restart the agents; the programs are replaced in place and the maps are
kept. A release that changes the maps' layout says so: connections that are open through
fqdn-egress then end at the upgrade.

**Uninstalling** the chart leaves the programs on the interfaces and their maps in place
until the nodes are replaced. To remove them, first upgrade with `--set cleanup=true`,
which makes every node run `fqdn-egress cleanup`, then uninstall.

## Develop

Everything that needs clang or a Linux kernel runs in a toolchain container:

```sh
make generate   # compile bpf/fqdn_egress.c into internal/datapath
make test       # runs the programs in the kernel on hand-made packets; needs Linux 6.6+
make lint
make image
```

- `bpf/fqdn_egress.c`: the two programs.
- `internal/datapath`: loads and attaches them, keeps their maps.
- `internal/policy`, `internal/dnsname`: the policy and what one pod gets from it.
- `internal/agent`: pods, policies and interfaces of one node.
- `deploy/chart/fqdn-egress`: the Helm chart and the CRD.

## License

Apache-2.0. The eBPF programs in `bpf/` are dual-licensed GPL-2.0-only or BSD-2-Clause.
