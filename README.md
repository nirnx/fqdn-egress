# fqdn-egress

Egress by DNS name for Kubernetes pods on Amazon EKS: a pod may connect to `github.com` or
`*.s3.us-east-1.amazonaws.com`, whatever addresses those names have this minute.

> **Works only with the AWS VPC CNI and its network policy agent** (EKS standard nodes, or
> any cluster that runs that CNI). It relies on how that agent enforces NetworkPolicies. On
> Calico, Cilium, Antrea and other engines it has no effect or must not be used:
> see [Requirements](#requirements).

## What it does

A `NetworkPolicy` allows egress to address ranges. Services such as S3, GitHub or Google's
APIs answer every DNS lookup with different addresses, so a controller that resolves names
on the side and writes the addresses into a policy is always a step behind what the pod
itself was told.

fqdn-egress closes that gap from the other end: it reads the DNS answers **each pod itself
receives**, in the kernel, and lets that pod connect to exactly those addresses. An agent
on every node attaches two small eBPF programs to the pod's interface, ahead of the VPC
CNI's network policy agent.

- **It only adds.** The programs pass packets or step aside. A pod's NetworkPolicies stay
  as closed as they are; nothing has to be opened "for the proxy" or "to 0.0.0.0/0".
- **It fails closed.** Without the programs, or without the agent, a pod has what its
  NetworkPolicies give it and nothing more.
- **It is no proxy.** The agent is on the path of no packet, and reaching a name costs no
  more than reaching an address through a NetworkPolicy.

On EKS, policies by DNS name exist only on Auto Mode nodes; this brings them to standard
nodes.

## Example

Install the chart, which brings the CRD and an agent for every node (the newest release,
unless you give `--version`):

```sh
helm install fqdn-egress oci://ghcr.io/nirnx/charts/fqdn-egress --namespace kube-system
```

Then say which pods may reach which names:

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

The pods need a NetworkPolicy that lets them reach the cluster's DNS, as before; nothing
else has to be opened for them. To see what is in force on a node, and what one pod has
learned:

```sh
kubectl -n kube-system exec <agent pod> -- fqdn-egress status
kubectl -n kube-system exec <agent pod> -- fqdn-egress status -pod build/<pod>
```

## Good to know

- **It enforces addresses, not names.** A pod may connect to the addresses a trusted
  resolver gave it for an allowed name. Another site behind the same address and port is
  reachable too; where the name itself has to be enforced, use a proxy that checks SNI.
- **TCP over IPv4, and DNS over UDP from the cluster's resolver.** Answers that are
  truncated, come over TCP or HTTPS, or come from another resolver teach nothing.
- **A name may lead to a private address** (a VPC endpoint, a Service, a peered network),
  never to a link-local one. What the other side lets in still holds.
- **A policy has to be there before the pods it selects**, and a pod that starts before
  its programs are on is not covered until its first lookup after that. With the CNI
  plugin (`cni.enabled`) a pod's start waits for the programs.

Each of these, and the rest, is in [What it guarantees](docs/guarantees.md).

## Requirements

- Linux 6.6 or newer on the nodes.
- The AWS VPC CNI with its network policy agent as the cluster's policy engine.

Tested on Amazon EKS 1.37 with Bottlerocket nodes. Why it is for that engine only, and
which pods it cannot cover, is in [Requirements](docs/requirements.md).

## Documentation

| Page | What is in it |
|---|---|
| [How it works](docs/how-it-works.md) | The two programs, and why they sit ahead of the VPC CNI's policy agent |
| [Policies](docs/policies.md) | What an `FQDNEgressPolicy` means: names, wildcards, ports, what happens when a rule goes |
| [What it guarantees](docs/guarantees.md) | What is enforced and what is not, which DNS answers count, private addresses, limits |
| [Requirements](docs/requirements.md) | Kernel, CNI and policy engine; where it does nothing or must not be used |
| [Install](docs/install.md) | The chart, what the agent runs as, the values worth knowing |
| [The CNI plugin](docs/cni-plugin.md) | A pod's start waits for its programs; nodes that have just joined |
| [Operate](docs/operations.md) | Status, metrics, readiness, alerts, upgrades, uninstalling |
| [What it costs](docs/performance.md) | Measured per packet and end to end |
| [Develop](docs/development.md) | Building, testing, where things are |

## License

MIT, see [LICENSE](LICENSE). The eBPF programs in `bpf/` can also be taken under
GPL-2.0-only ([bpf/LICENSE.GPL-2.0](bpf/LICENSE.GPL-2.0)): the kernel asks programs that use
its helpers to declare a licence it knows as compatible with its own, and they declare
"Dual MIT/GPL".
