# What it guarantees, and what it does not

fqdn-egress enforces **addresses that a trusted resolver gave this pod for an allowed
name**. It does not look at TLS or HTTP.

## Addresses, not names

Another site behind the same address and port (a shared CDN or load balancer address) is
reachable too, for as long as the address is held. If the name itself has to be enforced,
use a proxy that checks SNI or `CONNECT`.

## Which DNS answers count

### Where an answer comes from

An answer is believed only when it

- comes from the trusted resolver (by default the cluster's) that this pod's query went
  to,
- repeats that query's port, id and question, and
- is one whole UDP datagram.

Truncated or fragmented answers, DNS over TCP, DNS over HTTPS and other resolvers teach
nothing, so those connections are not passed.

### Which of its records

An answer is read whole or not at all, and only the records that belong to the question
count: the name asked for and the aliases that lead from it, in the order resolvers write
them.

- A record of any other name is ignored, as glibc's resolver ignores it
  (`dns_records_unrelated`).
- A resolver that rewrites questions and answers with other names than it was asked about
  teaches nothing either.
- Of one answer the first 32 records are read and a chain of seven aliases is followed.

## Where a name may lead

### Private addresses

A name may resolve to a private address (`10.0.0.0/8`, `172.16.0.0/12`,
`192.168.0.0/16`, `100.64.0.0/10`): a VPC endpoint, a Service, a host in a peered network.
It is learned like any other, and the connection gets past the pod's own egress
NetworkPolicies, as every connection passed here does.

What the other side lets in still holds: a connection that arrives at a pod is always
left to the policy engine, so the destination pod's ingress NetworkPolicy judges it, and a
security group judges what is not a pod.

Whoever runs the DNS of an allowed name decides where it leads, inside included. For
names that lead to the internet only, list the four ranges in `deniedCIDRs`, with the
exceptions (the subnets of VPC endpoints, say) in `allowedCIDRs`:

```yaml
deniedCIDRs: [10.0.0.0/8, 100.64.0.0/10, 172.16.0.0/12, 192.168.0.0/16]
allowedCIDRs: [10.0.128.0/24] # where the VPC endpoints are, for example
```

### Link-local addresses and the other built-in ranges

Link-local addresses (`169.254.0.0/16`) are never learned. What answers there runs on the
node itself, instance metadata with the node role's credentials above all: no ingress
NetworkPolicy and no security group stands in front of it, so the pod's egress rules are
all there is, and any public name can be made to resolve there.

Three more ranges are built in and change nothing in practice (`0.0.0.0/8` and
`127.0.0.0/8` never leave the pod, `224.0.0.0/4` is multicast); together they are the four
ranges AWS lets no VPC use. Every other range is learned, whatever it is set aside for
elsewhere, because a VPC may use it.

Exceptions can be listed (`allowedCIDRs`) and more ranges added (`deniedCIDRs`); adding a
range takes none of the built-in ones away.

## A pod cannot teach itself addresses

A packet a pod sends from port 53 under a resolver's address is dropped (the only thing
these programs drop), and an answer that entered the host through the pod's own interface
is ignored.

What remains: another pod **on the same node** that is not covered by any
`FQDNEgressPolicy`, is allowed by NetworkPolicy to send UDP to the victim, and can forge
source addresses (which needs `CAP_NET_RAW`, absent under the restricted Pod Security
Standard) could feed it an answer for one of its allowed names.

## How long things are held

- **Addresses.** A client that keeps an address longer than its TTL will find it expired.
  Addresses are held at least `hold.min` (two minutes by default) after the last answer
  that held them.
- **Connections.** A connection that is silent for `flows.idle` (15 minutes) is
  forgotten, like a connection-tracking entry.

What happens to addresses and connections when a rule leaves a policy is in
[Policies](policies.md#when-a-rule-goes).

## When the policies cannot be read

While the API server cannot be asked for the policies (no API server, no permission, no
CRD), the policies that were last read stay in force and pods keep their egress, as with
other network agents. `fqdn_egress_policies_stale_seconds` says for how long that has been
so.

With `stalePoliciesAfter` set, no pod has rules after that long until the policies can be
read again; an agent that starts and can read neither pods nor policies for that long
takes away what the agent before it left.

## Pods and policies that come late

### A pod that starts before its programs are on

A pod that starts before the agent has put its programs on the pod's interface is not
covered yet: its lookups are not read and its connections are left to the
NetworkPolicies, which refuse what only a name allows, until its first lookup after the
programs are on. A client that does not try again fails.

- **With the CNI plugin** (`cni.enabled`) a pod's start waits for the programs, so this
  does not happen while the plugin is in the node's CNI configuration and the agent
  vouches for the pod within `cni.timeout`: see [The CNI plugin](cni-plugin.md). That
  leaves a node that has just joined, for as long as the agent does not have its plugin in
  place there: see [Nodes that join](cni-plugin.md#nodes-that-join).
- **Without the plugin** the agent puts the programs on a moment after the interface
  appears, and a pod can be faster, above all while the agent is being restarted and on a
  node that has just joined.

### A policy that comes after its pods

A policy has to be there before the pods it selects. A pod that no policy selects when it
starts is not held back for one that may come; when the policy comes, the pod gets its
programs then, and what it looked up before that was not read.

## What is not covered at all

- IPv6: IPv4 only.
- Anything but TCP connections the pod opens: see [Policies](policies.md#ports).
- Pods on the host's network and pods whose interface the VPC CNI makes another way
  (pods with their own security group): see [Requirements](requirements.md).
