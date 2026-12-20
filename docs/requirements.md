# Requirements

fqdn-egress works only with the AWS VPC CNI and its network policy agent: EKS standard
nodes, or any cluster that runs that CNI. It relies on how that agent enforces
NetworkPolicies.

## What the nodes need

- Linux 6.6 or newer (`tcx`).
- A BPF file system at `/sys/fs/bpf`.

## The CNI and the policy engine

- A CNI that gives every pod a veth pair with one end on the host.
- A policy engine that enforces with classic `tc` filters on that interface and nowhere
  else.

That is what the AWS VPC CNI's network policy agent does, and in practice it is the engine
this is for. [How it works](how-it-works.md) says why the classic filters matter.

## Where it does nothing, and where it must not be used

It does nothing useful elsewhere.

- **Engines that enforce further along the host's path**, in netfilter (Calico's default
  mode, kube-router, kube-network-policies) or in Open vSwitch (Antrea), still judge a
  packet after these programs have passed it, so a default-deny there stays a deny.
- **Engines that do their routing, address translation or connection tracking in their
  own `tc`, `tcx` or XDP programs** (Cilium, Calico's eBPF mode) must not be bypassed at
  all; those have policies by DNS name of their own.

## How the agent finds a pod's interface

The agent finds a pod's interface the way the AWS VPC CNI makes it:

- by its name (`vethPrefix` and a hash of the pod's namespace and name, known before the
  pod has an address), and
- once the pod has an address, by the host's route to that address in the main routing
  table, which has to lead over the same interface.

With the CNI plugin it also goes by what the plugin said and the maps recorded while the
API is behind: see
[A sandbox that is made again](cni-plugin.md#a-sandbox-that-is-made-again).

A pod whose interface is made any other way is not covered: pods with their own security
group (branch network interfaces) are such pods.

## What it was tested on

Tested on Amazon EKS 1.37 with Bottlerocket nodes (kernel 6.18), the VPC CNI's network
policy agent 1.5 in strict mode and a default-deny NetworkPolicy in every namespace.

Not tested: IPv6 clusters, NodeLocal DNSCache (set `resolvers` to the cache's address),
other CNIs.

## After every upgrade of the CNI

Check that its policy engine still attaches classic `tc` filters, on a node:

```sh
tc filter show dev <pod interface> ingress
```
