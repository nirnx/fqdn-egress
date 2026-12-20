# How it works

One agent runs on every node. For each pod that an `FQDNEgressPolicy` selects it attaches
two small eBPF programs to the host's end of the pod's veth pair, through `tcx`.

## From a lookup to a connection

1. The pod asks the cluster's resolver for a name. The first program notes the query.
2. The answer comes back. The second program reads it before the pod has it: if the
   question is a name of the pod's policy, the A records of that name, and of the aliases
   (CNAME) that lead from it, become addresses this pod may connect to, on the ports the
   policy gives, for as long as the record's TTL says.
3. The pod connects. The first program finds the address and passes the packet, and
   remembers the connection so that its replies are passed too.

## Ahead of the VPC CNI's policy agent

Programs attached through `tcx` run before classic `tc` filters, and a verdict of theirs
ends the hook. The VPC CNI's network policy agent attaches classic filters, so a packet
that fqdn-egress passes never reaches it, and everything fqdn-egress does not pass goes on
to it exactly as before.

That gives the two properties the design rests on:

- **It only adds.** The programs pass packets or step aside. A pod's NetworkPolicies stay
  as closed as they are; nothing has to be opened "for the proxy" or "to 0.0.0.0/0".
- **It fails closed.** Without the programs, or without the agent, a pod has what its
  NetworkPolicies give it and nothing more.

It is also why this works beside that policy engine and no other: see
[Requirements](requirements.md).

## What the agent does

The learning happens in the kernel. The agent's part is to keep rules and programs in
place: it watches the pods of its node and the policies, and it is not on the path of any
packet.

While it restarts, pods keep their rules, their learned addresses and their open
connections, and go on learning; only pods that start in that time wait for it. What that
waiting means for a pod is in
[What it guarantees](guarantees.md#pods-and-policies-that-come-late); with the
[CNI plugin](cni-plugin.md) the pod's start waits instead.
