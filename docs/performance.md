# What it costs

In short: reaching a name through fqdn-egress costs no more than reaching an address
through a NetworkPolicy, and a pod that has rules pays one to two percent on its other
traffic at rates only a benchmark on one node gets to.

## How it was measured

On EKS 1.37 with Bottlerocket (kernel 6.18) on a `c6a.xlarge` node (AMD EPYC 7R13,
4 vCPUs), beside the VPC CNI's network policy agent 1.5 in strict mode. Client and server
were two pods on that one node, so that the network card was not the limit and every
packet's cost showed. The node also ran some twenty other pods of the cluster.

## One run of a program

By the kind of packet. The first column is the program alone, run by the kernel on a
hand-made packet (`make bench`; 30 ns of each figure is the call itself). The second is
live traffic, from the kernel's own statistics (`kernel.bpf_stats_enabled`), with cold
caches and the statistics' own cost in it.

| Packet | Alone | Live |
|---|---|---|
| Data packet of an open connection | 80 ns | 200 to 270 ns in bulk traffic, 450 to 520 ns in sparse |
| Packet fqdn-egress leaves to the policy engine | 70 to 90 ns | 170 to 270 ns in bulk, 370 to 470 ns in sparse |
| Packets of short connections (one request each) | 740 ns for the first | 850 ns on average from the pod, 410 ns to it |
| DNS query | 440 ns | 2.9 µs |
| DNS answer: no such name, or a name without a rule | 0.9 µs | 2.5 µs |
| DNS answer: a name of the policy, 8 addresses | 3.8 µs | 10 µs |
| DNS answer: 32 addresses | 12.3 µs | |

For comparison, the policy agent's own programs on the same interface took 360 to 380 ns a
packet in bulk traffic and 510 to 590 ns in sparse traffic.

The figures for DNS answers are of 1.3, whose rules held names of 62 characters. Since 1.4
a rule holds a name of any length, and looking an answer's name up costs more: once for
the name, and once for each wildcard that could cover it. That was not measured again on
the node. On the machine the programs are developed on, where the table's first column
comes out three to four times lower, an answer for a name of the policy with one address
went from 0.38 to 0.52 µs, one under a wildcard two labels up from 1.54 to 1.93 µs, and
one for a name without a rule from 0.33 to 0.60 µs; a DNS query and every other packet
cost what they did.

Whether the rule behind a connection is still in force is looked up about every quarter
of a second of a connection's life and not for every packet. Looked up for every packet it
was 35 ns more of the program alone, and 30 to 70 ns more a packet in live bulk traffic.

## End to end

Four rounds of each, in turns. "By name" is traffic fqdn-egress passes, which skips the
policy agent's programs on the pod's interface; "both" is a pod that has fqdn-egress rules
and talks to something a NetworkPolicy allows, so both run on every packet.

| | NetworkPolicy alone | By name | Both |
|---|---|---|---|
| TCP upload, one stream | 23.7 Gbit/s | 24.5 Gbit/s | 23.2 Gbit/s |
| TCP download, one stream | 23.4 Gbit/s | 23.8 Gbit/s | 23.5 Gbit/s |
| HTTP on one connection | 8,600 requests/s, 115.7 µs each | 8,620, 115.6 µs | 8,520, 116.8 µs |
| HTTP, a new connection a request | 602 µs each | 605 µs | 605 µs |
| The same with a DNS lookup each time | 5.3 ms each | 5.3 ms | 5.2 ms |

The streams ran at 22 to 25 Gbit/s from round to round, so their differences are within
that spread; the request figures were steady to a percent or so.

## On a node

The maps take 23 MiB of kernel memory at their default sizes, whatever is in them, and the
agent 35 MB.

The agent is not in the path of packets: over a quarter of an hour of these tests (58,000
connections) it used 0.5 s of CPU.
