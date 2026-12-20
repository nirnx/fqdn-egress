# fqdn-egress

Egress by DNS name for Kubernetes pods on Amazon EKS, beside the AWS VPC CNI's network
policy agent.

> **Works only with the AWS VPC CNI and its network policy agent** (EKS standard nodes, or
> any cluster that runs that CNI). It relies on how that agent enforces NetworkPolicies. On
> Calico, Cilium, Antrea and other engines it has no effect or must not be used:
> see [Requirements](#requirements).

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

On EKS, policies by DNS name exist only on Auto Mode nodes; this brings them to standard
nodes.

## How it works

One agent runs on every node. For each pod that an `FQDNEgressPolicy` selects it attaches
two small eBPF programs to the host's end of the pod's veth pair, through `tcx`.

1. The pod asks the cluster's resolver for a name. The first program notes the query.
2. The answer comes back. The second program reads it before the pod has it: if the
   question is a name of the pod's policy, the A records of that name, and of the aliases
   (CNAME) that lead from it, become addresses this pod may connect to, on the ports the
   policy gives, for as long as the record's TTL says.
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
  A name has at most 62 characters and 16 labels; a longer one can only be covered by a
  wildcard, and a lookup of a name with more than 16 labels by none.
- Only TCP, and only connections the pod opens. A name can have eight ports for one pod.
- The pod must be allowed to reach the cluster's DNS by its NetworkPolicies, as before.
- A name or port that leaves a pod's rules stops counting within about a second: the
  addresses learned for it open nothing more and the connections opened through it are
  cut. The agent does both as soon as it sees the change. Cutting a connection does not
  depend on the agent finding it in a table the pods fill, though: a packet that comes
  about a quarter of a second or more after the programs last looked up the rule behind
  its connection makes them look again, so once the agent's one write has taken a rule
  out of force, its connections carry packets for about that long at most. Connections
  through the pod's other names go on. Should the agent fail or stop in the middle of a
  change, its next sweep (every `resync`, 30 seconds) puts in force what the rules of
  then say.
- A name that comes back later starts with nothing: it learns from the pod's next lookup.
  A port that comes back to a name that stayed counts again for what was learned for that
  port before it left and is still held.
- An address that several of the pod's names resolve to stays for as long as one of them
  vouches for it. Four names can vouch for one address and port at a time; a fifth takes
  the place of the one whose time runs out first, and that one vouches again at its next
  lookup. A connection goes by one name. When that name leaves the rules, the connection
  goes on only if another of the pod's names vouches for the same address and port when
  the pod sends its next packet, which carries it over. Otherwise it is cut.

Pods on the host's network have no interface of their own and cannot be covered; the agent
puts a warning event on such a pod if a policy selects it. It does the same for a pod that
has an address and no interface the agent can find (`NoInterface`): nothing is in force
for that pod either. A pod the agent fails for gets the event `Failed` with the reason.

## What it does and does not guarantee

fqdn-egress enforces **addresses that a trusted resolver gave this pod for an allowed
name**. It does not look at TLS or HTTP.

- Another site behind the same address and port (a shared CDN or load balancer address) is
  reachable too, for as long as the address is held. If the name itself has to be
  enforced, use a proxy that checks SNI or `CONNECT`.
- An answer is believed only when it comes from the trusted resolver (by default the
  cluster's) that this pod's query went to, repeats that query's port, id and question,
  and is one whole UDP datagram. Truncated or fragmented answers, DNS over TCP, DNS over
  HTTPS and other resolvers teach nothing, so those connections are not passed.
- An answer is read whole or not at all, and only the records that belong to the question
  count: the name asked for and the aliases that lead from it, in the order resolvers
  write them. A record of any other name is ignored, as glibc's resolver ignores it
  (`dns_records_unrelated`). A resolver that rewrites questions and answers with other
  names than it was asked about teaches nothing either. Of one answer the first 32 records
  are read and a chain of seven aliases is followed.
- A name may resolve to a private address (`10.0.0.0/8`, `172.16.0.0/12`,
  `192.168.0.0/16`, `100.64.0.0/10`): a VPC endpoint, a Service, a host in a peered
  network. It is learned like any other, and the connection gets past the pod's own egress
  NetworkPolicies, as every connection passed here does. What the other side lets in still
  holds: a connection that arrives at a pod is always left to the policy engine, so the
  destination pod's ingress NetworkPolicy judges it, and a security group judges what is
  not a pod. Whoever runs the DNS of an allowed name decides where it leads, inside
  included. For names that lead to the internet only, list the four ranges in
  `deniedCIDRs`, with the exceptions (the subnets of VPC endpoints, say) in `allowedCIDRs`.
- Link-local addresses (`169.254.0.0/16`) are never learned. What answers there runs on
  the node itself, instance metadata with the node role's credentials above all: no
  ingress NetworkPolicy and no security group stands in front of it, so the pod's egress
  rules are all there is, and any public name can be made to resolve there. Three more
  ranges are built in and change nothing in practice (`0.0.0.0/8` and `127.0.0.0/8` never
  leave the pod, `224.0.0.0/4` is multicast); together they are the four ranges AWS lets no
  VPC use. Every other range is learned, whatever it is set aside for elsewhere, because a
  VPC may use it. Exceptions can be listed (`allowedCIDRs`) and more ranges added
  (`deniedCIDRs`); adding a range takes none of the built-in ones away.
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
- While the API server cannot be asked for the policies (no API server, no permission,
  no CRD), the policies that were last read stay in force and pods keep their egress, as
  with other network agents. `fqdn_egress_policies_stale_seconds` says for how long that
  has been so. With `stalePoliciesAfter` set, no pod has rules after that long until the
  policies can be read again; an agent that starts and can read neither pods nor policies
  for that long takes away what the agent before it left.
- A pod that starts before the agent has put its programs on the pod's interface is not
  covered yet: its lookups are not read and its connections are left to the
  NetworkPolicies, which refuse what only a name allows, until its first lookup after the
  programs are on. A client that does not try again fails. With the CNI plugin
  (`cni.enabled`) a pod's start waits for the programs, so this does not happen while the
  plugin is in the node's CNI configuration and the agent vouches for the pod within
  `cni.timeout`: see [Pods that start](#pods-that-start). That leaves a node that has
  just joined, for as long as the agent does not have its plugin in place there: see
  [Nodes that join](#nodes-that-join). Without the plugin the agent puts the programs on
  a moment after the interface appears, and a pod can be faster, above all while the
  agent is being restarted and on a node that has just joined.
- A policy has to be there before the pods it selects. A pod that no policy selects when
  it starts is not held back for one that may come; when the policy comes, the pod gets
  its programs then, and what it looked up before that was not read.
- IPv4 only.

## Requirements

- Linux 6.6 or newer on the nodes (`tcx`), with a BPF file system at `/sys/fs/bpf`.
- A CNI that gives every pod a veth pair with one end on the host, and a policy engine
  that enforces with classic `tc` filters on that interface and nowhere else. That is what
  the AWS VPC CNI's network policy agent does, and in practice it is the engine this is
  for.
- It does nothing useful elsewhere. An engine that enforces further along the host's path,
  in netfilter (Calico's default mode, kube-router, kube-network-policies) or in Open
  vSwitch (Antrea), still judges a packet after these programs have passed it, so a
  default-deny there stays a deny. An engine that does
  its routing, address translation or connection tracking in its own `tc`, `tcx` or XDP
  programs (Cilium, Calico's eBPF mode) must not be bypassed at all; those have policies by
  DNS name of their own.
- The agent finds a pod's interface the way the AWS VPC CNI makes it: by its name
  (`vethPrefix` and a hash of the pod's namespace and name, known before the pod has an
  address) and, once the pod has an address, by the host's route to that address in the
  main routing table, which has to lead over the same interface (with the CNI plugin,
  also by what the plugin said and the maps recorded while the API is behind: see
  [Pods that start](#pods-that-start)). A pod whose interface is made any other way is
  not covered: pods with their own security group (branch network interfaces) are such
  pods.

Tested on Amazon EKS 1.37 with Bottlerocket nodes (kernel 6.18), the VPC CNI's network
policy agent 1.5 in strict mode and a default-deny NetworkPolicy in every namespace. Not
tested: IPv6 clusters, NodeLocal DNSCache (set `resolvers` to the cache's address), other
CNIs.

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
With `cni.enabled` it also mounts, and writes to, the host's directory of CNI plugins,
the one of the CNI configurations and a directory under `/run` that it shares with its
plugin.
Every agent pod runs at the SELinux level `s0` (`securityContext.seLinuxOptions`): a map or
program has the level of the process that pinned it, and on a host whose policy holds BPF
objects to it (Bottlerocket) an agent pod with categories of its own could not open what
the pod before it left. Keep one level for all of them; what an agent of another level
pinned is deleted by a privileged process or goes with the node.
The image is built for `linux/amd64` and `linux/arm64`.

Values worth knowing (`deploy/chart/fqdn-egress/values.yaml` has all of them):

| Value | Default | |
|---|---|---|
| `resolvers` | the cluster's DNS | Addresses whose answers are believed |
| `deniedCIDRs` | none | More ranges no answer can open, besides the four built-in ones (link-local, loopback, this host, multicast), which nothing listed here takes away. Private ranges are open unless listed here |
| `allowedCIDRs` | none | Exceptions inside denied ranges, such as VPC endpoint subnets when the private ranges are denied. An exception that is exactly one of the built-in ranges takes that range off the list. A range in both lists is an error. At most 128 ranges and exceptions together, the built-in ones included |
| `vethPrefix` | `eni` | The VPC CNI's interface prefix (`AWS_VPC_K8S_CNI_VETHPREFIX`) |
| `hold.min` | `2m` | How long an address stays after its last answer, at least |
| `flows.idle` | `15m` | How long a silent connection is remembered |
| `stalePoliciesAfter` | `0s` (never) | How long policies that can no longer be read stay in force |
| `cni.enabled` | `false` | The agent keeps a CNI plugin on every node, and a pod's start waits for the programs: see [Pods that start](#pods-that-start) |
| `cni.timeout` | `10s` | The longest a pod's start waits for the agent; after that the pod starts without the agent's word |
| `cni.remove` | `false` | With `cni.enabled: false`, for one rollout: every agent takes the plugin off its node and is ready when it is off. The way to turn the plugin off |
| `limits.*` | 16384 names, 65536 addresses, 65536 flows | Per node. Changing one replaces the maps: open connections end |
| `port` | `9647` | Metrics and probes on the node's addresses; status for the node itself |

### Pods that start

The programs have to be on a pod's interface before the pod looks anything up. The agent
sees an interface appear and puts them on some tens of milliseconds later, which is
before the pod's containers start as a rule, but nothing holds a container back for it,
and while the agent is being restarted or upgraded nobody is looking. With

```yaml
cni:
  enabled: true
```

the agent keeps a small CNI plugin on its node: the binary `fqdn-egress` among the host's
CNI plugins, and an entry at the end of the chain in the node's CNI configuration, behind
the AWS VPC CNI's plugins. The container runtime runs the chain for every pod whose
sandbox it makes and starts no container before the last plugin has returned. This one
changes nothing about the pod's network. It asks the agent on the node, over a socket in
`/run/fqdn-egress`, and returns when the agent has put the programs on the pod's interface
with the pod's rules, or says that no policy selects the pod. An agent that is there
takes a few milliseconds over that (`fqdn_egress_cni_request_seconds`; the time a pod
waited for an agent to be there is not in it).

- **While the agent is away** (a restart, an upgrade), a pod's start waits for the next
  one, up to `cni.timeout`. The plugin stays in place when an agent stops, and an agent
  that stops in the middle of a question leaves the answer to the next.
- **A policy has to be there before the pod.** The plugin holds a pod for the policies
  the agent knows when it is asked, not for one that may come.
- **When the agent does not vouch for the pod in that time**, the pod starts as it would
  without the plugin: its programs come when the agent does, and until then nothing is
  open to it by name. The plugin leaves a note, and the next agent says so in its log and
  counts the notes it reads (`fqdn_egress_cni_unanswered_total`). The notes are kept as
  well as a file on the node allows: leaving one can take a pod's start another tenth of
  a second, a note is not left when the file is in use for longer than that or holds a
  quarter of a megabyte, and one is counted twice when an agent stops while it reads them
  or cannot clear the file.
- **The plugin never refuses a pod.** An entry can outlive its agent (a rollback, an
  uninstall, an agent that cannot start), and one that refused would then keep every pod
  off the node. A pod that starts without its programs has no egress by name, which is
  the closed side to fail on.
- **An agent that is gone for good** does not slow pods down: once no agent has shown a
  sign of life on the node for two minutes, the plugin asks once, waits a second at most
  and lets the pod start. An agent that answers is asked whatever its sign of life says.
- **The VPC CNI writes its configuration anew each time it starts**, without the entry.
  The agent watches the directory and puts the entry back at once; a pod whose sandbox is
  made in between gets its programs the way pods do without the plugin. The agent is not
  ready while its plugin was not in the configuration when it last looked (at every
  change in the directory, and every five seconds besides), and says why.
- **The agent does not write into the VPC CNI's file.** It exchanges a file of its own
  with the one in place and looks at what it took out. If that is the very file it had
  read, untouched (the same file, mode, owner, time and words), it is done. Anything else
  was written in between, or is being written: that file goes back to its place as it
  is, by a second exchange, and the edit starts again from what it holds. The agent
  deletes two files only: the one it read, unchanged since, and its own. Should somebody
  write into the agent's file in the instant it is in place, two writers were at the
  configuration at once and nothing says whose words are the later: the first writer's
  file is in place, the other is put aside beside it as `<name>.<n>.fqdn-egress-kept`,
  which nothing reads or overwrites, and the agent says so and goes by the one in place
  at its next look. A file that cannot be put back in its place is put aside the same
  way. What the agent cannot tell from no write at all: a write that begins in the very
  instant of an exchange, by a writer that has found the file and not yet emptied it; a
  writer that has had the file open since before somebody else wrote it, and writes on
  once the agent has looked; and a rewrite of the same words within one tick of the
  kernel's clock for files. The VPC CNI writes its file once each time it starts, in one
  go, and its next start puts any of that right. An agent that is killed between the two
  exchanges leaves the file it took out under a staging name, which a later look sweeps
  once nothing has touched it for a minute: had the VPC CNI written it in just that
  instant, its words wait for its next start. The directory's file system has to be able
  to exchange two files (`renameat2` with `RENAME_EXCHANGE`); where it cannot, the agent
  says so and is not ready. A configuration that is a link is left alone, whatever the
  link leads to, and the agent is not ready and says so: what a link leads to on the host
  is not what it leads to in the agent's container.
- **A sandbox that is made again** for a pod (its node restarted, its sandbox died) has a
  new address before the API shows it. The plugin passes on the address the VPC CNI gave,
  and for that one question the agent takes the interface for the pod's by it. Once the
  programs are on, the maps on the node record whose interface it is. Wherever the
  address the API shows is not the one the host reaches over the pod's interface, the
  agent goes by that record for as long as the programs are on the interface: also the
  next agent, so a pod that was vouched for keeps its programs across an agent's restart.
- **It follows the VPC CNI's plugin and no other.** The entry goes into the configuration
  the runtime uses (the first by name), and only if that is a chain with `aws-cni` in it.
  If that is a chain of somebody else's with `aws-cni` in it, sorted before the VPC CNI's
  own file, the entry goes there and stays until an agent takes it out: what is said here
  about an entry that goes when the VPC CNI next starts holds for the VPC CNI's own file.
  An entry that names its plugin under more than one spelling of `type` could be anything
  to the runtime: a chain with one gets no entry and loses none. A chain whose network
  takes this plugin from a file of its own already (`<confDir>/<network>/*.conf`, which
  newer runtimes add to the chain) gets no second.
- **The agent needs no more privileges for it**, but it does write to the host: the three
  directories are mounted from the host (`cni.binDir`, `cni.confDir`, `cni.runDir`), and
  whoever can change the agent's pod can change what runs as a CNI plugin on every node.
  On Bottlerocket the agent's SELinux level and type allow all of it as they are. The
  directories have to stay the ones they were when the agent's pod started: one that is
  deleted and made again on the host is not the one the pod has.
- **Turning it off again is a step of its own**: upgrade with `cni.enabled: false` and
  `cni.remove: true`. Every agent then takes its entry out of its node's CNI configuration
  and the binary out of the plugin directory fifteen seconds later, tries again for as
  long as that fails, and is ready only once both are gone: the rollout is over when the
  nodes are clean. The fifteen seconds are for a runtime that read the chain a moment
  before and is halfway through it; a sandbox that takes longer than that to get to this
  plugin fails once, and the kubelet makes it again. The binary stays, and the agent says
  why, for as long as anything in the configuration directory may still name it: a chain
  that cannot be read or is a link, an entry that could be anything, a plugin's file in
  the directory of a chain's network (`<confDir>/<network>/*.conf`, which the runtime
  reads too and the agent never changes) or such a directory that is a link, an entry
  that was seen again while the fifteen seconds passed. A plugin that was still at work
  for some pod then can leave its note behind in `cni.runDir`. Then `cni.remove` can go
  as well. Keep the release's other values in that upgrade (`--reuse-values`): the agent has to
  look in the directories the plugin was put in. With `cni.enabled: false` alone the
  agent no longer mounts the directories and leaves what is on the node: an entry that
  asks for an agent that no longer answers it, until the VPC CNI next starts there. Such
  an entry holds each new pod for up to `cni.timeout` during the first two minutes and
  for a second at most after that, and leaves a note per pod that nobody reads. `cleanup`
  (see [Operate](#operate)) always takes the plugin off.

### Nodes that join

On a node that has just joined, the agent starts beside everything else. Two things make
it early enough as a rule, and one case stays open.

The agent does not wait for a connection that will never be answered. It runs on the host's
network and talks to the API through its Service address, which leads nowhere until
kube-proxy has written its rules; a connection opened before that was seen to get no
answer even once the rules were there, and the API client waits half a minute for it
before it tries another. So the agent first tries a new connection every fraction of a
second, and reads the API as soon as one is answered; when it had to wait, `the API
answers` in its log says for how long. After 15 seconds without an answer it reads the API
anyway and leaves the waiting to the client.

With the plugin, the agent puts the binary in place as soon as its programs are loaded
and waits for the VPC CNI to write its configuration: it is told when the file appears,
waits for the words in it, and has the entry in it some milliseconds after that. The
kubelet lets pods on the pod network start once it has seen a ready network, which it
looks for every five seconds. A pod whose sandbox is made from then on waits for the
agent's first round, for up to `cni.timeout`, and starts without the agent's word after
that.

What stays open: the node counts as ready for pods when the VPC CNI has written its
configuration, whether or not the agent runs yet. A pod whose sandbox is made on a new
node before the agent has its plugin in the chain there (its image is still being pulled,
its pod was not scheduled first, its programs are still being loaded) starts as pods did
before there was a plugin: it gets its programs when the agent comes, and what it looked
up before that was not read. On a node in a trial the agent's process ran 2.5 seconds
before the VPC CNI's, had gone over the node 0.8 seconds after it started, and the first
pod on the pod network started 8 seconds after that; nothing makes that order certain.
The agent's image is small, and a node that has it sooner is a node where the agent is
first.

The chart of 1.2 had `startupTaint` for this: nodes joined with a taint, and the agent
took it off once it covered its node. It is gone, and so is the agent's right to change
nodes. The chart refuses a release that still sets the value: an agent of today would
leave the taint where it is, and such a node would take no pod. Take the taint off the
node pools before the upgrade.

## Operate

```sh
# What is in force on a node, and what one pod has learned
kubectl -n kube-system exec <agent pod> -- fqdn-egress status
kubectl -n kube-system exec <agent pod> -- fqdn-egress status -pod <namespace>/<name>
```

`status` asks the agent on the node's loopback address: the page names every covered pod
with its rules and addresses, and the agent's port is on the host's network, so it is
answered for the node itself and nobody else.

`/metrics` has the programs' own counters (`fqdn_egress_datapath_events_total`:
connections passed, DNS answers seen, matched, unparsed, truncated, records of other
names ignored, forged packets dropped), the maps' fill against their capacity, the number
of pods covered and of pods that should be and are not, reconcile results, how long the
policies have been unreadable, the time from a pod's interface appearing to the
programs being on it, and with the CNI plugin whether it was in the node's CNI
configuration when the agent last looked, what the agent answered it, how long the agent
took over each question and how many notes it read about pods that started without its
word.

An agent's pod is ready from the first time it has gone over every pod of its node and
swept the maps with nothing failing, so a rollout stops at a node where rules or programs
cannot be put in place. It stays ready after that: what fails later is in the metrics and
in `status`, and a selected pod whose interface is not there yet is waited for and does
not count as failing. With `cni.enabled` the agent is also not ready while it did not see
its plugin in the node's CNI configuration at its last look, and with `cni.remove` until
the plugin is off the node. An agent that was given the wrong `vethPrefix` fails for
every selected pod whose address the host routes over an interface of another name, and
names that interface. What an earlier agent left on the interface of a pod that cannot be
reconciled stays as it was, programs and rules, until the pod can be reconciled or is
gone: a failing agent takes nothing away from a pod that has a right to it. Changes to
that pod's rules wait meanwhile, with one exception: where the agent itself has put the
pod's rules on an interface and then cannot look the interface up, the rules of now go to
the interface on record, so a permission that was taken away does not wait. While a pod
fails, programs on interfaces the maps name no pod for are left alone as well (after an
upgrade that replaced the maps there is no telling whose they are).

Worth an alert: `fqdn_egress_policies{state="invalid"} > 0` (a policy that cannot be read
is not in force; the policy also gets a warning event), `fqdn_egress_policies_stale_seconds
> 0` for more than a few minutes (the agent cannot read the policies and goes by the last
it saw), `fqdn_egress_pods_uncovered > 0` for more than a few minutes (a policy selects a
pod the agent has not put right: its interface cannot be found, or finding it, the rules
or the programs failed; `status` names the pod and the error),
`fqdn_egress_reconciles_total{result="error"}` rising, the address or flow map
near its capacity (a full map evicts its least recently used entry, which ends a
connection), a rising `dns_answers_truncated` or `dns_answers_unparsed` (lookups the
programs could not learn from), and with the CNI plugin `fqdn_egress_cni_installed == 0`
for more than a minute and a rising `fqdn_egress_cni_unanswered_total` (notes the plugin
left about pods that started without the agent's word; the agent's log names those pods
with the reason).

**Upgrades** restart the agents; the programs are replaced in place and the maps are
kept. A release that changes the maps' layout says so: connections that are open through
fqdn-egress then end at the upgrade, and the record of whose interface is whose starts
anew, so a pod whose sandbox was made again moments before waits for the API to show its
new address. With the CNI plugin, a pod that starts on a node while its agent is being
replaced waits for the new one; each agent brings its version of the plugin's binary.

**Uninstalling** the chart leaves the programs on the interfaces and their maps in place
until the nodes are replaced, and the CNI plugin in the nodes' CNI configuration until the
VPC CNI next starts there. To remove them, first upgrade with `--reuse-values --set
cleanup=true` (the release's own values say where its directories are), which makes
every node run `fqdn-egress cleanup` (the plugin is taken off first, whether or not
`cni.enabled` is set: its entry at once and its binary fifteen seconds later), wait for
that rollout to finish (a pod is ready when its node is clean), then uninstall. An entry
left behind by an uninstall without that step refuses no pod: it holds each new pod for
up to `cni.timeout` in the two minutes after the last agent stopped and for a second at
most after that, and goes when the VPC CNI next starts on the node. The plugin's binary
stays until the node is replaced.

## What it costs

Measured on EKS 1.37 with Bottlerocket (kernel 6.18) on a `c6a.xlarge` node (AMD EPYC 7R13,
4 vCPUs), beside the VPC CNI's network policy agent 1.5 in strict mode. Client and server
were two pods on that one node, so that the network card was not the limit and every
packet's cost showed. The node also ran some twenty other pods of the cluster.

**One run of a program**, by the kind of packet. The first column is the program alone, run
by the kernel on a hand-made packet (`make bench`; 30 ns of each figure is the call itself).
The second is live traffic, from the kernel's own statistics (`kernel.bpf_stats_enabled`),
with cold caches and the statistics' own cost in it.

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

Whether the rule behind a connection is still in force is looked up about every quarter
of a second of a connection's life and not for every packet. Looked up for every packet it
was 35 ns more of the program alone, and 30 to 70 ns more a packet in live bulk traffic.

**End to end**, four rounds of each, in turns. "By name" is traffic fqdn-egress passes, which
skips the policy agent's programs on the pod's interface; "both" is a pod that has
fqdn-egress rules and talks to something a NetworkPolicy allows, so both run on every packet.

| | NetworkPolicy alone | By name | Both |
|---|---|---|---|
| TCP upload, one stream | 23.7 Gbit/s | 24.5 Gbit/s | 23.2 Gbit/s |
| TCP download, one stream | 23.4 Gbit/s | 23.8 Gbit/s | 23.5 Gbit/s |
| HTTP on one connection | 8,600 requests/s, 115.7 µs each | 8,620, 115.6 µs | 8,520, 116.8 µs |
| HTTP, a new connection a request | 602 µs each | 605 µs | 605 µs |
| The same with a DNS lookup each time | 5.3 ms each | 5.3 ms | 5.2 ms |

The streams ran at 22 to 25 Gbit/s from round to round, so their differences are within
that spread; the request figures were steady to a percent or so. In short: reaching a name
through fqdn-egress costs no more than reaching an address through a NetworkPolicy, and a
pod that has rules pays one to two percent on its other traffic at rates only a benchmark
on one node gets to.

**On a node** the maps take 20 MiB of kernel memory at their default sizes, whatever is in
them, and the agent 35 MB. The agent is not in the path of packets: over a quarter of an
hour of these tests (58,000 connections) it used 0.5 s of CPU.

## Develop

Everything that needs clang or a Linux kernel runs in a toolchain container:

```sh
make generate   # compile bpf/fqdn_egress.c into internal/datapath
make test       # runs the programs in the kernel on hand-made packets; needs Linux 6.6+
make bench      # what a run of each program costs, timed by the kernel
make lint
make image
```

- `bpf/fqdn_egress.c`: the two programs.
- `internal/datapath`: loads and attaches them, keeps their maps.
- `internal/policy`, `internal/dnsname`: the policy and what one pod gets from it.
- `internal/agent`: pods, policies and interfaces of one node.
- `deploy/chart/fqdn-egress`: the Helm chart and the CRD.

## License

MIT, see [LICENSE](LICENSE). The eBPF programs in `bpf/` can also be taken under
GPL-2.0-only ([bpf/LICENSE.GPL-2.0](bpf/LICENSE.GPL-2.0)): the kernel asks programs that use
its helpers to declare a licence it knows as compatible with its own, and they declare
"Dual MIT/GPL".
