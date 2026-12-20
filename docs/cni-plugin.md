# The CNI plugin

The programs have to be on a pod's interface before the pod looks anything up. The agent
sees an interface appear and puts them on some tens of milliseconds later, which is before
the pod's containers start as a rule, but nothing holds a container back for it, and while
the agent is being restarted or upgraded nobody is looking.

With the CNI plugin a pod's start waits for its programs.

- [Turning it on](#turning-it-on)
- [What a pod's start waits for](#what-a-pods-start-waits-for)
- [The node's CNI configuration](#the-nodes-cni-configuration)
- [A sandbox that is made again](#a-sandbox-that-is-made-again)
- [Privileges and the host's directories](#privileges-and-the-hosts-directories)
- [Turning it off](#turning-it-off)
- [Nodes that join](#nodes-that-join)

## Turning it on

```yaml
cni:
  enabled: true
```

The agent then keeps a small CNI plugin on its node: the binary `fqdn-egress` among the
host's CNI plugins, and an entry at the end of the chain in the node's CNI configuration,
behind the AWS VPC CNI's plugins.

The container runtime runs the chain for every pod whose sandbox it makes and starts no
container before the last plugin has returned. This one changes nothing about the pod's
network. It asks the agent on the node, over a socket in `/run/fqdn-egress`, and returns
when the agent has put the programs on the pod's interface with the pod's rules, or says
that no policy selects the pod.

An agent that is there takes a few milliseconds over that
(`fqdn_egress_cni_request_seconds`; the time a pod waited for an agent to be there is not
in it).

## What a pod's start waits for

### While the agent is away

During a restart or an upgrade, a pod's start waits for the next agent, up to
`cni.timeout`. The plugin stays in place when an agent stops, and an agent that stops in
the middle of a question leaves the answer to the next.

### A policy has to be there before the pod

The plugin holds a pod for the policies the agent knows when it is asked, not for one that
may come.

### When the agent does not vouch for the pod in time

The pod starts as it would without the plugin: its programs come when the agent does, and
until then nothing is open to it by name.

The plugin leaves a note, and the next agent says so in its log and counts the notes it
reads (`fqdn_egress_cni_unanswered_total`). The notes are kept as well as a file on the
node allows:

- leaving one can take a pod's start another tenth of a second;
- a note is not left when the file is in use for longer than that or holds a quarter of a
  megabyte;
- one is counted twice when an agent stops while it reads them or cannot clear the file.

### The plugin never refuses a pod

An entry can outlive its agent (a rollback, an uninstall, an agent that cannot start), and
one that refused would then keep every pod off the node. A pod that starts without its
programs has no egress by name, which is the closed side to fail on.

### An agent that is gone for good

Such an agent does not slow pods down: once no agent has shown a sign of life on the node
for two minutes, the plugin asks once, waits a second at most and lets the pod start. An
agent that answers is asked whatever its sign of life says.

## The node's CNI configuration

### The VPC CNI writes its configuration anew each time it starts

It does so without the entry. The agent watches the directory and puts the entry back at
once; a pod whose sandbox is made in between gets its programs the way pods do without the
plugin.

The agent is not ready while its plugin was not in the configuration when it last looked
(at every change in the directory, and every five seconds besides), and says why.

### Which chain gets the entry

It follows the VPC CNI's plugin and no other. The entry goes into the configuration the
runtime uses (the first by name), and only if that is a chain with `aws-cni` in it.

- **A chain of somebody else's with `aws-cni` in it**, sorted before the VPC CNI's own
  file: the entry goes there and stays until an agent takes it out. What is said here
  about an entry that goes when the VPC CNI next starts holds for the VPC CNI's own file.
- **An entry that names its plugin under more than one spelling of `type`** could be
  anything to the runtime: a chain with one gets no entry and loses none.
- **A chain whose network takes this plugin from a file of its own already**
  (`<confDir>/<network>/*.conf`, which newer runtimes add to the chain) gets no second.

### How the agent changes the file

The agent does not write into the VPC CNI's file. It exchanges a file of its own with the
one in place and looks at what it took out.

- If that is the very file it had read, untouched (the same file, mode, owner, time and
  words), it is done.
- Anything else was written in between, or is being written: that file goes back to its
  place as it is, by a second exchange, and the edit starts again from what it holds.

The agent deletes two files only: the one it read, unchanged since, and its own.

The directory's file system has to be able to exchange two files (`renameat2` with
`RENAME_EXCHANGE`); where it cannot, the agent says so and is not ready.

A configuration that is a link is left alone, whatever the link leads to, and the agent is
not ready and says so: what a link leads to on the host is not what it leads to in the
agent's container.

### Two writers at once

Should somebody write into the agent's file in the instant it is in place, two writers
were at the configuration at once and nothing says whose words are the later. The first
writer's file is in place, the other is put aside beside it as
`<name>.<n>.fqdn-egress-kept`, which nothing reads or overwrites, and the agent says so
and goes by the one in place at its next look.

A file that cannot be put back in its place is put aside the same way.

### What the agent cannot tell from no write at all

- A write that begins in the very instant of an exchange, by a writer that has found the
  file and not yet emptied it.
- A writer that has had the file open since before somebody else wrote it, and writes on
  once the agent has looked.
- A rewrite of the same words within one tick of the kernel's clock for files.

The VPC CNI writes its file once each time it starts, in one go, and its next start puts
any of that right.

### An agent that is killed between the two exchanges

It leaves the file it took out under a staging name, which a later look sweeps once
nothing has touched it for a minute: had the VPC CNI written it in just that instant, its
words wait for its next start.

## A sandbox that is made again

A sandbox that is made again for a pod (its node restarted, its sandbox died) has a new
address before the API shows it. The plugin passes on the address the VPC CNI gave, and
for that one question the agent takes the interface for the pod's by it.

Once the programs are on, the maps on the node record whose interface it is. Wherever the
address the API shows is not the one the host reaches over the pod's interface, the agent
goes by that record for as long as the programs are on the interface: also the next agent,
so a pod that was vouched for keeps its programs across an agent's restart.

## Privileges and the host's directories

The agent needs no more privileges for the plugin, but it does write to the host: the
three directories are mounted from the host (`cni.binDir`, `cni.confDir`, `cni.runDir`),
and whoever can change the agent's pod can change what runs as a CNI plugin on every node.

On Bottlerocket the agent's SELinux level and type allow all of it as they are.

The directories have to stay the ones they were when the agent's pod started: one that is
deleted and made again on the host is not the one the pod has.

## Turning it off

Turning it off again is a step of its own: upgrade with `cni.enabled: false` and
`cni.remove: true`, and keep the release's other values in that upgrade
(`--reuse-values`), because the agent has to look in the directories the plugin was put
in.

```sh
helm upgrade fqdn-egress oci://ghcr.io/nirnx/charts/fqdn-egress --namespace kube-system \
  --version <version> --reuse-values --set cni.enabled=false --set cni.remove=true
```

Every agent then takes its entry out of its node's CNI configuration and the binary out of
the plugin directory fifteen seconds later, tries again for as long as that fails, and is
ready only once both are gone: the rollout is over when the nodes are clean. Then
`cni.remove` can go as well.

### The fifteen seconds

They are for a runtime that read the chain a moment before and is halfway through it; a
sandbox that takes longer than that to get to this plugin fails once, and the kubelet
makes it again.

A plugin that was still at work for some pod then can leave its note behind in
`cni.runDir`.

### What keeps the binary

The binary stays, and the agent says why, for as long as anything in the configuration
directory may still name it:

- a chain that cannot be read or is a link;
- an entry that could be anything;
- a plugin's file in the directory of a chain's network (`<confDir>/<network>/*.conf`,
  which the runtime reads too and the agent never changes) or such a directory that is a
  link;
- an entry that was seen again while the fifteen seconds passed.

### With `cni.enabled: false` alone

The agent no longer mounts the directories and leaves what is on the node: an entry that
asks for an agent that no longer answers it, until the VPC CNI next starts there. Such an
entry holds each new pod for up to `cni.timeout` during the first two minutes and for a
second at most after that, and leaves a note per pod that nobody reads.

`cleanup` (see [Uninstalling](operations.md#uninstalling)) always takes the plugin off.

## Nodes that join

On a node that has just joined, the agent starts beside everything else. Two things make
it early enough as a rule, and one case stays open.

### The agent does not wait for a connection that will never be answered

The agent runs on the host's network and talks to the API through its Service address,
which leads nowhere until kube-proxy has written its rules; a connection opened before
that was seen to get no answer even once the rules were there, and the API client waits
half a minute for it before it tries another.

So the agent first tries a new connection every fraction of a second, and reads the API as
soon as one is answered; when it had to wait, `the API answers` in its log says for how
long. After 15 seconds without an answer it reads the API anyway and leaves the waiting to
the client.

This holds with and without the plugin.

### The plugin is in place before the node takes pods

With the plugin, the agent puts the binary in place as soon as its programs are loaded and
waits for the VPC CNI to write its configuration: it is told when the file appears, waits
for the words in it, and has the entry in it some milliseconds after that.

The kubelet lets pods on the pod network start once it has seen a ready network, which it
looks for every five seconds. A pod whose sandbox is made from then on waits for the
agent's first round, for up to `cni.timeout`, and starts without the agent's word after
that.

### What stays open

The node counts as ready for pods when the VPC CNI has written its configuration, whether
or not the agent runs yet. A pod whose sandbox is made on a new node before the agent has
its plugin in the chain there (its image is still being pulled, its pod was not scheduled
first, its programs are still being loaded) starts as pods did before there was a plugin:
it gets its programs when the agent comes, and what it looked up before that was not read.

On a node in a trial the agent's process ran 2.5 seconds before the VPC CNI's, had gone
over the node 0.8 seconds after it started, and the first pod on the pod network started
8 seconds after that; nothing makes that order certain. The agent's image is small, and a
node that has it sooner is a node where the agent is first.

### The startup taint of 1.2

The chart of 1.2 had `startupTaint` for this: nodes joined with a taint, and the agent
took it off once it covered its node. It is gone, and so is the agent's right to change
nodes.

The chart refuses a release that still sets the value: an agent of today would leave the
taint where it is, and such a node would take no pod. Take the taint off the node pools
before the upgrade, and the value out of the release (`--set startupTaint=` empties one
that `--reuse-values` would carry along).
