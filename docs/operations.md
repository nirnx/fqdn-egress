# Operate

- [Status](#status)
- [Metrics](#metrics)
- [Readiness](#readiness)
- [Alerts](#alerts)
- [Upgrades](#upgrades)
- [Uninstalling](#uninstalling)

## Status

```sh
# What is in force on a node, and what one pod has learned
kubectl -n kube-system exec <agent pod> -- fqdn-egress status
kubectl -n kube-system exec <agent pod> -- fqdn-egress status -pod <namespace>/<name>
```

`status` asks the agent on the node's loopback address: the page names every covered pod
with its rules and addresses, and the agent's port is on the host's network, so it is
answered for the node itself and nobody else.

## Metrics

`/metrics` on the agent's port (`port`, 9647) has:

- the programs' own counters (`fqdn_egress_datapath_events_total`: connections passed, DNS
  answers seen, matched, unparsed, truncated, records of other names ignored, forged
  packets dropped);
- the maps' fill against their capacity;
- the number of pods covered and of pods that should be and are not;
- reconcile results;
- how long the policies have been unreadable;
- the time from a pod's interface appearing to the programs being on it;
- with the CNI plugin: whether it was in the node's CNI configuration when the agent last
  looked, what the agent answered it, how long the agent took over each question and how
  many notes it read about pods that started without its word.

The chart has a `PodMonitor` for the Prometheus Operator (`podMonitor.enabled`).

## Readiness

### When an agent is ready

An agent's pod is ready from the first time it has gone over every pod of its node and
swept the maps with nothing failing, so a rollout stops at a node where rules or programs
cannot be put in place.

It stays ready after that: what fails later is in the metrics and in `status`, and a
selected pod whose interface is not there yet is waited for and does not count as failing.

With `cni.enabled` the agent is also not ready while it did not see its plugin in the
node's CNI configuration at its last look, and with `cni.remove` until the plugin is off
the node.

An agent that was given the wrong `vethPrefix` fails for every selected pod whose address
the host routes over an interface of another name, and names that interface.

### What a failing agent leaves alone

What an earlier agent left on the interface of a pod that cannot be reconciled stays as it
was, programs and rules, until the pod can be reconciled or is gone: a failing agent takes
nothing away from a pod that has a right to it.

Changes to that pod's rules wait meanwhile, with one exception: where the agent itself has
put the pod's rules on an interface and then cannot look the interface up, the rules of
now go to the interface on record, so a permission that was taken away does not wait.

While a pod fails, programs on interfaces the maps name no pod for are left alone as well
(after an upgrade that replaced the maps there is no telling whose they are).

## Alerts

Worth an alert:

| Signal | What it means |
|---|---|
| `fqdn_egress_policies{state="invalid"} > 0` | A policy that cannot be read is not in force; the policy also gets a warning event |
| `fqdn_egress_policies_stale_seconds > 0` for more than a few minutes | The agent cannot read the policies and goes by the last it saw |
| `fqdn_egress_pods_uncovered > 0` for more than a few minutes | A policy selects a pod the agent has not put right: its interface cannot be found, or finding it, the rules or the programs failed; `status` names the pod and the error |
| `fqdn_egress_reconciles_total{result="error"}` rising | Reconciles fail |
| The address or flow map near its capacity | A full map evicts its least recently used entry, which ends a connection |
| `dns_answers_truncated` or `dns_answers_unparsed` rising | Lookups the programs could not learn from |
| With the CNI plugin: `fqdn_egress_cni_installed == 0` for more than a minute | The plugin is not in the node's CNI configuration |
| With the CNI plugin: `fqdn_egress_cni_unanswered_total` rising | Notes the plugin left about pods that started without the agent's word; the agent's log names those pods with the reason |

## Upgrades

Upgrades restart the agents; the programs are replaced in place and the maps are kept.

A release that changes the maps' layout says so: connections that are open through
fqdn-egress then end at the upgrade, a pod reaches a name again once it has looked it up
again, and the record of whose interface is whose starts anew, so a pod whose sandbox was
made again moments before waits for the API to show its new address.

`helm upgrade` leaves the CRD as it is: Helm installs what a chart has in `crds` and never
changes it. A release that changes the CRD says so, and the new one is applied by hand
(with Flux, `upgrade.crds: CreateReplace` on the HelmRelease does it):

```sh
helm show crds oci://ghcr.io/nirnx/charts/fqdn-egress --version <version> \
  | kubectl apply --server-side -f -
```

### To 1.4

1.4 lets an entry of `fqdns` be as long as a name can be, 253 characters; up to 1.3 a name
had 62 at most. Both of the above come with it:

- The maps' layout changes, because a rule holds its whole name. On each node, as its
  agent is replaced, connections that are open through fqdn-egress end and what was
  learned is learned again at each pod's next lookup.
- The CRD changes. Apply the new one, before or after the agents, and write the longer
  names only once every agent runs 1.4: an agent of 1.3 or earlier sets a whole policy
  aside when one of its names is longer than it can hold, and takes away what the policy
  allowed on its node.

With the CNI plugin, a pod that starts on a node while its agent is being replaced waits
for the new one; each agent brings its version of the plugin's binary.

## Uninstalling

Uninstalling the chart leaves the programs on the interfaces and their maps in place until
the nodes are replaced, and the CNI plugin in the nodes' CNI configuration until the VPC
CNI next starts there. To remove them:

1. Upgrade with `--reuse-values --set cleanup=true` (the release's own values say where
   its directories are), which makes every node run `fqdn-egress cleanup`. The plugin is
   taken off first, whether or not `cni.enabled` is set: its entry at once and its binary
   fifteen seconds later.
2. Wait for that rollout to finish: a pod is ready when its node is clean.
3. Uninstall.

```sh
helm upgrade fqdn-egress oci://ghcr.io/nirnx/charts/fqdn-egress --namespace kube-system \
  --version <version> --reuse-values --set cleanup=true
kubectl -n kube-system rollout status daemonset/fqdn-egress
helm uninstall fqdn-egress --namespace kube-system
```

An entry left behind by an uninstall without that step refuses no pod: it holds each new
pod for up to `cni.timeout` in the two minutes after the last agent stopped and for a
second at most after that, and goes when the VPC CNI next starts on the node. The plugin's
binary stays until the node is replaced.
