# Policies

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

## Which pods

`podSelector` selects pods of the policy's own namespace, as in a `NetworkPolicy`.
Policies add up.

The pod must be allowed to reach the cluster's DNS by its NetworkPolicies, as before.

A policy has to be there before the pods it selects: see
[What it guarantees](guarantees.md#pods-and-policies-that-come-late).

## Names and wildcards

- A name allows that name.
- A wildcard `*.example.com` allows every name below `example.com`, at any depth, and not
  `example.com` itself.
- Both need at least two labels.
- An entry has at most 253 characters, which is as long as DNS lets a name be, and a name
  at most 16 labels. A lookup of a name with more than 16 labels is covered by no rule.
  (Up to 1.3 a name had 62 characters at most.)

## Ports

Only TCP, and only connections the pod opens. A name can have eight ports for one pod.

## When a rule goes

A name or port that leaves a pod's rules stops counting within about a second: the
addresses learned for it open nothing more and the connections opened through it are cut.
Connections through the pod's other names go on.

- The agent does both as soon as it sees the change.
- Cutting a connection does not depend on the agent finding it in a table the pods fill:
  a packet that comes about a quarter of a second or more after the programs last looked
  up the rule behind its connection makes them look again. So once the agent's one write
  has taken a rule out of force, its connections carry packets for about that long at
  most.
- Should the agent fail or stop in the middle of a change, its next sweep (every `resync`,
  30 seconds) puts in force what the rules of then say.

## When a rule comes back

A name that comes back later starts with nothing: it learns from the pod's next lookup.

A port that comes back to a name that stayed counts again for what was learned for that
port before it left and is still held.

## Several names for one address

An address that several of the pod's names resolve to stays for as long as one of them
vouches for it. Four names can vouch for one address and port at a time; a fifth takes
the place of the one whose time runs out first, and that one vouches again at its next
lookup.

A connection goes by one name. When that name leaves the rules, the connection goes on
only if another of the pod's names vouches for the same address and port when the pod
sends its next packet, which carries it over. Otherwise it is cut.

## Pods a policy cannot cover

When a policy selects a pod the agent cannot cover, the agent puts a warning event on the
pod, and nothing is in force for it:

- A pod on the host's network has no interface of its own and cannot be covered.
- A pod that has an address and no interface the agent can find gets the event
  `NoInterface`. Pods with their own security group are such pods: see
  [Requirements](requirements.md#how-the-agent-finds-a-pods-interface).
- A pod the agent fails for gets the event `Failed` with the reason.
