// Package agent keeps the pods of one node in step with the FQDNEgressPolicy objects that
// select them: the rules in the programs' maps, and the programs on each pod's interface.
package agent

import (
	"crypto/sha256"
	"errors"
	"fmt"
	"log/slog"
	"net/netip"
	"sort"
	"strings"
	"sync"
	"time"

	corev1 "k8s.io/api/core/v1"
	"k8s.io/apimachinery/pkg/apis/meta/v1/unstructured"
	"k8s.io/apimachinery/pkg/types"
	"k8s.io/client-go/tools/record"

	"github.com/nirnx/fqdn-egress/internal/datapath"
	"github.com/nirnx/fqdn-egress/internal/policy"
)

// Dataplane is what the agent needs of the programs and their maps: *datapath.Datapath.
type Dataplane interface {
	Attach(ifindex int) error
	Carries(ifindex int) (bool, error)
	Detach(ifindex int) error
	Claim(ifindex uint32, owner [16]byte) (purged bool, err error)
	Owner(ifindex uint32) (owner [16]byte, known bool, err error)
	SetNames(ifindex uint32, rules policy.Rules) (revoked int, err error)
	Purge(ifindex uint32) error
	Attached() (map[int]bool, error)
	Collect(live func(ifindex uint32) bool) (datapath.Usage, error)
	PruneGenerations() error
	Counters() (map[string]uint64, error)
	Rules(ifindex uint32) map[string][]uint16
	Snapshot() (datapath.Snapshot, error)
}

// Link is the host's end of a pod's interface.
type Link struct {
	Index int
	Name  string
}

// Links finds pods' interfaces on the host.
type Links interface {
	// Find gives the host's end of a pod's interface. ip is the zero Addr while the pod
	// has no address yet. ok is false while the pod has no interface that is known to be
	// its own.
	Find(namespace, name string, ip netip.Addr) (link Link, ok bool, err error)
}

type podState struct {
	uid      types.UID
	link     Link
	attached bool
	names    int
	problems string
	since    time.Time
}

// Agent holds what is in force on the node. Its methods may be called from any goroutine.
type Agent struct {
	log     *slog.Logger
	dp      Dataplane
	links   Links
	events  record.EventRecorder // nil: no events
	metrics *Metrics             // nil: no metrics

	mu       sync.Mutex
	policies map[string]map[string]*policy.Policy // by namespace and name; nil: could not be read
	state    map[string]*podState                 // by namespace/name
	owners   map[int]string                       // interface index → the pod in state that has it
	told     map[string]string                    // the last warning each pod got, by namespace/name
	lost     map[string]lostPod                   // pods with rules and an address whose interface cannot be found
	unsure   map[string]failedPod                 // pods whose last reconcile failed
	usage    datapath.Usage
	swept    time.Time

	// lostAfter is how long a pod that has an address may go without an interface before
	// it is told about it. A sandbox that is being made again is in that state for a moment.
	lostAfter time.Duration
}

// lostPod is a pod without an interface, and since when.
// find looks for a pod's interface: the one of the pod's name. That one is the pod's
//
//   - when the host reaches the address the API shows for the pod over it, or the API
//     shows none;
//   - when the host reaches over it the address the CNI has just given the pod's sandbox
//     (sandbox): the API shows a sandbox's address only once the sandbox is up, and for a
//     pod whose sandbox is made again it shows the address of the one before until then;
//   - when the maps have it on record as this pod's and it carries the programs: an agent
//     put them on this very interface for this very pod. The pod's next sandbox gets
//     another interface, and one that came by the same number carries none. That is what
//     is left of the CNI's word once the question is answered, and what the next agent
//     goes by.
//
// Called with a.mu held.
func (a *Agent) find(pod *corev1.Pod, sandbox netip.Addr) (Link, bool, error) {
	ip := podIP(pod)
	link, ok, err := a.links.Find(pod.Namespace, pod.Name, ip)
	if ok || err != nil || !ip.IsValid() {
		return link, ok, err
	}
	if sandbox = sandbox.Unmap(); sandbox.Is4() && sandbox != ip {
		if link, ok, err := a.links.Find(pod.Namespace, pod.Name, sandbox); ok || err != nil {
			return link, ok, err
		}
	}
	link, ok, err = a.links.Find(pod.Namespace, pod.Name, netip.Addr{})
	if !ok || err != nil {
		return Link{}, false, err
	}
	owner, known, err := a.dp.Owner(uint32(link.Index))
	if err != nil {
		return Link{}, false, fmt.Errorf("reading whose interface %s is: %w", link.Name, err)
	}
	if !known || owner != ownerOf(pod.UID) {
		return Link{}, false, nil
	}
	on, err := a.dp.Carries(link.Index)
	if err != nil {
		return Link{}, false, fmt.Errorf("reading what is on interface %s: %w", link.Name, err)
	}
	if !on {
		return Link{}, false, nil
	}
	return link, true, nil
}

type lostPod struct {
	uid   types.UID
	since time.Time
}

// failedPod is a pod that could not be reconciled: what the maps know it by, since when
// it fails, and the last error.
type failedPod struct {
	id    [16]byte
	uid   types.UID
	since time.Time
	err   string
}

func New(log *slog.Logger, dp Dataplane, links Links, events record.EventRecorder, metrics *Metrics) *Agent {
	return &Agent{
		log:      log,
		dp:       dp,
		links:    links,
		events:   events,
		metrics:  metrics,
		policies: map[string]map[string]*policy.Policy{},
		state:    map[string]*podState{},
		owners:   map[int]string{},
		told:     map[string]string{},
		lost:     map[string]lostPod{},
		unsure:   map[string]failedPod{},

		lostAfter: 30 * time.Second,
	}
}

func (a *Agent) setPolicy(u *unstructured.Unstructured) {
	p, err := policy.Parse(u)
	if err != nil {
		// The CRD's schema refuses what the parser refuses; this is for what got past it.
		a.log.Warn("a policy cannot be read and is not in force", "namespace", u.GetNamespace(), "policy", u.GetName(), "error", err)
		if a.events != nil {
			a.events.Event(u, corev1.EventTypeWarning, "Invalid", "not in force: "+err.Error())
		}
		p = nil
	}
	if a.policies[u.GetNamespace()] == nil {
		a.policies[u.GetNamespace()] = map[string]*policy.Policy{}
	}
	a.policies[u.GetNamespace()][u.GetName()] = p
}

// SetPolicy takes in a policy that was created or changed. A policy that cannot be read
// selects nothing: what it allowed before is revoked at the pods' next reconcile.
func (a *Agent) SetPolicy(u *unstructured.Unstructured) {
	a.mu.Lock()
	defer a.mu.Unlock()
	a.setPolicy(u)
	a.countPolicies()
}

func (a *Agent) DeletePolicy(namespace, name string) {
	a.mu.Lock()
	defer a.mu.Unlock()
	delete(a.policies[namespace], name)
	if len(a.policies[namespace]) == 0 {
		delete(a.policies, namespace)
	}
	a.countPolicies()
}

// ReplacePolicies makes the policies exactly what list holds. With an empty list no pod has
// rules any more: what the agent does when it is told to stop trusting policies it can no
// longer read.
func (a *Agent) ReplacePolicies(list []*unstructured.Unstructured) {
	a.mu.Lock()
	defer a.mu.Unlock()
	a.policies = map[string]map[string]*policy.Policy{}
	for _, u := range list {
		a.setPolicy(u)
	}
	a.countPolicies()
}

func (a *Agent) countPolicies() {
	if a.metrics == nil {
		return
	}
	valid, invalid := 0, 0
	for _, byName := range a.policies {
		for _, p := range byName {
			if p == nil {
				invalid++
			} else {
				valid++
			}
		}
	}
	a.metrics.policies.WithLabelValues("valid").Set(float64(valid))
	a.metrics.policies.WithLabelValues("invalid").Set(float64(invalid))
}

func (a *Agent) rulesFor(pod *corev1.Pod) (policy.Rules, []string) {
	var policies []*policy.Policy
	for _, p := range a.policies[pod.Namespace] {
		if p != nil {
			policies = append(policies, p)
		}
	}
	return policy.Compile(policies, pod.Labels)
}

// over reports a pod that will send nothing more.
func over(pod *corev1.Pod) bool {
	return pod.Status.Phase == corev1.PodSucceeded || pod.Status.Phase == corev1.PodFailed
}

func podIP(pod *corev1.Pod) netip.Addr {
	ip, err := netip.ParseAddr(pod.Status.PodIP)
	if err != nil || !ip.Is4() {
		return netip.Addr{}
	}
	return ip
}

// ownerOf is what the maps remember a pod by: enough of a hash of its UID to tell it from
// every other pod.
func ownerOf(uid types.UID) (id [16]byte) {
	sum := sha256.Sum256([]byte(uid))
	copy(id[:], sum[:])
	return id
}

// Reconcile brings one pod's interface to what the policies of now say. pod is nil when the
// pod is gone. waiting reports a pod that has rules but no interface yet: the caller comes
// back when an interface appears, or after a while.
func (a *Agent) Reconcile(key string, pod *corev1.Pod) (waiting bool, err error) {
	return a.ReconcileSandbox(key, pod, netip.Addr{})
}

// ReconcileSandbox is Reconcile for a pod whose sandbox is being made, with the address
// the CNI has just given that sandbox.
func (a *Agent) ReconcileSandbox(key string, pod *corev1.Pod, sandbox netip.Addr) (waiting bool, err error) {
	a.mu.Lock()
	defer a.mu.Unlock()
	lost := false
	defer func() {
		if !lost {
			delete(a.lost, key)
		}
		// A pod this could not be done for may have programs and rules from an earlier
		// run on an interface the agent has not found: the sweep leaves those alone.
		if err != nil && pod != nil {
			was, failing := a.unsure[key]
			if !failing || was.uid != pod.UID {
				was = failedPod{id: ownerOf(pod.UID), uid: pod.UID, since: time.Now()}
			}
			was.err = err.Error()
			a.unsure[key] = was
			a.tell(key, pod, "Failed", "the rules of the FQDNEgressPolicy objects that select this pod could not be put in force: "+err.Error())
		} else {
			delete(a.unsure, key)
		}
		a.count(waiting, err)
	}()

	st := a.state[key]
	// Another pod under the same name (a StatefulSet's next one) is another interface.
	if st != nil && (pod == nil || pod.UID != st.uid) {
		if err := a.release(key, st); err != nil {
			return false, err
		}
		st = nil
	}
	if pod == nil {
		delete(a.told, key)
		return false, nil
	}

	var (
		rules    policy.Rules
		problems []string
	)
	if !over(pod) {
		rules, problems = a.rulesFor(pod)
	}
	if len(rules) > 0 && pod.Spec.HostNetwork {
		a.tell(key, pod, "HostNetwork", "an FQDNEgressPolicy selects this pod, but a pod on the host's network has no interface of its own: nothing is in force for it")
		rules = nil
	}
	if len(rules) == 0 {
		if st != nil {
			return false, a.release(key, st)
		}
		return false, nil
	}

	link, ok, err := a.find(pod, sandbox)
	if err != nil {
		// Nothing says the interface on record stopped being the pod's, so the rules of
		// now go to it: a permission that was taken away does not wait for whatever
		// keeps the interface from being found.
		if st != nil {
			_, serr := a.apply(key, st, rules)
			err = errors.Join(err, serr)
		}
		return false, fmt.Errorf("finding the interface: %w", err)
	}
	if !ok {
		if st != nil {
			// The sandbox is gone; a restarted one gets a new interface.
			if err := a.release(key, st); err != nil {
				return false, err
			}
		}
		// A pod gets its address with its interface, so one that has an address and no
		// interface the agent can find is not on its way: its sandbox is being made
		// again, or the agent looks for a name the CNI does not give. It counts as a
		// pod without its rules until that changes, and is told when it lasts.
		if podIP(pod).IsValid() && pod.DeletionTimestamp == nil {
			lost = true
			// Another pod under the same name starts its own count.
			was, known := a.lost[key]
			if !known || was.uid != pod.UID {
				was = lostPod{uid: pod.UID, since: time.Now()}
				a.lost[key] = was
			}
			if time.Since(was.since) >= a.lostAfter {
				a.tell(key, pod, "NoInterface", "an FQDNEgressPolicy selects this pod, but the host has no interface for it that the agent can find: nothing is in force for it. The agent looks for the name the AWS VPC CNI gives (its -veth-prefix) and for the route to the pod's address")
			}
		}
		return true, nil
	}
	if st != nil && st.link.Index != link.Index {
		if err := a.release(key, st); err != nil {
			return false, err
		}
		st = nil
	}

	fresh := st == nil
	if fresh {
		// An interface has one pod. A record that says otherwise is of a pod whose end
		// this agent has not been told about yet; it has nothing left to release.
		if prev, taken := a.owners[link.Index]; taken && prev != key {
			a.log.Warn("an interface changed hands before its pod was seen to go", "interface", link.Name, "from", prev, "to", key)
			delete(a.state, prev)
		}
		// What the maps hold for this interface stays only if it is this pod's, as it is
		// after a restart of the agent. Anything else is forgotten before a rule is written.
		purged, err := a.dp.Claim(uint32(link.Index), ownerOf(pod.UID))
		if err != nil {
			return false, fmt.Errorf("claiming %s: %w", link.Name, err)
		}
		if purged {
			a.log.Info("an interface held another pod's entries: forgotten", "pod", key, "interface", link.Name)
		}
		// On record from here on, so that whatever fails below is undone when the pod
		// or its rules go.
		st = &podState{uid: pod.UID, link: link, since: time.Now()}
		a.state[key] = st
		a.owners[link.Index] = key
	}

	revoked, err := a.apply(key, st, rules)
	if err != nil {
		return false, err
	}
	if err := a.dp.Attach(link.Index); err != nil {
		// What an earlier agent put there is put back when this run's cannot take its
		// place: the pod carries programs then, if not these.
		if on, cerr := a.dp.Carries(link.Index); cerr == nil {
			st.attached = on
		}
		return false, fmt.Errorf("attaching to %s: %w", link.Name, err)
	}
	if !st.attached {
		st.attached = true
		a.log.Info("attached", "pod", key, "interface", link.Name, "ifindex", link.Index, "names", len(rules))
	} else if st.names != len(rules) || revoked > 0 {
		a.log.Info("rules changed", "pod", key, "interface", link.Name, "names", len(rules), "revoked", revoked)
	}
	st.names = len(rules)

	text := strings.Join(problems, "; ")
	if text != "" && text != st.problems {
		a.tell(key, pod, "TooManyPorts", text)
	}
	st.problems = text
	return false, nil
}

// apply writes a pod's rules for the interface it has on record. The rules come before the
// programs: those then learn from the first answer they see.
func (a *Agent) apply(key string, st *podState, rules policy.Rules) (revoked int, err error) {
	revoked, err = a.dp.SetNames(uint32(st.link.Index), rules)
	if a.metrics != nil && revoked > 0 {
		a.metrics.revoked.Add(float64(revoked))
	}
	if err != nil {
		return revoked, fmt.Errorf("writing the rules of %s for %s: %w", st.link.Name, key, err)
	}
	return revoked, nil
}

// release takes the programs off a pod's interface and forgets what they knew. A pod whose
// interface has since become another's has nothing there to take away.
func (a *Agent) release(key string, st *podState) error {
	if a.owners[st.link.Index] == key {
		if err := a.dp.Detach(st.link.Index); err != nil {
			return fmt.Errorf("detaching from %s: %w", st.link.Name, err)
		}
		if err := a.dp.Purge(uint32(st.link.Index)); err != nil {
			return fmt.Errorf("forgetting %s: %w", st.link.Name, err)
		}
		delete(a.owners, st.link.Index)
	}
	delete(a.state, key)
	a.log.Info("released", "pod", key, "interface", st.link.Name, "ifindex", st.link.Index)
	return nil
}

func (a *Agent) tell(key string, pod *corev1.Pod, reason, message string) {
	said := string(pod.UID) + reason + message
	if a.told[key] == said {
		return
	}
	a.told[key] = said
	a.log.Warn(message, "pod", key, "reason", reason)
	if a.events != nil {
		a.events.Event(pod, corev1.EventTypeWarning, reason, message)
	}
}

// covered counts the pods that carry the programs, and the pods that should and are not
// known to: those whose interface cannot be found though they have an address, those the
// programs or the rules could not be put on, and those the agent failed for before it
// knew their interface.
func (a *Agent) covered() (with, without int) {
	for _, st := range a.state {
		if st.attached {
			with++
		} else {
			without++
		}
	}
	for key := range a.unsure {
		if a.state[key] == nil {
			without++
		}
	}
	return with, without + len(a.lost)
}

func (a *Agent) count(waiting bool, err error) {
	if a.metrics == nil {
		return
	}
	with, without := a.covered()
	a.metrics.pods.Set(float64(with))
	a.metrics.uncovered.Set(float64(without))
	switch {
	case err != nil:
		a.metrics.reconciles.WithLabelValues("error").Inc()
	case waiting:
		a.metrics.reconciles.WithLabelValues("waiting").Inc()
	default:
		a.metrics.reconciles.WithLabelValues("ok").Inc()
	}
}

// Sweep cleans up after everything Reconcile is not told about: pods that went while the
// agent was away, interfaces that still carry the programs of an earlier run, entries that
// have expired, and entries the rules of now do not account for. known holds the pods of
// the node, by namespace/name.
//
// What an earlier run left for a pod whose reconcile is failing is not cleaned up: the
// agent does not know that pod's interface, or could not put it right, and taking its
// programs away for that would cut a pod off that has every right to them. It stays as it
// was until the pod can be reconciled or is gone.
func (a *Agent) Sweep(known map[string]bool) error {
	a.mu.Lock()
	defer a.mu.Unlock()

	for key, st := range a.state {
		if !known[key] {
			if err := a.release(key, st); err != nil {
				return err
			}
		}
	}
	for key := range a.told {
		if !known[key] {
			delete(a.told, key)
		}
	}
	for key := range a.lost {
		if !known[key] {
			delete(a.lost, key)
		}
	}
	spared := map[[16]byte]string{}
	for key, f := range a.unsure {
		if !known[key] {
			delete(a.unsure, key)
			continue
		}
		spared[f.id] = key
	}
	// kept reports an interface that is some pod's of now: one on record, or one that may
	// be a pod's that could not be reconciled. That is one whose entries are such a pod's,
	// and one the maps name no pod for at all, as after an upgrade that replaced them:
	// then there is no telling, and it is not taken for nobody's.
	var failed error
	asked := map[int]bool{} // the maps are asked once for an interface, not once for each of its entries
	kept := func(ifindex int) bool {
		if _, claimed := a.owners[ifindex]; claimed {
			return true
		}
		if len(spared) == 0 {
			return false
		}
		if is, ok := asked[ifindex]; ok {
			return is
		}
		id, ok, err := a.dp.Owner(uint32(ifindex))
		if err != nil {
			failed = err
			return true
		}
		_, is := spared[id]
		asked[ifindex] = !ok || is
		return !ok || is
	}
	attached, err := a.dp.Attached()
	if err != nil {
		return fmt.Errorf("listing the interfaces: %w", err)
	}
	for ifindex := range attached {
		if kept(ifindex) {
			continue
		}
		a.log.Info("an interface no pod claims carried the programs", "ifindex", ifindex)
		if err := a.dp.Detach(ifindex); err != nil {
			return err
		}
	}
	usage, err := a.dp.Collect(func(ifindex uint32) bool { return kept(int(ifindex)) })
	if err != nil {
		return fmt.Errorf("collecting: %w", err)
	}
	if failed != nil {
		return fmt.Errorf("reading whose an interface is: %w", failed)
	}
	if err := a.dp.PruneGenerations(); err != nil {
		return fmt.Errorf("forgetting old programs: %w", err)
	}
	a.usage = usage
	a.swept = time.Now()
	if a.metrics != nil {
		with, without := a.covered()
		a.metrics.pods.Set(float64(with))
		a.metrics.uncovered.Set(float64(without))
		a.metrics.entries.WithLabelValues("names").Set(float64(usage.Names))
		a.metrics.entries.WithLabelValues("addresses").Set(float64(usage.Addresses))
		a.metrics.entries.WithLabelValues("flows").Set(float64(usage.Flows))
	}
	return nil
}

// Uncovered is how many pods of the node a policy selects that do not carry the programs.
func (a *Agent) Uncovered() int {
	a.mu.Lock()
	defer a.mu.Unlock()
	_, without := a.covered()
	return without
}

// Swept is when the last sweep finished.
func (a *Agent) Swept() time.Time {
	a.mu.Lock()
	defer a.mu.Unlock()
	return a.swept
}

// Counters reads the programs' counters.
func (a *Agent) Counters() (map[string]uint64, error) {
	a.mu.Lock()
	defer a.mu.Unlock()
	return a.dp.Counters()
}

// PodStatus is one pod as `fqdn-egress status` shows it.
type PodStatus struct {
	Pod       string    `json:"pod"`
	Interface string    `json:"interface"`
	Ifindex   int       `json:"ifindex"`
	Since     time.Time `json:"since"`
	// Attached is false for a pod whose rules or programs could not be put on its
	// interface: nothing is in force for it.
	Attached  bool                `json:"attached"`
	Rules     map[string][]uint16 `json:"rules"`
	Addresses []AddressStatus     `json:"addresses"`
	Flows     int                 `json:"flows"`
	Problems  string              `json:"problems,omitempty"`
}

type AddressStatus struct {
	Address string `json:"address"`
	Port    uint16 `json:"port"`
	// ExpiresIn is in seconds, negative once the address no longer counts.
	ExpiresIn int `json:"expiresIn"`
}

// LostPod is a pod a policy selects that has an address and no interface the agent can find.
type LostPod struct {
	Pod   string    `json:"pod"`
	Since time.Time `json:"since"`
}

// FailedPod is a pod the agent could not reconcile, with the last error.
type FailedPod struct {
	Pod   string    `json:"pod"`
	Since time.Time `json:"since"`
	Error string    `json:"error"`
}

// Status is the whole node.
type Status struct {
	Pods []PodStatus `json:"pods"`
	// WithoutInterface are pods nothing is in force for, for want of an interface.
	WithoutInterface []LostPod `json:"withoutInterface,omitempty"`
	// Failing are pods whose last reconcile failed. What they have in force is what they
	// had before, which may be nothing.
	Failing  []FailedPod       `json:"failing,omitempty"`
	Counters map[string]uint64 `json:"counters"`
	Usage    datapath.Usage    `json:"usage"`
}

func (a *Agent) Status() (Status, error) {
	a.mu.Lock()
	defer a.mu.Unlock()
	out := Status{Usage: a.usage}
	var err error
	if out.Counters, err = a.dp.Counters(); err != nil {
		return out, err
	}
	// The maps are read once for all pods: they hold the whole node's entries.
	snap, err := a.dp.Snapshot()
	if err != nil {
		return out, err
	}
	for key, st := range a.state {
		ifindex := uint32(st.link.Index)
		ps := PodStatus{Pod: key, Interface: st.link.Name, Ifindex: st.link.Index, Since: st.since, Attached: st.attached,
			Rules: a.dp.Rules(ifindex), Flows: snap.Flows[ifindex], Problems: st.problems}
		for _, ad := range snap.Addresses[ifindex] {
			ps.Addresses = append(ps.Addresses, AddressStatus{Address: ad.Addr.String(), Port: ad.Port, ExpiresIn: int(ad.Expires.Seconds())})
		}
		sort.Slice(ps.Addresses, func(i, j int) bool {
			if ps.Addresses[i].Address != ps.Addresses[j].Address {
				return ps.Addresses[i].Address < ps.Addresses[j].Address
			}
			return ps.Addresses[i].Port < ps.Addresses[j].Port
		})
		out.Pods = append(out.Pods, ps)
	}
	sort.Slice(out.Pods, func(i, j int) bool { return out.Pods[i].Pod < out.Pods[j].Pod })
	for key, l := range a.lost {
		out.WithoutInterface = append(out.WithoutInterface, LostPod{Pod: key, Since: l.since})
	}
	sort.Slice(out.WithoutInterface, func(i, j int) bool { return out.WithoutInterface[i].Pod < out.WithoutInterface[j].Pod })
	for key, f := range a.unsure {
		out.Failing = append(out.Failing, FailedPod{Pod: key, Since: f.since, Error: f.err})
	}
	sort.Slice(out.Failing, func(i, j int) bool { return out.Failing[i].Pod < out.Failing[j].Pod })
	return out, nil
}
