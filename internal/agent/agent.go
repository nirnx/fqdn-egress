// Package agent keeps the pods of one node in step with the FQDNEgressPolicy objects that
// select them: the rules in the programs' maps, and the programs on each pod's interface.
package agent

import (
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
	Detach(ifindex int) error
	SetNames(ifindex uint32, rules policy.Rules) (revoked int, err error)
	Purge(ifindex uint32) error
	Attached() (map[int]bool, error)
	Collect(live func(ifindex uint32) bool) (datapath.Usage, error)
	PruneGenerations() error
	Counters() (map[string]uint64, error)
	Rules(ifindex uint32) map[string][]uint16
	Addresses(ifindex uint32) ([]datapath.Address, error)
	Flows(ifindex uint32) (int, error)
}

// Link is the host's end of a pod's interface.
type Link struct {
	Index int
	Name  string
}

// Links finds pods' interfaces on the host.
type Links interface {
	// Find gives the host's end of a pod's interface. ip is the zero Addr while the pod
	// has no address yet. ok is false while the interface does not exist.
	Find(namespace, name string, ip netip.Addr) (link Link, ok bool, err error)
}

type podState struct {
	uid      types.UID
	link     Link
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
	told     map[types.UID]string                 // the last warning each pod got
	usage    datapath.Usage
	swept    time.Time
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
		told:     map[types.UID]string{},
	}
}

// SetPolicy takes in a policy that was created or changed. A policy that cannot be read
// selects nothing: what it allowed before is revoked at the pods' next reconcile.
func (a *Agent) SetPolicy(u *unstructured.Unstructured) {
	p, err := policy.Parse(u)
	if err != nil {
		a.log.Warn("a policy cannot be read and is not in force", "namespace", u.GetNamespace(), "policy", u.GetName(), "error", err)
		p = nil
	}
	a.mu.Lock()
	defer a.mu.Unlock()
	if a.policies[u.GetNamespace()] == nil {
		a.policies[u.GetNamespace()] = map[string]*policy.Policy{}
	}
	a.policies[u.GetNamespace()][u.GetName()] = p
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

// Reconcile brings one pod's interface to what the policies of now say. pod is nil when the
// pod is gone. waiting reports a pod that has rules but no interface yet: the caller comes
// back when an interface appears, or after a while.
func (a *Agent) Reconcile(key string, pod *corev1.Pod) (waiting bool, err error) {
	a.mu.Lock()
	defer a.mu.Unlock()
	defer func() { a.count(waiting, err) }()

	st := a.state[key]
	// Another pod under the same name (a StatefulSet's next one) is another interface.
	if st != nil && (pod == nil || pod.UID != st.uid) {
		if err := a.release(key, st); err != nil {
			return false, err
		}
		st = nil
	}
	if pod == nil {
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
		a.tell(pod, "HostNetwork", "an FQDNEgressPolicy selects this pod, but a pod on the host's network has no interface of its own: nothing is in force for it")
		rules = nil
	}
	if len(rules) == 0 {
		if st != nil {
			return false, a.release(key, st)
		}
		return false, nil
	}

	link, ok, err := a.links.Find(pod.Namespace, pod.Name, podIP(pod))
	if err != nil {
		return false, fmt.Errorf("finding the interface: %w", err)
	}
	if !ok {
		if st != nil {
			// The sandbox is gone; a restarted one gets a new interface.
			if err := a.release(key, st); err != nil {
				return false, err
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

	// The rules first: the programs then learn from the first answer they see.
	revoked, err := a.dp.SetNames(uint32(link.Index), rules)
	if a.metrics != nil && revoked > 0 {
		a.metrics.revoked.Add(float64(revoked))
	}
	if err != nil {
		return false, fmt.Errorf("writing the rules of %s: %w", link.Name, err)
	}
	if err := a.dp.Attach(link.Index); err != nil {
		return false, fmt.Errorf("attaching to %s: %w", link.Name, err)
	}

	text := strings.Join(problems, "; ")
	if st == nil {
		st = &podState{uid: pod.UID, link: link, since: time.Now()}
		a.state[key] = st
		a.log.Info("attached", "pod", key, "interface", link.Name, "ifindex", link.Index, "names", len(rules))
	} else if st.names != len(rules) || revoked > 0 {
		a.log.Info("rules changed", "pod", key, "interface", link.Name, "names", len(rules), "revoked", revoked)
	}
	st.names = len(rules)
	if text != "" && text != st.problems {
		a.tell(pod, "TooManyPorts", text)
	}
	st.problems = text
	return false, nil
}

// release takes the programs off a pod's interface and forgets what they knew.
func (a *Agent) release(key string, st *podState) error {
	if err := a.dp.Detach(st.link.Index); err != nil {
		return fmt.Errorf("detaching from %s: %w", st.link.Name, err)
	}
	if err := a.dp.Purge(uint32(st.link.Index)); err != nil {
		return fmt.Errorf("forgetting %s: %w", st.link.Name, err)
	}
	delete(a.state, key)
	delete(a.told, st.uid)
	a.log.Info("released", "pod", key, "interface", st.link.Name, "ifindex", st.link.Index)
	return nil
}

func (a *Agent) tell(pod *corev1.Pod, reason, message string) {
	if a.told[pod.UID] == reason+message {
		return
	}
	a.told[pod.UID] = reason + message
	a.log.Warn(message, "pod", pod.Namespace+"/"+pod.Name, "reason", reason)
	if a.events != nil {
		a.events.Event(pod, corev1.EventTypeWarning, reason, message)
	}
}

func (a *Agent) count(waiting bool, err error) {
	if a.metrics == nil {
		return
	}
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
// agent was away, interfaces that still carry the programs of an earlier run, and entries
// that have expired. known holds the pods of the node, by namespace/name.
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
	claimed := make(map[int]bool, len(a.state))
	for _, st := range a.state {
		claimed[st.link.Index] = true
	}
	attached, err := a.dp.Attached()
	if err != nil {
		return fmt.Errorf("listing the interfaces: %w", err)
	}
	for ifindex := range attached {
		if claimed[ifindex] {
			continue
		}
		a.log.Info("an interface no pod claims carried the programs", "ifindex", ifindex)
		if err := a.dp.Detach(ifindex); err != nil {
			return err
		}
	}
	usage, err := a.dp.Collect(func(ifindex uint32) bool { return claimed[int(ifindex)] })
	if err != nil {
		return fmt.Errorf("collecting: %w", err)
	}
	if err := a.dp.PruneGenerations(); err != nil {
		return fmt.Errorf("forgetting old programs: %w", err)
	}
	a.usage = usage
	a.swept = time.Now()
	if a.metrics != nil {
		a.metrics.pods.Set(float64(len(a.state)))
		a.metrics.entries.WithLabelValues("names").Set(float64(usage.Names))
		a.metrics.entries.WithLabelValues("addresses").Set(float64(usage.Addresses))
		a.metrics.entries.WithLabelValues("flows").Set(float64(usage.Flows))
	}
	return nil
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
	Pod       string              `json:"pod"`
	Interface string              `json:"interface"`
	Ifindex   int                 `json:"ifindex"`
	Since     time.Time           `json:"since"`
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

// Status is the whole node.
type Status struct {
	Pods     []PodStatus       `json:"pods"`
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
	for key, st := range a.state {
		ps := PodStatus{Pod: key, Interface: st.link.Name, Ifindex: st.link.Index, Since: st.since,
			Rules: a.dp.Rules(uint32(st.link.Index)), Problems: st.problems}
		addrs, err := a.dp.Addresses(uint32(st.link.Index))
		if err != nil {
			return out, err
		}
		for _, ad := range addrs {
			ps.Addresses = append(ps.Addresses, AddressStatus{Address: ad.Addr.String(), Port: ad.Port, ExpiresIn: int(ad.Expires.Seconds())})
		}
		sort.Slice(ps.Addresses, func(i, j int) bool {
			if ps.Addresses[i].Address != ps.Addresses[j].Address {
				return ps.Addresses[i].Address < ps.Addresses[j].Address
			}
			return ps.Addresses[i].Port < ps.Addresses[j].Port
		})
		if ps.Flows, err = a.dp.Flows(uint32(st.link.Index)); err != nil {
			return out, err
		}
		out.Pods = append(out.Pods, ps)
	}
	sort.Slice(out.Pods, func(i, j int) bool { return out.Pods[i].Pod < out.Pods[j].Pod })
	return out, nil
}
