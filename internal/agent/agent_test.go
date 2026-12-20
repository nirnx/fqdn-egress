package agent

import (
	"context"
	"errors"
	"io"
	"log/slog"
	"net/netip"
	"strings"
	"sync"
	"testing"
	"time"

	corev1 "k8s.io/api/core/v1"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/apis/meta/v1/unstructured"
	"k8s.io/apimachinery/pkg/runtime"
	"k8s.io/apimachinery/pkg/runtime/schema"
	"k8s.io/apimachinery/pkg/types"
	dynamicfake "k8s.io/client-go/dynamic/fake"
	kubefake "k8s.io/client-go/kubernetes/fake"
	"k8s.io/client-go/tools/record"
	"sigs.k8s.io/yaml"

	"github.com/nirnx/fqdn-egress/internal/datapath"
	"github.com/nirnx/fqdn-egress/internal/policy"
)

// plane is a Dataplane that only remembers.
type plane struct {
	mu       sync.Mutex
	attached map[int]bool
	names    map[uint32]policy.Rules
	owners   map[uint32][16]byte
	purged   []uint32
	live     func(uint32) bool
	// noAttach makes Attach fail, as when the kernel refuses a program.
	noAttach error
	// earlier are interfaces that carry the programs of an earlier run.
	earlier map[int]bool
}

func newPlane() *plane {
	return &plane{attached: map[int]bool{}, names: map[uint32]policy.Rules{}, owners: map[uint32][16]byte{}}
}

func (p *plane) Attach(ifindex int) error {
	p.mu.Lock()
	defer p.mu.Unlock()
	if p.noAttach != nil {
		return p.noAttach
	}
	p.attached[ifindex] = true
	return nil
}

// Claim keeps what an interface holds only for the owner it has on record, as the real one does.
func (p *plane) Claim(ifindex uint32, owner [16]byte) (bool, error) {
	p.mu.Lock()
	defer p.mu.Unlock()
	have, known := p.owners[ifindex]
	if known && have == owner {
		return false, nil
	}
	purged := known || len(p.names[ifindex]) > 0
	if purged {
		delete(p.names, ifindex)
		p.purged = append(p.purged, ifindex)
	}
	p.owners[ifindex] = owner
	return purged, nil
}

func (p *plane) Carries(ifindex int) (bool, error) {
	p.mu.Lock()
	defer p.mu.Unlock()
	return p.attached[ifindex] || p.earlier[ifindex], nil
}

func (p *plane) Owner(ifindex uint32) ([16]byte, bool, error) {
	p.mu.Lock()
	defer p.mu.Unlock()
	id, ok := p.owners[ifindex]
	return id, ok, nil
}

func (p *plane) Detach(ifindex int) error {
	p.mu.Lock()
	defer p.mu.Unlock()
	delete(p.attached, ifindex)
	return nil
}

func (p *plane) SetNames(ifindex uint32, rules policy.Rules) (int, error) {
	p.mu.Lock()
	defer p.mu.Unlock()
	revoked := 0
	for pat := range p.names[ifindex] {
		if _, ok := rules[pat]; !ok {
			revoked++
		}
	}
	if len(rules) == 0 {
		delete(p.names, ifindex)
	} else {
		p.names[ifindex] = rules
	}
	return revoked, nil
}

func (p *plane) Purge(ifindex uint32) error {
	p.mu.Lock()
	defer p.mu.Unlock()
	delete(p.names, ifindex)
	delete(p.owners, ifindex)
	p.purged = append(p.purged, ifindex)
	return nil
}

func (p *plane) Attached() (map[int]bool, error) {
	p.mu.Lock()
	defer p.mu.Unlock()
	out := map[int]bool{}
	for i := range p.attached {
		out[i] = true
	}
	return out, nil
}

func (p *plane) Collect(live func(uint32) bool) (datapath.Usage, error) {
	p.mu.Lock()
	p.live = live
	var have []uint32
	for i := range p.names {
		have = append(have, i)
	}
	p.mu.Unlock()
	// live asks the plane whose an interface is, as it asks the real one.
	var dead []uint32
	for _, i := range have {
		if !live(i) {
			dead = append(dead, i)
		}
	}
	p.mu.Lock()
	defer p.mu.Unlock()
	for _, i := range dead {
		delete(p.names, i)
	}
	return datapath.Usage{Names: len(p.names)}, nil
}

func (p *plane) PruneGenerations() error { return nil }
func (p *plane) Counters() (map[string]uint64, error) {
	return map[string]uint64{"dns_queries": 3}, nil
}
func (p *plane) Snapshot() (datapath.Snapshot, error) {
	return datapath.Snapshot{Flows: map[uint32]int{11: 7}}, nil
}
func (p *plane) Rules(ifindex uint32) map[string][]uint16 {
	p.mu.Lock()
	defer p.mu.Unlock()
	out := map[string][]uint16{}
	for pat, ports := range p.names[ifindex] {
		out[pat.String()] = ports
	}
	return out
}

func (p *plane) has(ifindex int) (attached bool, names int) {
	p.mu.Lock()
	defer p.mu.Unlock()
	return p.attached[ifindex], len(p.names[uint32(ifindex)])
}

// wires is a Links with whatever the test plugs in, by namespace/name.
type wires struct {
	mu    sync.Mutex
	links map[string]Link
	// broken makes Find fail, as when the host's interfaces cannot be listed.
	broken error
	// routes are the addresses the host reaches over a pod's interface, where a test says
	// so: as on a real host, an interface is the pod's only if the pod's address, when it
	// has one, is routed over it.
	routes map[string]netip.Addr
	// asked is the address of the last Find, by pod.
	asked map[string]netip.Addr
}

func (w *wires) Find(namespace, name string, ip netip.Addr) (Link, bool, error) {
	w.mu.Lock()
	defer w.mu.Unlock()
	if w.broken != nil {
		return Link{}, false, w.broken
	}
	key := namespace + "/" + name
	if w.asked == nil {
		w.asked = map[string]netip.Addr{}
	}
	w.asked[key] = ip
	l, ok := w.links[key]
	if routed, set := w.routes[key]; ok && set && ip.IsValid() && ip != routed {
		return Link{}, false, nil
	}
	return l, ok, nil
}

// route says which address the host reaches over the pod's interface.
func (w *wires) route(key, addr string) {
	w.mu.Lock()
	defer w.mu.Unlock()
	if w.routes == nil {
		w.routes = map[string]netip.Addr{}
	}
	w.routes[key] = netip.MustParseAddr(addr)
}

func (w *wires) askedBy(key string) netip.Addr {
	w.mu.Lock()
	defer w.mu.Unlock()
	return w.asked[key]
}

func (w *wires) plug(key string, index int) {
	w.mu.Lock()
	defer w.mu.Unlock()
	w.links[key] = Link{Index: index, Name: "veth" + key}
}

func quiet() *slog.Logger { return slog.New(slog.NewTextHandler(io.Discard, nil)) }

func policyObject(t *testing.T, doc string) *unstructured.Unstructured {
	t.Helper()
	u := &unstructured.Unstructured{}
	if err := yaml.Unmarshal([]byte(doc), &u.Object); err != nil {
		t.Fatal(err)
	}
	return u
}

const webPolicy = `
apiVersion: fqdn-egress.nirnx.github.io/v1alpha1
kind: FQDNEgressPolicy
metadata: {name: web, namespace: shop}
spec:
  podSelector: {matchLabels: {app: web}}
  egress:
  - to: [{fqdns: ["api.example.com", "*.example.org"]}]
    ports: [{port: 443}]
`

func pod(namespace, name, uid string, labels map[string]string) *corev1.Pod {
	return &corev1.Pod{
		ObjectMeta: metav1.ObjectMeta{Namespace: namespace, Name: name, UID: types.UID(uid), Labels: labels},
		Spec:       corev1.PodSpec{NodeName: "node-1"},
		Status:     corev1.PodStatus{Phase: corev1.PodRunning},
	}
}

type fixture struct {
	t      *testing.T
	a      *Agent
	plane  *plane
	wires  *wires
	events *record.FakeRecorder
}

func setup(t *testing.T) *fixture {
	f := &fixture{t: t, plane: newPlane(), wires: &wires{links: map[string]Link{}}, events: record.NewFakeRecorder(10)}
	f.a = New(quiet(), f.plane, f.wires, f.events, NewMetrics("test", datapath.Defaults("")))
	return f
}

func (f *fixture) reconcile(p *corev1.Pod) bool {
	f.t.Helper()
	waiting, err := f.a.Reconcile(p.Namespace+"/"+p.Name, p)
	if err != nil {
		f.t.Fatal(err)
	}
	return waiting
}

func (f *fixture) want(ifindex int, attached bool, names int) {
	f.t.Helper()
	gotAttached, gotNames := f.plane.has(ifindex)
	if gotAttached != attached || gotNames != names {
		f.t.Errorf("interface %d: attached %v with %d names, want %v with %d", ifindex, gotAttached, gotNames, attached, names)
	}
}

func TestOnlySelectedPods(t *testing.T) {
	f := setup(t)
	f.a.SetPolicy(policyObject(t, webPolicy))
	web := pod("shop", "web-1", "u1", map[string]string{"app": "web"})
	db := pod("shop", "db-1", "u2", map[string]string{"app": "db"})
	elsewhere := pod("bank", "web-1", "u3", map[string]string{"app": "web"})
	f.wires.plug("shop/web-1", 11)
	f.wires.plug("shop/db-1", 12)
	f.wires.plug("bank/web-1", 13)
	for _, p := range []*corev1.Pod{web, db, elsewhere} {
		if f.reconcile(p) {
			t.Errorf("%s is waiting", p.Name)
		}
	}
	f.want(11, true, 2)
	f.want(12, false, 0) // not selected: untouched
	f.want(13, false, 0) // a policy selects in its own namespace only

	// The label goes: so do the programs and what they knew.
	web.Labels = nil
	f.reconcile(web)
	f.want(11, false, 0)
	if len(f.plane.purged) != 1 || f.plane.purged[0] != 11 {
		t.Errorf("purged %v, want [11]", f.plane.purged)
	}
}

func TestWaitsForTheInterface(t *testing.T) {
	f := setup(t)
	f.a.SetPolicy(policyObject(t, webPolicy))
	web := pod("shop", "web-1", "u1", map[string]string{"app": "web"})
	if !f.reconcile(web) {
		t.Fatal("a pod with rules and no interface is not waiting")
	}
	f.wires.plug("shop/web-1", 11)
	if f.reconcile(web) {
		t.Fatal("still waiting with the interface there")
	}
	f.want(11, true, 2)
}

func TestPoliciesComeAndGo(t *testing.T) {
	f := setup(t)
	web := pod("shop", "web-1", "u1", map[string]string{"app": "web"})
	f.wires.plug("shop/web-1", 11)
	f.reconcile(web)
	f.want(11, false, 0)

	f.a.SetPolicy(policyObject(t, webPolicy))
	f.reconcile(web)
	f.want(11, true, 2)

	// A second policy for the same pod adds to the first.
	f.a.SetPolicy(policyObject(t, strings.NewReplacer("name: web", "name: more", "api.example.com", "cdn.example.net").Replace(webPolicy)))
	f.reconcile(web)
	f.want(11, true, 3)

	// A policy that can no longer be read is not in force.
	f.a.SetPolicy(policyObject(t, strings.Replace(webPolicy, "api.example.com", "not a name", 1)))
	f.reconcile(web)
	f.want(11, true, 2) // what "more" still gives: cdn.example.net and *.example.org

	f.a.DeletePolicy("shop", "more")
	f.reconcile(web)
	f.want(11, false, 0)
}

func TestPodsComeAndGo(t *testing.T) {
	f := setup(t)
	f.a.SetPolicy(policyObject(t, webPolicy))
	first := pod("shop", "web-0", "u1", map[string]string{"app": "web"})
	f.wires.plug("shop/web-0", 11)
	f.reconcile(first)
	f.want(11, true, 2)

	// The same name again, as a StatefulSet does: another pod on another interface.
	second := pod("shop", "web-0", "u2", map[string]string{"app": "web"})
	f.wires.plug("shop/web-0", 21)
	f.reconcile(second)
	f.want(11, false, 0)
	f.want(21, true, 2)

	// Its sandbox restarts: the same pod on a new interface.
	f.wires.plug("shop/web-0", 31)
	f.reconcile(second)
	f.want(21, false, 0)
	f.want(31, true, 2)

	// A pod that has finished keeps nothing.
	second.Status.Phase = corev1.PodSucceeded
	f.reconcile(second)
	f.want(31, false, 0)

	// A pod that is gone altogether.
	third := pod("shop", "web-1", "u3", map[string]string{"app": "web"})
	f.wires.plug("shop/web-1", 41)
	f.reconcile(third)
	f.want(41, true, 2)
	if _, err := f.a.Reconcile("shop/web-1", nil); err != nil {
		t.Fatal(err)
	}
	f.want(41, false, 0)
}

func TestHostNetworkPodIsTold(t *testing.T) {
	f := setup(t)
	f.a.SetPolicy(policyObject(t, webPolicy))
	p := pod("shop", "web-1", "u1", map[string]string{"app": "web"})
	p.Spec.HostNetwork = true
	f.wires.plug("shop/web-1", 11)
	f.reconcile(p)
	f.reconcile(p) // told once
	f.want(11, false, 0)
	select {
	case e := <-f.events.Events:
		if !strings.Contains(e, "HostNetwork") {
			t.Errorf("event %q", e)
		}
	default:
		t.Error("no event for a selected pod on the host's network")
	}
	select {
	case e := <-f.events.Events:
		t.Errorf("a second event: %q", e)
	default:
	}
	// The pod goes, and so does what the agent remembers of having told it.
	if _, err := f.a.Reconcile("shop/web-1", nil); err != nil {
		t.Fatal(err)
	}
	if len(f.a.told) != 0 {
		t.Errorf("warnings are remembered for pods that are gone: %v", f.a.told)
	}
}

func TestSweep(t *testing.T) {
	f := setup(t)
	f.a.SetPolicy(policyObject(t, webPolicy))
	stays := pod("shop", "web-1", "u1", map[string]string{"app": "web"})
	went := pod("shop", "web-2", "u2", map[string]string{"app": "web"})
	f.wires.plug("shop/web-1", 11)
	f.wires.plug("shop/web-2", 12)
	f.reconcile(stays)
	f.reconcile(went)
	// What an earlier run left on an interface nobody claims, and rules of one that is gone.
	f.plane.attached[99] = true
	f.plane.names[98] = policy.Rules{}

	if err := f.a.Sweep(map[string]bool{"shop/web-1": true}); err != nil {
		t.Fatal(err)
	}
	f.want(11, true, 2)
	f.want(12, false, 0)
	f.want(99, false, 0)
	if !f.plane.live(11) || f.plane.live(12) || f.plane.live(98) {
		t.Error("the sweep's idea of which interfaces are live is wrong")
	}
	if f.a.Swept().IsZero() {
		t.Error("the sweep left no time")
	}
	st, err := f.a.Status()
	if err != nil {
		t.Fatal(err)
	}
	if len(st.Pods) != 1 || st.Pods[0].Pod != "shop/web-1" || len(st.Pods[0].Rules) != 2 || st.Pods[0].Flows != 7 || st.Counters["dns_queries"] != 3 {
		t.Errorf("status: %+v", st)
	}
}

// An agent that starts finds what its predecessor left in the maps, by interface. It keeps
// that for the pod that had the interface, and for no other.
func TestWhatAnEarlierRunLeft(t *testing.T) {
	f := setup(t)
	f.a.SetPolicy(policyObject(t, webPolicy))
	web := pod("shop", "web-0", "u1", map[string]string{"app": "web"})
	f.wires.plug("shop/web-0", 11)
	f.reconcile(web)

	// The same pod, a new agent: nothing is forgotten.
	again := New(quiet(), f.plane, f.wires, f.events, nil)
	again.SetPolicy(policyObject(t, webPolicy))
	if _, err := again.Reconcile("shop/web-0", web); err != nil {
		t.Fatal(err)
	}
	if len(f.plane.purged) != 0 {
		t.Fatalf("a pod's own entries were forgotten when the agent restarted: %v", f.plane.purged)
	}
	f.want(11, true, 2)

	// While a third agent was not running the pod was replaced, and the next one has the
	// interface: it starts with nothing of the first.
	third := New(quiet(), f.plane, f.wires, f.events, nil)
	third.SetPolicy(policyObject(t, webPolicy))
	next := pod("shop", "web-0", "u2", map[string]string{"app": "web"})
	if _, err := third.Reconcile("shop/web-0", next); err != nil {
		t.Fatal(err)
	}
	if len(f.plane.purged) != 1 || f.plane.purged[0] != 11 {
		t.Errorf("purged %v, want [11]: the entries of the pod before", f.plane.purged)
	}
	f.want(11, true, 2)
}

// One interface, one pod: a record of an earlier pod on the same interface neither shares
// it nor takes it away when that pod's end is finally heard of.
func TestAnInterfaceHasOnePod(t *testing.T) {
	f := setup(t)
	f.a.SetPolicy(policyObject(t, webPolicy))
	old := pod("shop", "web-1", "u1", map[string]string{"app": "web"})
	f.wires.plug("shop/web-1", 11)
	f.reconcile(old)

	young := pod("shop", "web-2", "u2", map[string]string{"app": "web"})
	f.wires.plug("shop/web-2", 11)
	f.reconcile(young)
	if len(f.plane.purged) != 1 || f.plane.purged[0] != 11 {
		t.Fatalf("purged %v, want [11]: the new pod must not inherit", f.plane.purged)
	}
	f.want(11, true, 2)

	// The old pod's deletion arrives late.
	if _, err := f.a.Reconcile("shop/web-1", nil); err != nil {
		t.Fatal(err)
	}
	f.want(11, true, 2)
	if len(f.plane.purged) != 1 {
		t.Errorf("the late end of the old pod purged the new pod's interface: %v", f.plane.purged)
	}
	if key, ok := f.a.podOf(11); !ok || key != "shop/web-2" {
		t.Errorf("interface 11 belongs to %q", key)
	}
}

// A permission that was taken away does not wait for an interface that cannot be found.
func TestRevokesThoughTheInterfaceCannotBeFound(t *testing.T) {
	f := setup(t)
	f.a.SetPolicy(policyObject(t, webPolicy))
	web := pod("shop", "web-1", "u1", map[string]string{"app": "web"})
	f.wires.plug("shop/web-1", 11)
	f.reconcile(web)
	f.want(11, true, 2)

	f.wires.broken = errors.New("netlink is having a day")
	f.a.SetPolicy(policyObject(t, strings.Replace(webPolicy, `"api.example.com", `, "", 1)))
	if _, err := f.a.Reconcile("shop/web-1", web); err == nil {
		t.Fatal("no error though the interface could not be looked for")
	}
	f.want(11, true, 1)
}

// What was written before the programs could not be attached is on record, so it goes when
// the pod's rules do.
func TestNothingIsLeftWhenAttachingFails(t *testing.T) {
	f := setup(t)
	f.a.SetPolicy(policyObject(t, webPolicy))
	web := pod("shop", "web-1", "u1", map[string]string{"app": "web"})
	f.wires.plug("shop/web-1", 11)
	f.plane.noAttach = errors.New("the verifier said no")
	if _, err := f.a.Reconcile("shop/web-1", web); err == nil {
		t.Fatal("no error though the programs could not be attached")
	}
	f.want(11, false, 2)
	if _, attached := f.a.linkOf("shop/web-1"); attached {
		t.Error("a pod without programs counts as attached")
	}
	f.a.DeletePolicy("shop", "web")
	f.reconcile(web)
	f.want(11, false, 0)
	if len(f.plane.purged) != 1 {
		t.Errorf("purged %v, want the interface whose rules were written", f.plane.purged)
	}
}

// A pod that has an address has an interface: one the agent cannot find is a pod without
// its rules, which is counted and told, and is not a pod that carries the programs.
func TestAPodWithAnAddressAndNoInterface(t *testing.T) {
	f := setup(t)
	f.a.lostAfter = 0
	f.a.SetPolicy(policyObject(t, webPolicy))
	web := pod("shop", "web-1", "u1", map[string]string{"app": "web"})
	if !f.reconcile(web) || f.a.Uncovered() != 0 {
		t.Fatalf("a pod with no address yet: uncovered %d, want it waiting and not counted", f.a.Uncovered())
	}
	web.Status.PodIP = "10.1.2.3"
	if !f.reconcile(web) || f.a.Uncovered() != 1 {
		t.Fatalf("a pod with an address and no interface: uncovered %d, want 1", f.a.Uncovered())
	}
	select {
	case e := <-f.events.Events:
		if !strings.Contains(e, "NoInterface") {
			t.Errorf("told %q, want NoInterface", e)
		}
	default:
		t.Error("the pod was not told")
	}
	st, err := f.a.Status()
	if err != nil || len(st.Pods) != 0 || len(st.WithoutInterface) != 1 || st.WithoutInterface[0].Pod != "shop/web-1" {
		t.Errorf("status: %+v %v", st, err)
	}
	// A pod on its way out has lost its interface before it is gone.
	gone := web.DeepCopy()
	now := metav1.Now()
	gone.DeletionTimestamp = &now
	if !f.reconcile(gone) || f.a.Uncovered() != 0 {
		t.Errorf("a pod being deleted: uncovered %d, want 0", f.a.Uncovered())
	}
	f.reconcile(web)
	f.wires.plug("shop/web-1", 11)
	if f.reconcile(web) || f.a.Uncovered() != 0 {
		t.Errorf("with its interface there: uncovered %d, want 0", f.a.Uncovered())
	}
	f.want(11, true, 2)
}

// An agent that starts and cannot find a pod's interface, or cannot put it right, leaves
// what an earlier agent put there: the pod has every right to it. What an earlier agent
// left for a pod no policy selects any more goes as before.
func TestSweepSparesAPodItCouldNotReconcile(t *testing.T) {
	f := setup(t)
	f.a.SetPolicy(policyObject(t, webPolicy))
	web := pod("shop", "web-1", "u1", map[string]string{"app": "web"})
	other := pod("shop", "other-1", "u2", map[string]string{"app": "other"})
	// What the earlier agent left: programs and rules on both pods' interfaces.
	for ifindex, p := range map[int]*corev1.Pod{11: web, 12: other} {
		f.plane.attached[ifindex] = true
		f.plane.owners[uint32(ifindex)] = ownerOf(p.UID)
		f.plane.names[uint32(ifindex)] = policy.Rules{}
	}
	rules, _ := f.a.rulesFor(web)
	f.plane.names[11], f.plane.names[12] = rules, rules

	f.wires.broken = errors.New("the host's interfaces cannot be listed")
	if _, err := f.a.Reconcile("shop/web-1", web); err == nil {
		t.Fatal("no error though the interface could not be looked for")
	}
	f.reconcile(other) // no policy selects it: nothing to look for
	known := map[string]bool{"shop/web-1": true, "shop/other-1": true}
	if err := f.a.Sweep(known); err != nil {
		t.Fatal(err)
	}
	f.want(11, true, 2)
	f.want(12, false, 0)

	// The interface can be found again: the pod is taken up where the earlier agent left it.
	f.wires.broken = nil
	f.wires.plug("shop/web-1", 11)
	f.reconcile(web)
	if err := f.a.Sweep(known); err != nil {
		t.Fatal(err)
	}
	f.want(11, true, 2)
	if len(f.plane.purged) != 0 {
		t.Errorf("purged %v, want what the pod had kept", f.plane.purged)
	}

	// It fails again: the pod shows as one the agent has not put right, with the reason.
	f.wires.broken = errors.New("the host's interfaces cannot be listed")
	if _, err := f.a.Reconcile("shop/web-1", web); err == nil {
		t.Fatal("no error")
	}
	st, err := f.a.Status()
	if err != nil || len(st.Failing) != 1 || st.Failing[0].Pod != "shop/web-1" || !strings.Contains(st.Failing[0].Error, "cannot be listed") {
		t.Errorf("status: %+v %v, want the pod among the failing", st.Failing, err)
	}
	f.wires.broken = nil
	f.reconcile(web)

	// A pod that could not be reconciled and is gone has nothing to be spared for.
	f.wires.broken = errors.New("again")
	if _, err := f.a.Reconcile("shop/web-1", web); err == nil {
		t.Fatal("no error")
	}
	f.wires.broken = nil
	if _, err := f.a.Reconcile("shop/web-1", nil); err != nil {
		t.Fatal(err)
	}
	if err := f.a.Sweep(map[string]bool{"shop/other-1": true}); err != nil {
		t.Fatal(err)
	}
	f.want(11, false, 0)
}

// An agent that fails for a pod before it knows the pod's interface counts the pod among
// those it has not put right, and what the maps name no pod for is not taken for nobody's
// while that lasts: after an upgrade that replaced the maps there is no telling.
func TestAFailureBeforeTheInterfaceIsKnown(t *testing.T) {
	f := setup(t)
	f.a.SetPolicy(policyObject(t, webPolicy))
	web := pod("shop", "web-1", "u1", map[string]string{"app": "web"})
	// Programs of an earlier agent on two interfaces, and maps that say nothing of them.
	f.plane.attached[11], f.plane.attached[12] = true, true
	f.wires.broken = errors.New("the route to the pod's address leads over another interface")
	if _, err := f.a.Reconcile("shop/web-1", web); err == nil {
		t.Fatal("no error")
	}
	if f.a.Uncovered() != 1 {
		t.Errorf("uncovered %d, want the pod the agent fails for", f.a.Uncovered())
	}
	select {
	case e := <-f.events.Events:
		if !strings.Contains(e, "Failed") {
			t.Errorf("told %q, want Failed", e)
		}
	default:
		t.Error("the pod was not told")
	}
	known := map[string]bool{"shop/web-1": true}
	if err := f.a.Sweep(known); err != nil {
		t.Fatal(err)
	}
	if on, _ := f.plane.has(11); !on {
		t.Error("an interface that may be the failing pod's lost its programs")
	}
	// Once nothing fails, what no pod claims goes.
	f.wires.broken = nil
	f.wires.plug("shop/web-1", 11)
	f.reconcile(web)
	if err := f.a.Sweep(known); err != nil {
		t.Fatal(err)
	}
	f.want(11, true, 2)
	if on, _ := f.plane.has(12); on {
		t.Error("an interface no pod claims kept its programs though nothing fails any more")
	}
	if f.a.Uncovered() != 0 {
		t.Errorf("uncovered %d, want 0", f.a.Uncovered())
	}
}

// Another pod under the name of one that had no interface starts its own count.
func TestAnotherPodUnderTheNameOfALostOne(t *testing.T) {
	f := setup(t)
	f.a.lostAfter = time.Hour
	f.a.SetPolicy(policyObject(t, webPolicy))
	first := pod("shop", "web-0", "u1", map[string]string{"app": "web"})
	first.Status.PodIP = "10.1.2.3"
	f.reconcile(first)
	f.a.mu.Lock()
	l := f.a.lost["shop/web-0"]
	l.since = time.Now().Add(-2 * time.Hour)
	f.a.lost["shop/web-0"] = l
	f.a.mu.Unlock()
	second := pod("shop", "web-0", "u2", map[string]string{"app": "web"})
	second.Status.PodIP = "10.1.2.4"
	f.reconcile(second)
	st, err := f.a.Status()
	if err != nil || len(st.WithoutInterface) != 1 || time.Since(st.WithoutInterface[0].Since) > time.Minute {
		t.Errorf("status: %+v %v, want the second pod's own time", st.WithoutInterface, err)
	}
	select {
	case e := <-f.events.Events:
		t.Errorf("the second pod was told at once: %q", e)
	default:
	}
}

// A replacement of the programs that fails puts the earlier ones back: the pod carries
// programs, and is not shown as one that has none.
func TestAFailedReplacementLeavesTheEarlierPrograms(t *testing.T) {
	f := setup(t)
	f.a.SetPolicy(policyObject(t, webPolicy))
	web := pod("shop", "web-1", "u1", map[string]string{"app": "web"})
	f.wires.plug("shop/web-1", 11)
	f.plane.earlier = map[int]bool{11: true}
	f.plane.noAttach = errors.New("the verifier said no")
	if _, err := f.a.Reconcile("shop/web-1", web); err == nil {
		t.Fatal("no error though the programs could not be replaced")
	}
	st, err := f.a.Status()
	if err != nil || len(st.Pods) != 1 || !st.Pods[0].Attached || len(st.Failing) != 1 {
		t.Errorf("status: %+v failing %+v %v, want the pod with programs, and failing", st.Pods, st.Failing, err)
	}
	if f.a.Uncovered() != 0 {
		t.Errorf("uncovered %d, want 0: the pod carries the earlier programs", f.a.Uncovered())
	}
}

// A pod the programs could not be put on is on record, so that it is cleaned up after, and
// is not shown as one that carries them.
func TestAFailedAttachmentIsNotCoverage(t *testing.T) {
	f := setup(t)
	f.a.SetPolicy(policyObject(t, webPolicy))
	web := pod("shop", "web-1", "u1", map[string]string{"app": "web"})
	f.wires.plug("shop/web-1", 11)
	f.plane.noAttach = errors.New("the verifier said no")
	if _, err := f.a.Reconcile("shop/web-1", web); err == nil {
		t.Fatal("no error though the programs could not be attached")
	}
	if f.a.Uncovered() != 1 {
		t.Errorf("uncovered %d, want 1", f.a.Uncovered())
	}
	st, err := f.a.Status()
	if err != nil || len(st.Pods) != 1 || st.Pods[0].Attached {
		t.Errorf("status: %+v %v, want the pod shown without programs", st.Pods, err)
	}
	f.plane.mu.Lock()
	f.plane.noAttach = nil
	f.plane.mu.Unlock()
	f.reconcile(web)
	st, err = f.a.Status()
	if err != nil || len(st.Pods) != 1 || !st.Pods[0].Attached || f.a.Uncovered() != 0 {
		t.Errorf("status after it could: %+v %v, uncovered %d", st.Pods, err, f.a.Uncovered())
	}
}

func TestReplacePolicies(t *testing.T) {
	f := setup(t)
	f.a.SetPolicy(policyObject(t, webPolicy))
	web := pod("shop", "web-1", "u1", map[string]string{"app": "web"})
	f.wires.plug("shop/web-1", 11)
	f.reconcile(web)
	f.want(11, true, 2)
	// The policies can no longer be read and the agent was told not to go on trusting them.
	f.a.ReplacePolicies(nil)
	f.reconcile(web)
	f.want(11, false, 0)
	// They can be read again.
	f.a.ReplacePolicies([]*unstructured.Unstructured{policyObject(t, webPolicy)})
	f.reconcile(web)
	f.want(11, true, 2)
}

// TestStart runs the whole loop against made-up API servers.
func TestStart(t *testing.T) {
	f := setup(t)
	f.wires.plug("shop/web-1", 11)
	web := pod("shop", "web-1", "u1", map[string]string{"app": "web"})
	kube := kubefake.NewSimpleClientset(web)
	dyn := dynamicfake.NewSimpleDynamicClientWithCustomListKinds(runtime.NewScheme(),
		map[schema.GroupVersionResource]string{policy.GVR: "FQDNEgressPolicyList"}, policyObject(t, webPolicy))

	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	r, err := Start(ctx, f.a, RunConfig{NodeName: "node-1", Resync: 50 * time.Millisecond, Kube: kube, Dynamic: dyn, Log: quiet()})
	if err != nil {
		t.Fatal(err)
	}
	eventually := func(what string, cond func() bool) {
		t.Helper()
		deadline := time.Now().Add(5 * time.Second)
		for !cond() {
			if time.Now().After(deadline) {
				t.Fatalf("never happened: %s", what)
			}
			time.Sleep(10 * time.Millisecond)
		}
	}
	eventually("ready with the pod attached", func() bool {
		attached, names := f.plane.has(11)
		return r.Ready() && attached && names == 2
	})

	// A pod that arrives later, whose interface arrives later still.
	late := pod("shop", "web-2", "u2", map[string]string{"app": "web"})
	if _, err := kube.CoreV1().Pods("shop").Create(ctx, late, metav1.CreateOptions{}); err != nil {
		t.Fatal(err)
	}
	time.Sleep(100 * time.Millisecond)
	f.wires.plug("shop/web-2", 12)
	eventually("the late pod attached at a resync", func() bool { attached, _ := f.plane.has(12); return attached })

	if err := dyn.Resource(policy.GVR).Namespace("shop").Delete(ctx, "web", metav1.DeleteOptions{}); err != nil {
		t.Fatal(err)
	}
	eventually("both released after the policy went", func() bool {
		a, _ := f.plane.has(11)
		b, _ := f.plane.has(12)
		return !a && !b
	})

	cancel()
	stopped := make(chan struct{})
	go func() { r.Wait(); close(stopped) }()
	select {
	case <-stopped:
	case <-time.After(5 * time.Second):
		t.Fatal("the agent did not stop working when its context ended")
	}
}

// An agent is ready once nothing is failing, not merely once it has tried.
func TestReadyOnlyWhenNothingFails(t *testing.T) {
	f := setup(t)
	f.wires.plug("shop/web-1", 11)
	f.plane.noAttach = errors.New("the verifier said no")
	kube := kubefake.NewSimpleClientset(pod("shop", "web-1", "u1", map[string]string{"app": "web"}))
	dyn := dynamicfake.NewSimpleDynamicClientWithCustomListKinds(runtime.NewScheme(),
		map[schema.GroupVersionResource]string{policy.GVR: "FQDNEgressPolicyList"}, policyObject(t, webPolicy))
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	r, err := Start(ctx, f.a, RunConfig{NodeName: "node-1", Resync: 50 * time.Millisecond, Kube: kube, Dynamic: dyn, Log: quiet()})
	if err != nil {
		t.Fatal(err)
	}
	time.Sleep(500 * time.Millisecond)
	if r.Ready() {
		t.Fatal("ready with a pod whose programs could not be attached")
	}
	f.plane.mu.Lock()
	f.plane.noAttach = nil
	f.plane.mu.Unlock()
	deadline := time.Now().Add(10 * time.Second)
	for !r.Ready() {
		if time.Now().After(deadline) {
			t.Fatal("never ready after the failure went away")
		}
		time.Sleep(20 * time.Millisecond)
	}
	if attached, _ := f.plane.has(11); !attached {
		t.Error("ready without the pod attached")
	}
}
