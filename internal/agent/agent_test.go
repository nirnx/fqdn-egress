package agent

import (
	"context"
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
	purged   []uint32
	live     func(uint32) bool
}

func newPlane() *plane { return &plane{attached: map[int]bool{}, names: map[uint32]policy.Rules{}} }

func (p *plane) Attach(ifindex int) error {
	p.mu.Lock()
	defer p.mu.Unlock()
	p.attached[ifindex] = true
	return nil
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
	defer p.mu.Unlock()
	p.live = live
	for i := range p.names {
		if !live(i) {
			delete(p.names, i)
		}
	}
	return datapath.Usage{Names: len(p.names)}, nil
}

func (p *plane) PruneGenerations() error { return nil }
func (p *plane) Counters() (map[string]uint64, error) {
	return map[string]uint64{"dns_queries": 3}, nil
}
func (p *plane) Addresses(uint32) ([]datapath.Address, error) { return nil, nil }
func (p *plane) Flows(uint32) (int, error)                    { return 0, nil }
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
}

func (w *wires) Find(namespace, name string, _ netip.Addr) (Link, bool, error) {
	w.mu.Lock()
	defer w.mu.Unlock()
	l, ok := w.links[namespace+"/"+name]
	return l, ok, nil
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
	if len(st.Pods) != 1 || st.Pods[0].Pod != "shop/web-1" || len(st.Pods[0].Rules) != 2 || st.Counters["dns_queries"] != 3 {
		t.Errorf("status: %+v", st)
	}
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
}
