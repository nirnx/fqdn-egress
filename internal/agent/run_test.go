package agent

import (
	"context"
	"errors"
	"fmt"
	"net"
	"net/http"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"k8s.io/apimachinery/pkg/runtime"
	"k8s.io/apimachinery/pkg/runtime/schema"
	dynamicfake "k8s.io/client-go/dynamic/fake"
	kubefake "k8s.io/client-go/kubernetes/fake"
	clienttesting "k8s.io/client-go/testing"

	"github.com/nirnx/fqdn-egress/internal/datapath"
	"github.com/nirnx/fqdn-egress/internal/policy"
)

func policyNamed(t *testing.T, name string) string {
	t.Helper()
	return fmt.Sprintf(`
apiVersion: fqdn-egress.nirnx.github.io/v1alpha1
kind: FQDNEgressPolicy
metadata: {name: %s, namespace: shop}
spec:
  podSelector: {matchLabels: {app: web}}
  egress:
  - to: [{fqdns: ["%s.example.com"]}]
    ports: [{port: 443}]
`, name, name)
}

func started(t *testing.T, f *fixture, objects ...runtime.Object) (*runner, context.CancelFunc) {
	t.Helper()
	kube := kubefake.NewSimpleClientset(pod("shop", "web-1", "u1", map[string]string{"app": "web"}))
	dyn := dynamicfake.NewSimpleDynamicClientWithCustomListKinds(runtime.NewScheme(),
		map[schema.GroupVersionResource]string{policy.GVR: "FQDNEgressPolicyList"}, objects...)
	ctx, cancel := context.WithCancel(context.Background())
	r, err := Start(ctx, f.a, RunConfig{NodeName: "node-1", Resync: time.Hour, Kube: kube, Dynamic: dyn, Log: quiet()})
	if err != nil {
		t.Fatal(err)
	}
	deadline := time.Now().Add(5 * time.Second)
	for !r.Ready() {
		if time.Now().After(deadline) {
			t.Fatal("never ready")
		}
		time.Sleep(10 * time.Millisecond)
	}
	t.Cleanup(func() { cancel(); r.Wait() })
	return r.r, cancel
}

func (f *fixture) policyCount() int {
	f.a.mu.Lock()
	defer f.a.mu.Unlock()
	n := 0
	for _, byName := range f.a.policies {
		n += len(byName)
	}
	return n
}

// Policies that were set aside come back whole, and a policy that arrives while they do is
// not lost to it: taking them up again and taking in an event exclude each other.
func TestRestoreDoesNotLoseAnEvent(t *testing.T) {
	f := setup(t)
	f.wires.plug("shop/web-1", 11)
	r, _ := started(t, f, policyObject(t, policyNamed(t, "a")), policyObject(t, policyNamed(t, "b")))

	for round := 0; round < 200; round++ {
		r.polMu.Lock()
		r.mu.Lock()
		r.dropped = true
		r.mu.Unlock()
		r.a.ReplacePolicies(nil)
		r.polMu.Unlock()

		late := policyObject(t, policyNamed(t, fmt.Sprintf("late-%d", round)))
		var both sync.WaitGroup
		both.Add(2)
		go func() {
			defer both.Done()
			// What the informer does for a new policy: into its store, then the event.
			if err := r.policies.GetStore().Add(late); err != nil {
				t.Error(err)
			}
			r.policyChanged(late, false)
		}()
		go func() {
			defer both.Done()
			r.checkPolicies()
		}()
		both.Wait()
		if got, want := f.policyCount(), 3+round; got != want {
			t.Fatalf("round %d: %d policies in force, want %d", round, got, want)
		}
	}
}

// An event shows that the policies can be read again: all of them are taken up with it.
func TestAnEventRestoresEverything(t *testing.T) {
	f := setup(t)
	f.wires.plug("shop/web-1", 11)
	r, _ := started(t, f, policyObject(t, policyNamed(t, "a")), policyObject(t, policyNamed(t, "b")))
	f.want(11, true, 2)

	r.polMu.Lock()
	r.mu.Lock()
	r.dropped = true
	r.mu.Unlock()
	r.a.ReplacePolicies(nil)
	r.polMu.Unlock()

	c := policyObject(t, policyNamed(t, "c"))
	if err := r.policies.GetStore().Add(c); err != nil {
		t.Fatal(err)
	}
	r.policyChanged(c, false)
	if got := f.policyCount(); got != 3 {
		t.Fatalf("%d policies in force after one event, want all 3", got)
	}
	deadline := time.Now().Add(5 * time.Second)
	for {
		if _, names := f.plane.has(11); names == 3 {
			break
		}
		if time.Now().After(deadline) {
			t.Fatal("the pod never got the rules of all three")
		}
		time.Sleep(10 * time.Millisecond)
	}
}

// While the policies cannot be read at all, the agent has not begun its rounds: it still
// says for how long.
func TestStaleWhileWaitingForTheFirstRead(t *testing.T) {
	f := setup(t)
	r := &runner{a: f.a, cfg: RunConfig{Log: quiet()}}
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	r.ctx = ctx
	r.failedSince = time.Now().Add(-90 * time.Second)
	done := make(chan bool)
	go func() { done <- r.waitForPolicies(func() bool { return false }, nil, false) }()
	deadline := time.Now().Add(5 * time.Second)
	for gauge(t, f.a.metrics, "fqdn_egress_policies_stale_seconds") < 90 {
		if time.Now().After(deadline) {
			t.Fatal("the gauge never said for how long the policies have been unreadable")
		}
		time.Sleep(10 * time.Millisecond)
	}
	cancel()
	if <-done {
		t.Error("waiting went on to work though the agent was stopping")
	}
}

// An agent that was told for how long to trust what was last read, and that can read
// nothing of the API for that long from its start, takes away what the agent before it left.
// When the API can be read, the pods get their rules.
func TestStartWithoutAnAPI(t *testing.T) {
	f := setup(t)
	f.wires.plug("shop/web-1", 11)
	web := pod("shop", "web-1", "u1", map[string]string{"app": "web"})
	// What the agent before left on the pod's interface.
	before := setup(t)
	before.a.SetPolicy(policyObject(t, webPolicy))
	rules, _ := before.a.rulesFor(web)
	f.plane.attached[11] = true
	f.plane.owners[11] = ownerOf(web.UID)
	f.plane.names[11] = rules

	var away atomic.Bool
	away.Store(true)
	gone := func(clienttesting.Action) (bool, runtime.Object, error) {
		if away.Load() {
			return true, nil, errors.New("the API server is away")
		}
		return false, nil, nil
	}
	kube := kubefake.NewSimpleClientset(web)
	kube.PrependReactor("list", "pods", gone)
	dyn := dynamicfake.NewSimpleDynamicClientWithCustomListKinds(runtime.NewScheme(),
		map[schema.GroupVersionResource]string{policy.GVR: "FQDNEgressPolicyList"}, policyObject(t, webPolicy))
	dyn.PrependReactor("list", "fqdnegresspolicies", gone)

	ctx, cancel := context.WithCancel(context.Background())
	r, err := Start(ctx, f.a, RunConfig{NodeName: "node-1", Resync: 50 * time.Millisecond, StaleAfter: 300 * time.Millisecond,
		Kube: kube, Dynamic: dyn, Log: quiet()})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { cancel(); r.Wait() })
	eventually := func(what string, cond func() bool) {
		t.Helper()
		deadline := time.Now().Add(20 * time.Second)
		for !cond() {
			if time.Now().After(deadline) {
				t.Fatalf("never happened: %s", what)
			}
			time.Sleep(10 * time.Millisecond)
		}
	}
	if on, names := f.plane.has(11); !on || names != 2 {
		t.Fatal("what the agent before left was taken away before the time was up")
	}
	eventually("what the agent before left is taken away", func() bool {
		on, names := f.plane.has(11)
		return !on && names == 0
	})
	if r.Ready() {
		t.Error("ready without having read the API")
	}
	away.Store(false)
	eventually("the pod has its rules and programs again", func() bool {
		on, names := f.plane.has(11)
		return on && names == 2 && r.Ready()
	})
}

// The policies are read between the moment the agent gives up waiting and the moment it
// would set them aside: they are not thrown away.
func TestGivingUpJustAsThePoliciesArrive(t *testing.T) {
	f := setup(t)
	f.a.SetPolicy(policyObject(t, webPolicy))
	r := &runner{a: f.a, cfg: RunConfig{Log: quiet(), StaleAfter: time.Millisecond}, ctx: context.Background()}
	asked := 0
	// Not read when the wait begins and when it ends, read when the agent looks once more.
	synced := func() bool { asked++; return asked > 2 }
	limit := make(chan time.Time)
	close(limit)
	if !r.waitForPolicies(synced, limit, false) {
		t.Fatal("the agent did not go on")
	}
	if r.dropped || f.policyCount() != 1 {
		t.Errorf("set aside %v with %d policies in force, want the one that had been read", r.dropped, f.policyCount())
	}
	// And when they really have not been read, they are set aside.
	if !r.waitForPolicies(func() bool { return false }, limit, false) || !r.dropped || f.policyCount() != 0 {
		t.Errorf("set aside %v with %d policies in force, want none", r.dropped, f.policyCount())
	}
}

func gauge(t *testing.T, m *Metrics, name string) float64 {
	t.Helper()
	families, err := m.Registry.Gather()
	if err != nil {
		t.Fatal(err)
	}
	for _, mf := range families {
		if mf.GetName() == name {
			return mf.GetMetric()[0].GetGauge().GetValue()
		}
	}
	t.Fatalf("no metric %s", name)
	return 0
}

// slowPlane answers a status request only when it is let.
type slowPlane struct {
	*plane
	entered chan struct{}
	release chan struct{}
	closed  chan struct{}
}

func (p *slowPlane) Snapshot() (datapath.Snapshot, error) {
	close(p.entered)
	<-p.release
	select {
	case <-p.closed:
		return datapath.Snapshot{}, fmt.Errorf("the maps were read after they were closed")
	default:
	}
	return datapath.Snapshot{}, nil
}

// Serve returns only when no request is being answered any more, however long one takes:
// its caller closes the maps next.
func TestServeWaitsForItsRequests(t *testing.T) {
	sp := &slowPlane{plane: newPlane(), entered: make(chan struct{}), release: make(chan struct{}), closed: make(chan struct{})}
	m := NewMetrics("test", datapath.Defaults(""))
	a := New(quiet(), sp, &wires{links: map[string]Link{}}, nil, m)
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	addr := ln.Addr().String()
	ln.Close()

	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	returned := make(chan error, 1)
	go func() {
		returned <- Serve(ctx, addr, a, m, &Runner{r: &runner{done: make(chan struct{})}}, time.Minute, quiet())
	}()
	asked := make(chan struct{})
	go func() {
		defer close(asked)
		for i := 0; i < 100; i++ {
			resp, err := http.Get("http://" + addr + "/status")
			if err == nil {
				resp.Body.Close()
				return
			}
			select {
			case <-sp.entered:
				return // cut off while it was being answered
			default:
			}
			time.Sleep(20 * time.Millisecond)
		}
	}()
	select {
	case <-sp.entered:
	case <-time.After(5 * time.Second):
		t.Fatal("the request never reached the agent")
	}
	cancel()
	select {
	case err := <-returned:
		t.Fatalf("Serve returned (%v) while a request was still reading the maps", err)
	case <-time.After(4 * time.Second): // past the server's own patience of 3 s
	}
	close(sp.release)
	select {
	case err := <-returned:
		if err != nil {
			t.Errorf("Serve: %v", err)
		}
	case <-time.After(5 * time.Second):
		t.Fatal("Serve did not return once its request was done")
	}
	close(sp.closed)
	<-asked
}

// watcher is a LinkWatcher in the test's hands.
type watcher struct {
	events chan LinkEvent
	placed atomic.Int64
}

func (w *watcher) Expected(namespace, name string) string { return "eni-" + namespace + "-" + name }

func (w *watcher) Watch(ctx context.Context, f func(LinkEvent), lost func()) {
	lost()
	w.placed.Add(1)
	for {
		select {
		case <-ctx.Done():
			return
		case ev := <-w.events:
			f(ev)
		}
	}
}

// With a watch on the host's interfaces, a pod gets its programs when its interface
// appears: nothing else happens to the pod then, the next resync is an hour away, and a
// pod that waits for its interface is looked at again by the clock only after seconds.
func TestAnInterfaceThatAppearsIsNoticed(t *testing.T) {
	f := setup(t)
	w := &watcher{events: make(chan LinkEvent)}
	r, _ := node(t, f, func(cfg *RunConfig) { cfg.Watcher = w })
	soon(t, "the agent has gone over the node and watches the interfaces", func() bool { return r.Ready() && w.placed.Load() == 1 })
	// What the start queued for the pod is done with: from here on only the watch or the
	// clock brings the agent back to it.
	idle := func() bool {
		if r.r.queue.Len() != 0 {
			return false
		}
		r.r.turn.Lock()
		defer r.r.turn.Unlock()
		return r.r.queue.Len() == 0
	}
	soon(t, "nothing is queued any more", func() bool {
		// Twice, a moment apart: the worker may have taken something off the queue and
		// not have its turn yet.
		if !idle() {
			return false
		}
		time.Sleep(50 * time.Millisecond)
		return idle()
	})
	if on, _ := f.plane.has(11); on {
		t.Fatal("programs on an interface that is not there")
	}
	f.wires.plug("shop/web-1", 11)
	time.Sleep(300 * time.Millisecond)
	if on, _ := f.plane.has(11); on {
		t.Fatal("programs on an interface that nobody reported")
	}
	select {
	case w.events <- LinkEvent{Name: w.Expected("shop", "web-1"), Index: 11}:
	case <-time.After(5 * time.Second):
		t.Fatal("nobody listens to the watch")
	}
	for deadline := time.Now().Add(2 * time.Second); ; time.Sleep(5 * time.Millisecond) {
		if on, names := f.plane.has(11); on && names == 2 {
			break
		}
		if time.Now().After(deadline) {
			t.Fatal("the pod's programs are not on though its interface was reported")
		}
	}
}
