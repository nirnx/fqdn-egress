package agent

import (
	"context"
	"fmt"
	"net"
	"net/http"
	"sync"
	"testing"
	"time"

	"k8s.io/apimachinery/pkg/runtime"
	"k8s.io/apimachinery/pkg/runtime/schema"
	dynamicfake "k8s.io/client-go/dynamic/fake"
	kubefake "k8s.io/client-go/kubernetes/fake"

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
	go func() { done <- r.waitForPolicies(func() bool { return false }) }()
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
