package agent

import (
	"context"
	"errors"
	"net"
	"net/http"
	"net/url"
	"sync/atomic"
	"testing"
	"time"

	"k8s.io/apimachinery/pkg/runtime"
	"k8s.io/apimachinery/pkg/runtime/schema"
	"k8s.io/apimachinery/pkg/watch"
	dynamicfake "k8s.io/client-go/dynamic/fake"
	kubefake "k8s.io/client-go/kubernetes/fake"
	"k8s.io/client-go/rest"
	clienttesting "k8s.io/client-go/testing"
	"k8s.io/client-go/tools/cache"

	"github.com/nirnx/fqdn-egress/internal/policy"
)

func policies(t *testing.T) *dynamicfake.FakeDynamicClient {
	t.Helper()
	return dynamicfake.NewSimpleDynamicClientWithCustomListKinds(runtime.NewScheme(),
		map[schema.GroupVersionResource]string{policy.GVR: "FQDNEgressPolicyList"}, policyObject(t, webPolicy))
}

func soon(t *testing.T, what string, cond func() bool) {
	t.Helper()
	deadline := time.Now().Add(10 * time.Second)
	for !cond() {
		if time.Now().After(deadline) {
			t.Fatalf("never happened: %s", what)
		}
		time.Sleep(10 * time.Millisecond)
	}
}

// On a node that has just joined, a connection to the API opened before kube-proxy's rules
// exist is never answered. The agent asks the API nothing until a connection is, tries a
// new one each time, gives none more than its short time, and is ready once one is answered.
func TestNothingIsAskedBeforeTheAPIAnswers(t *testing.T) {
	f := setup(t)
	f.wires.plug("shop/web-1", 11)
	var answers, reached atomic.Bool
	var attempts, early, unlimited atomic.Int32
	count := func(clienttesting.Action) (bool, runtime.Object, error) {
		if !reached.Load() {
			early.Add(1)
		}
		return false, nil, nil
	}
	watched := func(clienttesting.Action) (bool, watch.Interface, error) {
		if !reached.Load() {
			early.Add(1)
		}
		return false, nil, nil
	}
	kube := kubefake.NewSimpleClientset(pod("shop", "web-1", "u1", map[string]string{"app": "web"}))
	kube.PrependReactor("*", "*", count)
	kube.PrependWatchReactor("*", watched)
	dyn := policies(t)
	dyn.PrependReactor("*", "*", count)
	dyn.PrependWatchReactor("*", watched)
	reach := func(ctx context.Context) error {
		attempts.Add(1)
		if answers.Load() {
			reached.Store(true)
			return nil
		}
		if deadline, ok := ctx.Deadline(); !ok || time.Until(deadline) > time.Second {
			unlimited.Add(1)
		}
		<-ctx.Done() // no answer: the attempt ends when its time is up
		return ctx.Err()
	}
	ctx, cancel := context.WithCancel(context.Background())
	r, err := Start(ctx, f.a, RunConfig{NodeName: "node-1", Resync: time.Hour, Kube: kube, Dynamic: dyn, Log: quiet(), Reach: reach})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { cancel(); r.Wait() })
	soon(t, "a third connection is tried", func() bool { return attempts.Load() >= 3 })
	if r.Ready() {
		t.Fatal("ready without an answer from the API")
	}
	if on, _ := f.plane.has(11); on {
		t.Error("a pod was gone over before the API answered")
	}
	answers.Store(true)
	soon(t, "ready once the API answers", r.Ready)
	if n := early.Load(); n != 0 {
		t.Errorf("the API was asked %d times before it answered a connection", n)
	}
	if n := unlimited.Load(); n != 0 {
		t.Errorf("%d attempts had no short time limit of their own", n)
	}
	if on, names := f.plane.has(11); !on || names != 2 {
		t.Errorf("the pod: programs %v, %d names, want programs and 2", on, names)
	}
}

// Whatever keeps the agent's own connections from being answered must not keep it from an
// API its client can read: after a while the API is read anyway.
func TestTheAPIIsReadAnywayAfterAWhile(t *testing.T) {
	f := setup(t)
	f.wires.plug("shop/web-1", 11)
	kube := kubefake.NewSimpleClientset(pod("shop", "web-1", "u1", map[string]string{"app": "web"}))
	ctx, cancel := context.WithCancel(context.Background())
	r, err := Start(ctx, f.a, RunConfig{NodeName: "node-1", Resync: time.Hour, Kube: kube, Dynamic: policies(t), Log: quiet(),
		Reach: func(context.Context) error { return errors.New("no such host") }, reachFor: 300 * time.Millisecond})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { cancel(); r.Wait() })
	soon(t, "ready though no connection of the agent's own was ever answered", r.Ready)
	if on, names := f.plane.has(11); !on || names != 2 {
		t.Errorf("the pod: programs %v, %d names, want programs and 2", on, names)
	}
}

// While no connection is answered, the agent says for how long the policies have been
// unreadable, as it does when the read itself fails.
func TestStaleWhileTheAPIDoesNotAnswer(t *testing.T) {
	f := setup(t)
	ctx, cancel := context.WithCancel(context.Background())
	r, err := Start(ctx, f.a, RunConfig{NodeName: "node-1", Resync: time.Hour, Kube: kubefake.NewSimpleClientset(), Dynamic: policies(t),
		Log: quiet(), Reach: func(context.Context) error { return errors.New("connection refused") }})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { cancel(); r.Wait() })
	soon(t, "the gauge counts", func() bool { return gauge(t, f.a.metrics, "fqdn_egress_policies_stale_seconds") > 0.3 })
}

// An agent that is stopped while the API does not answer stops: it does not wait for it.
func TestStoppedWhileTheAPIDoesNotAnswer(t *testing.T) {
	f := setup(t)
	kube := kubefake.NewSimpleClientset()
	ctx, cancel := context.WithCancel(context.Background())
	var attempts atomic.Int32
	r, err := Start(ctx, f.a, RunConfig{NodeName: "node-1", Resync: time.Hour, Kube: kube, Dynamic: policies(t), Log: quiet(),
		Reach: func(context.Context) error { attempts.Add(1); return errors.New("connection refused") }})
	if err != nil {
		t.Fatal(err)
	}
	soon(t, "a second connection is tried", func() bool { return attempts.Load() >= 2 })
	cancel()
	stopped := make(chan struct{})
	go func() { r.Wait(); close(stopped) }()
	select {
	case <-stopped:
	case <-time.After(5 * time.Second):
		t.Fatal("the agent did not stop while it waited for the API")
	}
	tried := attempts.Load()
	time.Sleep(3 * reachPause)
	if n := attempts.Load(); n != tried {
		t.Errorf("%d more connections were tried after the agent had stopped", n-tried)
	}
	if n := len(kube.Actions()); n != 0 {
		t.Errorf("the API was asked %d times though it never answered a connection", n)
	}
}

// readAt is an informer of which only what it last read matters.
type readAt struct {
	cache.SharedIndexInformer
	version string
}

func (r readAt) LastSyncResourceVersion() string { return r.version }

// For how long the policies have been unreadable counts from the first failure after the
// last read: a failure that follows a read does not carry on an older count, and while
// something has been read since the last failure nothing counts at all.
func TestStaleCountsFromTheLastRead(t *testing.T) {
	f := setup(t)
	r := &runner{a: f.a, cfg: RunConfig{Log: quiet()}, ctx: context.Background()}
	long := time.Now().Add(-90 * time.Second)
	r.failedSince, r.failedLast, r.failedAt = long, long, ""

	r.policies = readAt{version: ""}
	r.reportStale(time.Now())
	if got := gauge(t, f.a.metrics, "fqdn_egress_policies_stale_seconds"); got < 90 {
		t.Errorf("nothing read since the failure: the gauge says %v s, want 90 or more", got)
	}
	r.policies = readAt{version: "5"}
	r.reportStale(time.Now())
	if got := gauge(t, f.a.metrics, "fqdn_egress_policies_stale_seconds"); got != 0 {
		t.Errorf("read since the failure: the gauge says %v s, want 0", got)
	}
	r.policiesFailed(nil, errors.New("the watch ended badly"))
	if since := time.Since(r.failedSince); since > 10*time.Second {
		t.Errorf("a failure after a read counts from %s ago, want from now", since)
	}
	r.policiesFailed(nil, errors.New("and again"))
	r.reportStale(time.Now().Add(30 * time.Second))
	if got := gauge(t, f.a.metrics, "fqdn_egress_policies_stale_seconds"); got < 30 || got > 45 {
		t.Errorf("two failures with nothing read between them: the gauge says %v s, want about 30", got)
	}
}

func TestReacher(t *testing.T) {
	listener, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	go func() {
		for {
			conn, err := listener.Accept()
			if err != nil {
				return
			}
			conn.Close()
		}
	}()
	reach, address, err := Reacher(&rest.Config{Host: "https://" + listener.Addr().String()})
	if err != nil || reach == nil || address != listener.Addr().String() {
		t.Fatalf("Reacher: %v, address %q, want one for %s", err, address, listener.Addr())
	}
	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
	defer cancel()
	if err := reach(ctx); err != nil {
		t.Errorf("a listening address did not answer: %v", err)
	}
	listener.Close()
	if err := reach(ctx); err == nil {
		t.Error("an address nobody listens on answered")
	}

	for host, want := range map[string]string{
		"https://10.0.0.1":        "10.0.0.1:443",
		"https://10.0.0.1:6443":   "10.0.0.1:6443",
		"http://10.0.0.1":         "10.0.0.1:80",
		"https://[fd00::1]":       "[fd00::1]:443",
		"https://api.example.com": "api.example.com:443",
	} {
		reach, address, err := Reacher(&rest.Config{Host: host, Proxy: func(*http.Request) (*url.URL, error) { return nil, nil }})
		if err != nil || reach == nil || address != want {
			t.Errorf("%s: address %q, %v, want %q", host, address, err, want)
		}
	}
	// The client would not connect to the API's own address: nothing to ask it.
	through := func(*http.Request) (*url.URL, error) { return url.Parse("http://proxy.example.com:3128") }
	if reach, _, err := Reacher(&rest.Config{Host: "https://10.0.0.1", Proxy: through}); err != nil || reach != nil {
		t.Errorf("through a proxy: %v, a reacher %v, want none", err, reach != nil)
	}
	own := func(context.Context, string, string) (net.Conn, error) { return nil, errors.New("unused") }
	if reach, _, err := Reacher(&rest.Config{Host: "https://10.0.0.1", Dial: own}); err != nil || reach != nil {
		t.Errorf("with a dial function of its own: %v, a reacher %v, want none", err, reach != nil)
	}
}
