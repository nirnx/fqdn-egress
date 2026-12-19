package agent

import (
	"context"
	"encoding/json"
	"errors"
	"net"
	"net/http"
	"net/url"
	"sync/atomic"
	"testing"
	"time"

	corev1 "k8s.io/api/core/v1"
	apierrors "k8s.io/apimachinery/pkg/api/errors"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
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

const notReady = "fqdn-egress.example/agent-not-ready"

func nodeWith(taints ...string) *corev1.Node {
	n := &corev1.Node{ObjectMeta: metav1.ObjectMeta{Name: "node-1", ResourceVersion: "7"}}
	for _, key := range taints {
		n.Spec.Taints = append(n.Spec.Taints, corev1.Taint{Key: key, Effect: corev1.TaintEffectNoSchedule})
	}
	return n
}

func taintsOf(t *testing.T, kube *kubefake.Clientset) []string {
	t.Helper()
	n, err := kube.CoreV1().Nodes().Get(context.Background(), "node-1", metav1.GetOptions{})
	if err != nil {
		t.Fatal(err)
	}
	keys := []string{}
	for _, taint := range n.Spec.Taints {
		keys = append(keys, taint.Key)
	}
	return keys
}

// asked counts what the agent asked of nodes, by verb.
func asked(kube *kubefake.Clientset, verb string) int {
	n := 0
	for _, a := range kube.Actions() {
		if a.GetResource().Resource == "nodes" && a.GetVerb() == verb {
			n++
		}
	}
	return n
}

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

// The startup taint goes once the pods of the node have their programs, other taints stay,
// and the node is patched as it was read.
func TestTakesTheStartupTaintOff(t *testing.T) {
	f := setup(t)
	f.wires.plug("shop/web-1", 11)
	kube := kubefake.NewSimpleClientset(pod("shop", "web-1", "u1", map[string]string{"app": "web"}),
		nodeWith("node-group", notReady))
	var early atomic.Bool
	var version atomic.Value
	kube.PrependReactor("patch", "nodes", func(a clienttesting.Action) (bool, runtime.Object, error) {
		if on, _ := f.plane.has(11); !on {
			early.Store(true)
		}
		version.Store(versionIn(a))
		return false, nil, nil
	})
	ctx, cancel := context.WithCancel(context.Background())
	r, err := Start(ctx, f.a, RunConfig{NodeName: "node-1", Resync: 50 * time.Millisecond, Kube: kube, Dynamic: policies(t),
		Log: quiet(), StartupTaint: notReady})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { cancel(); r.Wait() })
	soon(t, "the startup taint is gone", func() bool { return len(taintsOf(t, kube)) == 1 })
	if got := taintsOf(t, kube); got[0] != "node-group" {
		t.Errorf("taints left: %v, want the other one", got)
	}
	if early.Load() {
		t.Error("the taint was taken off before the node's pod had its programs")
	}
	if v, _ := version.Load().(string); v != "7" {
		t.Errorf("the patch named the version %q of the node, want the one it was read at", v)
	}
	// Done once: later sweeps leave the node alone.
	time.Sleep(300 * time.Millisecond)
	if n := asked(kube, "patch"); n != 1 {
		t.Errorf("the node was patched %d times, want once", n)
	}
}

func versionIn(a clienttesting.Action) string {
	var body struct {
		Metadata struct {
			ResourceVersion string `json:"resourceVersion"`
		} `json:"metadata"`
	}
	_ = json.Unmarshal(a.(clienttesting.PatchAction).GetPatch(), &body)
	return body.Metadata.ResourceVersion
}

// Somebody else changed the node between the read and the patch: the node is read again,
// and what they changed stays.
func TestStartupTaintAfterAConflict(t *testing.T) {
	f := setup(t)
	kube := kubefake.NewSimpleClientset(nodeWith(notReady))
	nodes := corev1.SchemeGroupVersion.WithResource("nodes")
	var refused atomic.Bool
	var second atomic.Value
	kube.PrependReactor("patch", "nodes", func(a clienttesting.Action) (bool, runtime.Object, error) {
		if refused.CompareAndSwap(false, true) {
			changed := nodeWith(notReady, "added-meanwhile")
			changed.ResourceVersion = "8"
			if err := kube.Tracker().Update(nodes, changed, ""); err != nil {
				t.Error(err)
			}
			return true, nil, apierrors.NewConflict(schema.GroupResource{Resource: "nodes"}, "node-1", errors.New("the object has been modified"))
		}
		second.Store(versionIn(a))
		return false, nil, nil
	})
	ctx, cancel := context.WithCancel(context.Background())
	r, err := Start(ctx, f.a, RunConfig{NodeName: "node-1", Resync: time.Hour, Kube: kube, Dynamic: policies(t),
		Log: quiet(), StartupTaint: notReady})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { cancel(); r.Wait() })
	soon(t, "the startup taint is gone and the taint that was added meanwhile is kept", func() bool {
		got := taintsOf(t, kube)
		return len(got) == 1 && got[0] == "added-meanwhile"
	})
	if v, _ := second.Load().(string); v != "8" {
		t.Errorf("the second patch named the version %q, want the one the node was read at again", v)
	}
}

func (r *Runner) count(what string) int {
	r.r.mu.Lock()
	defer r.r.mu.Unlock()
	if what == "failing" {
		return len(r.r.failing)
	}
	return len(r.r.waiting)
}

// A node keeps its taint while a pod of it cannot be covered, and loses it when it can.
func TestStartupTaintStaysWhileAPodFails(t *testing.T) {
	f := setup(t)
	f.wires.plug("shop/web-1", 11)
	f.plane.noAttach = errors.New("the verifier said no")
	kube := kubefake.NewSimpleClientset(pod("shop", "web-1", "u1", map[string]string{"app": "web"}), nodeWith(notReady))
	ctx, cancel := context.WithCancel(context.Background())
	r, err := Start(ctx, f.a, RunConfig{NodeName: "node-1", Resync: 50 * time.Millisecond, Kube: kube, Dynamic: policies(t),
		Log: quiet(), StartupTaint: notReady})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { cancel(); r.Wait() })
	soon(t, "the pod is seen to fail", func() bool { return r.count("failing") == 1 })
	time.Sleep(300 * time.Millisecond) // several sweeps
	if n := asked(kube, "get") + asked(kube, "patch"); n != 0 {
		t.Errorf("the node was asked about %d times while a pod's programs could not be attached", n)
	}
	if got := taintsOf(t, kube); len(got) != 1 {
		t.Fatalf("taints %v: the taint went while a pod's programs could not be attached", got)
	}
	f.plane.mu.Lock()
	f.plane.noAttach = nil
	f.plane.mu.Unlock()
	soon(t, "the startup taint is gone", func() bool { return len(taintsOf(t, kube)) == 0 })
}

// An agent that has been ready keeps the taint all the same while a pod with rules has no
// interface it can find: what counts is the node as it is now.
func TestStartupTaintStaysWhileAPodWaits(t *testing.T) {
	f := setup(t)
	kube := kubefake.NewSimpleClientset(pod("shop", "web-1", "u1", map[string]string{"app": "web"}), nodeWith(notReady))
	ctx, cancel := context.WithCancel(context.Background())
	r, err := Start(ctx, f.a, RunConfig{NodeName: "node-1", Resync: 50 * time.Millisecond, Kube: kube, Dynamic: policies(t),
		Log: quiet(), StartupTaint: notReady})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { cancel(); r.Wait() })
	soon(t, "ready, with the pod waiting for its interface", func() bool { return r.Ready() && r.count("waiting") == 1 })
	time.Sleep(300 * time.Millisecond)
	if n := asked(kube, "get") + asked(kube, "patch"); n != 0 {
		t.Errorf("the node was asked about %d times while a pod waited for its interface", n)
	}
	f.wires.plug("shop/web-1", 11)
	soon(t, "the startup taint is gone", func() bool { return len(taintsOf(t, kube)) == 0 })
	if on, _ := f.plane.has(11); !on {
		t.Error("the taint went before the pod had its programs")
	}
}

// switchedWatch is a watch on the interfaces that is in place, or broken, as it is told.
type switchedWatch struct{ state chan bool }

func (switchedWatch) Expected(string, string) string { return "" }
func (w switchedWatch) Watch(ctx context.Context, _ func(LinkEvent), up func(bool)) {
	for {
		select {
		case is := <-w.state:
			up(is)
		case <-ctx.Done():
			return
		}
	}
}

// The taint stays until the watch on the host's interfaces is in place: a pod that landed
// before that could get its interface unseen. Nothing but the watch's own word takes it
// off here: the next sweep is an hour away.
func TestStartupTaintWaitsForTheWatch(t *testing.T) {
	f := setup(t)
	kube := kubefake.NewSimpleClientset(nodeWith(notReady))
	w := switchedWatch{state: make(chan bool)}
	ctx, cancel := context.WithCancel(context.Background())
	r, err := Start(ctx, f.a, RunConfig{NodeName: "node-1", Resync: time.Hour, Kube: kube, Dynamic: policies(t),
		Log: quiet(), StartupTaint: notReady, Watcher: w})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { cancel(); r.Wait() })
	soon(t, "ready", r.Ready)
	time.Sleep(300 * time.Millisecond)
	if n := asked(kube, "get") + asked(kube, "patch"); n != 0 {
		t.Errorf("the node was asked about %d times before the interfaces were watched", n)
	}
	w.state <- true
	soon(t, "the startup taint is gone", func() bool { return len(taintsOf(t, kube)) == 0 })
}

// A watch that broke is no watch: the taint waits until it is in place again.
func TestStartupTaintWaitsForABrokenWatch(t *testing.T) {
	f := setup(t)
	kube := kubefake.NewSimpleClientset(nodeWith(notReady))
	var forbidden atomic.Bool
	forbidden.Store(true)
	kube.PrependReactor("get", "nodes", func(clienttesting.Action) (bool, runtime.Object, error) {
		if forbidden.Load() {
			return true, nil, apierrors.NewForbidden(schema.GroupResource{Resource: "nodes"}, "node-1", errors.New("no"))
		}
		return false, nil, nil
	})
	w := switchedWatch{state: make(chan bool)}
	ctx, cancel := context.WithCancel(context.Background())
	r, err := Start(ctx, f.a, RunConfig{NodeName: "node-1", Resync: 50 * time.Millisecond, Kube: kube, Dynamic: policies(t),
		Log: quiet(), StartupTaint: notReady, Watcher: w})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { cancel(); r.Wait() })
	w.state <- true
	soon(t, "the node is asked for, and refused", func() bool { return asked(kube, "get") >= 1 })
	w.state <- false
	forbidden.Store(false)
	time.Sleep(2*taintPause + 300*time.Millisecond)
	if got := taintsOf(t, kube); len(got) != 1 {
		t.Fatalf("taints %v: the taint went while the watch on the interfaces was broken", got)
	}
	w.state <- true
	soon(t, "the startup taint is gone", func() bool { return len(taintsOf(t, kube)) == 0 })
}

// What holds the taint is the node as it is now, not that the agent was ready once: a pod
// that begins to fail after that keeps it on.
func TestStartupTaintGoesByTheNodeAsItIsNow(t *testing.T) {
	f := setup(t)
	kube := kubefake.NewSimpleClientset(nodeWith(notReady))
	var forbidden atomic.Bool
	forbidden.Store(true)
	kube.PrependReactor("get", "nodes", func(clienttesting.Action) (bool, runtime.Object, error) {
		if forbidden.Load() {
			return true, nil, apierrors.NewForbidden(schema.GroupResource{Resource: "nodes"}, "node-1", errors.New("no"))
		}
		return false, nil, nil
	})
	ctx, cancel := context.WithCancel(context.Background())
	r, err := Start(ctx, f.a, RunConfig{NodeName: "node-1", Resync: 50 * time.Millisecond, Kube: kube, Dynamic: policies(t),
		Log: quiet(), StartupTaint: notReady})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { cancel(); r.Wait() })
	soon(t, "ready, and the node asked for and refused", func() bool { return r.Ready() && asked(kube, "get") >= 1 })
	// A pod lands (it tolerates the taint) and its programs cannot be attached.
	f.plane.mu.Lock()
	f.plane.noAttach = errors.New("the verifier said no")
	f.plane.mu.Unlock()
	f.wires.plug("shop/web-2", 12)
	if _, err := kube.CoreV1().Pods("shop").Create(ctx, pod("shop", "web-2", "u2", map[string]string{"app": "web"}), metav1.CreateOptions{}); err != nil {
		t.Fatal(err)
	}
	soon(t, "the pod is seen to fail", func() bool { return r.count("failing") == 1 })
	forbidden.Store(false)
	time.Sleep(2*taintPause + 300*time.Millisecond)
	if got := taintsOf(t, kube); len(got) != 1 {
		t.Fatalf("taints %v: the taint went while a pod's programs could not be attached", got)
	}
	f.plane.mu.Lock()
	f.plane.noAttach = nil
	f.plane.mu.Unlock()
	soon(t, "the startup taint is gone", func() bool { return len(taintsOf(t, kube)) == 0 })
	if on, _ := f.plane.has(12); !on {
		t.Error("the taint went before the pod had its programs")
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

// An agent that gave up waiting for the policies goes on without them, and is ready: the
// node keeps its taint until they have been read, since a pod that landed before would
// have no rules.
func TestStartupTaintWaitsForThePolicies(t *testing.T) {
	f := setup(t)
	kube := kubefake.NewSimpleClientset(nodeWith(notReady))
	var away atomic.Bool
	away.Store(true)
	dyn := policies(t)
	dyn.PrependReactor("list", "fqdnegresspolicies", func(clienttesting.Action) (bool, runtime.Object, error) {
		if away.Load() {
			return true, nil, errors.New("the policies cannot be read")
		}
		return false, nil, nil
	})
	ctx, cancel := context.WithCancel(context.Background())
	r, err := Start(ctx, f.a, RunConfig{NodeName: "node-1", Resync: 50 * time.Millisecond, StaleAfter: 200 * time.Millisecond,
		Kube: kube, Dynamic: dyn, Log: quiet(), StartupTaint: notReady})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { cancel(); r.Wait() })
	soon(t, "ready without the policies", r.Ready)
	time.Sleep(300 * time.Millisecond)
	if n := asked(kube, "get") + asked(kube, "patch"); n != 0 {
		t.Errorf("the node was asked about %d times before the policies were read", n)
	}
	away.Store(false)
	soon(t, "the startup taint is gone", func() bool { return len(taintsOf(t, kube)) == 0 })
}

// The agent may not touch nodes: the taint stays, the agent stays ready and tries again at
// each sweep, until it may.
func TestStartupTaintWithoutTheRight(t *testing.T) {
	f := setup(t)
	kube := kubefake.NewSimpleClientset(nodeWith(notReady))
	var forbidden atomic.Bool
	forbidden.Store(true)
	kube.PrependReactor("get", "nodes", func(clienttesting.Action) (bool, runtime.Object, error) {
		if forbidden.Load() {
			return true, nil, apierrors.NewForbidden(schema.GroupResource{Resource: "nodes"}, "node-1", errors.New("no"))
		}
		return false, nil, nil
	})
	ctx, cancel := context.WithCancel(context.Background())
	r, err := Start(ctx, f.a, RunConfig{NodeName: "node-1", Resync: 50 * time.Millisecond, Kube: kube, Dynamic: policies(t),
		Log: quiet(), StartupTaint: notReady})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { cancel(); r.Wait() })
	soon(t, "ready", r.Ready)
	soon(t, "the node is asked for again at a later sweep", func() bool { return asked(kube, "get") >= 3 })
	forbidden.Store(false)
	soon(t, "the startup taint is gone", func() bool {
		n, err := kube.CoreV1().Nodes().Get(context.Background(), "node-1", metav1.GetOptions{})
		return err == nil && len(n.Spec.Taints) == 0
	})
}

// A node that does not carry the taint is read once and never patched, and an agent that
// was given no taint asks nothing about nodes.
func TestNodesWithoutTheStartupTaint(t *testing.T) {
	for _, c := range []struct {
		name, taint string
		gets        int
	}{{"not tainted", notReady, 1}, {"no taint to look for", "", 0}} {
		t.Run(c.name, func(t *testing.T) {
			f := setup(t)
			kube := kubefake.NewSimpleClientset(nodeWith("node-group"))
			ctx, cancel := context.WithCancel(context.Background())
			r, err := Start(ctx, f.a, RunConfig{NodeName: "node-1", Resync: 50 * time.Millisecond, Kube: kube, Dynamic: policies(t),
				Log: quiet(), StartupTaint: c.taint})
			if err != nil {
				t.Fatal(err)
			}
			t.Cleanup(func() { cancel(); r.Wait() })
			soon(t, "ready, and the node read as often as it will be", func() bool { return r.Ready() && asked(kube, "get") == c.gets })
			time.Sleep(300 * time.Millisecond) // several sweeps
			if got := asked(kube, "get"); got != c.gets {
				t.Errorf("the node was read %d times, want %d", got, c.gets)
			}
			if got := asked(kube, "patch"); got != 0 {
				t.Errorf("the node was patched %d times, want never", got)
			}
		})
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
