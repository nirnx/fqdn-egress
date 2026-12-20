package agent

import (
	"context"
	"errors"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	kubefake "k8s.io/client-go/kubernetes/fake"

	"github.com/nirnx/fqdn-egress/internal/cni"
)

// node is a started agent on a node with two pods: shop/web-1, which the policy selects,
// and shop/other-1, which it does not.
func node(t *testing.T, f *fixture, change func(*RunConfig)) (*Runner, *kubefake.Clientset) {
	t.Helper()
	kube := kubefake.NewSimpleClientset(
		pod("shop", "web-1", "u1", map[string]string{"app": "web"}),
		pod("shop", "other-1", "u2", map[string]string{"app": "other"}))
	cfg := RunConfig{NodeName: "node-1", Resync: time.Hour, Kube: kube, Dynamic: policies(t), Log: quiet()}
	if change != nil {
		change(&cfg)
	}
	ctx, cancel := context.WithCancel(context.Background())
	r, err := Start(ctx, f.a, cfg)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { cancel(); r.Wait() })
	return r, kube
}

// refuse makes putting the programs on fail, or work again, while the agent runs.
func refuse(f *fixture, err error) {
	f.plane.mu.Lock()
	defer f.plane.mu.Unlock()
	f.plane.noAttach = err
}

func question(name, uid string) cni.Request {
	return cni.Request{Namespace: "shop", Name: name, UID: uid}
}

// answered asks in the background and returns where the answer arrives.
func answered(r *Runner, wait time.Duration, req cni.Request) <-chan cni.Response {
	out := make(chan cni.Response, 1)
	go func() {
		ctx, cancel := context.WithTimeout(context.Background(), wait)
		defer cancel()
		out <- r.Cover(ctx, req)
	}()
	return out
}

func within(t *testing.T, d time.Duration, answer <-chan cni.Response) cni.Response {
	t.Helper()
	select {
	case resp := <-answer:
		return resp
	case <-time.After(d):
		t.Fatalf("no answer within %s", d)
		return cni.Response{}
	}
}

func notYet(t *testing.T, d time.Duration, answer <-chan cni.Response) {
	t.Helper()
	select {
	case resp := <-answer:
		t.Fatalf("answered %+v before there was anything to say", resp)
	case <-time.After(d):
	}
}

func TestCover(t *testing.T) {
	f := setup(t)
	f.wires.plug("shop/web-1", 11)
	f.wires.plug("shop/other-1", 12)
	r, _ := node(t, f, nil)

	// The CNI names the interface it made; the agent took the same one for the pod's.
	req := question("web-1", "u1")
	req.Interface = "vethshop/web-1"
	if resp := within(t, 5*time.Second, answered(r, 5*time.Second, req)); resp.Result != cni.Covered || resp.Names != 2 {
		t.Errorf("a pod the policy selects: %+v", resp)
	}
	f.want(11, true, 2)
	if resp := within(t, 5*time.Second, answered(r, 5*time.Second, question("other-1", "u2"))); resp.Result != cni.Nothing {
		t.Errorf("a pod no policy selects: %+v", resp)
	}
	f.want(12, false, 0)
}

// The kubelet may be ahead of the agent: the pod is asked about before the API has shown
// it to the agent, and the answer waits for that.
func TestCoverWaitsForThePod(t *testing.T) {
	f := setup(t)
	r, kube := node(t, f, nil)
	f.wires.plug("shop/web-2", 13)

	answer := answered(r, 10*time.Second, question("web-2", "u3"))
	notYet(t, 200*time.Millisecond, answer)
	if _, err := kube.CoreV1().Pods("shop").Create(context.Background(), pod("shop", "web-2", "u3", map[string]string{"app": "web"}), metav1.CreateOptions{}); err != nil {
		t.Fatal(err)
	}
	began := time.Now()
	if resp := within(t, 5*time.Second, answer); resp.Result != cni.Covered || resp.Names != 2 {
		t.Errorf("answer %+v", resp)
	}
	// It is told of the pod, it does not come round to it.
	if took := time.Since(began); took > 400*time.Millisecond {
		t.Errorf("answered %s after the API showed the pod", took)
	}
	f.want(13, true, 2)
}

// The pod of a StatefulSet that follows another under its name: the agent still knows the
// earlier one, and says nothing about the new one on the strength of that.
func TestCoverIsAboutThePodThatIsAskedAbout(t *testing.T) {
	f := setup(t)
	f.wires.plug("shop/web-1", 11)
	r, kube := node(t, f, nil)

	answer := answered(r, 10*time.Second, question("web-1", "u9"))
	notYet(t, 200*time.Millisecond, answer)
	ctx := context.Background()
	if err := kube.CoreV1().Pods("shop").Delete(ctx, "web-1", metav1.DeleteOptions{}); err != nil {
		t.Fatal(err)
	}
	next := pod("shop", "web-1", "u9", map[string]string{"app": "other"})
	if _, err := kube.CoreV1().Pods("shop").Create(ctx, next, metav1.CreateOptions{}); err != nil {
		t.Fatal(err)
	}
	// The new pod has other labels: nothing selects it, though the old one was covered.
	if resp := within(t, 5*time.Second, answer); resp.Result != cni.Nothing {
		t.Errorf("answer %+v", resp)
	}
	soon(t, "the earlier pod's programs are gone", func() bool { on, _ := f.plane.has(11); return !on })

	// And a pod that never comes is never vouched for.
	if resp := within(t, 5*time.Second, answered(r, 300*time.Millisecond, question("web-1", "u-none"))); resp.Result != cni.Unknown || !strings.Contains(resp.Message, "not shown") {
		t.Errorf("a pod the agent never heard of: %+v", resp)
	}
}

func TestCoverWaitsForTheInterface(t *testing.T) {
	f := setup(t)
	r, _ := node(t, f, nil)

	answer := answered(r, 10*time.Second, question("web-1", "u1"))
	notYet(t, 200*time.Millisecond, answer)
	f.wires.plug("shop/web-1", 11)
	if resp := within(t, 5*time.Second, answer); resp.Result != cni.Covered {
		t.Errorf("answer %+v", resp)
	}
	f.want(11, true, 2)
}

func TestCoverSaysWhatItWaitedFor(t *testing.T) {
	f := setup(t)
	r, _ := node(t, f, nil)

	// No interface, to the end.
	resp := within(t, 5*time.Second, answered(r, 300*time.Millisecond, question("web-1", "u1")))
	if resp.Result != cni.Unknown || !strings.Contains(resp.Message, "no interface") {
		t.Errorf("with no interface: %+v", resp)
	}
	// The programs cannot be put on.
	f.wires.plug("shop/web-1", 11)
	refuse(f, errors.New("the verifier said no"))
	resp = within(t, 5*time.Second, answered(r, 300*time.Millisecond, question("web-1", "u1")))
	if resp.Result != cni.Unknown || !strings.Contains(resp.Message, "the verifier said no") {
		t.Errorf("when attaching fails: %+v", resp)
	}
	// Once they can, the pod is covered: an answer of Unknown promised nothing.
	refuse(f, nil)
	if resp := within(t, 5*time.Second, answered(r, 5*time.Second, question("web-1", "u1"))); resp.Result != cni.Covered {
		t.Errorf("after the failure passed: %+v", resp)
	}

	// The policies are not the agent's to go by.
	r.r.polMu.Lock()
	r.r.mu.Lock()
	r.r.dropped = true
	r.r.mu.Unlock()
	r.r.polMu.Unlock()
	resp = within(t, 5*time.Second, answered(r, 300*time.Millisecond, question("other-1", "u2")))
	if resp.Result != cni.Unknown || !strings.Contains(resp.Message, "policies cannot be read") {
		t.Errorf("without the policies: %+v", resp)
	}
}

// An agent that takes another interface for the pod's than the CNI made does not get
// there by waiting, and says so at once.
func TestCoverWithAnotherInterface(t *testing.T) {
	f := setup(t)
	f.wires.plug("shop/web-1", 11)
	r, _ := node(t, f, nil)

	req := question("web-1", "u1")
	req.Interface = "vlan0123456789a"
	began := time.Now()
	resp := within(t, 5*time.Second, answered(r, 5*time.Second, req))
	if resp.Result != cni.Unknown || !strings.Contains(resp.Message, "vlan0123456789a") || !strings.Contains(resp.Message, "veth-prefix") {
		t.Errorf("answer %+v", resp)
	}
	if took := time.Since(began); took > time.Second {
		t.Errorf("waited %s for what waiting does not change", took)
	}
}

// A pod that is asked about before the agent has read anything waits for its first round:
// an agent that knows no policy yet does not say that none selects the pod.
func TestCoverBeforeTheFirstRound(t *testing.T) {
	f := setup(t)
	f.wires.plug("shop/web-1", 11)
	var reachable atomic.Bool
	r, _ := node(t, f, func(cfg *RunConfig) {
		cfg.Reach = func(context.Context) error {
			if reachable.Load() {
				return nil
			}
			return errors.New("no route to the API yet")
		}
	})
	covered := answered(r, 10*time.Second, question("web-1", "u1"))
	nothing := answered(r, 10*time.Second, question("other-1", "u2"))
	notYet(t, 300*time.Millisecond, covered)
	notYet(t, 0, nothing)

	// One that gives up before that is told why.
	if resp := within(t, 5*time.Second, answered(r, 100*time.Millisecond, question("web-1", "u1"))); resp.Result != cni.Unknown || !strings.Contains(resp.Message, "has not read") {
		t.Errorf("before the first round: %+v", resp)
	}

	reachable.Store(true)
	if resp := within(t, 5*time.Second, covered); resp.Result != cni.Covered {
		t.Errorf("answer %+v", resp)
	}
	if resp := within(t, 5*time.Second, nothing); resp.Result != cni.Nothing {
		t.Errorf("answer %+v", resp)
	}
}

func TestCoverEndsWithTheAgent(t *testing.T) {
	f := setup(t)
	kube := kubefake.NewSimpleClientset(pod("shop", "web-1", "u1", map[string]string{"app": "web"}))
	ctx, cancel := context.WithCancel(context.Background())
	r, err := Start(ctx, f.a, RunConfig{NodeName: "node-1", Resync: time.Hour, Kube: kube, Dynamic: policies(t), Log: quiet()})
	if err != nil {
		t.Fatal(err)
	}
	soon(t, "ready", r.Ready)
	// What answers the plugin is given the agent's own context.
	out := make(chan cni.Response, 1)
	go func() { out <- r.Cover(ctx, question("web-1", "u1")) }()
	notYet(t, 100*time.Millisecond, out)
	cancel()
	if resp := within(t, 5*time.Second, out); resp.Result != cni.Unknown {
		t.Errorf("answer %+v", resp)
	}
	r.Wait()
}

// With the plugin, an agent whose plugin is not in the chain is not ready, and its node
// keeps the startup taint: pods that start there would not wait for it.
func TestThePluginIsPartOfBeingReady(t *testing.T) {
	f := setup(t)
	f.wires.plug("shop/web-1", 11)
	var installed atomic.Bool
	r, kube := node(t, f, func(cfg *RunConfig) {
		cfg.StartupTaint = notReady
		cfg.Installed = func() (bool, string) {
			if installed.Load() {
				return true, "/etc/cni/net.d/10-aws.conflist"
			}
			return false, "no CNI configuration yet"
		}
	})
	if _, err := kube.CoreV1().Nodes().Create(context.Background(), nodeWith(notReady, "other"), metav1.CreateOptions{}); err != nil {
		t.Fatal(err)
	}
	soon(t, "every pod gone over", r.Ready)
	if why := r.NotReady(); !strings.Contains(why, "no CNI configuration yet") {
		t.Errorf("not ready because %q", why)
	}
	r.Kick()
	time.Sleep(300 * time.Millisecond)
	if got := taintsOf(t, kube); len(got) != 2 {
		t.Fatalf("the taints are %v while the plugin is not in the chain", got)
	}

	installed.Store(true)
	r.Kick()
	soon(t, "the startup taint is gone", func() bool { return len(taintsOf(t, kube)) == 1 })
	if why := r.NotReady(); why != "" {
		t.Errorf("not ready because %q", why)
	}
}
