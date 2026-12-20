package agent

import (
	"context"
	"errors"
	"net/netip"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	corev1 "k8s.io/api/core/v1"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/types"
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
	// What a test asks after this is asked of an agent that has read its node, unless
	// the test keeps it from reading.
	if cfg.Reach == nil {
		soon(t, "the agent's first round", r.r.begun.Load)
	}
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

// looked waits until an answer has had a look, found nothing to say yet, and waits to be
// told: what happens after that is not found by its first look.
func looked(t *testing.T, r *Runner) {
	t.Helper()
	soon(t, "an answer waits to be told", func() bool {
		r.r.bell.mu.Lock()
		defer r.r.bell.mu.Unlock()
		return r.r.bell.ch != nil
	})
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
	// It is told of the pod, it does not come round to it: nothing is looked at again by
	// the clock here.
	r.r.coverPause = time.Hour
	f.wires.plug("shop/web-2", 13)

	answer := answered(r, 30*time.Second, question("web-2", "u3"))
	looked(t, r)
	notYet(t, 100*time.Millisecond, answer)
	if _, err := kube.CoreV1().Pods("shop").Create(context.Background(), pod("shop", "web-2", "u3", map[string]string{"app": "web"}), metav1.CreateOptions{}); err != nil {
		t.Fatal(err)
	}
	if resp := within(t, 10*time.Second, answer); resp.Result != cni.Covered || resp.Names != 2 {
		t.Errorf("answer %+v", resp)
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

// A sandbox that is made again for a pod has a new address, and the API shows the one of
// the sandbox before until the new one is up, which it is not before the plugin has its
// answer. The interface is the pod's by the address the CNI gave it, too.
func TestCoverGoesByTheAddressTheCNIGave(t *testing.T) {
	f := setup(t)
	r, kube := node(t, f, nil)
	ctx := context.Background()
	shows := func(addr string) {
		t.Helper()
		p := pod("shop", "web-1", "u1", map[string]string{"app": "web"})
		p.Status.PodIP = addr
		if _, err := kube.CoreV1().Pods("shop").Update(ctx, p, metav1.UpdateOptions{}); err != nil {
			t.Fatal(err)
		}
		soon(t, "the agent has the API's address "+addr, func() bool {
			obj, _, _ := r.r.pods.GetStore().GetByKey("shop/web-1")
			seen, _ := obj.(*corev1.Pod)
			return seen != nil && seen.Status.PodIP == addr
		})
	}
	round := func() bool {
		t.Helper()
		_, waiting, err := r.r.reconcile("shop/web-1")
		if err != nil {
			t.Fatal(err)
		}
		return !waiting
	}
	shows("10.0.0.5")
	// The new sandbox's interface, which the host reaches by the new address alone.
	f.wires.replug("shop/web-1", 21, "10.0.0.9")

	resp := within(t, 5*time.Second, answered(r, 300*time.Millisecond, question("web-1", "u1")))
	if resp.Result != cni.Unknown || !strings.Contains(resp.Message, "no interface") {
		t.Errorf("going by the address of the sandbox before: %+v", resp)
	}
	// The CNI's word for the sandbox of another pod of the name is nothing to this one,
	// should the API show this one by the time the question is looked at.
	r.r.turn.Lock()
	_, waiting, err := r.r.reconcileInTurn("shop/web-1", netip.MustParseAddr("10.0.0.9"), "u0")
	r.r.turn.Unlock()
	if err != nil || !waiting {
		t.Errorf("going by the address the CNI gave another pod of the name: waiting %v, error %v", waiting, err)
	}
	req := question("web-1", "u1")
	req.Address = "10.0.0.9"
	if resp := within(t, 5*time.Second, answered(r, 5*time.Second, req)); resp.Result != cni.Covered || resp.Names != 2 {
		t.Errorf("going by the address the CNI gave: %+v", resp)
	}
	f.want(21, true, 2)
	// The agent's own rounds go by it too, for as long as the API is behind.
	if !round() {
		t.Error("a round after the answer does not find the interface")
	}
	f.want(21, true, 2)

	// The API catches up: nothing changes for the pod.
	shows("10.0.0.9")
	if !round() {
		t.Error("with the API caught up the interface is not found")
	}
	f.want(21, true, 2)

	// An address that is none is none.
	req.Address = "not an address"
	if resp := within(t, 5*time.Second, answered(r, 5*time.Second, req)); resp.Result != cni.Covered {
		t.Errorf("with an address that cannot be read: %+v", resp)
	}

	// The next sandbox is made with nobody telling the agent: another interface, which the
	// host reaches by an address the API does not show yet. Nothing makes it pass for the
	// pod's until the API does.
	f.wires.replug("shop/web-1", 22, "10.0.0.13")
	if round() {
		t.Error("an interface passes for the pod's though nothing says it is")
	}
	shows("10.0.0.13")
	soon(t, "the pod's interface is found by the API's address", func() bool {
		on, names := f.plane.has(22)
		return on && names == 2
	})
}

// An interface of the pod's name is the pod's by the address the API shows, by the address
// the CNI has just given the pod's sandbox, or by the maps' record that the programs were
// put on that very interface for that very pod. Nothing else makes it pass.
func TestWhoseAnInterfaceIs(t *testing.T) {
	f := setup(t)
	at := func(addr string) *corev1.Pod {
		p := pod("shop", "web-1", "u1", nil)
		p.Status.PodIP = addr
		return p
	}
	found := func(p *corev1.Pod, sandbox string) bool {
		t.Helper()
		var given netip.Addr
		if sandbox != "" {
			given = netip.MustParseAddr(sandbox)
		}
		f.a.mu.Lock()
		defer f.a.mu.Unlock()
		_, ok, err := f.a.find(p, given)
		if err != nil {
			t.Fatal(err)
		}
		return ok
	}
	f.wires.replug("shop/web-1", 21, "10.0.0.9")

	// The API is behind the CNI: its word is the address of the sandbox before.
	if found(at("10.0.0.5"), "") {
		t.Error("an interface the host reaches by another address passes for the pod's")
	}
	if !found(at("10.0.0.5"), "10.0.0.9") {
		t.Error("not found by the address the CNI gave the sandbox")
	}
	if found(at("10.0.0.5"), "10.0.0.11") {
		t.Error("found by an address of the CNI's that the host does not reach over it")
	}
	// The API shows none, or the right one.
	if !found(at(""), "") || !found(at("10.0.0.9"), "") {
		t.Error("not found by what the API shows")
	}

	// Once the programs are on it for the pod, that is on record, and the record is what
	// counts when the API's word is old: also when it comes late, after the question, and
	// for the next agent, which was never told the CNI's.
	record := func(ifindex int, uid types.UID, carries bool) {
		f.plane.mu.Lock()
		defer f.plane.mu.Unlock()
		f.plane.owners[uint32(ifindex)] = ownerOf(uid)
		f.plane.attached[ifindex] = carries
	}
	record(21, "u1", true)
	if !found(at("10.0.0.5"), "") {
		t.Error("not found by the maps' record")
	}
	other := at("10.0.0.5")
	other.UID = "u2"
	if found(other, "") {
		t.Error("the record of one pod makes the interface pass for another of the name")
	}
	// An interface that came by the number of one that is gone carries no programs: the
	// record is of the one before.
	record(21, "u1", false)
	if found(at("10.0.0.5"), "") {
		t.Error("a record without programs makes an interface pass")
	}
	// The pod's next sandbox is another interface: no record, and nothing else for it yet.
	record(21, "u1", true)
	f.wires.replug("shop/web-1", 22, "10.0.0.13")
	if found(at("10.0.0.5"), "") {
		t.Error("the record of the interface before makes the next one pass")
	}
	if !found(at("10.0.0.13"), "") {
		t.Error("not found by the address the API shows now")
	}
}

// What the agent before put on a pod's interface stays the pod's for the agent after it,
// though the API still shows the address of the sandbox before: the answer the pod's
// plugin got holds across the agent's restart.
func TestTheNextAgentGoesByTheRecord(t *testing.T) {
	f := setup(t)
	f.a.SetPolicy(policyObject(t, webPolicy))
	web := pod("shop", "web-1", "u1", map[string]string{"app": "web"})
	web.Status.PodIP = "10.0.0.5"
	f.wires.replug("shop/web-1", 21, "10.0.0.9")
	if waiting, err := f.a.ReconcileSandbox("shop/web-1", web, netip.MustParseAddr("10.0.0.9")); waiting || err != nil {
		t.Fatalf("with the CNI's word: waiting %v, error %v", waiting, err)
	}
	f.want(21, true, 2)

	next := New(quiet(), f.plane, f.wires, f.events, nil)
	next.SetPolicy(policyObject(t, webPolicy))
	if waiting, err := next.Reconcile("shop/web-1", web); waiting || err != nil {
		t.Fatalf("the next agent: waiting %v, error %v", waiting, err)
	}
	if err := next.Sweep(map[string]bool{"shop/web-1": true}); err != nil {
		t.Fatal(err)
	}
	f.want(21, true, 2)
}

// The agent's own rounds, its sweeps and the answers to the plugin work on the same pods
// at the same time. Whatever their order, what is on a pod's interface in the end is what
// the pod's labels of now call for: an answer does not go by a pod as it was, after a
// round has gone by the pod as it is.
func TestCoverTakesTurnsWithTheRounds(t *testing.T) {
	f := setup(t)
	f.wires.plug("shop/web-1", 11)
	r, kube := node(t, f, nil)
	ctx := context.Background()
	for round := 0; round < 60; round++ {
		selected := round%2 == 0
		labels := map[string]string{"app": "other"}
		if selected {
			labels["app"] = "web"
		}
		stop := make(chan struct{})
		var busy sync.WaitGroup
		for i := 0; i < 4; i++ {
			busy.Add(1)
			go func() {
				defer busy.Done()
				for {
					select {
					case <-stop:
						return
					default:
					}
					asking, cancel := context.WithTimeout(ctx, time.Second)
					r.Cover(asking, question("web-1", "u1"))
					cancel()
				}
			}()
		}
		busy.Add(1)
		go func() {
			defer busy.Done()
			for {
				select {
				case <-stop:
					return
				default:
					r.r.sweep()
				}
			}
		}()
		if _, err := kube.CoreV1().Pods("shop").Update(ctx, pod("shop", "web-1", "u1", labels), metav1.UpdateOptions{}); err != nil {
			t.Fatal(err)
		}
		time.Sleep(3 * time.Millisecond)
		close(stop)
		busy.Wait()
		soon(t, "what is on the interface is what the pod's labels call for", func() bool {
			on, names := f.plane.has(11)
			if selected {
				return on && names == 2
			}
			return !on && names == 0
		})
	}
}

// One at a time: an answer to the plugin looks at a pod and puts its programs on with no
// round and no sweep of the agent's own in between, and they with none of its.
func TestCoverWaitsItsTurn(t *testing.T) {
	f := setup(t)
	f.wires.plug("shop/web-1", 11)
	r, kube := node(t, f, nil)
	soon(t, "the pod has its programs", func() bool { on, _ := f.plane.has(11); return on })

	// A round or a sweep is at work: the answer waits for it.
	r.r.turn.Lock()
	answer := answered(r, 30*time.Second, question("web-1", "u1"))
	notYet(t, 300*time.Millisecond, answer)
	r.r.turn.Unlock()
	if resp := within(t, 10*time.Second, answer); resp.Result != cni.Covered {
		t.Errorf("answer %+v", resp)
	}

	// And while an answer is being worked out, the pod is not gone over, nor the node.
	r.r.turn.Lock()
	swept := make(chan struct{})
	go func() { r.r.sweep(); close(swept) }()
	if _, err := kube.CoreV1().Pods("shop").Update(context.Background(), pod("shop", "web-1", "u1", map[string]string{"app": "other"}), metav1.UpdateOptions{}); err != nil {
		t.Fatal(err)
	}
	time.Sleep(300 * time.Millisecond)
	select {
	case <-swept:
		t.Error("the node was swept in the middle of an answer")
	default:
	}
	if on, names := f.plane.has(11); !on || names != 2 {
		t.Error("the pod was gone over in the middle of an answer")
	}
	r.r.turn.Unlock()
	select {
	case <-swept:
	case <-time.After(10 * time.Second):
		t.Fatal("the sweep never got its turn")
	}
	soon(t, "the pod is gone over once it is its turn", func() bool { on, names := f.plane.has(11); return !on && names == 0 })
}

// A name does not say which pod is meant when two follow each other under it, and the one
// the agent knows may be the one before: nothing is vouched for by name alone.
func TestCoverNeedsToKnowWhichPod(t *testing.T) {
	f := setup(t)
	f.wires.plug("shop/web-1", 11)
	r, _ := node(t, f, nil)
	began := time.Now()
	resp := within(t, 5*time.Second, answered(r, 30*time.Second, question("web-1", "")))
	if resp.Result != cni.Unknown || !strings.Contains(resp.Message, "K8S_POD_UID") {
		t.Errorf("answer %+v", resp)
	}
	if took := time.Since(began); took > 3*time.Second {
		t.Errorf("waited %s for what waiting does not change", took)
	}
}

// A question whose plugin stopped waiting while it waited its turn does nothing any more:
// the sandbox it was about may be on its way out.
func TestCoverDropsAQuestionThatWasWithdrawnMeanwhile(t *testing.T) {
	f := setup(t)
	f.wires.plug("shop/web-1", 11)
	r, _ := node(t, f, nil)
	if resp := within(t, 5*time.Second, answered(r, 5*time.Second, question("web-1", "u1"))); resp.Result != cni.Covered {
		t.Fatalf("to begin with: %+v", resp)
	}
	req := question("web-1", "u1")
	req.Address = "10.0.0.9"
	// The question waits behind whoever holds the policies, and is withdrawn there.
	r.r.polMu.Lock()
	ctx, cancel := context.WithCancel(context.Background())
	type result struct {
		resp  cni.Response
		final bool
	}
	got := make(chan result, 1)
	go func() {
		resp, final := r.r.coverNow(ctx, "shop/web-1", req)
		got <- result{resp, final}
	}()
	soon(t, "the question has its turn", func() bool {
		if r.r.turn.TryLock() {
			r.r.turn.Unlock()
			return false
		}
		return true
	})
	cancel()
	r.r.polMu.Unlock()
	select {
	case res := <-got:
		if res.resp.Result != cni.Unknown || !strings.Contains(res.resp.Message, "withdrawn") || !res.final {
			t.Errorf("answer %+v, final %v", res.resp, res.final)
		}
	case <-time.After(5 * time.Second):
		t.Fatal("no answer")
	}
}

// While the policies are set aside and taken up again, a pod they select is never said to
// be selected by none: the agent says it cannot say, and the pod waits.
func TestCoverWhileThePoliciesComeAndGo(t *testing.T) {
	f := setup(t)
	f.wires.plug("shop/web-1", 11)
	r, _ := node(t, f, nil)
	if resp := within(t, 5*time.Second, answered(r, 5*time.Second, question("web-1", "u1"))); resp.Result != cni.Covered {
		t.Fatalf("to begin with: %+v", resp)
	}
	stop := make(chan struct{})
	var (
		busy    sync.WaitGroup
		nothing atomic.Int64
		covered atomic.Int64
	)
	for i := 0; i < 4; i++ {
		busy.Add(1)
		go func() {
			defer busy.Done()
			for {
				select {
				case <-stop:
					return
				default:
				}
				asking, cancel := context.WithTimeout(context.Background(), 50*time.Millisecond)
				switch r.Cover(asking, question("web-1", "u1")).Result {
				case cni.Nothing:
					nothing.Add(1)
				case cni.Covered:
					covered.Add(1)
				}
				cancel()
			}
		}()
	}
	// For as long as it takes for answers to be given in between: a loop that is done
	// before anybody asked shows nothing.
	began := time.Now()
	for round := 0; round < 200 || covered.Load() < 50; round++ {
		r.r.setAside("the test sets the policies aside")
		r.r.polMu.Lock()
		r.r.restore()
		r.r.polMu.Unlock()
		r.r.enqueueAll()
		if time.Since(began) > 30*time.Second {
			t.Fatalf("%d answers in 30s of policies coming and going", covered.Load())
		}
	}
	close(stop)
	busy.Wait()
	if n := nothing.Load(); n != 0 {
		t.Errorf("%d times the agent said no policy selects a pod that one selects", n)
	}
	if resp := within(t, 5*time.Second, answered(r, 5*time.Second, question("web-1", "u1"))); resp.Result != cni.Covered {
		t.Errorf("in the end: %+v", resp)
	}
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
	notYet(t, 50*time.Millisecond, nothing)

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

// With the plugin, an agent whose plugin is not in the chain is not ready: pods that start
// on its node would not wait for it, and a rollout stops there.
func TestThePluginIsPartOfBeingReady(t *testing.T) {
	f := setup(t)
	f.wires.plug("shop/web-1", 11)
	var installed atomic.Bool
	r, _ := node(t, f, func(cfg *RunConfig) {
		cfg.Plugin = func() (bool, string) {
			return installed.Load(), "the CNI plugin is not in the node's CNI configuration: no CNI configuration yet"
		}
	})
	soon(t, "every pod gone over", r.Ready)
	if why := r.NotReady(); !strings.Contains(why, "no CNI configuration yet") {
		t.Errorf("not ready because %q", why)
	}
	installed.Store(true)
	if why := r.NotReady(); why != "" {
		t.Errorf("not ready because %q", why)
	}
}
