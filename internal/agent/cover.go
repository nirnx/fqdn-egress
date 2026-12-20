package agent

import (
	"context"
	"fmt"
	"sync"
	"time"

	corev1 "k8s.io/api/core/v1"
	"k8s.io/apimachinery/pkg/types"

	"github.com/nirnx/fqdn-egress/internal/cni"
)

// bell wakes whoever waits for the agent to learn something: a pod the API had not shown
// it yet, an interface, the end of its first round.
type bell struct {
	mu sync.Mutex
	ch chan struct{}
}

// wait returns a channel that is closed at the next ring. It is taken before the look
// that may find nothing, so that a ring between the look and the wait is not lost.
func (b *bell) wait() <-chan struct{} {
	b.mu.Lock()
	defer b.mu.Unlock()
	if b.ch == nil {
		b.ch = make(chan struct{})
	}
	return b.ch
}

func (b *bell) ring() {
	b.mu.Lock()
	defer b.mu.Unlock()
	if b.ch != nil {
		close(b.ch)
		b.ch = nil
	}
}

// covering is what is on record for a pod's name: whose interface it is, by the pod's UID,
// and whether the programs are on it.
func (a *Agent) covering(key string) (uid types.UID, link string, attached bool, names int, ok bool) {
	a.mu.Lock()
	defer a.mu.Unlock()
	st := a.state[key]
	if st == nil {
		return "", "", false, 0, false
	}
	return st.uid, st.link.Name, st.attached, st.names, true
}

// Cover answers the CNI plugin, which asks while a pod's sandbox is being made and holds
// the pod's start until it has the answer: Covered once the programs are on the pod's
// interface with its rules, Nothing when no policy selects the pod, Unknown when ctx ends
// before the agent can say either. It does what the agent's own rounds would do for the
// pod a moment later; the difference is that the pod waits for it.
//
// A policy has to be there before the pod is: a pod no policy selects yet is not held for
// one that may come.
func (r *Runner) Cover(ctx context.Context, req cni.Request) cni.Response {
	began := time.Now()
	resp := r.r.cover(ctx, req)
	took := time.Since(began)
	if m := r.r.a.metrics; m != nil {
		m.cniRequests.WithLabelValues(string(resp.Result)).Inc()
		m.cniSeconds.Observe(took.Seconds())
	}
	log := r.r.cfg.Log.With("pod", req.Namespace+"/"+req.Name, "interface", req.Interface, "after", took.Round(time.Millisecond).String())
	if resp.Result == cni.Unknown {
		log.Warn("the CNI plugin asked about a pod and the agent could not say that it is ready", "reason", resp.Message)
	} else {
		log.Debug("answered the CNI plugin", "result", string(resp.Result), "names", resp.Names)
	}
	return resp
}

func (r *runner) cover(ctx context.Context, req cni.Request) cni.Response {
	key := req.Namespace + "/" + req.Name
	// What the agent waits for rings the bell. The pauses are for what does not, and grow:
	// a reconcile that fails is not tried four hundred times in the plugin's ten seconds.
	pause := 10 * time.Millisecond
	for {
		news := r.bell.wait()
		resp, final := r.coverNow(key, req)
		if final {
			return resp
		}
		timer := time.NewTimer(pause)
		select {
		case <-ctx.Done():
			timer.Stop()
			return resp
		case <-news:
			timer.Stop()
		case <-timer.C:
			pause = min(2*pause, 500*time.Millisecond)
		}
	}
}

// coverNow has one look. final is false while waiting may change the answer.
func (r *runner) coverNow(key string, req cni.Request) (resp cni.Response, final bool) {
	unknown := func(format string, args ...any) cni.Response {
		return cni.Response{Result: cni.Unknown, Message: fmt.Sprintf(format, args...)}
	}
	if !r.begun.Load() {
		return unknown("the agent has not read the node's pods and the policies yet"), false
	}
	r.mu.Lock()
	dropped := r.dropped
	r.mu.Unlock()
	if dropped {
		return unknown("the policies cannot be read"), false
	}
	mine := func(pod *corev1.Pod) bool {
		return pod != nil && (req.UID == "" || string(pod.UID) == req.UID)
	}
	// The kubelet and the agent hear of a pod from the same API. The agent is rarely the
	// later of the two, but nothing says it cannot be.
	obj, _, _ := r.pods.GetStore().GetByKey(key)
	if pod, _ := obj.(*corev1.Pod); !mine(pod) {
		return unknown("the API has not shown the agent this pod yet"), false
	}
	pod, waiting, err := r.reconcile(key)
	if !mine(pod) {
		return unknown("the API has not shown the agent this pod yet"), false
	}
	if err != nil {
		return unknown("%v", err), false
	}
	want := ""
	if r.cfg.Watcher != nil {
		want = r.cfg.Watcher.Expected(req.Namespace, req.Name)
	}
	// An agent that looks for other names than the CNI gives will not find the interface
	// by waiting.
	mismatch := func(found string) (cni.Response, bool) {
		return unknown("the CNI made the interface %s for the pod, and the agent takes %s for it: is its -veth-prefix the VPC CNI's?", req.Interface, found), true
	}
	if waiting {
		if req.Interface != "" && want != "" && req.Interface != want {
			return mismatch(want)
		}
		return unknown("policies select the pod, and the host has no interface the agent takes for the pod's"), false
	}
	uid, link, attached, names, ok := r.a.covering(key)
	switch {
	case !ok:
		return cni.Response{Result: cni.Nothing}, true
	case uid != pod.UID:
		return unknown("the interface is still on record for an earlier pod of this name"), false
	case !attached:
		return unknown("the programs are not on the pod's interface"), false
	case req.Interface != "" && link != req.Interface:
		return mismatch(link)
	}
	return cni.Response{Result: cni.Covered, Names: names}, true
}

// Missed takes the notes the CNI plugin left about pods it let start without the agent's
// word.
func (r *Runner) Missed(notes []cni.Missed) {
	for _, n := range notes {
		if m := r.r.a.metrics; m != nil {
			m.cniMissed.Inc()
		}
		r.r.cfg.Log.Warn("a pod started without the agent's word: what only a name allows it was refused until its programs were on, and is until its next DNS lookup after that",
			"pod", n.Namespace+"/"+n.Name, "uid", n.UID, "at", n.Time.Format(time.RFC3339), "reason", n.Reason)
	}
}

// Kick has the agent look again at whether it covers its node, for the startup taint. For
// what changes outside the agent's own rounds: the CNI plugin getting into the node's CNI
// configuration.
func (r *Runner) Kick() { r.r.kick() }

// NotReady says why the agent is not ready, or nothing when it is: every pod of the node
// gone over once without an error, and, with the CNI plugin, the plugin in the node's CNI
// configuration.
func (r *Runner) NotReady() string {
	if !r.r.ready.Load() {
		return "the node's pods have not all been gone over without an error yet"
	}
	if r.r.cfg.Installed != nil {
		if ok, why := r.r.cfg.Installed(); !ok {
			return "the CNI plugin is not in the node's CNI configuration: " + why
		}
	}
	return ""
}
