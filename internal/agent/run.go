package agent

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net"
	"net/http"
	"net/netip"
	"sync"
	"sync/atomic"
	"time"

	"github.com/prometheus/client_golang/prometheus/promhttp"
	corev1 "k8s.io/api/core/v1"
	apierrors "k8s.io/apimachinery/pkg/api/errors"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/apis/meta/v1/unstructured"
	"k8s.io/apimachinery/pkg/fields"
	"k8s.io/apimachinery/pkg/types"
	"k8s.io/client-go/dynamic"
	"k8s.io/client-go/dynamic/dynamicinformer"
	"k8s.io/client-go/informers"
	"k8s.io/client-go/kubernetes"
	"k8s.io/client-go/tools/cache"
	"k8s.io/client-go/util/retry"
	"k8s.io/client-go/util/workqueue"

	"github.com/nirnx/fqdn-egress/internal/policy"
)

// LinkEvent is an interface of the host that appeared, changed or went.
type LinkEvent struct {
	Name  string
	Index int
	Gone  bool
}

// LinkWatcher tells the agent about the host's interfaces as they come and go, so that a
// new pod does not wait for the next resync.
type LinkWatcher interface {
	// Expected is the name a pod's interface should have, or "" when there is no telling.
	Expected(namespace, name string) string
	// Watch calls f for every change until ctx ends. It calls up(true) once the watch is
	// in place, and each time it is again after a break: changes may have been missed
	// before that. It calls up(false) when the watch broke.
	Watch(ctx context.Context, f func(LinkEvent), up func(bool))
}

type RunConfig struct {
	NodeName string
	// Resync is how often every pod is gone over again and the maps are swept.
	Resync time.Duration
	// StaleAfter is how long the policies that were last read stay in force while the API
	// cannot be asked for them: no CRD, no permission, no API server. After that no pod has
	// rules until the policies can be read again. Zero keeps them for as long as it takes.
	StaleAfter time.Duration
	Kube       kubernetes.Interface
	Dynamic    dynamic.Interface
	Watcher    LinkWatcher // nil: pods are picked up from the API's events and at each resync
	Log        *slog.Logger

	// Reach makes one new connection to the API and says whether it was answered. Given
	// it, the agent asks the API nothing until one is: on a node that has just joined, the
	// Service address the agent talks to leads nowhere until kube-proxy has written its
	// rules, a connection opened before that is never answered, and the client would wait
	// half a minute for it before it tried another. Nil: the API is asked at once.
	Reach func(context.Context) error
	// StartupTaint is the key of a taint the agent takes off its own node once it is ready
	// and watching for new pods, so that nodes which join with that taint take no pod
	// before the agent can put its programs on it. Empty: the node is left as it is.
	StartupTaint string
	// Installed reports whether the CNI plugin is in the node's CNI configuration, and if
	// not, why. Given it, the agent is not ready and the startup taint stays until it is:
	// the plugin is what holds a pod's start for the agent. Nil: there is no plugin.
	Installed func() (bool, string)

	// reachFor stands in for reachPatience in tests.
	reachFor time.Duration
}

const sweepKey = "\x00sweep"

// How long one attempt to reach the API may take, and the pause before the next. Each is a
// connection of its own: the answer to an earlier one never comes.
const (
	reachTimeout = 500 * time.Millisecond
	reachPause   = 200 * time.Millisecond
	// For how long the agent asks with connections of its own alone. Then the API is read
	// the client's way, with the client's patience: whatever keeps these short attempts from
	// being answered (a slow resolver, a name with several addresses of which the first is
	// dead) must not keep the agent from an API its client would reach.
	reachPatience = 15 * time.Second
	// The pause after the node could not be read or patched, before it is tried again.
	taintPause = time.Second
)

// settled is how long the watch on the policies has to go without failing before it counts
// as working again when nothing else says so. The reflector tries again at least once a
// minute.
const settled = 3 * time.Minute

type runner struct {
	a        *Agent
	cfg      RunConfig
	ctx      context.Context
	pods     cache.SharedIndexInformer
	policies cache.SharedIndexInformer
	queue    workqueue.TypedRateLimitingInterface[string]
	ready    atomic.Bool
	done     chan struct{}
	// begun: the agent has gone over the node once, so it holds the policies and knows
	// the node's pods. bell rings for whoever waits to hear of a pod or an interface.
	begun atomic.Bool
	bell  bell
	// turn is held for one reconcile of a pod, from reading the pod to the last note about
	// it, and for one sweep, from listing the pods to the end. Two things reconcile: the
	// worker, and the answer to the CNI plugin. Whichever reads the pod reads it as the
	// API has it by then, so the one that comes later never goes by an older pod than the
	// one before it, and a sweep never takes away what was put on a pod it had not
	// listed yet.
	turn sync.Mutex

	// The startup taint. watching: the watch on the host's interfaces is in place, so the
	// interface of a pod that lands on the node now is seen. working: the worker has a pod
	// or a sweep in hand. untainted: the node carries the taint no more, or never did.
	// taintKick asks for another look, and policiesRead says the policies have been read
	// once.
	watching     atomic.Bool
	working      atomic.Int32
	untainted    atomic.Bool
	taintKick    chan struct{}
	policiesRead func() bool

	mu       sync.Mutex
	expected map[string]string    // interface name → pod
	waiting  map[string]bool      // pods with rules and no interface yet
	appeared map[string]time.Time // interface name → first seen
	failing  map[string]bool      // pods whose last reconcile failed
	swept    bool                 // the last sweep went through

	// polMu is held while the agent's policies are changed from what the informer holds:
	// one event's change, or all of them at once. A whole replacement that read the
	// informer's store before an event and wrote after it would undo the event.
	polMu sync.Mutex
	// coverPause, if set, is the time between two looks of an answer to the CNI plugin
	// that nothing woke. Tests set it, to see what does the waking.
	coverPause time.Duration

	// The watch on the policies: when it began to fail, when it last did, what it had
	// read by then, and whether the policies were set aside for it.
	failedSince time.Time
	failedLast  time.Time
	failedAt    string
	dropped     bool
}

// Runner is a started agent.
type Runner struct{ r *runner }

// Ready reports that every pod of the node has been gone over and the maps swept, once,
// without anything failing.
func (r *Runner) Ready() bool { return r.r.ready.Load() }

// Wait returns when the agent has stopped working, after its context ended: from then on
// nothing of it touches the programs or their maps.
func (r *Runner) Wait() { <-r.r.done }

// trimPod keeps what the agent reads of a pod.
func trimPod(obj any) (any, error) {
	pod, ok := obj.(*corev1.Pod)
	if !ok {
		return obj, nil
	}
	return &corev1.Pod{
		ObjectMeta: metav1.ObjectMeta{Name: pod.Name, Namespace: pod.Namespace, UID: pod.UID,
			ResourceVersion: pod.ResourceVersion, Labels: pod.Labels, DeletionTimestamp: pod.DeletionTimestamp},
		Spec:   corev1.PodSpec{NodeName: pod.Spec.NodeName, HostNetwork: pod.Spec.HostNetwork},
		Status: corev1.PodStatus{Phase: pod.Status.Phase, PodIP: pod.Status.PodIP},
	}, nil
}

// Start begins watching and returns at once: the caches are filled as soon as the API can
// be reached. The agent works until ctx ends; the returned Runner says when it is ready and
// when it has stopped.
func Start(ctx context.Context, a *Agent, cfg RunConfig) (*Runner, error) {
	if cfg.NodeName == "" {
		return nil, errors.New("the node's name is not set")
	}
	if cfg.Resync <= 0 {
		return nil, errors.New("the resync period must be more than zero")
	}
	r := &runner{
		a:   a,
		cfg: cfg,
		ctx: ctx,
		queue: workqueue.NewTypedRateLimitingQueueWithConfig(
			workqueue.NewTypedItemExponentialFailureRateLimiter[string](200*time.Millisecond, 30*time.Second),
			workqueue.TypedRateLimitingQueueConfig[string]{Name: "pods"}),
		done:      make(chan struct{}),
		taintKick: make(chan struct{}, 1),
		expected:  map[string]string{},
		waiting:   map[string]bool{},
		appeared:  map[string]time.Time{},
		failing:   map[string]bool{},
	}

	factory := informers.NewSharedInformerFactoryWithOptions(cfg.Kube, 0,
		informers.WithTweakListOptions(func(o *metav1.ListOptions) {
			o.FieldSelector = fields.OneTermEqualSelector("spec.nodeName", cfg.NodeName).String()
		}),
		informers.WithTransform(trimPod))
	r.pods = factory.Core().V1().Pods().Informer()
	podHandler, err := r.pods.AddEventHandler(cache.ResourceEventHandlerFuncs{
		AddFunc:    r.podChanged,
		UpdateFunc: func(_, obj any) { r.podChanged(obj) },
		DeleteFunc: r.podChanged,
	})
	if err != nil {
		return nil, err
	}

	r.policies = dynamicinformer.NewDynamicSharedInformerFactory(cfg.Dynamic, 0).ForResource(policy.GVR).Informer()
	if err := r.policies.SetWatchErrorHandler(r.policiesFailed); err != nil {
		return nil, err
	}
	policyHandler, err := r.policies.AddEventHandler(cache.ResourceEventHandlerFuncs{
		AddFunc:    func(obj any) { r.policyChanged(obj, false) },
		UpdateFunc: func(_, obj any) { r.policyChanged(obj, false) },
		DeleteFunc: func(obj any) { r.policyChanged(obj, true) },
	})
	if err != nil {
		return nil, err
	}
	r.policiesRead = policyHandler.HasSynced

	probed := make(chan struct{})
	go func() {
		reached := r.reach()
		close(probed)
		if !reached {
			return
		}
		go r.pods.Run(ctx.Done())
		r.policies.Run(ctx.Done())
	}()
	go func() {
		defer close(r.done)
		defer func() { <-probed }()
		defer r.queue.ShutDown()
		// The time the agent gives the API to be read counts from here, for the pods as
		// for the policies: with neither, it does not even know whose rules it guards.
		var limit <-chan time.Time
		if cfg.StaleAfter > 0 {
			t := time.NewTimer(cfg.StaleAfter)
			defer t.Stop()
			limit = t.C
		}
		expired := false
		if !r.await(podHandler.HasSynced, limit) {
			if ctx.Err() != nil {
				return
			}
			expired = true
			r.setAside("the pods of this node could not be read in time: what an earlier agent left is taken away, and no pod has rules until they can")
			// With no pod known, everything an earlier agent left is nobody's.
			if err := a.Sweep(map[string]bool{}); err != nil {
				cfg.Log.Error("sweeping", "error", err)
			}
			if !r.await(podHandler.HasSynced, nil) {
				return
			}
		}
		if !r.waitForPolicies(policyHandler.HasSynced, limit, expired) {
			return
		}
		// Once over everything before anything is swept: an interface that still carries an
		// earlier run's programs belongs to a pod that is about to claim it.
		for _, key := range r.pods.GetStore().ListKeys() {
			if ctx.Err() != nil {
				return
			}
			r.reconcile(key)
		}
		r.sweep()
		cfg.Log.Info("went over the node", "node", cfg.NodeName, "pods", len(r.pods.GetStore().ListKeys()), "ready", r.ready.Load())
		r.begun.Store(true)
		r.bell.ring()

		var workers sync.WaitGroup
		defer workers.Wait()
		workers.Add(1)
		go func() {
			defer workers.Done()
			r.work()
		}()
		if cfg.Watcher != nil {
			workers.Add(1)
			go func() {
				defer workers.Done()
				cfg.Watcher.Watch(ctx, r.linkChanged, func(up bool) {
					if !up {
						r.watching.Store(false)
						return
					}
					r.enqueueAll()
					// Only with the watch in place may pods land here: the interface of one
					// that is scheduled the moment the taint goes is seen when it appears.
					r.watching.Store(true)
					r.kick()
				})
			}()
		} else {
			r.watching.Store(true)
		}
		if cfg.StartupTaint != "" {
			workers.Add(1)
			go func() {
				defer workers.Done()
				r.untainter()
			}()
			r.kick()
		}
		ticker := time.NewTicker(cfg.Resync)
		defer ticker.Stop()
		for {
			select {
			case <-ctx.Done():
				r.queue.ShutDown()
				return
			case <-ticker.C:
				r.checkPolicies()
				r.enqueueAll()
				r.queue.Add(sweepKey)
			}
		}
	}()
	return &Runner{r: r}, nil
}

// await waits for an informer's first read, until limit fires (nil: for as long as it
// takes) or the agent stops. The agent has not begun its rounds while it waits, and that
// may be for ever: what says for how long the policies have been unreadable is kept here
// meanwhile. It reports whether the read came.
func (r *runner) await(synced func() bool, limit <-chan time.Time) bool {
	look := time.NewTicker(100 * time.Millisecond)
	defer look.Stop()
	for !synced() {
		select {
		case <-r.ctx.Done():
			return false
		case <-limit:
			return false
		case <-look.C:
			r.reportStale(time.Now())
		}
	}
	return true
}

// setAside makes the agent go on without policies, as it does when they cannot be read
// for longer than it was told to trust the last it saw. It does nothing when synced, if
// given, says they have been read after all: the last of them may arrive at any moment,
// and what has arrived is not thrown away. It reports whether they were set aside.
func (r *runner) setAside(why string, synced ...func() bool) bool {
	r.polMu.Lock()
	defer r.polMu.Unlock()
	for _, s := range synced {
		// Under polMu no event is being taken in: if they count as read, every one has been.
		if s() {
			return false
		}
	}
	r.mu.Lock()
	was := r.dropped
	r.dropped = true
	r.mu.Unlock()
	if !was {
		r.cfg.Log.Error(why, "after", r.cfg.StaleAfter.String())
	}
	r.a.ReplacePolicies(nil)
	return true
}

// waitForPolicies waits until the policies have been read once. With StaleAfter set it
// gives up when limit fires, or at once when it has fired already (expired), and goes on
// with none, so that what an earlier run left in force does not outlive policies nobody can
// read by more than that. It returns false when the agent is stopping.
func (r *runner) waitForPolicies(synced func() bool, limit <-chan time.Time, expired bool) bool {
	if expired {
		closed := make(chan time.Time)
		close(closed)
		limit = closed
	}
	if synced() || r.await(synced, limit) {
		r.checkPolicies()
		return true
	}
	if r.ctx.Err() != nil {
		return false
	}
	if !r.setAside("the FQDNEgressPolicy objects could not be read in time: no pod has rules until they can", synced) {
		r.checkPolicies()
	}
	return true
}

// policiesFailed is told every time the watch on the policies ends. Most ends are how a
// watch goes: the server closes it and it is opened again.
func (r *runner) policiesFailed(_ *cache.Reflector, err error) {
	if err == nil || errors.Is(err, io.EOF) || errors.Is(err, io.ErrUnexpectedEOF) ||
		apierrors.IsResourceExpired(err) || apierrors.IsGone(err) || r.ctx.Err() != nil {
		return
	}
	r.cfg.Log.Error("cannot read the FQDNEgressPolicy objects: is the CRD installed, and may the agent list them?", "error", err)
	if r.a.metrics != nil {
		r.a.metrics.policyErrors.Inc()
	}
	now := time.Now()
	read := r.policies.LastSyncResourceVersion()
	r.mu.Lock()
	// The first failure, or the first since something was read: the count begins here.
	if r.failedSince.IsZero() || read != r.failedAt {
		r.failedSince = now
	}
	r.failedLast = now
	r.failedAt = read
	r.mu.Unlock()
}

// checkPolicies sets the policies aside when they could not be read for longer than
// StaleAfter, and takes them up again when they can.
func (r *runner) checkPolicies() {
	// Decided and done with no event of the informer taken in between: an event that
	// arrives meanwhile shows in what the informer last read, and waits its turn.
	r.polMu.Lock()
	defer r.polMu.Unlock()
	now := time.Now()
	r.mu.Lock()
	failing := !r.failedSince.IsZero()
	if failing && (r.policies.LastSyncResourceVersion() != r.failedAt || now.Sub(r.failedLast) > settled) {
		// It has read something since it last failed, or has stopped failing.
		failing = false
		r.failedSince, r.failedLast = time.Time{}, time.Time{}
	}
	stale := time.Duration(0)
	if failing {
		stale = now.Sub(r.failedSince)
	}
	drop := failing && !r.dropped && r.cfg.StaleAfter > 0 && stale > r.cfg.StaleAfter
	restore := !failing && r.dropped && r.policies.HasSynced()
	if drop {
		r.dropped = true
	}
	r.mu.Unlock()

	if r.a.metrics != nil {
		r.a.metrics.policyStale.Set(stale.Seconds())
	}
	switch {
	case drop:
		r.cfg.Log.Error("the FQDNEgressPolicy objects could not be read for too long: no pod has rules until they can", "for", stale.Round(time.Second).String())
		r.a.ReplacePolicies(nil)
	case restore:
		r.restore()
	}
}

// reportStale says for how long the policies have been unreadable, as of now.
func (r *runner) reportStale(now time.Time) {
	read := ""
	if r.policies != nil {
		read = r.policies.LastSyncResourceVersion()
	}
	r.mu.Lock()
	stale := time.Duration(0)
	// Not while something has been read since the last failure: the policies are not what
	// the agent is waiting for then.
	if !r.failedSince.IsZero() && read == r.failedAt {
		stale = now.Sub(r.failedSince)
	}
	r.mu.Unlock()
	if r.a.metrics != nil {
		r.a.metrics.policyStale.Set(stale.Seconds())
	}
}

// restore takes up the policies again after they were set aside: all the informer holds.
// It reports whether they had been set aside. The caller holds polMu, so no event of the
// informer is taken in between the reading of its store and the replacement: an event from
// before is in the store already, and one from after is taken in after.
func (r *runner) restore() bool {
	r.mu.Lock()
	was := r.dropped
	r.dropped = false
	if was {
		r.failedSince, r.failedLast = time.Time{}, time.Time{}
	}
	r.mu.Unlock()
	if !was {
		return false
	}
	var list []*unstructured.Unstructured
	for _, obj := range r.policies.GetStore().List() {
		if u, ok := obj.(*unstructured.Unstructured); ok {
			list = append(list, u)
		}
	}
	r.cfg.Log.Info("the FQDNEgressPolicy objects can be read again", "policies", len(list))
	r.a.ReplacePolicies(list)
	return true
}

func (r *runner) podChanged(obj any) {
	key, err := cache.DeletionHandlingMetaNamespaceKeyFunc(obj)
	if err != nil {
		return
	}
	if r.cfg.Watcher != nil {
		if namespace, name, err := cache.SplitMetaNamespaceKey(key); err == nil {
			if want := r.cfg.Watcher.Expected(namespace, name); want != "" {
				r.mu.Lock()
				r.expected[want] = key
				r.mu.Unlock()
			}
		}
	}
	r.queue.Add(key)
	r.bell.ring()
}

func (r *runner) policyChanged(obj any, deleted bool) {
	if gone, ok := obj.(cache.DeletedFinalStateUnknown); ok {
		obj = gone.Obj
	}
	u, ok := obj.(*unstructured.Unstructured)
	if !ok {
		return
	}
	r.polMu.Lock()
	// An event says the policies can be read: if they were set aside, all of them come back
	// with it, not this one alone.
	all := r.restore()
	if !all {
		if deleted {
			r.a.DeletePolicy(u.GetNamespace(), u.GetName())
		} else {
			r.a.SetPolicy(u)
		}
	}
	r.polMu.Unlock()
	keys, err := r.pods.GetIndexer().IndexKeys(cache.NamespaceIndex, u.GetNamespace())
	if err != nil || all {
		r.enqueueAll()
		return
	}
	for _, key := range keys {
		r.queue.Add(key)
	}
}

func (r *runner) linkChanged(ev LinkEvent) {
	r.mu.Lock()
	key, known := r.expected[ev.Name]
	var waiting []string
	if ev.Gone {
		delete(r.appeared, ev.Name)
	} else {
		if _, seen := r.appeared[ev.Name]; !seen && (known || len(r.waiting) > 0) {
			r.appeared[ev.Name] = time.Now()
		}
		if !known {
			// No telling whose it is: whoever waits for an interface looks again.
			for k := range r.waiting {
				waiting = append(waiting, k)
			}
		}
	}
	r.mu.Unlock()

	if known {
		r.queue.Add(key)
	} else if ev.Gone {
		if key, ok := r.a.podOf(ev.Index); ok {
			r.queue.Add(key)
		}
	}
	for _, k := range waiting {
		r.queue.Add(k)
	}
	r.bell.ring()
}

func (r *runner) enqueueAll() {
	for _, key := range r.pods.GetStore().ListKeys() {
		r.queue.Add(key)
	}
}

func (r *runner) work() {
	for {
		key, shutdown := r.queue.Get()
		if shutdown {
			return
		}
		r.working.Add(1)
		// What is still queued when the agent stops is left for the next one.
		if r.ctx.Err() == nil {
			if key == sweepKey {
				r.sweep()
			} else {
				r.reconcile(key)
			}
		}
		r.queue.Done(key)
		r.working.Add(-1)
		r.kick()
	}
}

// reconcile brings a pod to what the API and the policies say now, and returns the pod it
// went by (nil: gone) with what Agent.Reconcile said.
func (r *runner) reconcile(key string) (pod *corev1.Pod, waiting bool, err error) {
	r.turn.Lock()
	defer r.turn.Unlock()
	return r.reconcileInTurn(key)
}

// reconcileInTurn is reconcile for a caller that holds turn.
func (r *runner) reconcileInTurn(key string) (pod *corev1.Pod, waiting bool, err error) {
	if obj, exists, _ := r.pods.GetStore().GetByKey(key); exists {
		pod, _ = obj.(*corev1.Pod)
	}
	_, had := r.a.linkOf(key)
	waiting, err = r.a.Reconcile(key, pod)
	link, has := r.a.linkOf(key)

	r.mu.Lock()
	if waiting {
		r.waiting[key] = true
	} else {
		delete(r.waiting, key)
	}
	if err != nil {
		r.failing[key] = true
	} else {
		delete(r.failing, key)
	}
	if pod == nil && r.cfg.Watcher != nil {
		if namespace, name, err := cache.SplitMetaNamespaceKey(key); err == nil {
			if want := r.cfg.Watcher.Expected(namespace, name); r.expected[want] == key {
				delete(r.expected, want)
			}
		}
	}
	if has && !had {
		if at, ok := r.appeared[link.Name]; ok && r.a.metrics != nil {
			r.a.metrics.attach.Observe(time.Since(at).Seconds())
		}
	}
	if has {
		delete(r.appeared, link.Name)
	}
	r.mu.Unlock()

	switch {
	case err != nil:
		r.cfg.Log.Error("reconciling a pod", "pod", key, "error", err)
		r.queue.AddRateLimited(key)
	case waiting:
		r.queue.Forget(key)
		r.queue.AddAfter(key, 5*time.Second)
	default:
		r.queue.Forget(key)
	}
	return pod, waiting, err
}

func (r *runner) sweep() {
	r.turn.Lock()
	defer r.turn.Unlock()
	known := map[string]bool{}
	for _, key := range r.pods.GetStore().ListKeys() {
		known[key] = true
	}
	err := r.a.Sweep(known)
	if err != nil {
		r.cfg.Log.Error("sweeping", "error", err)
	}
	r.mu.Lock()
	r.swept = err == nil
	// Interfaces that came and went without becoming a pod's.
	for name, at := range r.appeared {
		if time.Since(at) > 10*time.Minute {
			delete(r.appeared, name)
		}
	}
	clean := r.swept && len(r.failing) == 0
	r.mu.Unlock()
	// Ready from the first time nothing is failing: a rollout does not move on to the
	// next node while this one has a pod whose rules or programs could not be put right.
	// An agent that looks for the wrong interface names fails for every pod that has an
	// address, so it does not get past the first node either.
	if clean && r.ready.CompareAndSwap(false, true) {
		r.cfg.Log.Info("ready", "node", r.cfg.NodeName)
	}
}

// reach waits until the API answers a connection, trying a new one each time, and reports
// whether the API may be read now: it does not when the agent was stopped meanwhile. After
// reachPatience without an answer it says yes all the same, and the client finds out in its
// own way. The time the agent was given to read the API (StaleAfter) runs meanwhile, and
// what says for how long the policies have been unreadable counts from the first attempt.
func (r *runner) reach() bool {
	if r.cfg.Reach == nil {
		return true
	}
	patience := r.cfg.reachFor
	if patience <= 0 {
		patience = reachPatience
	}
	began := time.Now()
	for attempt := 1; ; attempt++ {
		ctx, cancel := context.WithTimeout(r.ctx, reachTimeout)
		err := r.cfg.Reach(ctx)
		cancel()
		if err == nil {
			if attempt > 1 {
				r.cfg.Log.Info("the API answers", "after", time.Since(began).Round(time.Millisecond).String(), "attempts", attempt)
			}
			return true
		}
		if r.ctx.Err() != nil {
			return false
		}
		now := time.Now()
		r.mu.Lock()
		if r.failedSince.IsZero() {
			r.failedSince = began
		}
		r.failedLast = now
		r.failedAt = r.policies.LastSyncResourceVersion()
		r.mu.Unlock()
		if now.Sub(began) >= patience {
			r.cfg.Log.Warn("the API has not answered a connection of the agent's own; it is read the client's way from here, which can take half a minute to notice that it answers",
				"for", now.Sub(began).Round(time.Millisecond).String(), "attempts", attempt, "error", err)
			return true
		}
		if attempt == 1 {
			r.cfg.Log.Info("the API does not answer yet, nothing is read until it does: on a node that has just joined, its Service address works only once kube-proxy has written its rules",
				"error", err)
		}
		select {
		case <-r.ctx.Done():
			return false
		case <-time.After(reachPause):
		}
	}
}

// kick asks for another look at the startup taint. It costs nothing once the taint is gone
// or when there is none to look for.
func (r *runner) kick() {
	if r.cfg.StartupTaint == "" || r.untainted.Load() {
		return
	}
	select {
	case r.taintKick <- struct{}{}:
	default:
	}
}

// covers reports that a pod which lands on the node now would be covered: the agent has
// been ready, the watch on the interfaces is in place, the policies have been read and are
// in force, the worker has nothing in hand or waiting (a pod that a changed policy now
// selects is among what waits), and as of its last look no pod's programs or rules are
// missing.
func (r *runner) covers() bool {
	if !r.ready.Load() || !r.watching.Load() || !r.policiesRead() || r.queue.Len() > 0 || r.working.Load() > 0 {
		return false
	}
	// With the plugin, it is the plugin that holds a pod's start for the agent: the node
	// takes pods once it is in the chain.
	if r.cfg.Installed != nil {
		if ok, _ := r.cfg.Installed(); !ok {
			return false
		}
	}
	r.mu.Lock()
	defer r.mu.Unlock()
	return r.swept && !r.dropped && len(r.failing) == 0 && len(r.waiting) == 0
}

// untainter takes the startup taint off the node when the agent covers it, looking again
// each time it is kicked: whenever the worker has put down a pod or a sweep, and when the
// watch on the interfaces is in place. It asks the API on its own time, not the worker's,
// and after a failure not before taintPause has passed.
func (r *runner) untainter() {
	for {
		select {
		case <-r.ctx.Done():
			return
		case <-r.taintKick:
		}
		if !r.covers() {
			continue
		}
		if r.untaint() {
			r.untainted.Store(true)
			return
		}
		// Kicks come as fast as pods are gone over: the API is not asked that fast.
		select {
		case <-r.ctx.Done():
			return
		case <-time.After(taintPause):
		}
	}
}

// untaint takes the startup taint off this node and reports whether the node is without it
// now: a node that never carried it (a pool that does not set it, an agent that was
// restarted) is left as it is. Other taints stay; the node is changed only as it was read,
// so that what another controller changed meanwhile is not undone, and only if the agent
// still covers the node once it has been read. It is done once by each agent: a taint that
// is put back later stays until the agent is started again.
func (r *runner) untaint() bool {
	key := r.cfg.StartupTaint
	ctx, cancel := context.WithTimeout(r.ctx, 5*time.Second)
	defer cancel()
	nodes := r.cfg.Kube.CoreV1().Nodes()
	removed, stale := false, false
	err := retry.RetryOnConflict(retry.DefaultBackoff, func() error {
		stale = false
		node, err := nodes.Get(ctx, r.cfg.NodeName, metav1.GetOptions{})
		if err != nil {
			return err
		}
		kept := make([]corev1.Taint, 0, len(node.Spec.Taints))
		for _, t := range node.Spec.Taints {
			if t.Key != key {
				kept = append(kept, t)
			}
		}
		if len(kept) == len(node.Spec.Taints) {
			return nil
		}
		// Reading the node took time: what was true of the agent before may not be now.
		if !r.covers() {
			stale = true
			return nil
		}
		// The taints are one list that a patch replaces whole: with the version it was
		// read at, the API refuses the patch if anything changed in between.
		patch, err := json.Marshal(map[string]any{
			"metadata": map[string]any{"resourceVersion": node.ResourceVersion},
			"spec":     map[string]any{"taints": kept},
		})
		if err != nil {
			return err
		}
		if _, err := nodes.Patch(ctx, r.cfg.NodeName, types.MergePatchType, patch, metav1.PatchOptions{}); err != nil {
			return err
		}
		removed = true
		return nil
	})
	if err != nil {
		if r.ctx.Err() == nil {
			r.cfg.Log.Error("cannot take the startup taint off the node, which takes no pod until it is gone: may the agent get and patch nodes?",
				"node", r.cfg.NodeName, "taint", key, "error", err)
		}
		return false
	}
	if stale {
		// Left on: the next kick looks again.
		return false
	}
	if removed {
		r.cfg.Log.Info("took the startup taint off the node", "node", r.cfg.NodeName, "taint", key)
	}
	return true
}

// linkOf is the interface a pod's programs are on.
func (a *Agent) linkOf(key string) (Link, bool) {
	a.mu.Lock()
	defer a.mu.Unlock()
	if st := a.state[key]; st != nil && st.attached {
		return st.link, true
	}
	return Link{}, false
}

// podOf is the pod that has an interface.
func (a *Agent) podOf(ifindex int) (string, bool) {
	a.mu.Lock()
	defer a.mu.Unlock()
	key, ok := a.owners[ifindex]
	return key, ok
}

// loopback reports whether a request came from the node itself.
func loopback(req *http.Request) bool {
	ap, err := netip.ParseAddrPort(req.RemoteAddr)
	return err == nil && ap.Addr().Unmap().IsLoopback()
}

// Serve answers /metrics, /healthz, /readyz and /status until ctx ends, and returns when no
// request is being answered any more.
//
// /status names every covered pod of the node with its rules and the addresses it learned.
// The agent listens on the host's network, where every pod of the cluster can reach it, so
// that page is only for callers on the node itself: `fqdn-egress status` in the agent's pod.
func Serve(ctx context.Context, addr string, a *Agent, m *Metrics, r *Runner, resync time.Duration, log *slog.Logger) error {
	mux := http.NewServeMux()
	mux.Handle("/metrics", promhttp.HandlerFor(m.Registry, promhttp.HandlerOpts{}))
	mux.HandleFunc("/readyz", func(w http.ResponseWriter, _ *http.Request) {
		if why := r.NotReady(); why != "" {
			http.Error(w, why, http.StatusServiceUnavailable)
			return
		}
		fmt.Fprintln(w, "ok")
	})
	mux.HandleFunc("/healthz", func(w http.ResponseWriter, _ *http.Request) {
		// A worker that is stuck stops sweeping.
		if swept := a.Swept(); !swept.IsZero() {
			if idle := time.Since(swept); idle > 4*resync+time.Minute {
				http.Error(w, fmt.Sprintf("no sweep for %s", idle.Round(time.Second)), http.StatusServiceUnavailable)
				return
			}
		}
		fmt.Fprintln(w, "ok")
	})
	mux.HandleFunc("/status", func(w http.ResponseWriter, req *http.Request) {
		if !loopback(req) {
			http.Error(w, "only from the node itself", http.StatusForbidden)
			return
		}
		st, err := a.Status()
		if err != nil {
			http.Error(w, err.Error(), http.StatusInternalServerError)
			return
		}
		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(st)
	})
	// Closing a server does not wait for the requests it is answering, and they read the
	// maps: the door counts them, so that Serve can.
	var open door
	srv := &http.Server{ReadHeaderTimeout: 5 * time.Second, Handler: http.HandlerFunc(func(w http.ResponseWriter, req *http.Request) {
		if !open.enter() {
			http.Error(w, "stopping", http.StatusServiceUnavailable)
			return
		}
		defer open.leave()
		mux.ServeHTTP(w, req)
	})}
	ln, err := net.Listen("tcp", addr)
	if err != nil {
		return err
	}
	served := make(chan struct{})
	stopped := make(chan struct{})
	go func() {
		defer close(stopped)
		select {
		case <-ctx.Done():
			shut, cancel := context.WithTimeout(context.Background(), 3*time.Second)
			defer cancel()
			if srv.Shutdown(shut) != nil {
				_ = srv.Close()
			}
		case <-served:
			// It stopped by itself: whatever it was still answering is cut off.
			_ = srv.Close()
		}
	}()
	log.Info("listening", "address", ln.Addr().String())
	err = srv.Serve(ln)
	close(served)
	<-stopped
	// A request that outlived the shutdown has lost its connection by now and ends at its
	// next write, or when it has read what it was reading.
	open.shut()
	if errors.Is(err, http.ErrServerClosed) {
		return nil
	}
	return err
}

// door counts the requests being answered, and once shut lets no more in.
type door struct {
	mu     sync.Mutex
	inside int
	closed bool
	empty  chan struct{}
}

func (d *door) enter() bool {
	d.mu.Lock()
	defer d.mu.Unlock()
	if d.closed {
		return false
	}
	d.inside++
	return true
}

func (d *door) leave() {
	d.mu.Lock()
	defer d.mu.Unlock()
	d.inside--
	if d.closed && d.inside == 0 {
		close(d.empty)
	}
}

// shut lets no more requests in and returns when none is left inside.
func (d *door) shut() {
	d.mu.Lock()
	d.closed = true
	d.empty = make(chan struct{})
	if d.inside == 0 {
		close(d.empty)
	}
	empty := d.empty
	d.mu.Unlock()
	<-empty
}
