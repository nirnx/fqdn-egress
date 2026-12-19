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
	"k8s.io/client-go/dynamic"
	"k8s.io/client-go/dynamic/dynamicinformer"
	"k8s.io/client-go/informers"
	"k8s.io/client-go/kubernetes"
	"k8s.io/client-go/tools/cache"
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
	// Watch calls f for every change until ctx ends, and lost when changes may have been missed.
	Watch(ctx context.Context, f func(LinkEvent), lost func())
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
}

const sweepKey = "\x00sweep"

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

	mu       sync.Mutex
	expected map[string]string    // interface name → pod
	waiting  map[string]bool      // pods with rules and no interface yet
	appeared map[string]time.Time // interface name → first seen
	failing  map[string]bool      // pods whose last reconcile failed
	swept    bool                 // the last sweep went through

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
			ResourceVersion: pod.ResourceVersion, Labels: pod.Labels},
		Spec:   corev1.PodSpec{NodeName: pod.Spec.NodeName, HostNetwork: pod.Spec.HostNetwork},
		Status: corev1.PodStatus{Phase: pod.Status.Phase, PodIP: pod.Status.PodIP},
	}, nil
}

// Start begins watching and returns once the caches are being filled. The agent works until
// ctx ends; the returned Runner says when it is ready and when it has stopped.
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
		done:     make(chan struct{}),
		expected: map[string]string{},
		waiting:  map[string]bool{},
		appeared: map[string]time.Time{},
		failing:  map[string]bool{},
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

	go r.pods.Run(ctx.Done())
	go r.policies.Run(ctx.Done())
	go func() {
		defer close(r.done)
		defer r.queue.ShutDown()
		if !cache.WaitForCacheSync(ctx.Done(), podHandler.HasSynced) {
			return
		}
		if !r.waitForPolicies(policyHandler.HasSynced) {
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
				cfg.Watcher.Watch(ctx, r.linkChanged, r.enqueueAll)
			}()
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

// waitForPolicies waits until the policies have been read once. With StaleAfter set it
// gives up after that long and goes on with none, so that what an earlier run left in force
// does not outlive policies nobody can read by more than that. It returns false when the
// agent is stopping.
func (r *runner) waitForPolicies(synced func() bool) bool {
	stop := r.ctx.Done()
	if r.cfg.StaleAfter > 0 {
		limit, cancel := context.WithTimeout(r.ctx, r.cfg.StaleAfter)
		defer cancel()
		stop = limit.Done()
	}
	if cache.WaitForCacheSync(stop, synced) {
		return true
	}
	if r.ctx.Err() != nil {
		return false
	}
	r.cfg.Log.Error("the FQDNEgressPolicy objects could not be read in time: no pod has rules until they can", "waited", r.cfg.StaleAfter.String())
	r.mu.Lock()
	r.dropped = true
	r.mu.Unlock()
	r.a.ReplacePolicies(nil)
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
	r.mu.Lock()
	if r.failedSince.IsZero() {
		r.failedSince = now
	}
	r.failedLast = now
	r.failedAt = r.policies.LastSyncResourceVersion()
	r.mu.Unlock()
}

// checkPolicies sets the policies aside when they could not be read for longer than
// StaleAfter, and takes them up again when they can.
func (r *runner) checkPolicies() {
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
	if restore {
		r.dropped = false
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
		var list []*unstructured.Unstructured
		for _, obj := range r.policies.GetStore().List() {
			if u, ok := obj.(*unstructured.Unstructured); ok {
				list = append(list, u)
			}
		}
		r.cfg.Log.Info("the FQDNEgressPolicy objects can be read again", "policies", len(list))
		r.a.ReplacePolicies(list)
	}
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
}

func (r *runner) policyChanged(obj any, deleted bool) {
	if gone, ok := obj.(cache.DeletedFinalStateUnknown); ok {
		obj = gone.Obj
	}
	u, ok := obj.(*unstructured.Unstructured)
	if !ok {
		return
	}
	if deleted {
		r.a.DeletePolicy(u.GetNamespace(), u.GetName())
	} else {
		r.a.SetPolicy(u)
	}
	keys, err := r.pods.GetIndexer().IndexKeys(cache.NamespaceIndex, u.GetNamespace())
	if err != nil {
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
		// What is still queued when the agent stops is left for the next one.
		if r.ctx.Err() == nil {
			if key == sweepKey {
				r.sweep()
			} else {
				r.reconcile(key)
			}
		}
		r.queue.Done(key)
	}
}

func (r *runner) reconcile(key string) {
	var pod *corev1.Pod
	if obj, exists, _ := r.pods.GetStore().GetByKey(key); exists {
		pod, _ = obj.(*corev1.Pod)
	}
	_, had := r.a.linkOf(key)
	waiting, err := r.a.Reconcile(key, pod)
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
}

func (r *runner) sweep() {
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
	if clean && r.ready.CompareAndSwap(false, true) {
		r.cfg.Log.Info("ready", "node", r.cfg.NodeName)
	}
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
		if !r.Ready() {
			http.Error(w, "the node's pods have not all been gone over without an error yet", http.StatusServiceUnavailable)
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
	srv := &http.Server{Handler: mux, ReadHeaderTimeout: 5 * time.Second}
	ln, err := net.Listen("tcp", addr)
	if err != nil {
		return err
	}
	stopped := make(chan struct{})
	go func() {
		defer close(stopped)
		<-ctx.Done()
		shut, cancel := context.WithTimeout(context.Background(), 3*time.Second)
		defer cancel()
		if srv.Shutdown(shut) != nil {
			_ = srv.Close()
		}
	}()
	log.Info("listening", "address", ln.Addr().String())
	err = srv.Serve(ln)
	if errors.Is(err, http.ErrServerClosed) {
		<-stopped
		return nil
	}
	return err
}
