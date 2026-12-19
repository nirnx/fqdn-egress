package agent

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"log/slog"
	"net"
	"net/http"
	"sync"
	"sync/atomic"
	"time"

	"github.com/prometheus/client_golang/prometheus/promhttp"
	corev1 "k8s.io/api/core/v1"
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
	Resync  time.Duration
	Kube    kubernetes.Interface
	Dynamic dynamic.Interface
	Watcher LinkWatcher // nil: pods are picked up from the API's events and at each resync
	Log     *slog.Logger
}

const sweepKey = "\x00sweep"

type runner struct {
	a     *Agent
	cfg   RunConfig
	pods  cache.SharedIndexInformer
	queue workqueue.TypedRateLimitingInterface[string]
	ready atomic.Bool

	mu       sync.Mutex
	expected map[string]string    // interface name → pod
	waiting  map[string]bool      // pods with rules and no interface yet
	appeared map[string]time.Time // interface name → first seen
}

// Runner is a started agent.
type Runner struct{ r *runner }

// Ready reports that every pod of the node has been gone over once.
func (r *Runner) Ready() bool { return r.r.ready.Load() }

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
// ctx ends; the returned Runner says when it is ready.
func Start(ctx context.Context, a *Agent, cfg RunConfig) (*Runner, error) {
	if cfg.NodeName == "" {
		return nil, errors.New("the node's name is not set")
	}
	r := &runner{
		a:   a,
		cfg: cfg,
		queue: workqueue.NewTypedRateLimitingQueueWithConfig(
			workqueue.NewTypedItemExponentialFailureRateLimiter[string](200*time.Millisecond, 30*time.Second),
			workqueue.TypedRateLimitingQueueConfig[string]{Name: "pods"}),
		expected: map[string]string{},
		waiting:  map[string]bool{},
		appeared: map[string]time.Time{},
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

	policies := dynamicinformer.NewDynamicSharedInformerFactory(cfg.Dynamic, 0).ForResource(policy.GVR).Informer()
	if err := policies.SetWatchErrorHandler(func(_ *cache.Reflector, err error) {
		cfg.Log.Error("cannot read the FQDNEgressPolicy objects: is the CRD installed, and may the agent list them?", "error", err)
	}); err != nil {
		return nil, err
	}
	policyHandler, err := policies.AddEventHandler(cache.ResourceEventHandlerFuncs{
		AddFunc:    func(obj any) { r.policyChanged(obj, false) },
		UpdateFunc: func(_, obj any) { r.policyChanged(obj, false) },
		DeleteFunc: func(obj any) { r.policyChanged(obj, true) },
	})
	if err != nil {
		return nil, err
	}

	go r.pods.Run(ctx.Done())
	go policies.Run(ctx.Done())
	go func() {
		defer r.queue.ShutDown()
		if !cache.WaitForCacheSync(ctx.Done(), podHandler.HasSynced, policyHandler.HasSynced) {
			return
		}
		// Once over everything before anything is swept: an interface that still carries an
		// earlier run's programs belongs to a pod that is about to claim it.
		for _, key := range r.pods.GetStore().ListKeys() {
			r.reconcile(key)
		}
		r.sweep()
		r.ready.Store(true)
		cfg.Log.Info("ready", "node", cfg.NodeName, "pods", len(r.pods.GetStore().ListKeys()))

		go r.work()
		if cfg.Watcher != nil {
			go cfg.Watcher.Watch(ctx, r.linkChanged, r.enqueueAll)
		}
		ticker := time.NewTicker(cfg.Resync)
		defer ticker.Stop()
		for {
			select {
			case <-ctx.Done():
				return
			case <-ticker.C:
				r.enqueueAll()
				r.queue.Add(sweepKey)
			}
		}
	}()
	return &Runner{r: r}, nil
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
		if key == sweepKey {
			r.sweep()
		} else {
			r.reconcile(key)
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
	if err := r.a.Sweep(known); err != nil {
		r.cfg.Log.Error("sweeping", "error", err)
	}
	// Interfaces that came and went without becoming a pod's.
	r.mu.Lock()
	for name, at := range r.appeared {
		if time.Since(at) > 10*time.Minute {
			delete(r.appeared, name)
		}
	}
	r.mu.Unlock()
}

// linkOf is the interface a pod's programs are on.
func (a *Agent) linkOf(key string) (Link, bool) {
	a.mu.Lock()
	defer a.mu.Unlock()
	if st := a.state[key]; st != nil {
		return st.link, true
	}
	return Link{}, false
}

// podOf is the pod whose programs are on an interface.
func (a *Agent) podOf(ifindex int) (string, bool) {
	a.mu.Lock()
	defer a.mu.Unlock()
	for key, st := range a.state {
		if st.link.Index == ifindex {
			return key, true
		}
	}
	return "", false
}

// Serve answers /metrics, /healthz, /readyz and /status until ctx ends.
func Serve(ctx context.Context, addr string, a *Agent, m *Metrics, r *Runner, resync time.Duration, log *slog.Logger) error {
	mux := http.NewServeMux()
	mux.Handle("/metrics", promhttp.HandlerFor(m.Registry, promhttp.HandlerOpts{}))
	mux.HandleFunc("/readyz", func(w http.ResponseWriter, _ *http.Request) {
		if !r.Ready() {
			http.Error(w, "the node's pods have not been gone over yet", http.StatusServiceUnavailable)
			return
		}
		fmt.Fprintln(w, "ok")
	})
	mux.HandleFunc("/healthz", func(w http.ResponseWriter, _ *http.Request) {
		// A worker that is stuck stops sweeping.
		if r.Ready() {
			if idle := time.Since(a.Swept()); idle > 4*resync+time.Minute {
				http.Error(w, fmt.Sprintf("no sweep for %s", idle.Round(time.Second)), http.StatusServiceUnavailable)
				return
			}
		}
		fmt.Fprintln(w, "ok")
	})
	mux.HandleFunc("/status", func(w http.ResponseWriter, _ *http.Request) {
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
	go func() {
		<-ctx.Done()
		shut, cancel := context.WithTimeout(context.Background(), 3*time.Second)
		defer cancel()
		_ = srv.Shutdown(shut)
	}()
	log.Info("listening", "address", ln.Addr().String())
	if err := srv.Serve(ln); !errors.Is(err, http.ErrServerClosed) {
		return err
	}
	return nil
}
