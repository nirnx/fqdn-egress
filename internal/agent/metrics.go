package agent

import (
	"github.com/prometheus/client_golang/prometheus"
	"github.com/prometheus/client_golang/prometheus/collectors"

	"github.com/nirnx/fqdn-egress/internal/datapath"
)

// Metrics is what the agent reports about itself and the programs.
type Metrics struct {
	Registry *prometheus.Registry

	reconciles *prometheus.CounterVec
	revoked    prometheus.Counter
	pods       prometheus.Gauge
	uncovered  prometheus.Gauge
	entries    *prometheus.GaugeVec
	policies   *prometheus.GaugeVec
	attach     prometheus.Histogram

	policyErrors prometheus.Counter
	policyStale  prometheus.Gauge
}

func NewMetrics(version string, opts datapath.Options) *Metrics {
	m := &Metrics{
		Registry: prometheus.NewRegistry(),
		reconciles: prometheus.NewCounterVec(prometheus.CounterOpts{
			Name: "fqdn_egress_reconciles_total",
			Help: "Reconciles of a pod, by result: ok, waiting (rules but no interface yet) or error.",
		}, []string{"result"}),
		revoked: prometheus.NewCounter(prometheus.CounterOpts{
			Name: "fqdn_egress_revocations_total",
			Help: "Names and ports that left a pod's rules, taking their addresses and flows along.",
		}),
		pods: prometheus.NewGauge(prometheus.GaugeOpts{
			Name: "fqdn_egress_pods",
			Help: "Pods of this node that carry the programs.",
		}),
		uncovered: prometheus.NewGauge(prometheus.GaugeOpts{
			Name: "fqdn_egress_pods_uncovered",
			Help: "Pods of this node that a policy selects and that the agent has not put right: their interface cannot be found though they have an address, or finding it, the rules or the programs failed. Such a pod has what an earlier agent left it, which may be nothing.",
		}),
		entries: prometheus.NewGaugeVec(prometheus.GaugeOpts{
			Name: "fqdn_egress_map_entries",
			Help: "Entries in the programs' maps after the last sweep.",
		}, []string{"map"}),
		policies: prometheus.NewGaugeVec(prometheus.GaugeOpts{
			Name: "fqdn_egress_policies",
			Help: "FQDNEgressPolicy objects in the cluster, by whether they could be read. An invalid one is not in force.",
		}, []string{"state"}),
		attach: prometheus.NewHistogram(prometheus.HistogramOpts{
			Name:    "fqdn_egress_attach_seconds",
			Help:    "From a pod's interface appearing on the host to the programs being on it.",
			Buckets: []float64{0.001, 0.0025, 0.005, 0.01, 0.025, 0.05, 0.1, 0.25, 0.5, 1, 2.5, 5, 10},
		}),
	}
	m.policyErrors = prometheus.NewCounter(prometheus.CounterOpts{
		Name: "fqdn_egress_policy_read_errors_total",
		Help: "Times the watch on the FQDNEgressPolicy objects failed: no CRD, no permission, no API server.",
	})
	m.policyStale = prometheus.NewGauge(prometheus.GaugeOpts{
		Name: "fqdn_egress_policies_stale_seconds",
		Help: "For how long the FQDNEgressPolicy objects could not be read. 0 while they can. What was last read stays in force meanwhile, unless the agent is told for how long at most.",
	})
	capacity := prometheus.NewGaugeVec(prometheus.GaugeOpts{
		Name: "fqdn_egress_map_capacity",
		Help: "How many entries each map holds at most. A full address or flow map evicts its least recently used entry.",
	}, []string{"map"})
	capacity.WithLabelValues("names").Set(float64(opts.MaxNames))
	capacity.WithLabelValues("addresses").Set(float64(opts.MaxAddresses))
	capacity.WithLabelValues("flows").Set(float64(opts.MaxFlows))
	info := prometheus.NewGaugeVec(prometheus.GaugeOpts{
		Name: "fqdn_egress_build_info",
		Help: "The agent's version.",
	}, []string{"version"})
	info.WithLabelValues(version).Set(1)
	for _, state := range []string{"valid", "invalid"} {
		m.policies.WithLabelValues(state).Set(0)
	}
	m.Registry.MustRegister(m.reconciles, m.revoked, m.pods, m.uncovered, m.entries, m.policies, m.attach, m.policyErrors, m.policyStale, capacity, info,
		collectors.NewGoCollector(), collectors.NewProcessCollector(collectors.ProcessCollectorOpts{}))
	return m
}

// events exports the programs' own counters. They live in a pinned map, so they go on
// counting across restarts of the agent.
type events struct {
	agent *Agent
	desc  *prometheus.Desc
}

// CountEvents registers the programs' counters, read through the agent.
func (m *Metrics) CountEvents(a *Agent) {
	m.Registry.MustRegister(&events{agent: a, desc: prometheus.NewDesc("fqdn_egress_datapath_events_total",
		"What the eBPF programs did on this node, by event.", []string{"event"}, nil)})
}

func (e *events) Describe(ch chan<- *prometheus.Desc) { ch <- e.desc }

func (e *events) Collect(ch chan<- prometheus.Metric) {
	counters, err := e.agent.Counters()
	if err != nil {
		ch <- prometheus.NewInvalidMetric(e.desc, err)
		return
	}
	for name, v := range counters {
		ch <- prometheus.MustNewConstMetric(e.desc, prometheus.CounterValue, float64(v), name)
	}
}
