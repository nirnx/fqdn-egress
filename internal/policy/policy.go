// Package policy reads FQDNEgressPolicy objects and works out what one pod may reach by name.
package policy

import (
	"fmt"
	"slices"
	"sort"
	"strings"

	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/apis/meta/v1/unstructured"
	"k8s.io/apimachinery/pkg/labels"
	"k8s.io/apimachinery/pkg/runtime"
	"k8s.io/apimachinery/pkg/runtime/schema"

	"github.com/nirnx/fqdn-egress/internal/dnsname"
)

const (
	Group    = "fqdn-egress.nirnx.github.io"
	Version  = "v1alpha1"
	Kind     = "FQDNEgressPolicy"
	Resource = "fqdnegresspolicies"

	// MaxPorts is how many ports one name can have for one pod: MAX_PORTS in bpf/fqdn_egress.c.
	MaxPorts = 8
)

// GVR names the resource for a dynamic client.
var GVR = schema.GroupVersionResource{Group: Group, Version: Version, Resource: Resource}

// Spec is the spec of an FQDNEgressPolicy, shaped like a NetworkPolicy's egress with names
// where the addresses would be.
type Spec struct {
	// PodSelector selects pods of the policy's own namespace. Empty selects all of them.
	PodSelector metav1.LabelSelector `json:"podSelector"`
	Egress      []EgressRule         `json:"egress"`
}

type EgressRule struct {
	To    []Peer `json:"to"`
	Ports []Port `json:"ports"`
}

type Peer struct {
	// FQDNs are names ("api.example.com") and wildcards ("*.example.com").
	FQDNs []string `json:"fqdns"`
}

type Port struct {
	// Protocol is TCP, which is also the default.
	Protocol string `json:"protocol,omitempty"`
	Port     int32  `json:"port"`
}

// Policy is a parsed FQDNEgressPolicy.
type Policy struct {
	Namespace string
	Name      string
	Selector  labels.Selector
	Rules     []Rule
}

type Rule struct {
	Patterns []dnsname.Pattern
	Ports    []uint16
}

// Parse reads an object of the kind. The CRD's schema refuses most of what is refused here;
// this is the last line for an object that got past it.
func Parse(u *unstructured.Unstructured) (*Policy, error) {
	var obj struct {
		Spec Spec `json:"spec"`
	}
	if err := runtime.DefaultUnstructuredConverter.FromUnstructured(u.Object, &obj); err != nil {
		return nil, err
	}
	selector, err := metav1.LabelSelectorAsSelector(&obj.Spec.PodSelector)
	if err != nil {
		return nil, fmt.Errorf("podSelector: %w", err)
	}
	p := &Policy{Namespace: u.GetNamespace(), Name: u.GetName(), Selector: selector}
	for i, e := range obj.Spec.Egress {
		var r Rule
		for _, peer := range e.To {
			for _, f := range peer.FQDNs {
				pat, err := dnsname.Parse(f)
				if err != nil {
					return nil, fmt.Errorf("egress[%d]: %w", i, err)
				}
				r.Patterns = append(r.Patterns, pat)
			}
		}
		for _, port := range e.Ports {
			if port.Protocol != "" && port.Protocol != "TCP" {
				return nil, fmt.Errorf("egress[%d]: protocol %q: only TCP is supported", i, port.Protocol)
			}
			if port.Port < 1 || port.Port > 65535 {
				return nil, fmt.Errorf("egress[%d]: port %d is not between 1 and 65535", i, port.Port)
			}
			r.Ports = append(r.Ports, uint16(port.Port))
		}
		if len(r.Patterns) == 0 || len(r.Ports) == 0 {
			return nil, fmt.Errorf("egress[%d]: a rule needs at least one name and one port", i)
		}
		p.Rules = append(p.Rules, r)
	}
	return p, nil
}

// Rules is what one pod gets: for every name and wildcard, the TCP ports, sorted.
type Rules map[dnsname.Pattern][]uint16

// Compile merges the policies that select a pod. The policies are those of the pod's namespace.
//
// The eBPF programs look a question up as an exact name first and then as the longest wildcard
// that covers it, and stop at the first hit. So every entry here already holds the ports of
// every wider wildcard that covers the same names: a hit is the whole answer.
//
// A name with more than MaxPorts ports keeps the lowest ones; the rest are named in problems.
func Compile(policies []*Policy, podLabels map[string]string) (rules Rules, problems []string) {
	sets := map[dnsname.Pattern]map[uint16]struct{}{}
	for _, p := range policies {
		if !p.Selector.Matches(labels.Set(podLabels)) {
			continue
		}
		for _, r := range p.Rules {
			for _, pat := range r.Patterns {
				if sets[pat] == nil {
					sets[pat] = map[uint16]struct{}{}
				}
				for _, port := range r.Ports {
					sets[pat][port] = struct{}{}
				}
			}
		}
	}
	if len(sets) == 0 {
		return nil, nil
	}

	rules = make(Rules, len(sets))
	for pat := range sets {
		merged := map[uint16]struct{}{}
		for port := range sets[pat] {
			merged[port] = struct{}{}
		}
		// The wildcards that cover the same names are the ones on the name's parents: a
		// handful of lookups, however many names the policies hold.
		for rest := pat.Name; ; {
			_, parent, ok := strings.Cut(rest, ".")
			if !ok {
				break
			}
			for port := range sets[dnsname.Pattern{Name: parent, Wildcard: true}] {
				merged[port] = struct{}{}
			}
			rest = parent
		}
		ports := make([]uint16, 0, len(merged))
		for port := range merged {
			ports = append(ports, port)
		}
		slices.Sort(ports)
		if len(ports) > MaxPorts {
			problems = append(problems, fmt.Sprintf("%s has %d ports, only the lowest %d are in force", pat, len(ports), MaxPorts))
			ports = ports[:MaxPorts]
		}
		rules[pat] = ports
	}
	sort.Strings(problems)
	return rules, problems
}
