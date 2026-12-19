package policy

import (
	"fmt"
	"reflect"
	"strings"
	"testing"
	"time"

	"k8s.io/apimachinery/pkg/apis/meta/v1/unstructured"
	"k8s.io/apimachinery/pkg/labels"
	"sigs.k8s.io/yaml"

	"github.com/nirnx/fqdn-egress/internal/dnsname"
)

func object(t *testing.T, manifest string) *unstructured.Unstructured {
	t.Helper()
	u := &unstructured.Unstructured{}
	if err := yaml.Unmarshal([]byte(manifest), &u.Object); err != nil {
		t.Fatal(err)
	}
	return u
}

func parse(t *testing.T, manifest string) *Policy {
	t.Helper()
	p, err := Parse(object(t, manifest))
	if err != nil {
		t.Fatal(err)
	}
	return p
}

func pattern(t *testing.T, s string) dnsname.Pattern {
	t.Helper()
	p, err := dnsname.Parse(s)
	if err != nil {
		t.Fatal(err)
	}
	return p
}

const github = `
apiVersion: fqdn-egress.nirnx.github.io/v1alpha1
kind: FQDNEgressPolicy
metadata: {name: github, namespace: build}
spec:
  podSelector:
    matchLabels: {app: builder}
  egress:
    - to:
        - fqdns: [github.com, "*.githubusercontent.com"]
      ports:
        - {protocol: TCP, port: 443}
        - {port: 22}
`

func TestParse(t *testing.T) {
	p := parse(t, github)
	if p.Namespace != "build" || p.Name != "github" || len(p.Rules) != 1 {
		t.Fatalf("parsed %+v", p)
	}
	want := Rule{
		Patterns: []dnsname.Pattern{pattern(t, "github.com"), pattern(t, "*.githubusercontent.com")},
		Ports:    []uint16{443, 22},
	}
	if !reflect.DeepEqual(p.Rules[0], want) {
		t.Errorf("rule = %+v, want %+v", p.Rules[0], want)
	}
}

func TestParseRefuses(t *testing.T) {
	for name, spec := range map[string]string{
		"a top-level wildcard": `{egress: [{to: [{fqdns: ["*.com"]}], ports: [{port: 443}]}]}`,
		"UDP":                  `{egress: [{to: [{fqdns: [a.example.com]}], ports: [{protocol: UDP, port: 443}]}]}`,
		"port 0":               `{egress: [{to: [{fqdns: [a.example.com]}], ports: [{port: 0}]}]}`,
		"no ports":             `{egress: [{to: [{fqdns: [a.example.com]}]}]}`,
		"no names":             `{egress: [{ports: [{port: 443}]}]}`,
		"a bad selector":       `{podSelector: {matchExpressions: [{key: a, operator: Sometimes}]}, egress: []}`,
	} {
		u := object(t, "metadata: {name: x, namespace: y}\nspec: "+spec)
		if _, err := Parse(u); err == nil {
			t.Errorf("%s was accepted", name)
		}
	}
}

func TestCompile(t *testing.T) {
	policies := []*Policy{
		parse(t, github),
		parse(t, `
metadata: {name: everyone, namespace: build}
spec:
  podSelector: {}
  egress:
    - to: [{fqdns: ["*.example.com"]}]
      ports: [{port: 443}]
    - to: [{fqdns: ["*.internal.example.com", api.internal.example.com]}]
      ports: [{port: 8443}]
`),
		parse(t, `
metadata: {name: others, namespace: build}
spec:
  podSelector: {matchLabels: {app: other}}
  egress:
    - to: [{fqdns: [other.example.org]}]
      ports: [{port: 443}]
`),
	}

	got, problems := Compile(policies, map[string]string{"app": "builder"})
	want := Rules{
		pattern(t, "github.com"):               {22, 443},
		pattern(t, "*.githubusercontent.com"):  {22, 443},
		pattern(t, "*.example.com"):            {443},
		pattern(t, "*.internal.example.com"):   {443, 8443}, // the wider wildcard covers the same names
		pattern(t, "api.internal.example.com"): {443, 8443}, // and so do both wildcards for this name
	}
	if len(problems) != 0 || !reflect.DeepEqual(got, want) {
		t.Errorf("Compile = %v, %v; want %v", got, problems, want)
	}

	if got, _ := Compile(policies[:1], map[string]string{"app": "nobody"}); got != nil {
		t.Errorf("a pod no policy selects got %v", got)
	}
	if got, _ := Compile(policies, map[string]string{"app": "other"}); len(got) != 4 {
		t.Errorf("the pod of two policies got %v", got)
	}
}

func TestCompileTooManyPorts(t *testing.T) {
	var ports []string
	for _, p := range []string{"1", "2", "3", "4", "5", "6", "7", "8", "9"} {
		ports = append(ports, "{port: "+p+"}")
	}
	p := parse(t, "metadata: {name: x, namespace: y}\nspec: {egress: [{to: [{fqdns: [a.example.com]}], ports: ["+strings.Join(ports, ",")+"]}]}")
	got, problems := Compile([]*Policy{p}, nil)
	if len(problems) != 1 || !reflect.DeepEqual(got[pattern(t, "a.example.com")], []uint16{1, 2, 3, 4, 5, 6, 7, 8}) {
		t.Errorf("Compile = %v, %v", got, problems)
	}
}

func TestWildcardsAbove(t *testing.T) {
	sel := labels.Everything()
	pat := func(s string) dnsname.Pattern {
		p, err := dnsname.Parse(s)
		if err != nil {
			t.Fatal(err)
		}
		return p
	}
	p := &Policy{Selector: sel, Rules: []Rule{
		{Patterns: []dnsname.Pattern{pat("a.b.example.com")}, Ports: []uint16{1}},
		{Patterns: []dnsname.Pattern{pat("*.b.example.com")}, Ports: []uint16{2}},
		{Patterns: []dnsname.Pattern{pat("*.example.com")}, Ports: []uint16{3}},
		{Patterns: []dnsname.Pattern{pat("*.example.org")}, Ports: []uint16{4}},
		{Patterns: []dnsname.Pattern{pat("b.example.com")}, Ports: []uint16{5}},
	}}
	rules, problems := Compile([]*Policy{p}, nil)
	if len(problems) != 0 {
		t.Fatal(problems)
	}
	for name, want := range map[string]string{
		"a.b.example.com": "[1 2 3]", // its own, and both wildcards above it
		"*.b.example.com": "[2 3]",   // what it covers, *.example.com covers too
		"*.example.com":   "[3]",
		"*.example.org":   "[4]",
		"b.example.com":   "[3 5]", // covered by *.example.com, not by *.b.example.com
	} {
		if got := fmt.Sprint(rules[pat(name)]); got != want {
			t.Errorf("%s: ports %s, want %s", name, got, want)
		}
	}
}

// As many names as the CRD admits in one policy are compiled in a time nobody notices.
func TestManyNames(t *testing.T) {
	var r Rule
	for i := 0; i < 16384; i++ {
		p, err := dnsname.Parse(fmt.Sprintf("host-%d.zone-%d.example.com", i, i%64))
		if err != nil {
			t.Fatal(err)
		}
		r.Patterns = append(r.Patterns, p)
	}
	r.Ports = []uint16{443}
	start := time.Now()
	rules, _ := Compile([]*Policy{{Selector: labels.Everything(), Rules: []Rule{r}}}, nil)
	if len(rules) != 16384 {
		t.Fatalf("%d rules", len(rules))
	}
	if took := time.Since(start); took > 2*time.Second {
		t.Errorf("compiling took %s", took)
	}
}
