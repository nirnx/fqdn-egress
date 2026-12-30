//go:build linux

package datapath

import (
	"encoding/binary"
	"errors"
	"fmt"
	"net"
	"net/netip"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/cilium/ebpf"
	"github.com/vishvananda/netlink"
	"golang.org/x/sys/unix"

	"github.com/nirnx/fqdn-egress/internal/dnsname"
	"github.com/nirnx/fqdn-egress/internal/policy"
)

// These tests run the programs in the kernel on hand-made packets (BPF_PROG_TEST_RUN), so
// they need root and a BPF file system: `make test` runs them in a privileged container.

// lacking skips a test that lacks what it needs. Where everything is known to be there
// (`make test`, and so CI) it fails the test instead: a run that loaded nothing into the
// kernel must not pass for one that did.
func lacking(t testing.TB, format string, args ...any) {
	t.Helper()
	if os.Getenv("FQDN_EGRESS_KERNEL_TESTS") == "required" {
		t.Fatalf(format, args...)
	}
	t.Skipf(format, args...)
}

const (
	next = 0xffffffff // TCX_NEXT: left to whatever comes after
	pass = 0          // TCX_PASS
	drop = 2          // TCX_DROP
)

var (
	pod       = netip.MustParseAddr("10.0.5.7")
	resolver  = netip.MustParseAddr("10.0.0.10")
	resolver2 = netip.MustParseAddr("10.0.0.11")
	public    = netip.MustParseAddr("93.184.216.34")
	public2   = netip.MustParseAddr("93.184.216.35")
	public3   = netip.MustParseAddr("93.184.216.36")
	internal  = netip.MustParseAddr("10.1.2.3")
)

// skb is struct __sk_buff as far as a test run reads it: the interface the packet is on and
// the one it came into the host through.
type skb struct {
	_       [36]byte
	Ingress uint32
	Ifindex uint32
	_       [148]byte
}

type harness struct {
	t        testing.TB
	d        *Datapath
	if1, if2 uint32
	id       uint16
}

func load(t testing.TB, tweak func(*Options)) *harness {
	t.Helper()
	if os.Geteuid() != 0 {
		lacking(t, "needs root")
	}
	dir, err := os.MkdirTemp("/sys/fs/bpf", "fqdn-egress-test-")
	if err != nil {
		lacking(t, "no BPF file system: %v", err)
	}
	t.Cleanup(func() { os.RemoveAll(dir) })
	opts := Defaults(dir)
	if tweak != nil {
		tweak(&opts)
	}
	d, err := Load(opts)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(d.Close)
	if err := d.SetResolvers([]netip.Addr{resolver}); err != nil {
		t.Fatal(err)
	}
	if err := d.SetDenied([]netip.Prefix{netip.MustParsePrefix("10.0.0.0/8"), netip.MustParsePrefix("169.254.0.0/16")},
		[]netip.Prefix{netip.MustParsePrefix("10.9.0.0/24")}); err != nil {
		t.Fatal(err)
	}
	// Two interfaces that exist: a test run looks the packet's interface up.
	links, err := net.Interfaces()
	if err != nil || len(links) < 2 {
		lacking(t, "needs two network interfaces: %v", err)
	}
	return &harness{t: t, d: d, if1: uint32(links[0].Index), if2: uint32(links[1].Index), id: 100}
}

func (h *harness) rules(ifindex uint32, names string, ports ...uint16) {
	h.t.Helper()
	r := policy.Rules{}
	for _, n := range strings.Fields(names) {
		p, err := dnsname.Parse(n)
		if err != nil {
			h.t.Fatal(err)
		}
		r[p] = ports
	}
	if _, err := h.d.SetNames(ifindex, r); err != nil {
		h.t.Fatal(err)
	}
}

func (h *harness) run(prog *ebpf.Program, ifindex uint32, packet []byte) uint32 {
	h.t.Helper()
	return h.runVia(prog, ifindex, 0, packet)
}

// runVia runs a program on a packet that came into the host through the interface ingress.
func (h *harness) runVia(prog *ebpf.Program, ifindex, ingress uint32, packet []byte) uint32 {
	h.t.Helper()
	ret, err := prog.Run(&ebpf.RunOptions{Data: packet, Context: skb{Ifindex: ifindex, Ingress: ingress}})
	if err != nil {
		h.t.Fatal(err)
	}
	return ret
}

func (h *harness) fromPod(ifindex uint32, packet []byte) uint32 {
	return h.run(h.d.progs[ebpf.AttachTCXIngress], ifindex, packet)
}

func (h *harness) toPod(ifindex uint32, packet []byte) uint32 {
	return h.run(h.d.progs[ebpf.AttachTCXEgress], ifindex, packet)
}

func (h *harness) counter(name string) uint64 {
	h.t.Helper()
	c, err := h.d.Counters()
	if err != nil {
		h.t.Fatal(err)
	}
	return c[name]
}

func ipv4(src, dst netip.Addr, proto byte, payload []byte) []byte {
	p := make([]byte, 14+20, 14+20+len(payload))
	binary.BigEndian.PutUint16(p[12:], 0x0800)
	ip := p[14:]
	ip[0] = 0x45
	binary.BigEndian.PutUint16(ip[2:], uint16(20+len(payload)))
	ip[8] = 64
	ip[9] = proto
	s, d := src.As4(), dst.As4()
	copy(ip[12:], s[:])
	copy(ip[16:], d[:])
	return append(p, payload...)
}

const (
	fin = 0x01
	syn = 0x02
	rst = 0x04
	ack = 0x10
)

func tcp(src, dst netip.Addr, sport, dport uint16, flags byte) []byte {
	t := make([]byte, 20)
	binary.BigEndian.PutUint16(t[0:], sport)
	binary.BigEndian.PutUint16(t[2:], dport)
	t[12] = 5 << 4
	t[13] = flags
	return ipv4(src, dst, 6, t)
}

func udp(src, dst netip.Addr, sport, dport uint16, payload []byte) []byte {
	u := make([]byte, 8, 8+len(payload))
	binary.BigEndian.PutUint16(u[0:], sport)
	binary.BigEndian.PutUint16(u[2:], dport)
	binary.BigEndian.PutUint16(u[4:], uint16(8+len(payload)))
	return ipv4(src, dst, 17, append(u, payload...))
}

func wire(name string) []byte {
	var w []byte
	for _, l := range strings.Split(name, ".") {
		w = append(w, byte(len(l)))
		w = append(w, l...)
	}
	return append(w, 0)
}

// rr is one record as it is written. The owner is bytes, so that a test can write a name in
// full, as a pointer, or wrong.
type rr struct {
	owner []byte
	typ   uint16
	ttl   uint32
	data  []byte
}

const (
	query    = 0x0100 // a standard query, recursion desired
	response = 0x8180 // its answer, without an error
)

// ptr is a compression pointer to an offset in the message.
func ptr(off int) []byte { return []byte{0xc0 | byte(off>>8), byte(off)} }

func addr(a netip.Addr) []byte {
	b := a.As4()
	return b[:]
}

// message builds a DNS message with one question and the records, in the answer section.
// The question's name begins at offset 12.
func message(id uint16, name string, qtype uint16, flags uint16, rrs ...rr) []byte {
	m := make([]byte, 12)
	binary.BigEndian.PutUint16(m[0:], id)
	binary.BigEndian.PutUint16(m[2:], flags)
	binary.BigEndian.PutUint16(m[4:], 1)
	binary.BigEndian.PutUint16(m[6:], uint16(len(rrs)))
	m = append(m, wire(name)...)
	m = binary.BigEndian.AppendUint16(m, qtype)
	m = binary.BigEndian.AppendUint16(m, 1)
	for _, r := range rrs {
		m = append(m, r.owner...)
		m = binary.BigEndian.AppendUint16(m, r.typ)
		m = binary.BigEndian.AppendUint16(m, 1)
		m = binary.BigEndian.AppendUint32(m, r.ttl)
		m = binary.BigEndian.AppendUint16(m, uint16(len(r.data)))
		m = append(m, r.data...)
	}
	return m
}

// answersAt is where the first record of an answer to a question about name begins.
func answersAt(name string) int { return 12 + len(wire(name)) + 4 }

type record struct {
	cname string     // a CNAME to this name, or
	a     netip.Addr // an address
	ttl   uint32
}

// dns builds a query (no records) or an answer whose records follow one from the other:
// the first belongs to the question's name, and each one after an alias to the alias's
// target, written out in full. flags is added to the header's.
func dns(id uint16, name string, qtype uint16, flags uint16, records ...record) []byte {
	if records == nil && flags == 0 {
		return message(id, name, qtype, query)
	}
	var rrs []rr
	owner := ptr(12)
	for _, r := range records {
		if r.cname != "" {
			rrs = append(rrs, rr{owner: owner, typ: 5, ttl: r.ttl, data: wire(r.cname)})
			owner = wire(r.cname)
			continue
		}
		rrs = append(rrs, rr{owner: owner, typ: 1, ttl: r.ttl, data: addr(r.a)})
	}
	return message(id, name, qtype, flags|response, rrs...)
}

// ask sends the pod's query for a name and returns the id and port its answer needs.
func (h *harness) ask(ifindex uint32, name string) (id, port uint16) {
	h.t.Helper()
	h.id++
	port = 40000 + h.id
	if got := h.fromPod(ifindex, udp(pod, resolver, port, 53, message(h.id, name, 1, query))); got != next {
		h.t.Fatalf("the query for %s was not left to the policy engine: %#x", name, got)
	}
	return h.id, port
}

// tell delivers a DNS message from the resolver to the pod.
func (h *harness) tell(ifindex uint32, port uint16, m []byte) {
	h.t.Helper()
	if got := h.toPod(ifindex, udp(resolver, pod, 53, port, m)); got != next {
		h.t.Fatalf("an answer was not left to the policy engine: %#x", got)
	}
}

// resolve plays one lookup of the pod on an interface: the query out, the answer in.
func (h *harness) resolve(ifindex uint32, name string, records ...record) {
	h.t.Helper()
	id, port := h.ask(ifindex, name)
	h.tell(ifindex, port, dns(id, name, 1, 0, records...))
}

func (h *harness) connects(ifindex uint32, to netip.Addr, port uint16) bool {
	return h.fromPod(ifindex, tcp(pod, to, 50000, port, syn)) == pass
}

func TestCounterNames(t *testing.T) {
	spec, err := loadFqdn()
	if err != nil {
		t.Fatal(err)
	}
	if got := int(spec.Maps["fqdn_counters"].MaxEntries); got != len(CounterNames) {
		t.Fatalf("the programs have %d counters, CounterNames has %d", got, len(CounterNames))
	}
}

func TestNothingWithoutRules(t *testing.T) {
	h := load(t, nil)
	h.resolve(h.if1, "example.com", record{a: public, ttl: 60})
	if h.connects(h.if1, public, 443) {
		t.Error("a pod without rules got a connection passed")
	}
	if got := h.toPod(h.if1, tcp(public, pod, 443, 50000, syn|ack)); got != next {
		t.Errorf("a packet of no known flow was not left alone: %#x", got)
	}
}

func TestLearnsFromTheAnswer(t *testing.T) {
	h := load(t, nil)
	h.rules(h.if1, "example.com", 443)

	if h.connects(h.if1, public, 443) {
		t.Fatal("passed before any answer")
	}
	h.resolve(h.if1, "example.com", record{a: public, ttl: 60}, record{a: internal, ttl: 60})

	if !h.connects(h.if1, public, 443) {
		t.Error("the answer's address on the rule's port was not passed")
	}
	if h.connects(h.if1, public, 80) {
		t.Error("another port was passed")
	}
	if h.connects(h.if1, public2, 443) {
		t.Error("another address was passed")
	}
	if h.connects(h.if1, internal, 443) {
		t.Error("an address in a denied range was passed")
	}
	if h.connects(h.if2, public, 443) {
		t.Error("another interface got this one's address")
	}
	if got := h.counter("dns_addresses_denied"); got != 1 {
		t.Errorf("dns_addresses_denied = %d, want 1", got)
	}

	// The flow, both ways.
	if got := h.toPod(h.if1, tcp(public, pod, 443, 50000, syn|ack)); got != pass {
		t.Errorf("the reply of a passed connection: %#x", got)
	}
	if got := h.fromPod(h.if1, tcp(pod, public, 50000, 443, ack)); got != pass {
		t.Errorf("a later packet of a passed connection: %#x", got)
	}
	if got := h.toPod(h.if1, tcp(public, pod, 443, 50001, syn|ack)); got != next {
		t.Errorf("a packet to a port the pod did not use: %#x", got)
	}
	if got := h.toPod(h.if2, tcp(public, pod, 443, 50000, syn|ack)); got != next {
		t.Errorf("the flow on another interface: %#x", got)
	}
	if got := h.toPod(h.if1, tcp(public2, pod, 443, 50000, syn|ack)); got != next {
		t.Errorf("a packet from an address the pod did not call: %#x", got)
	}

	// A flow that is picked up without its SYN, as after an agent's upgrade.
	if got := h.fromPod(h.if1, tcp(pod, public, 50007, 443, ack)); got != pass {
		t.Errorf("a packet without a flow to an allowed address: %#x", got)
	}
	if got := h.counter("flows_resumed"); got != 1 {
		t.Errorf("flows_resumed = %d, want 1", got)
	}
}

func TestOnlyBelievesWhatWasAsked(t *testing.T) {
	h := load(t, nil)
	h.rules(h.if1, "example.com", 443)
	answer := dns(7, "example.com", 1, 0, record{a: public, ttl: 60})

	// No query at all.
	h.toPod(h.if1, udp(resolver, pod, 53, 41000, answer))
	// A query from another port, and one with another id.
	h.fromPod(h.if1, udp(pod, resolver, 41001, 53, dns(7, "example.com", 1, 0)))
	h.fromPod(h.if1, udp(pod, resolver, 41000, 53, dns(8, "example.com", 1, 0)))
	h.toPod(h.if1, udp(resolver, pod, 53, 41000, answer))
	// A query to a resolver that is not trusted, answered by it.
	other := netip.MustParseAddr("10.0.0.99")
	h.fromPod(h.if1, udp(pod, other, 41002, 53, dns(7, "example.com", 1, 0)))
	h.toPod(h.if1, udp(other, pod, 53, 41002, answer))
	// The pod's own query, answered on another interface.
	h.fromPod(h.if1, udp(pod, resolver, 41003, 53, dns(7, "example.com", 1, 0)))
	h.toPod(h.if2, udp(resolver, pod, 53, 41003, answer))

	if h.connects(h.if1, public, 443) || h.connects(h.if2, public, 443) {
		t.Fatal("an answer nobody asked for opened an address")
	}
	if got := h.counter("dns_answers_unsolicited"); got != 3 {
		t.Errorf("dns_answers_unsolicited = %d, want 3", got)
	}

	// The same answer after its query, and then once more: a query is answered once.
	h.toPod(h.if1, udp(resolver, pod, 53, 41003, answer))
	if !h.connects(h.if1, public, 443) {
		t.Error("the answer to the pod's own query was not believed")
	}
	h.toPod(h.if1, udp(resolver, pod, 53, 41003, dns(7, "example.com", 1, 0, record{a: public2, ttl: 60})))
	if h.connects(h.if1, public2, 443) {
		t.Error("a second answer to one query was believed")
	}
}

func TestNames(t *testing.T) {
	h := load(t, nil)
	h.rules(h.if1, "example.com *.example.org *.deep.example.net", 443)

	long := strings.Repeat("a", 63) + "." + strings.Repeat("b", 63) + "." + strings.Repeat("c", 60) + ".example.org" // 200 characters
	cases := []struct {
		name string
		want bool
	}{
		{"example.com", true},
		{"EXAMPLE.Com", true},
		{"www.example.com", false}, // an exact name covers nothing below it
		{"notexample.com", false},
		{"a.example.org", true},
		{"A.B.C.Example.ORG", true}, // a wildcard is any depth
		{"example.org", false},      // but never its own suffix
		{"evilexample.org", false},
		{"example.org.example.io", false},
		{"x.deep.example.net", true},
		{"deep.example.net", false},
		{"x.example.net", false},
		{long, true}, // a long name under a short wildcard
	}
	for i, c := range cases {
		addr := netip.AddrFrom4([4]byte{198, 51, 100, byte(i + 1)})
		h.resolve(h.if1, c.name, record{a: addr, ttl: 60})
		if got := h.connects(h.if1, addr, 443); got != c.want {
			t.Errorf("%s: passed = %v, want %v", c.name, got, c.want)
		}
	}
	if got := h.counter("dns_answers_unparsed"); got != 0 {
		t.Errorf("dns_answers_unparsed = %d", got)
	}
}

// A rule's name is as long as a name can be, and all of it counts.
func TestLongNames(t *testing.T) {
	h := load(t, nil)
	l := func(c string, n int) string { return strings.Repeat(c, n) }
	// 253 characters, 255 bytes in wire format: nothing longer is a name.
	longest := l("a", 63) + "." + l("b", 63) + "." + l("c", 63) + "." + l("d", 58) + ".io"
	// 251 characters after the "*.": the shortest name under it is as long as a name can be.
	suffix := l("e", 61) + "." + l("f", 63) + "." + l("g", 63) + "." + l("h", 58) + ".io"
	// Longer than the 62 characters a rule held up to 1.3.
	registry := "example-domain-111122223333.d.codeartifact.us-east-1.amazonaws.com"
	h.rules(h.if1, longest+" *."+suffix+" "+registry, 443)

	end := func(name, tail string) string { return name[:len(name)-len(tail)] + tail }
	cases := []struct {
		name string
		want bool
	}{
		{longest, true},
		{strings.ToUpper(longest), true},
		{end(longest, ".ip"), false},                     // differs in its last byte alone
		{"x" + longest[1:], false},                       // and in its first
		{longest[:70] + "x" + longest[71:], false},       // and past what a rule used to hold
		{longest[strings.Index(longest, ".")+1:], false}, // the end of a name is not the name
		{"x." + suffix, true},
		{"X." + strings.ToUpper(suffix), true},
		{suffix, false},
		{"x." + end(suffix, ".ip"), false},
		{l("x", 63) + "." + suffix[strings.Index(suffix, ".")+1:], false}, // as long, under another suffix
		{registry, true},
		{"example-domain-111122223334.d.codeartifact.us-east-1.amazonaws.com", false},
		{"x." + registry, false},
	}
	for i, c := range cases {
		addr := netip.AddrFrom4([4]byte{198, 51, 100, byte(i + 1)})
		h.resolve(h.if1, c.name, record{a: addr, ttl: 60})
		if got := h.connects(h.if1, addr, 443); got != c.want {
			t.Errorf("%s: passed = %v, want %v", c.name, got, c.want)
		}
	}
	if got := h.counter("dns_answers_unparsed"); got != 0 {
		t.Errorf("dns_answers_unparsed = %d", got)
	}

	// The rules are read back from the maps as they were written.
	back := map[string]bool{}
	if err := scan(h.d.maps.FqdnNames, func(k *fqdnNameKey, _ *fqdnNameVal) {
		back[dnsname.FromWire(k.Name[:])] = k.Wildcard == 1
	}); err != nil {
		t.Fatal(err)
	}
	for name, wildcard := range map[string]bool{longest: false, suffix: true, registry: false} {
		if got, ok := back[name]; !ok || got != wildcard {
			t.Errorf("the maps do not hold %s as it was written (wildcard %v): %v", name, wildcard, back)
		}
	}
}

func TestAliases(t *testing.T) {
	h := load(t, nil)
	h.rules(h.if1, "www.example.com", 443, 8443)
	h.resolve(h.if1, "www.example.com",
		record{cname: "edge.cdn.example.net", ttl: 60},
		record{cname: "pop7.cdn.example.net", ttl: 60},
		record{a: public, ttl: 60},
		record{a: public2, ttl: 60})
	for _, a := range []netip.Addr{public, public2} {
		for _, port := range []uint16{443, 8443} {
			if !h.connects(h.if1, a, port) {
				t.Errorf("%s:%d at the end of the aliases was not passed", a, port)
			}
		}
	}
}

func TestAnswersThatTeachNothing(t *testing.T) {
	h := load(t, nil)
	h.rules(h.if1, "example.com", 443)

	// Truncated: the client asks again over TCP, which these programs do not read.
	h.id++
	h.fromPod(h.if1, udp(pod, resolver, 42000, 53, dns(h.id, "example.com", 1, 0)))
	h.toPod(h.if1, udp(resolver, pod, 53, 42000, dns(h.id, "example.com", 1, 0x0200, record{a: public, ttl: 60})))
	if got := h.counter("dns_answers_truncated"); got != 1 {
		t.Errorf("dns_answers_truncated = %d, want 1", got)
	}
	// An error, and an answer to a question of another type.
	h.id++
	h.fromPod(h.if1, udp(pod, resolver, 42001, 53, dns(h.id, "example.com", 1, 0)))
	h.toPod(h.if1, udp(resolver, pod, 53, 42001, dns(h.id, "example.com", 1, 0x0003, record{a: public, ttl: 60})))
	h.id++
	h.fromPod(h.if1, udp(pod, resolver, 42002, 53, dns(h.id, "example.com", 28, 0)))
	h.toPod(h.if1, udp(resolver, pod, 53, 42002, dns(h.id, "example.com", 28, 0, record{a: public, ttl: 60})))
	// A question with more labels than the programs read.
	many := strings.Repeat("a.", 20) + "example.com"
	h.resolve(h.if1, many, record{a: public, ttl: 60})

	if h.connects(h.if1, public, 443) {
		t.Error("an answer that should teach nothing opened an address")
	}
	if got := h.counter("dns_answers_unparsed"); got != 1 {
		t.Errorf("dns_answers_unparsed = %d, want 1", got)
	}
}

func TestManyRecords(t *testing.T) {
	h := load(t, nil)
	h.rules(h.if1, "example.com", 443)
	var records []record
	for i := 0; i < 40; i++ {
		records = append(records, record{a: netip.AddrFrom4([4]byte{203, 0, 113, byte(i + 1)}), ttl: 60})
	}
	h.resolve(h.if1, "example.com", records...)
	passed := 0
	for _, r := range records {
		if h.connects(h.if1, r.a, 443) {
			passed++
		}
	}
	// MAX_ANSWERS in bpf/fqdn_egress.c.
	if passed != 32 {
		t.Errorf("%d of 40 records were learned, want the first 32", passed)
	}
}

func TestExpiry(t *testing.T) {
	h := load(t, func(o *Options) { o.MinHold = time.Second; o.FlowIdle = time.Second })
	h.rules(h.if1, "example.com", 443)
	// A TTL with its highest bit set is zero (RFC 2181, section 8), not 68 years.
	h.resolve(h.if1, "example.com", record{a: public, ttl: 0}, record{a: public2, ttl: 0x80000e10}, record{a: public3, ttl: 3600})
	if !h.connects(h.if1, public, 443) {
		t.Fatal("not passed right after the answer")
	}
	time.Sleep(1200 * time.Millisecond)
	if h.connects(h.if1, public, 443) {
		t.Error("passed after the address expired and the flow went silent")
	}
	if h.connects(h.if1, public2, 443) {
		t.Error("an address with a TTL that is none outlived the shortest time an address is kept")
	}
	if got := h.toPod(h.if1, tcp(public, pod, 443, 50000, ack)); got != next {
		t.Errorf("a packet of a flow that went silent: %#x", got)
	}

	u, err := h.d.Collect(func(uint32) bool { return true })
	if err != nil {
		t.Fatal(err)
	}
	if u.Addresses != 1 || u.Flows != 0 || u.Names != 1 {
		t.Errorf("after collecting: %+v, want the rule and the address with an hour to live", u)
	}
	if !h.connects(h.if1, public3, 443) {
		t.Error("the address with an hour to live did not survive the collection")
	}
}

func TestForgedAnswers(t *testing.T) {
	h := load(t, nil)
	h.rules(h.if1, "example.com", 443)
	answer := dns(9, "example.com", 1, 0, record{a: public, ttl: 60})

	// The pod asks, and answers itself in the resolver's name: to its own address by way of
	// the host, or to a neighbour.
	h.fromPod(h.if1, udp(pod, resolver, 43000, 53, dns(9, "example.com", 1, 0)))
	if got := h.fromPod(h.if1, udp(resolver, pod, 53, 43000, answer)); got != drop {
		t.Errorf("a packet from port 53 under the resolver's address: %#x, want it dropped", got)
	}
	if got := h.fromPod(h.if2, udp(resolver, netip.MustParseAddr("10.0.5.8"), 53, 43000, answer)); got != drop {
		t.Errorf("the same from a pod without rules: %#x, want it dropped", got)
	}
	if got := h.counter("spoofed_packets_dropped"); got != 2 {
		t.Errorf("spoofed_packets_dropped = %d, want 2", got)
	}
	// A pod may run a DNS server of its own, under its own address.
	if got := h.fromPod(h.if1, udp(pod, public, 53, 43000, answer)); got != next {
		t.Errorf("a packet from port 53 under the pod's own address: %#x", got)
	}

	// Had the forgery got past the first program, the second would know where it came from.
	prog := h.d.progs[ebpf.AttachTCXEgress]
	if got := h.runVia(prog, h.if1, h.if1, udp(resolver, pod, 53, 43000, answer)); got != next {
		t.Errorf("an answer that came in through the pod's own interface: %#x", got)
	}
	if h.connects(h.if1, public, 443) {
		t.Error("the pod's own answer opened an address")
	}
	if got := h.counter("dns_answers_hairpin"); got != 1 {
		t.Errorf("dns_answers_hairpin = %d, want 1", got)
	}
	// The real answer, through another interface, is still believed.
	h.runVia(prog, h.if1, h.if2, udp(resolver, pod, 53, 43000, answer))
	if !h.connects(h.if1, public, 443) {
		t.Error("the resolver's answer was not believed after the forgery")
	}
}

func TestExceptions(t *testing.T) {
	h := load(t, nil)
	h.rules(h.if1, "example.com", 443)
	inside := netip.MustParseAddr("10.9.0.5") // 10.9.0.0/24 is an exception inside 10.0.0.0/8
	beside := netip.MustParseAddr("10.9.1.5")
	h.resolve(h.if1, "example.com", record{a: inside, ttl: 60}, record{a: beside, ttl: 60})
	if !h.connects(h.if1, inside, 443) {
		t.Error("an address in an exception was not passed")
	}
	if h.connects(h.if1, beside, 443) {
		t.Error("an address beside the exception was passed")
	}
	if err := h.d.SetDenied([]netip.Prefix{netip.MustParsePrefix("10.0.0.0/8")}, []netip.Prefix{netip.MustParsePrefix("10.0.0.0/8")}); err == nil {
		t.Error("a range that is both denied and an exception was accepted")
	}
}

func TestClosedFlows(t *testing.T) {
	h := load(t, func(o *Options) { o.MinHold = time.Hour; o.FlowIdle = time.Hour; o.FlowLinger = time.Second })
	h.rules(h.if1, "example.com", 443)
	h.resolve(h.if1, "example.com", record{a: public, ttl: 60})
	for _, closing := range []byte{fin | ack, rst} {
		if !h.connects(h.if1, public, 443) {
			t.Fatal("not passed")
		}
		if got := h.toPod(h.if1, tcp(public, pod, 443, 50000, closing)); got != pass {
			t.Errorf("the closing packet itself: %#x", got)
		}
		time.Sleep(600 * time.Millisecond)
		// The last acknowledgement keeps the flow a little longer, not for the idle time.
		if got := h.fromPod(h.if1, tcp(pod, public, 50000, 443, ack)); got != pass {
			t.Errorf("a packet right after the close: %#x", got)
		}
		time.Sleep(1200 * time.Millisecond)
		if got := h.toPod(h.if1, tcp(public, pod, 443, 50000, ack)); got != next {
			t.Errorf("a packet of a flow closed more than a second ago: %#x", got)
		}
	}
	// A new connection on the same ports is a new flow, with the idle time of one.
	if !h.connects(h.if1, public, 443) {
		t.Fatal("a new connection on the ports of a closed one was not passed")
	}
	time.Sleep(1200 * time.Millisecond)
	if got := h.toPod(h.if1, tcp(public, pod, 443, 50000, ack)); got != pass {
		t.Errorf("an open flow after a second of silence: %#x", got)
	}
}

func TestRulesChange(t *testing.T) {
	h := load(t, nil)
	pat := func(s string) dnsname.Pattern { p, _ := dnsname.Parse(s); return p }
	set := func(what string, rules policy.Rules, want int) {
		t.Helper()
		revoked, err := h.d.SetNames(h.if1, rules)
		if err != nil {
			t.Fatal(err)
		}
		if revoked != want {
			t.Errorf("%s: revoked = %d, want %d", what, revoked, want)
		}
	}
	org := netip.MustParseAddr("198.51.100.7")

	set("the first rules", policy.Rules{pat("example.com"): {443, 8443}, pat("*.example.org"): {443}}, 0)
	h.rules(h.if2, "example.com", 443)
	h.resolve(h.if1, "example.com", record{a: public, ttl: 60})
	h.resolve(h.if1, "www.example.org", record{a: org, ttl: 60})
	h.resolve(h.if2, "example.com", record{a: public, ttl: 60})
	open := func(ifindex uint32, to netip.Addr, sport, dport uint16) {
		t.Helper()
		if got := h.fromPod(ifindex, tcp(pod, to, sport, dport, syn)); got != pass {
			t.Fatalf("%s:%d was not passed", to, dport)
		}
	}
	alive := func(ifindex uint32, to netip.Addr, sport, dport uint16) bool {
		return h.toPod(ifindex, tcp(to, pod, dport, sport, ack)) == pass
	}
	open(h.if1, public, 51000, 443)
	open(h.if1, public, 51001, 8443)
	open(h.if1, org, 51002, 443)
	open(h.if2, public, 51000, 443)

	set("the same rules", policy.Rules{pat("example.com"): {443, 8443}, pat("*.example.org"): {443}}, 0)
	set("a name and a port more", policy.Rules{pat("example.com"): {443, 8443, 9443}, pat("*.example.org"): {443}, pat("example.net"): {443}}, 0)
	if !alive(h.if1, public, 51000, 443) || !alive(h.if1, public, 51001, 8443) || !alive(h.if1, org, 51002, 443) {
		t.Fatal("wider rules cut a flow")
	}

	// A port less: what went through that port of that name goes, the rest stays.
	set("a port less", policy.Rules{pat("example.com"): {443, 9443}, pat("*.example.org"): {443}, pat("example.net"): {443}}, 1)
	if alive(h.if1, public, 51001, 8443) {
		t.Error("the flow on a port that left the rule is still passed")
	}
	if h.connects(h.if1, public, 8443) {
		t.Error("a new connection on a port that left the rule is passed")
	}
	if !alive(h.if1, public, 51000, 443) || !h.connects(h.if1, public, 443) {
		t.Error("the port that stayed lost its flow or its address")
	}
	if !alive(h.if1, org, 51002, 443) {
		t.Error("another name lost its flow")
	}

	// A name less, here a wildcard: the same for everything learned under it.
	set("a name less", policy.Rules{pat("example.com"): {443, 9443}}, 2)
	if alive(h.if1, org, 51002, 443) || h.connects(h.if1, org, 443) {
		t.Error("what a removed wildcard had opened is still passed")
	}
	if !alive(h.if1, public, 51000, 443) {
		t.Error("the name that stayed lost its flow")
	}
	if !alive(h.if2, public, 51000, 443) || !h.connects(h.if2, public, 443) {
		t.Error("another interface lost its flow or its address")
	}
	if got := h.d.Rules(h.if1); fmt.Sprint(got) != "map[example.com:[443 9443]]" {
		t.Errorf("Rules = %v", got)
	}

	if err := h.d.Purge(h.if1); err != nil {
		t.Fatal(err)
	}
	if alive(h.if1, public, 51000, 443) {
		t.Error("a flow after the purge")
	}
	if h.d.Names(h.if1) != 0 || h.d.Names(h.if2) != 1 {
		t.Errorf("names after the purge: %d and %d", h.d.Names(h.if1), h.d.Names(h.if2))
	}

	// Collecting drops what belongs to an interface nobody knows.
	u, err := h.d.Collect(func(ifindex uint32) bool { return false })
	if err != nil {
		t.Fatal(err)
	}
	if u != (Usage{}) {
		t.Errorf("after collecting with no live interface: %+v", u)
	}
}

func TestAttach(t *testing.T) {
	h := load(t, nil)
	name := fmt.Sprintf("fqt%d", os.Getpid()%100000)
	veth := &netlink.Veth{LinkAttrs: netlink.LinkAttrs{Name: name}, PeerName: name + "p"}
	if err := netlink.LinkAdd(veth); err != nil {
		lacking(t, "cannot make a veth pair: %v", err)
	}
	t.Cleanup(func() { netlink.LinkDel(veth) })
	link, err := net.InterfaceByName(name)
	if err != nil {
		t.Fatal(err)
	}

	state := func(d *Datapath) (present, current bool) {
		t.Helper()
		attached, err := d.Attached()
		if err != nil {
			t.Fatal(err)
		}
		current, present = attached[link.Index]
		return present, current
	}

	if present, _ := state(h.d); present {
		t.Fatal("attached before Attach")
	}
	if on, err := h.d.Carries(link.Index); err != nil || on {
		t.Fatalf("carries programs before Attach: %v %v", on, err)
	}
	for i := 0; i < 2; i++ { // twice: the second time changes nothing
		if err := h.d.Attach(link.Index); err != nil {
			t.Fatal(err)
		}
		if present, current := state(h.d); !present || !current {
			t.Fatalf("after Attach: present %v, current %v", present, current)
		}
	}

	// A later run of the agent: it finds the first run's programs and replaces them.
	second, err := Load(h.d.opts)
	if err != nil {
		t.Fatal(err)
	}
	defer second.Close()
	if second.Reset {
		t.Error("the second run did not reuse the pinned maps")
	}
	if present, current := state(second); !present || current {
		t.Fatalf("the second run sees: present %v, current %v", present, current)
	}
	// The first run's programs are programs all the same.
	if on, err := second.Carries(link.Index); err != nil || !on {
		t.Fatalf("the second run does not see the first run's programs on the interface: %v %v", on, err)
	}
	if err := second.Attach(link.Index); err != nil {
		t.Fatal(err)
	}
	if present, current := state(second); !present || !current {
		t.Fatalf("after the second run's Attach: present %v, current %v", present, current)
	}
	if len(second.gens) != 4 {
		t.Fatalf("the second run knows %d programs, want 4", len(second.gens))
	}
	if err := second.PruneGenerations(); err != nil {
		t.Fatal(err)
	}
	if len(second.gens) != 2 {
		t.Errorf("after pruning %d programs are known, want this run's 2", len(second.gens))
	}

	// What an agent leaves can be opened without loading anything, and removed.
	opened, err := Open(h.d.opts.PinPath)
	if err != nil {
		t.Fatal(err)
	}
	defer opened.Close()
	if present, _ := state(opened); !present {
		t.Error("Open does not see the attached programs")
	}
	if err := opened.Remove(); err != nil {
		t.Fatal(err)
	}
	if present, _ := state(second); present {
		t.Error("still attached after Remove")
	}
	if _, err := os.Stat(h.d.opts.PinPath); !os.IsNotExist(err) {
		t.Errorf("the pin directory is still there: %v", err)
	}
}

func TestMapsThatDoNotFit(t *testing.T) {
	h := load(t, nil)
	h.rules(h.if1, "example.com", 443)
	opts := h.d.opts
	opts.MaxFlows = 1024
	second, err := Load(opts)
	if err != nil {
		t.Fatal(err)
	}
	defer second.Close()
	if !second.Reset {
		t.Error("maps of another size were reused")
	}
	if second.Names(h.if1) != 0 {
		t.Error("the new maps hold the old rules")
	}
}

func TestRecordsOfOtherNames(t *testing.T) {
	h := load(t, nil)
	h.rules(h.if1, "example.com", 443)
	id, port := h.ask(h.if1, "example.com")
	h.tell(h.if1, port, message(id, "example.com", 1, response,
		rr{owner: ptr(12), typ: 1, ttl: 60, data: addr(public)},
		// Not what was asked, though it is in the answer: another name's address, and
		// an alias that does not lead from the question, with where it leads.
		rr{owner: wire("other.example.net"), typ: 1, ttl: 60, data: addr(public2)},
		rr{owner: wire("alias.example.net"), typ: 5, ttl: 60, data: wire("target.example.net")},
		rr{owner: wire("target.example.net"), typ: 1, ttl: 60, data: addr(public3)},
	))
	if !h.connects(h.if1, public, 443) {
		t.Error("the question's own address was not passed")
	}
	if h.connects(h.if1, public2, 443) || h.connects(h.if1, public3, 443) {
		t.Error("an address of a name that was not asked for was passed")
	}
	if got := h.counter("dns_records_unrelated"); got != 3 {
		t.Errorf("dns_records_unrelated = %d, want 3", got)
	}
}

func TestCompressedNames(t *testing.T) {
	h := load(t, nil)
	h.rules(h.if1, "www.example.com", 443)
	// As a resolver that compresses writes it: the alias's target is one label and a
	// pointer to the rest of the question's name, and the next record's owner is a pointer
	// to that target.
	const name = "www.example.com"
	first := answersAt(name)
	target := append([]byte{4, 'e', 'd', 'g', 'e'}, ptr(12+4)...) // edge.example.com
	targetAt := first + 2 + 10                                    // after the owner and the record's fixed part
	id, port := h.ask(h.if1, name)
	h.tell(h.if1, port, message(id, name, 1, response,
		rr{owner: ptr(12), typ: 5, ttl: 60, data: target},
		rr{owner: ptr(targetAt), typ: 1, ttl: 60, data: addr(public)},
		// The same name written out, in other letters.
		rr{owner: wire("EDGE.Example.COM"), typ: 1, ttl: 60, data: addr(public2)},
	))
	for _, a := range []netip.Addr{public, public2} {
		if !h.connects(h.if1, a, 443) {
			t.Errorf("%s, behind a compressed alias, was not passed", a)
		}
	}
	if u, x := h.counter("dns_answers_unparsed"), h.counter("dns_records_unrelated"); u != 0 || x != 0 {
		t.Errorf("unparsed %d, unrelated %d: want none", u, x)
	}
}

func TestBrokenAnswers(t *testing.T) {
	h := load(t, nil)
	h.rules(h.if1, "example.com", 443)
	const name = "example.com"
	first := answersAt(name)
	good := rr{owner: ptr(12), typ: 1, ttl: 60, data: addr(public)}
	cut := func(m []byte, n int) []byte { return m[:len(m)-n] }
	count := func(m []byte, n uint16) []byte { binary.BigEndian.PutUint16(m[6:], n); return m }

	cases := map[string][]byte{
		"a pointer that leads forward":       message(0, name, 1, response, good, rr{owner: ptr(first + 200), typ: 1, ttl: 60, data: addr(public2)}),
		"a pointer to itself":                message(0, name, 1, response, good, rr{owner: ptr(first + 16), typ: 1, ttl: 60, data: addr(public2)}),
		"a pointer into the header":          message(0, name, 1, response, good, rr{owner: ptr(4), typ: 1, ttl: 60, data: addr(public2)}),
		"a label that runs off the end":      message(0, name, 1, response, good, rr{owner: []byte{40, 'x'}, typ: 1, ttl: 60, data: addr(public2)}),
		"a record cut short":                 cut(message(0, name, 1, response, good, good), 2),
		"fewer records than the header says": count(message(0, name, 1, response, good), 2),
		"an address that is not four bytes":  message(0, name, 1, response, good, rr{owner: ptr(12), typ: 1, ttl: 60, data: make([]byte, 16)}),
		"an alias that is not a name":        message(0, name, 1, response, good, rr{owner: ptr(12), typ: 5, ttl: 60, data: []byte{3, 'a', 'b'}}),
	}
	want := uint64(0)
	for what, m := range cases {
		id, port := h.ask(h.if1, name)
		binary.BigEndian.PutUint16(m[0:], id)
		h.tell(h.if1, port, m)
		want++
		// Its first record is in order, and still nothing of it is taken: an answer is
		// read whole or not at all.
		if h.connects(h.if1, public, 443) || h.connects(h.if1, public2, 443) {
			t.Errorf("%s: an address of an answer that cannot be read was passed", what)
		}
		if got := h.counter("dns_answers_unparsed"); got != want {
			t.Errorf("%s: dns_answers_unparsed = %d, want %d", what, got, want)
		}
	}
}

func TestDatagrams(t *testing.T) {
	h := load(t, nil)
	h.rules(h.if1, "example.com", 443)
	answer := func(id uint16) []byte { return dns(id, "example.com", 1, 0, record{a: public, ttl: 60}) }

	// A piece of a datagram: the rest may say anything.
	id, port := h.ask(h.if1, "example.com")
	piece := udp(resolver, pod, 53, port, answer(id))
	piece[14+6] |= 0x20 // more fragments
	h.toPod(h.if1, piece)
	// One that says it is shorter than the packet: its records lie beyond its end.
	short := udp(resolver, pod, 53, port, answer(id))
	binary.BigEndian.PutUint16(short[14+20+4:], uint16(8+answersAt("example.com")))
	h.toPod(h.if1, short)
	if h.connects(h.if1, public, 443) {
		t.Fatal("a piece of an answer, or what lies beyond one, was learned from")
	}
	if got := h.counter("dns_answers_unparsed"); got != 2 {
		t.Errorf("dns_answers_unparsed = %d, want 2", got)
	}
	// And one that says it is longer.
	id, port = h.ask(h.if1, "example.com")
	long := udp(resolver, pod, 53, port, answer(id))
	binary.BigEndian.PutUint16(long[14+20+4:], uint16(len(long)))
	h.toPod(h.if1, long)
	if h.connects(h.if1, public, 443) {
		t.Fatal("a datagram longer than its packet was learned from")
	}
	// The whole answer to that query is still believed.
	h.tell(h.if1, port, answer(id))
	if !h.connects(h.if1, public, 443) {
		t.Error("the whole answer was not believed after the broken ones")
	}
}

func TestAnswerToAnotherQuestion(t *testing.T) {
	h := load(t, nil)
	if err := h.d.SetResolvers([]netip.Addr{resolver, resolver2}); err != nil {
		t.Fatal(err)
	}
	h.rules(h.if1, "a.example.com b.example.com", 443)

	// The pod asked about one name; an answer about another, even an allowed one, with the
	// same id to the same port is not the answer.
	id, port := h.ask(h.if1, "a.example.com")
	h.tell(h.if1, port, dns(id, "b.example.com", 1, 0, record{a: public2, ttl: 60}))
	// Nor is the right answer from a resolver the pod did not ask.
	h.toPod(h.if1, udp(resolver2, pod, 53, port, dns(id, "a.example.com", 1, 0, record{a: public3, ttl: 60})))
	if h.connects(h.if1, public2, 443) || h.connects(h.if1, public3, 443) {
		t.Fatal("an answer to something else, or from someone else, opened an address")
	}
	if got := h.counter("dns_answers_unsolicited"); got != 2 {
		t.Errorf("dns_answers_unsolicited = %d, want 2", got)
	}
	// The query is still open for its own answer.
	h.tell(h.if1, port, dns(id, "A.Example.Com", 1, 0, record{a: public, ttl: 60}))
	if !h.connects(h.if1, public, 443) {
		t.Error("the answer to the question that was asked was not believed")
	}

	// What is no query leaves nothing to answer: a response, and a message with two questions.
	h.fromPod(h.if1, udp(pod, resolver, 44000, 53, message(900, "a.example.com", 1, response)))
	two := message(901, "a.example.com", 1, query)
	binary.BigEndian.PutUint16(two[4:], 2)
	h.fromPod(h.if1, udp(pod, resolver, 44001, 53, two))
	before := h.counter("dns_answers_unsolicited")
	h.toPod(h.if1, udp(resolver, pod, 53, 44000, dns(900, "a.example.com", 1, 0, record{a: public2, ttl: 60})))
	h.toPod(h.if1, udp(resolver, pod, 53, 44001, dns(901, "a.example.com", 1, 0, record{a: public2, ttl: 60})))
	if h.connects(h.if1, public2, 443) || h.counter("dns_answers_unsolicited") != before+2 {
		t.Error("an answer was believed though no query went out for it")
	}
}

func TestSharedAddress(t *testing.T) {
	h := load(t, nil)
	h.rules(h.if1, "a.example.com b.example.com c.example.com", 443)
	// Three names behind one address, as with a content network.
	for _, n := range []string{"a.example.com", "b.example.com", "c.example.com"} {
		h.resolve(h.if1, n, record{a: public, ttl: 60})
	}
	// The name that was resolved last goes: the others still vouch for the address.
	h.rules(h.if1, "a.example.com b.example.com", 443)
	if !h.connects(h.if1, public, 443) {
		t.Fatal("an address two remaining names resolve to went with a third")
	}
	h.rules(h.if1, "b.example.com", 443)
	if !h.connects(h.if1, public, 443) {
		t.Fatal("an address one remaining name resolves to went with another")
	}
	h.rules(h.if1, "d.example.com", 443)
	if h.connects(h.if1, public, 443) {
		t.Error("an address no remaining name resolves to is still passed")
	}
}

func TestNoConnectionFromOutside(t *testing.T) {
	h := load(t, nil)
	h.rules(h.if1, "example.com", 443)
	h.resolve(h.if1, "example.com", record{a: public, ttl: 60})
	if !h.connects(h.if1, public, 443) {
		t.Fatal("not passed")
	}
	if got := h.toPod(h.if1, tcp(public, pod, 443, 50000, syn|ack)); got != pass {
		t.Errorf("the reply of the pod's own connection: %#x", got)
	}
	// The same ports the other way round: a connection of the peer's making, which the
	// pod's rules for what goes out say nothing about.
	if got := h.toPod(h.if1, tcp(public, pod, 443, 50000, syn)); got != next {
		t.Errorf("a SYN to the pod on the ports of a passed flow: %#x, want it left to the policy engine", got)
	}
}

func TestFullMapStillRevokes(t *testing.T) {
	h := load(t, func(o *Options) { o.MaxNames = 2 })
	h.rules(h.if1, "a.example.com b.example.com", 443)
	h.resolve(h.if1, "b.example.com", record{a: public, ttl: 60})
	// One name for another, with no room for both at once: the old one makes room.
	h.rules(h.if1, "a.example.com c.example.com", 443)
	if h.connects(h.if1, public, 443) {
		t.Error("what the replaced name had opened is still passed")
	}
	h.resolve(h.if1, "c.example.com", record{a: public2, ttl: 60})
	if !h.connects(h.if1, public2, 443) {
		t.Error("the name that took the place is not in force")
	}
	// More than fits: what could not be written is an error, and what had to go is gone.
	p := func(s string) dnsname.Pattern { p, _ := dnsname.Parse(s); return p }
	_, err := h.d.SetNames(h.if1, policy.Rules{p("x.example.com"): {443}, p("y.example.com"): {443}, p("z.example.com"): {443}})
	if err == nil {
		t.Fatal("three names in a map for two were accepted")
	}
	if h.connects(h.if1, public2, 443) {
		t.Error("a name that left the rules kept its address when the new rules did not fit")
	}
}

func TestCollectionRevokes(t *testing.T) {
	h := load(t, nil)
	h.rules(h.if1, "example.com example.org", 443)
	h.resolve(h.if1, "example.com", record{a: public, ttl: 60})
	h.resolve(h.if1, "example.org", record{a: public2, ttl: 60})
	h.fromPod(h.if1, tcp(pod, public, 51000, 443, syn))
	h.fromPod(h.if1, tcp(pod, public2, 51001, 443, syn))
	alive := func(to netip.Addr, sport uint16) bool { return h.toPod(h.if1, tcp(to, pod, 443, sport, ack)) == pass }

	// A rule that went without its addresses and flows going with it, as when the agent
	// stops between the two.
	for k := range h.d.names[h.if1] {
		if dnsname.FromWire(k.Name[:]) == "example.com" {
			if err := h.d.maps.FqdnNames.Delete(&k); err != nil {
				t.Fatal(err)
			}
			delete(h.d.names[h.if1], k)
		}
	}
	if !h.connects(h.if1, public, 443) || !alive(public, 51000) {
		t.Fatal("the test did not leave anything behind")
	}
	u, err := h.d.Collect(func(uint32) bool { return true })
	if err != nil {
		t.Fatal(err)
	}
	if h.connects(h.if1, public, 443) || alive(public, 51000) {
		t.Error("what no rule accounts for survived a collection")
	}
	if !h.connects(h.if1, public2, 443) || !alive(public2, 51001) {
		t.Error("what a rule still accounts for did not")
	}
	if u.Names != 1 || u.Addresses != 1 {
		t.Errorf("after collecting: %+v, want one name and one address", u)
	}
}

// A refusal by the kernel's access control comes with what to do about it, and stays the
// error it was; any other error is passed on untouched.
func TestDeniedExplains(t *testing.T) {
	err := denied(fmt.Errorf("load pinned map: %w", unix.EACCES))
	if !errors.Is(err, unix.EACCES) || !strings.Contains(err.Error(), "SELinux") {
		t.Fatalf("an access error without its explanation: %v", err)
	}
	other := fmt.Errorf("load pinned map: %w", unix.ENOENT)
	if got := denied(other); got != other {
		t.Fatalf("another error was changed: %v", got)
	}
}

func TestDeniedRangesTighten(t *testing.T) {
	h := load(t, nil)
	h.rules(h.if1, "example.com", 443)
	h.resolve(h.if1, "example.com", record{a: public, ttl: 60}, record{a: public3, ttl: 60})
	h.fromPod(h.if1, tcp(pod, public, 51000, 443, syn))
	other := netip.MustParseAddr("198.51.100.20")
	h.resolve(h.if1, "example.com", record{a: other, ttl: 60})
	h.fromPod(h.if1, tcp(pod, other, 51001, 443, syn))

	// The agent comes back with a range more: what was learned inside it is gone at once.
	if err := h.d.SetDenied([]netip.Prefix{netip.MustParsePrefix("10.0.0.0/8"), netip.MustParsePrefix("93.184.216.0/24")}, nil); err != nil {
		t.Fatal(err)
	}
	if h.connects(h.if1, public, 443) || h.connects(h.if1, public3, 443) {
		t.Error("an address in a range that is denied now is still passed")
	}
	if got := h.toPod(h.if1, tcp(public, pod, 443, 51000, ack)); got != next {
		t.Errorf("a flow to an address that is denied now: %#x", got)
	}
	if !h.connects(h.if1, other, 443) || h.toPod(h.if1, tcp(other, pod, 443, 51001, ack)) != pass {
		t.Error("an address outside the new range lost its place")
	}
}

func TestClaim(t *testing.T) {
	h := load(t, nil)
	one, two := [16]byte{1}, [16]byte{2}
	claim := func(what string, ifindex uint32, owner [16]byte, want bool) {
		t.Helper()
		purged, err := h.d.Claim(ifindex, owner)
		if err != nil {
			t.Fatal(err)
		}
		if purged != want {
			t.Errorf("%s: purged = %v, want %v", what, purged, want)
		}
	}
	claim("an interface nobody had", h.if1, one, false)
	h.rules(h.if1, "example.com", 443)
	h.rules(h.if2, "example.com", 443)
	h.resolve(h.if1, "example.com", record{a: public, ttl: 60})
	h.resolve(h.if2, "example.com", record{a: public, ttl: 60})

	// The same pod again, as after a restart of the agent: what it learned stays.
	claim("the same pod", h.if1, one, false)
	if !h.connects(h.if1, public, 443) {
		t.Fatal("a pod lost what it had learned by claiming its own interface")
	}
	// Another pod on the interface: nothing of the first is left for it.
	claim("another pod", h.if1, two, true)
	if h.connects(h.if1, public, 443) || h.d.Names(h.if1) != 0 {
		t.Error("a pod inherited the rules or addresses of the one before it")
	}
	if !h.connects(h.if2, public, 443) {
		t.Error("another interface lost its address")
	}
	// Entries with no owner on record are nobody's to keep.
	claim("the second interface, which has rules and no owner", h.if2, one, true)
	if h.connects(h.if2, public, 443) {
		t.Error("entries of no known owner were kept")
	}
	// Collecting forgets the owner of an interface that is gone, and keeps the other's.
	if _, err := h.d.Collect(func(i uint32) bool { return i == h.if2 }); err != nil {
		t.Fatal(err)
	}
	claim("an interface whose owner was collected", h.if1, one, false)
	claim("an interface whose owner was kept", h.if2, one, false)
}

func TestSnapshot(t *testing.T) {
	h := load(t, nil)
	h.rules(h.if1, "example.com", 443, 8443)
	h.rules(h.if2, "example.com", 443)
	h.resolve(h.if1, "example.com", record{a: public, ttl: 60}, record{a: public2, ttl: 60})
	h.resolve(h.if2, "example.com", record{a: public, ttl: 60})
	h.fromPod(h.if1, tcp(pod, public, 51000, 443, syn))
	snap, err := h.d.Snapshot()
	if err != nil {
		t.Fatal(err)
	}
	if len(snap.Addresses[h.if1]) != 4 || len(snap.Addresses[h.if2]) != 1 || snap.Flows[h.if1] != 1 || snap.Flows[h.if2] != 0 {
		t.Errorf("snapshot: %+v", snap)
	}
	for _, a := range snap.Addresses[h.if1] {
		if a.Expires < 100*time.Second || a.Expires > 121*time.Second {
			t.Errorf("%s:%d expires in %s, want the shortest time an address is kept", a.Addr, a.Port, a.Expires)
		}
	}
}

func TestInterruptedReplacement(t *testing.T) {
	h := load(t, nil)
	h.rules(h.if1, "example.com", 443)
	h.resolve(h.if1, "example.com", record{a: public, ttl: 60})
	// An agent that stopped while it was replacing the maps: some are new, some are not.
	mark := filepath.Join(h.d.opts.PinPath, resetMark)
	if err := os.Mkdir(mark, 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.Remove(filepath.Join(h.d.opts.PinPath, "fqdn_names")); err != nil {
		t.Fatal(err)
	}
	second, err := Load(h.d.opts)
	if err != nil {
		t.Fatal(err)
	}
	defer second.Close()
	if !second.Reset {
		t.Error("the mix of maps was taken for a whole set")
	}
	if _, err := os.Stat(mark); !os.IsNotExist(err) {
		t.Errorf("the mark is still there: %v", err)
	}
	snap, err := second.Snapshot()
	if err != nil {
		t.Fatal(err)
	}
	if len(snap.Addresses) != 0 {
		t.Errorf("addresses of the old maps are in the new ones: %+v", snap.Addresses)
	}
	// What is left of an agent can be opened and removed even when maps are missing.
	if err := os.Remove(filepath.Join(h.d.opts.PinPath, "fqdn_flows")); err != nil {
		t.Fatal(err)
	}
	opened, err := Open(h.d.opts.PinPath)
	if err != nil {
		t.Fatal(err)
	}
	defer opened.Close()
	if err := opened.Remove(); err != nil {
		t.Fatal(err)
	}
}

// A client that asks every resolver the same question at once, from one port and under one
// id, as musl's does, learns from each of the answers.
func TestSameQuestionToTwoResolvers(t *testing.T) {
	h := load(t, nil)
	if err := h.d.SetResolvers([]netip.Addr{resolver, resolver2}); err != nil {
		t.Fatal(err)
	}
	h.rules(h.if1, "example.com", 443)
	const id, port = 7, 41000
	q := message(id, "example.com", 1, query)
	h.fromPod(h.if1, udp(pod, resolver, port, 53, q))
	h.fromPod(h.if1, udp(pod, resolver2, port, 53, q))
	h.toPod(h.if1, udp(resolver, pod, 53, port, dns(id, "example.com", 1, 0, record{a: public, ttl: 60})))
	if !h.connects(h.if1, public, 443) {
		t.Error("the answer of the resolver that was asked first was not believed")
	}
	h.toPod(h.if1, udp(resolver2, pod, 53, port, dns(id, "example.com", 1, 0, record{a: public2, ttl: 60})))
	if !h.connects(h.if1, public2, 443) {
		t.Error("the answer of the resolver that was asked second was not believed")
	}
	// Each query was good for one answer.
	h.toPod(h.if1, udp(resolver, pod, 53, port, dns(id, "example.com", 1, 0, record{a: public3, ttl: 60})))
	if h.connects(h.if1, public3, 443) {
		t.Error("a second answer to one query was believed")
	}
}

// Only the question is held to the sixteen labels a rule can have: an alias may lead to a
// name of as many labels as a name can have.
func TestLongAliasTarget(t *testing.T) {
	h := load(t, nil)
	h.rules(h.if1, "example.com", 443)
	for i, labels := range []int{48, 62, 126} {
		long := strings.Repeat("a.", labels-1) + "b"
		to := netip.AddrFrom4([4]byte{198, 51, 100, byte(40 + i)})
		h.resolve(h.if1, "example.com", record{cname: long, ttl: 60}, record{a: to, ttl: 60})
		if !h.connects(h.if1, to, 443) {
			t.Errorf("an alias to a name of %d labels taught nothing", labels)
		}
	}
	if n := h.counter("dns_answers_unparsed"); n != 0 {
		t.Errorf("%d answers could not be read", n)
	}
}

// A name that leaves the rules takes what it opened along at once, and does not get it back
// when it returns: the name that returns is a new rule, and has to see an answer of its own.
// A port that returns to a rule that stayed counts again for what the rule had learned.
func TestWhatReturnsToTheRules(t *testing.T) {
	h := load(t, nil)
	h.rules(h.if1, "example.com", 443, 8443)
	h.rules(h.if1, "example.com example.org", 443, 8443)
	h.resolve(h.if1, "example.com", record{a: public, ttl: 3600})
	h.resolve(h.if1, "example.org", record{a: public2, ttl: 3600})

	h.rules(h.if1, "example.org", 443, 8443)
	if h.connects(h.if1, public, 443) {
		t.Fatal("what a removed name had opened is still passed")
	}
	h.rules(h.if1, "example.com example.org", 443, 8443)
	if h.connects(h.if1, public, 443) {
		t.Error("an address learned under a rule that was removed counts for the rule that took its name")
	}
	h.resolve(h.if1, "example.com", record{a: public, ttl: 60})
	if !h.connects(h.if1, public, 443) {
		t.Error("the name that returned did not learn from its own answer")
	}

	pat := func(s string) dnsname.Pattern { p, _ := dnsname.Parse(s); return p }
	both := pat("example.com")
	if _, err := h.d.SetNames(h.if1, policy.Rules{both: {443, 8443}, pat("example.org"): {443}}); err != nil {
		t.Fatal(err)
	}
	if h.connects(h.if1, public2, 8443) || !h.connects(h.if1, public2, 443) {
		t.Fatal("a port that left a rule is still passed, or the one that stayed is not")
	}
	if _, err := h.d.SetNames(h.if1, policy.Rules{both: {443, 8443}, pat("example.org"): {443, 8443}}); err != nil {
		t.Fatal(err)
	}
	if !h.connects(h.if1, public2, 8443) {
		t.Error("a port that returned to its rule does not count for the address the rule had learned")
	}
}

// Which rules are in force is kept in a map of its own, written with every change of the
// rules. An agent that starts makes it what the names say, whatever it finds there.
func TestRulesInForceAreRebuilt(t *testing.T) {
	h := load(t, nil)
	h.rules(h.if1, "example.com", 443)
	h.resolve(h.if1, "example.com", record{a: public, ttl: 3600})

	var (
		k    fqdnLiveKey
		v    fqdnLiveVal
		keys []fqdnLiveKey
	)
	it := h.d.maps.FqdnLive.Iterate()
	for it.Next(&k, &v) {
		keys = append(keys, k)
	}
	if err := it.Err(); err != nil || len(keys) != 1 {
		t.Fatalf("rules in force: %v %v, want the one", keys, err)
	}
	// An agent that stopped halfway: a rule whose name is there is not in force, and one
	// that is in force has no name.
	if err := h.d.maps.FqdnLive.Delete(&keys[0]); err != nil {
		t.Fatal(err)
	}
	stray := fqdnLiveKey{Ifindex: h.if1, Rule: keys[0].Rule + 1}
	if err := h.d.maps.FqdnLive.Put(&stray, &v); err != nil {
		t.Fatal(err)
	}
	if h.connects(h.if1, public, 443) {
		t.Fatal("a rule that is not in force still opens what it learned")
	}
	second, err := Load(h.d.opts)
	if err != nil {
		t.Fatal(err)
	}
	defer second.Close()
	if second.Reset {
		t.Fatal("the maps were replaced")
	}
	if !h.connects(h.if1, public, 443) {
		t.Error("the rule is not in force again after the agent started")
	}
	if err := h.d.maps.FqdnLive.Lookup(&stray, &v); err == nil {
		t.Error("a rule without a name is still in force after the agent started")
	}
	// The same rule as before, so what it had learned is its own.
	if got := second.Rules(h.if1); fmt.Sprint(got) != "map[example.com:[443]]" {
		t.Errorf("Rules = %v", got)
	}
}

// As many ranges as there may be can be replaced by as many others: the map has room for
// both sets while one takes the other's place.
func TestManyDeniedRanges(t *testing.T) {
	h := load(t, nil)
	ranges := func(first byte, n int) []netip.Prefix {
		var out []netip.Prefix
		for i := 0; i < n; i++ {
			out = append(out, netip.PrefixFrom(netip.AddrFrom4([4]byte{first, byte(i), 0, 0}), 16))
		}
		return out
	}
	if err := h.d.SetDenied(ranges(20, MaxRanges), nil); err != nil {
		t.Fatal(err)
	}
	if err := h.d.SetDenied(ranges(30, MaxRanges-1), []netip.Prefix{netip.MustParsePrefix("30.0.5.0/24")}); err != nil {
		t.Fatalf("as many ranges in place of as many others: %v", err)
	}
	if err := h.d.SetDenied(ranges(40, MaxRanges+1), nil); err == nil {
		t.Fatal("more ranges than there may be were accepted")
	}
	// What was refused changed nothing.
	h.rules(h.if1, "example.com", 443)
	in, out, excepted := netip.MustParseAddr("30.7.1.1"), netip.MustParseAddr("40.7.1.1"), netip.MustParseAddr("30.0.5.9")
	h.resolve(h.if1, "example.com", record{a: in, ttl: 60}, record{a: out, ttl: 60}, record{a: excepted, ttl: 60})
	if h.connects(h.if1, in, 443) {
		t.Error("an address in a denied range was learned")
	}
	if !h.connects(h.if1, out, 443) || !h.connects(h.if1, excepted, 443) {
		t.Error("an address outside the denied ranges, or in an exception, was not learned")
	}
}

// An agent that stopped in the middle of replacing the ranges, more than once, leaves more
// in the map than one old set. The next one still gets its ranges in.
func TestDeniedRangesAfterInterruptedReplacements(t *testing.T) {
	h := load(t, nil)
	ranges := func(first byte, n int) []netip.Prefix {
		var out []netip.Prefix
		for i := 0; i < n; i++ {
			out = append(out, netip.PrefixFrom(netip.AddrFrom4([4]byte{first, byte(i), 0, 0}), 16))
		}
		return out
	}
	if err := h.d.SetDenied(ranges(20, MaxRanges), nil); err != nil {
		t.Fatal(err)
	}
	// What two interrupted replacements left behind: the map is nearly full of ranges
	// that are in nobody's configuration any more.
	one := uint8(1)
	for _, p := range append(ranges(30, 100), ranges(40, 20)...) {
		k := fqdnCidrKey{Prefixlen: uint32(p.Bits()), Addr: be32(p.Addr())}
		if err := h.d.maps.FqdnDenied.Put(&k, &one); err != nil {
			t.Fatal(err)
		}
	}
	if err := h.d.SetDenied(ranges(50, MaxRanges), nil); err != nil {
		t.Fatalf("a full set of ranges after interrupted replacements: %v", err)
	}
	var (
		k    fqdnCidrKey
		v    uint8
		left int
	)
	it := h.d.maps.FqdnDenied.Iterate()
	for it.Next(&k, &v) {
		left++
		if a := addrOf(k.Addr).As4(); a[0] != 50 {
			t.Errorf("a range that is not of the last set is still there: %s/%d", addrOf(k.Addr), k.Prefixlen)
		}
	}
	if err := it.Err(); err != nil || left != MaxRanges {
		t.Errorf("%d ranges in the map (%v), want the last set's %d", left, err, MaxRanges)
	}
}

// What a rule opened is passed while the rule is in force: the programs ask again every
// so often in a connection's life, so cutting one does not depend on the agent finding it
// in a table that the pods fill.
func TestConnectionsEndWithTheirRule(t *testing.T) {
	// Well below the default, so that a program that went by the default would fail this.
	const recheck = 60 * time.Millisecond
	h := load(t, func(o *Options) { o.FlowRecheck = recheck })
	h.rules(h.if1, "example.com example.org", 443)
	h.resolve(h.if1, "example.com", record{a: public, ttl: 3600})
	h.resolve(h.if1, "example.org", record{a: public2, ttl: 3600})
	h.fromPod(h.if1, tcp(pod, public, 51000, 443, syn))
	h.fromPod(h.if1, tcp(pod, public2, 51001, 443, syn))
	in := func(from netip.Addr, port uint16) uint32 { return h.toPod(h.if1, tcp(from, pod, 443, port, ack)) }
	out := func(to netip.Addr, port uint16) uint32 { return h.fromPod(h.if1, tcp(pod, to, port, 443, ack)) }
	if in(public, 51000) != pass || out(public, 51000) != pass || in(public2, 51001) != pass {
		t.Fatal("open connections are not passed")
	}
	flow := func(to netip.Addr, port uint16) (fqdnFlowVal, error) {
		var v fqdnFlowVal
		k := fqdnFlowKey{Ifindex: h.if1, PodAddr: be32(pod), PeerAddr: be32(to), PodPort: htons(port), PeerPort: htons(443)}
		err := h.d.maps.FqdnFlows.Lookup(&k, &v)
		return v, err
	}
	f, err := flow(public, 51000)
	if err != nil {
		t.Fatal(err)
	}
	// The rule is no longer in force and the connection is still in the table, as when
	// the agent has not come to it yet, or cannot.
	if err := h.d.maps.FqdnLive.Delete(&fqdnLiveKey{Ifindex: h.if1, Rule: f.Rule}); err != nil {
		t.Fatal(err)
	}
	if _, err := flow(public, 51000); err != nil {
		t.Fatalf("the test took the connection out of the table itself: %v", err)
	}
	// The programs take a rule to be in force for a while without asking again.
	time.Sleep(recheck + 60*time.Millisecond)
	if got := in(public, 51000); got != next {
		t.Errorf("a packet to the pod on a connection whose rule is gone: %#x", got)
	}
	if got := out(public, 51000); got != next {
		t.Errorf("a packet from the pod on a connection whose rule is gone: %#x", got)
	}
	if in(public2, 51001) != pass || out(public2, 51001) != pass {
		t.Error("the connection of the rule that stayed is not passed")
	}
}

// A connection goes on when the rule that opened it leaves and another rule of the pod
// had learned the same address for the same port: the pod's next packet finds it.
func TestConnectionTakenOverByAnotherRule(t *testing.T) {
	h := load(t, nil)
	h.rules(h.if1, "example.com example.org", 443)
	h.resolve(h.if1, "example.com", record{a: public, ttl: 3600})
	h.fromPod(h.if1, tcp(pod, public, 51000, 443, syn))
	if got := h.toPod(h.if1, tcp(public, pod, 443, 51000, syn|ack)); got != pass {
		t.Fatalf("the connection was not opened through the first name: %#x", got)
	}
	h.resolve(h.if1, "example.org", record{a: public, ttl: 3600})
	h.rules(h.if1, "example.org", 443)
	if got := h.toPod(h.if1, tcp(public, pod, 443, 51000, ack)); got != next {
		t.Errorf("a packet to the pod before the pod's own next one: %#x", got)
	}
	if got := h.fromPod(h.if1, tcp(pod, public, 51000, 443, ack)); got != pass {
		t.Fatalf("the pod's next packet, to an address another of its names had learned: %#x", got)
	}
	if got := h.toPod(h.if1, tcp(public, pod, 443, 51000, ack)); got != pass {
		t.Errorf("a packet to the pod after that: %#x", got)
	}
	h.rules(h.if1, "example.net", 443)
	if h.fromPod(h.if1, tcp(pod, public, 51000, 443, ack)) != next || h.toPod(h.if1, tcp(public, pod, 443, 51000, ack)) != next {
		t.Error("the connection outlived the last rule that had learned its address")
	}
}

// A pass over a map sees every entry that is there from its start to its end, once, while
// other entries come and go, and whatever the size of a bucket.
func TestScanSeesEverything(t *testing.T) {
	const stable, passes = 3000, 40
	h := load(t, func(o *Options) { o.MaxFlows = 8192 })
	m := h.d.maps.FqdnFlows
	for i := uint32(0); i < stable; i++ {
		if err := m.Put(&fqdnFlowKey{Ifindex: 1, PeerAddr: i}, &fqdnFlowVal{Expires: 1}); err != nil {
			t.Fatal(err)
		}
	}
	var wrote, failed atomic.Uint64
	stop, done := make(chan struct{}), make(chan struct{})
	halt := sync.OnceFunc(func() { close(stop); <-done })
	defer halt()
	go func() {
		defer close(done)
		for i := uint32(0); ; i++ {
			select {
			case <-stop:
				return
			default:
			}
			k := fqdnFlowKey{Ifindex: 2, PeerAddr: i % 512}
			if m.Put(&k, &fqdnFlowVal{Expires: 1}) != nil || m.Delete(&k) != nil {
				failed.Add(1)
			} else {
				wrote.Add(1)
			}
		}
	}()
	check := func(what string) {
		t.Helper()
		seen := map[uint32]int{}
		if err := scan(m, func(k *fqdnFlowKey, _ *fqdnFlowVal) {
			if k.Ifindex == 1 {
				seen[k.PeerAddr]++
			}
		}); err != nil {
			t.Fatalf("%s: %v", what, err)
		}
		for i := uint32(0); i < stable; i++ {
			if seen[i] != 1 {
				t.Fatalf("%s: entry %d was seen %d times, %d of %d seen at all", what, i, seen[i], len(seen), stable)
			}
		}
	}
	before := wrote.Load()
	for i := 0; i < passes; i++ {
		check("a pass beside writes")
	}
	// Buckets that hold more than is asked for at a time: the pass asks for more.
	defer func(n int) { scanBatch = n }(scanBatch)
	scanBatch = 1
	check("a pass that begins with room for one entry")
	halt()
	if n := wrote.Load() - before; n < passes || failed.Load() != 0 {
		t.Fatalf("the passes had %d writes beside them and %d writes failed: that is no test", n, failed.Load())
	}
	var v fqdnFlowVal
	for i := uint32(0); i < stable; i++ {
		if err := m.Lookup(&fqdnFlowKey{Ifindex: 1, PeerAddr: i}, &v); err != nil {
			t.Fatalf("the test lost its own entry %d: %v", i, err)
		}
	}

	// And what deletes by such a pass leaves nothing behind.
	kept, err := deleteWhere(m, func(k *fqdnFlowKey, _ *fqdnFlowVal) bool { return k.Ifindex == 1 && k.PeerAddr%2 == 0 })
	if err != nil || kept != stable/2 {
		t.Fatalf("deleting half: kept %d, %v", kept, err)
	}
	left := 0
	if err := scan(m, func(k *fqdnFlowKey, _ *fqdnFlowVal) {
		left++
		if k.PeerAddr%2 == 0 {
			t.Errorf("entry %d was to go", k.PeerAddr)
		}
	}); err != nil || left != stable/2 {
		t.Fatalf("after deleting half: %d left, %v", left, err)
	}
}

// What the agent shows of a pod's connections is what the programs still pass: an entry
// in the table whose rule is gone is not a connection.
func TestSnapshotCountsWhatIsPassed(t *testing.T) {
	h := load(t, func(o *Options) { o.FlowRecheck = 0 })
	h.rules(h.if1, "example.com", 443)
	h.resolve(h.if1, "example.com", record{a: public, ttl: 3600})
	h.fromPod(h.if1, tcp(pod, public, 51000, 443, syn))
	var f fqdnFlowVal
	k := fqdnFlowKey{Ifindex: h.if1, PodAddr: be32(pod), PeerAddr: be32(public), PodPort: htons(51000), PeerPort: htons(443)}
	if err := h.d.maps.FqdnFlows.Lookup(&k, &f); err != nil {
		t.Fatal(err)
	}
	// The same connection twice more: under a rule that no name has, and to a port that
	// its rule does not have.
	stray, port := k, k
	stray.PodPort, port.PeerPort = htons(51001), htons(8443)
	if err := h.d.maps.FqdnFlows.Put(&stray, &fqdnFlowVal{Expires: f.Expires, Rule: f.Rule + 1}); err != nil {
		t.Fatal(err)
	}
	if err := h.d.maps.FqdnFlows.Put(&port, &f); err != nil {
		t.Fatal(err)
	}
	snap, err := h.d.Snapshot()
	if err != nil {
		t.Fatal(err)
	}
	if snap.Flows[h.if1] != 1 {
		t.Errorf("snapshot: %+v, want the one connection that is passed", snap)
	}
	if h.toPod(h.if1, tcp(public, pod, 443, 51001, ack)) != next || h.toPod(h.if1, tcp(public, pod, 8443, 51000, ack)) != next {
		t.Error("an entry in the table under a rule or a port that is not in force is passed")
	}
	if h.toPod(h.if1, tcp(public, pod, 443, 51000, ack)) != pass {
		t.Error("the connection is not")
	}
}

// Between two looks at its rule a connection costs no second lookup, and it is the look
// that ends it: with no time between looks, the next packet does.
func TestConnectionEndsAtTheNextLook(t *testing.T) {
	h := load(t, func(o *Options) { o.FlowRecheck = 0 })
	h.rules(h.if1, "example.com", 443)
	h.resolve(h.if1, "example.com", record{a: public, ttl: 3600})
	h.fromPod(h.if1, tcp(pod, public, 51000, 443, syn))
	var f fqdnFlowVal
	k := fqdnFlowKey{Ifindex: h.if1, PodAddr: be32(pod), PeerAddr: be32(public), PodPort: htons(51000), PeerPort: htons(443)}
	if err := h.d.maps.FqdnFlows.Lookup(&k, &f); err != nil {
		t.Fatal(err)
	}
	if h.toPod(h.if1, tcp(public, pod, 443, 51000, ack)) != pass {
		t.Fatal("an open connection is not passed")
	}
	if err := h.d.maps.FqdnLive.Delete(&fqdnLiveKey{Ifindex: h.if1, Rule: f.Rule}); err != nil {
		t.Fatal(err)
	}
	if got := h.toPod(h.if1, tcp(public, pod, 443, 51000, ack)); got != next {
		t.Errorf("the next packet to the pod: %#x", got)
	}
	if got := h.fromPod(h.if1, tcp(pod, public, 51000, 443, ack)); got != next {
		t.Errorf("the next packet from the pod: %#x", got)
	}
}

// Between two looks at its rule a connection is passed without one: with a long time
// between looks, a connection goes on although its rule has left. That is the bound the
// time sets, and what keeps a second lookup out of the path of every packet.
func TestConnectionIsNotLookedUpForEveryPacket(t *testing.T) {
	h := load(t, func(o *Options) { o.FlowRecheck = time.Minute })
	h.rules(h.if1, "example.com", 443)
	h.resolve(h.if1, "example.com", record{a: public, ttl: 3600})
	h.fromPod(h.if1, tcp(pod, public, 51000, 443, syn))
	var f fqdnFlowVal
	k := fqdnFlowKey{Ifindex: h.if1, PodAddr: be32(pod), PeerAddr: be32(public), PodPort: htons(51000), PeerPort: htons(443)}
	if err := h.d.maps.FqdnFlows.Lookup(&k, &f); err != nil {
		t.Fatal(err)
	}
	if err := h.d.maps.FqdnLive.Delete(&fqdnLiveKey{Ifindex: h.if1, Rule: f.Rule}); err != nil {
		t.Fatal(err)
	}
	for i := 0; i < 3; i++ {
		if h.toPod(h.if1, tcp(public, pod, 443, 51000, ack)) != pass || h.fromPod(h.if1, tcp(pod, public, 51000, 443, ack)) != pass {
			t.Fatal("a connection was looked up again within the time between looks")
		}
	}
	// A new connection is another matter: that is always looked up.
	if h.connects(h.if1, public, 443) {
		t.Error("a new connection through a rule that has left")
	}
}

// A SYN that is sent again after its address has run out opens nothing, and does not take
// away the flow the first one opened: the answer to that one still gets through.
func TestSYNSentAgainAfterTheAddressRanOut(t *testing.T) {
	h := load(t, func(o *Options) { o.MinHold = time.Second })
	h.rules(h.if1, "example.com", 443)
	h.resolve(h.if1, "example.com", record{a: public, ttl: 1})
	if !h.connects(h.if1, public, 443) {
		t.Fatal("not passed")
	}
	time.Sleep(2200 * time.Millisecond)
	if h.connects(h.if1, public, 443) {
		t.Fatal("the address did not run out: this tests nothing")
	}
	if got := h.toPod(h.if1, tcp(public, pod, 443, 50000, syn|ack)); got != pass {
		t.Errorf("the answer to the first SYN after a second one was refused: %#x", got)
	}
	if got := h.fromPod(h.if1, tcp(pod, public, 50000, 443, ack)); got != pass {
		t.Errorf("the connection's next packet: %#x", got)
	}
}

// Both programs write one word of a flow, on different CPUs: the closing flag is not lost
// to a look at the rule that happens beside it.
func TestClosingFlagSurvivesALook(t *testing.T) {
	h := load(t, func(o *Options) { o.FlowRecheck = 0; o.FlowIdle = time.Hour; o.FlowLinger = time.Second })
	h.rules(h.if1, "example.com", 443)
	h.resolve(h.if1, "example.com", record{a: public, ttl: 3600})
	if !h.connects(h.if1, public, 443) {
		t.Fatal("not passed")
	}
	if got := h.toPod(h.if1, tcp(public, pod, 443, 50000, fin|ack)); got != pass {
		t.Fatalf("the closing packet: %#x", got)
	}
	// Every packet looks the rule up here, and writes the time of that beside the flag.
	for i := 0; i < 3; i++ {
		if got := h.fromPod(h.if1, tcp(pod, public, 50000, 443, ack)); got != pass {
			t.Fatalf("a packet right after the close: %#x", got)
		}
	}
	time.Sleep(1200 * time.Millisecond)
	if got := h.toPod(h.if1, tcp(public, pod, 443, 50000, ack)); got != next {
		t.Errorf("a closed flow outlived its second after packets that looked its rule up: %#x", got)
	}
}

func TestLoadRefusesTimesItCannotKeep(t *testing.T) {
	if os.Geteuid() != 0 {
		lacking(t, "needs root")
	}
	dir, err := os.MkdirTemp("/sys/fs/bpf", "fqdn-egress-test-")
	if err != nil {
		lacking(t, "no BPF file system: %v", err)
	}
	t.Cleanup(func() { os.RemoveAll(dir) })
	for what, tweak := range map[string]func(*Options){
		"a negative idle time":      func(o *Options) { o.FlowIdle = -time.Second },
		"a negative time to linger": func(o *Options) { o.FlowLinger = -time.Second },
		"a negative time to hold":   func(o *Options) { o.MinHold = -time.Second },
		"an idle time of a year":    func(o *Options) { o.FlowIdle = 365 * 24 * time.Hour },
		"an hour between looks":     func(o *Options) { o.FlowRecheck = time.Hour },
		"a negative time of looks":  func(o *Options) { o.FlowRecheck = -time.Millisecond },
	} {
		opts := Defaults(dir)
		tweak(&opts)
		if d, err := Load(opts); err == nil {
			d.Close()
			t.Errorf("%s was accepted", what)
		}
	}
}
