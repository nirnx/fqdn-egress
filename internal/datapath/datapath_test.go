//go:build linux

package datapath

import (
	"encoding/binary"
	"fmt"
	"net"
	"net/netip"
	"os"
	"strings"
	"testing"
	"time"

	"github.com/cilium/ebpf"
	"github.com/vishvananda/netlink"

	"github.com/nirnx/fqdn-egress/internal/dnsname"
	"github.com/nirnx/fqdn-egress/internal/policy"
)

// These tests run the programs in the kernel on hand-made packets (BPF_PROG_TEST_RUN), so
// they need root and a BPF file system: `make test` runs them in a privileged container.

const (
	next = 0xffffffff // TCX_NEXT: left to whatever comes after
	pass = 0          // TCX_PASS
	drop = 2          // TCX_DROP
)

var (
	pod      = netip.MustParseAddr("10.0.5.7")
	resolver = netip.MustParseAddr("10.0.0.10")
	public   = netip.MustParseAddr("93.184.216.34")
	public2  = netip.MustParseAddr("93.184.216.35")
	internal = netip.MustParseAddr("10.1.2.3")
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
	t        *testing.T
	d        *Datapath
	if1, if2 uint32
	id       uint16
}

func load(t *testing.T, tweak func(*Options)) *harness {
	t.Helper()
	if os.Geteuid() != 0 {
		t.Skip("needs root")
	}
	dir, err := os.MkdirTemp("/sys/fs/bpf", "fqdn-egress-test-")
	if err != nil {
		t.Skipf("no BPF file system: %v", err)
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
		t.Skipf("needs two network interfaces: %v", err)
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

type record struct {
	cname string     // a CNAME to this name, or
	a     netip.Addr // an address
	ttl   uint32
}

// dns builds a query (no records) or an answer. flags is added to the header's.
func dns(id uint16, name string, qtype uint16, flags uint16, records ...record) []byte {
	m := make([]byte, 12)
	binary.BigEndian.PutUint16(m[0:], id)
	if records != nil || flags != 0 {
		flags |= 0x8180
	} else {
		flags = 0x0100
	}
	binary.BigEndian.PutUint16(m[2:], flags)
	binary.BigEndian.PutUint16(m[4:], 1)
	binary.BigEndian.PutUint16(m[6:], uint16(len(records)))
	m = append(m, wire(name)...)
	m = binary.BigEndian.AppendUint16(m, qtype)
	m = binary.BigEndian.AppendUint16(m, 1)
	owner := []byte{0xc0, 0x0c} // the question's name
	for _, r := range records {
		m = append(m, owner...)
		if r.cname != "" {
			target := wire(r.cname)
			m = binary.BigEndian.AppendUint16(m, 5)
			m = binary.BigEndian.AppendUint16(m, 1)
			m = binary.BigEndian.AppendUint32(m, r.ttl)
			m = binary.BigEndian.AppendUint16(m, uint16(len(target)))
			m = append(m, target...)
			owner = target // the next record belongs to the alias, written out in full
			continue
		}
		a := r.a.As4()
		m = binary.BigEndian.AppendUint16(m, 1)
		m = binary.BigEndian.AppendUint16(m, 1)
		m = binary.BigEndian.AppendUint32(m, r.ttl)
		m = binary.BigEndian.AppendUint16(m, 4)
		m = append(m, a[:]...)
	}
	return m
}

// resolve plays one lookup of the pod on an interface: the query out, the answer in.
func (h *harness) resolve(ifindex uint32, name string, records ...record) {
	h.t.Helper()
	h.id++
	port := 40000 + h.id
	if got := h.fromPod(ifindex, udp(pod, resolver, port, 53, dns(h.id, name, 1, 0))); got != next {
		h.t.Fatalf("the query for %s was not left to the policy engine: %#x", name, got)
	}
	if got := h.toPod(ifindex, udp(resolver, pod, 53, port, dns(h.id, name, 1, 0, records...))); got != next {
		h.t.Fatalf("the answer for %s was not left to the policy engine: %#x", name, got)
	}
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
		{long, true}, // longer than a rule can be, under a wildcard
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
	for i := 0; i < 30; i++ {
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
	if passed != 24 {
		t.Errorf("%d of 30 records were learned, want the first 24", passed)
	}
}

func TestExpiry(t *testing.T) {
	h := load(t, func(o *Options) { o.MinHold = time.Second; o.FlowIdle = time.Second })
	h.rules(h.if1, "example.com", 443)
	h.resolve(h.if1, "example.com", record{a: public, ttl: 0})
	if !h.connects(h.if1, public, 443) {
		t.Fatal("not passed right after the answer")
	}
	time.Sleep(1200 * time.Millisecond)
	if h.connects(h.if1, public, 443) {
		t.Error("passed after the address expired and the flow went silent")
	}
	if got := h.toPod(h.if1, tcp(public, pod, 443, 50000, ack)); got != next {
		t.Errorf("a packet of a flow that went silent: %#x", got)
	}

	u, err := h.d.Collect(func(uint32) bool { return true })
	if err != nil {
		t.Fatal(err)
	}
	if u.Addresses != 0 || u.Flows != 0 || u.Names != 1 {
		t.Errorf("after collecting: %+v, want only the rule left", u)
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
		t.Skipf("cannot make a veth pair: %v", err)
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
