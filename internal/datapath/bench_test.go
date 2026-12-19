//go:build linux

package datapath

import (
	"fmt"
	"net"
	"net/netip"
	"testing"

	"github.com/cilium/ebpf"
)

// What one run of a program costs, by the kind of packet. The kernel runs the program on a
// hand-made packet and times it itself (BPF_PROG_TEST_RUN), so the figure is the program
// alone, without the system call around it: the metric kernel-ns/op. Go's own ns/op holds
// the system call too and says little here. Run with `make bench`.
//
// A test run has no caches to miss and one packet over and over, so these are the lower
// bound; the figures of live traffic come from the kernel's statistics on the node
// (kernel.bpf_stats_enabled, then `bpftool prog show`).

// bench is a harness on the loopback interface, which is where a test run without a
// context puts the packet, with the rules of a pod that may reach a dozen names.
func bench(b *testing.B) *harness {
	b.Helper()
	h := load(b, nil)
	lo, err := net.InterfaceByName("lo")
	if err != nil {
		lacking(b, "no loopback interface: %v", err)
	}
	h.if1 = uint32(lo.Index)
	h.rules(h.if1, "example.com api.example.com *.objects.example.net a.example.org b.example.org c.example.org "+
		"d.example.org e.example.org f.example.org g.example.org h.example.org *.pkg.example", 443)
	return h
}

// repeated has the kernel run the program b.N times on one packet.
func repeated(b *testing.B, prog *ebpf.Program, packet []byte, want uint32) {
	b.Helper()
	b.ResetTimer()
	ret, each, err := prog.Benchmark(packet, b.N, nil)
	b.StopTimer()
	if err != nil {
		b.Fatal(err)
	}
	if ret != want {
		b.Fatalf("verdict %#x, want %#x", ret, want)
	}
	b.ReportMetric(float64(each.Nanoseconds()), "kernel-ns/op")
}

// once runs the program one time and returns what the kernel measured.
func once(b *testing.B, prog *ebpf.Program, packet []byte) (uint32, int64) {
	b.Helper()
	ret, each, err := prog.Benchmark(packet, 1, nil)
	if err != nil {
		b.Fatal(err)
	}
	return ret, each.Nanoseconds()
}

func segment(src, dst netip.Addr, sport, dport uint16, flags byte, payload int) []byte {
	p := tcp(src, dst, sport, dport, flags)
	p = append(p, make([]byte, payload)...)
	p[14+2], p[14+3] = byte((40+payload)>>8), byte(40+payload)
	return p
}

// pool is an address that changes with i, the way the answers of a large service do.
func pool(i int) netip.Addr {
	i %= 4096
	return netip.AddrFrom4([4]byte{93, 184, byte(16 + i>>8), byte(i)})
}

func BenchmarkFromPod(b *testing.B) {
	h := bench(b)
	from := h.d.progs[ebpf.AttachTCXIngress]
	h.resolve(h.if1, "example.com", record{a: public, ttl: 300})
	if !h.connects(h.if1, public, 443) {
		b.Fatal("no connection to a learned address")
	}

	// The floor: the program returns at its first look at the packet, so this is what calling
	// a program and timing it costs. Take it off the others for the work they do.
	b.Run("packet that is not IPv4", func(b *testing.B) {
		arp := segment(pod, public, 50000, 443, ack, 0)
		arp[12], arp[13] = 0x08, 0x06
		repeated(b, from, arp, next)
	})
	b.Run("data packet of an open connection", func(b *testing.B) {
		repeated(b, from, segment(pod, public, 50000, 443, ack, 1400), pass)
	})
	b.Run("packet the policy engine decides", func(b *testing.B) {
		repeated(b, from, segment(pod, internal, 50001, 8080, ack, 1400), next)
	})
	b.Run("DNS query", func(b *testing.B) {
		repeated(b, from, udp(pod, resolver, 41000, 53, message(7, "example.com", 1, query)), next)
	})
	b.Run("new connection to a learned address", func(b *testing.B) {
		var total int64
		for i := 0; i < b.N; i++ {
			ret, ns := once(b, from, tcp(pod, public, uint16(20000+i%20000), 443, syn))
			if ret != pass {
				b.Fatalf("verdict %#x", ret)
			}
			total += ns
		}
		b.ReportMetric(float64(total)/float64(b.N), "kernel-ns/op")
	})
	b.Run("new connection the policy engine decides", func(b *testing.B) {
		repeated(b, from, tcp(pod, internal, 50002, 8080, syn), next)
	})
}

func BenchmarkToPod(b *testing.B) {
	h := bench(b)
	to := h.d.progs[ebpf.AttachTCXEgress]
	h.resolve(h.if1, "example.com", record{a: public, ttl: 300})
	if !h.connects(h.if1, public, 443) {
		b.Fatal("no connection to a learned address")
	}

	b.Run("data packet of an open connection", func(b *testing.B) {
		repeated(b, to, segment(public, pod, 443, 50000, ack, 1400), pass)
	})
	b.Run("packet the policy engine decides", func(b *testing.B) {
		repeated(b, to, segment(internal, pod, 8080, 50001, ack, 1400), next)
	})

	// An answer is read once: each run needs the pod's query before it, which is not timed.
	answer := func(name string, flags uint16, records func(i int) []record) func(*testing.B) {
		return func(b *testing.B) {
			var total int64
			for i := 0; i < b.N; i++ {
				id, port := h.ask(h.if1, name)
				var rs []record
				if records != nil {
					rs = records(i)
				}
				m := dns(id, name, 1, flags, rs...)
				if rs == nil {
					m = message(id, name, 1, response|flags)
				}
				ret, ns := once(b, to, udp(resolver, pod, 53, port, m))
				if ret != next {
					b.Fatalf("verdict %#x", ret)
				}
				total += ns
			}
			b.ReportMetric(float64(total)/float64(b.N), "kernel-ns/op")
		}
	}
	addresses := func(n int) func(int) []record {
		return func(i int) []record {
			rs := make([]record, n)
			for j := range rs {
				rs[j] = record{a: pool(i*n + j), ttl: 5}
			}
			return rs
		}
	}
	for _, n := range []int{1, 8, 32} {
		b.Run(fmt.Sprintf("DNS answer with %d addresses", n), answer("example.com", 0, addresses(n)))
	}
	b.Run("DNS answer under a wildcard, 2 aliases and 4 addresses", answer("bucket.s3.objects.example.net", 0, func(i int) []record {
		return []record{
			{cname: "s3-r-w.objects.example.net", ttl: 60},
			{cname: "edge.region.objects.example.net", ttl: 60},
			{a: pool(i * 4), ttl: 5}, {a: pool(i*4 + 1), ttl: 5}, {a: pool(i*4 + 2), ttl: 5}, {a: pool(i*4 + 3), ttl: 5},
		}
	}))
	b.Run("DNS answer for a name with no rule", answer("www.example.info", 0, addresses(4)))
	// What a pod's resolver sees most: the search list's misses before the name itself.
	b.Run("DNS answer that the name does not exist", answer("example.com.namespace.svc.cluster.local", 3, nil))
	b.Run("DNS answer nobody asked for", func(b *testing.B) {
		m := dns(9, "example.com", 1, 0, record{a: public2, ttl: 60})
		repeated(b, to, udp(resolver, pod, 53, 42000, m), next)
	})
}

// With the maps well filled a lookup still costs the same: they are hash tables.
func BenchmarkFilledMaps(b *testing.B) {
	h := bench(b)
	from, to := h.d.progs[ebpf.AttachTCXIngress], h.d.progs[ebpf.AttachTCXEgress]
	for i := 0; i < 1250; i++ { // 40,000 addresses
		rs := make([]record, 32)
		for j := range rs {
			n := i*32 + j
			rs[j] = record{a: netip.AddrFrom4([4]byte{94, byte(n >> 16), byte(n >> 8), byte(n)}), ttl: 300}
		}
		h.resolve(h.if1, "example.com", rs...)
	}
	h.resolve(h.if1, "example.com", record{a: public, ttl: 300})
	for i := 0; i < 40000; i++ { // 40,000 connections
		if ret, _ := once(b, from, tcp(pod, public, uint16(1024+i), 443, syn)); ret != pass {
			b.Fatalf("verdict %#x", ret)
		}
	}
	b.Run("from the pod, data packet of an open connection", func(b *testing.B) {
		repeated(b, from, segment(pod, public, 30000, 443, ack, 1400), pass)
	})
	b.Run("to the pod, data packet of an open connection", func(b *testing.B) {
		repeated(b, to, segment(public, pod, 443, 30000, ack, 1400), pass)
	})
}
