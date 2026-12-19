package agent

import (
	"fmt"
	"net"
	"net/netip"
	"os"
	"testing"

	"github.com/vishvananda/netlink"
)

// lacking skips a test that lacks what it needs, or fails it where everything is known to
// be there (`make test`).
func lacking(t *testing.T, format string, args ...any) {
	t.Helper()
	if os.Getenv("FQDN_EGRESS_KERNEL_TESTS") == "required" {
		t.Fatalf(format, args...)
	}
	t.Skipf(format, args...)
}

func TestExpectedName(t *testing.T) {
	h := &HostLinks{Prefix: "eni"}
	// Names the AWS VPC CNI gave two pods on a real node.
	for pod, want := range map[[2]string]string{
		{"ebpf-poc", "client"}:     "enie520fdfb7a1",
		{"ebpf-poc", "tcx-client"}: "eni32b6f2990db",
	} {
		if got := h.Expected(pod[0], pod[1]); got != want {
			t.Errorf("%s/%s: %s, want %s", pod[0], pod[1], got, want)
		}
	}
}

func TestFind(t *testing.T) {
	if os.Geteuid() != 0 {
		lacking(t, "needs root")
	}
	h := &HostLinks{Prefix: "eni", Log: quiet()}
	namespace, pod := "links-test", fmt.Sprintf("pod-%d", os.Getpid())
	name := h.Expected(namespace, pod)
	veth := &netlink.Veth{LinkAttrs: netlink.LinkAttrs{Name: name}, PeerName: "p" + name[1:]}
	if err := netlink.LinkAdd(veth); err != nil {
		lacking(t, "cannot make a veth pair: %v", err)
	}
	t.Cleanup(func() { netlink.LinkDel(veth) })
	link, err := netlink.LinkByName(name)
	if err != nil {
		t.Fatal(err)
	}
	if err := netlink.LinkSetUp(link); err != nil {
		t.Fatal(err)
	}
	ip := netip.MustParseAddr("198.51.100.77")

	// By its name, before the pod has an address.
	got, ok, err := h.Find(namespace, pod, netip.Addr{})
	if err != nil || !ok || got.Index != link.Attrs().Index || got.Name != name {
		t.Fatalf("by name: %+v %v %v", got, ok, err)
	}
	if _, ok, err := h.Find(namespace, "another", netip.Addr{}); ok || err != nil {
		t.Fatalf("a pod with no interface: %v %v", ok, err)
	}

	// Once the pod has an address, the route to it has to lead over the interface: an
	// interface of the right name with no such route is another sandbox's.
	if _, ok, err := h.Find(namespace, pod, ip); ok || err != nil {
		t.Fatalf("with an address and no route to it: %v %v", ok, err)
	}
	route := &netlink.Route{LinkIndex: link.Attrs().Index, Scope: netlink.SCOPE_LINK,
		Dst: &net.IPNet{IP: net.IP(ip.AsSlice()), Mask: net.CIDRMask(32, 32)}}
	if err := netlink.RouteAdd(route); err != nil {
		lacking(t, "cannot add a route: %v", err)
	}
	got, ok, err = h.Find(namespace, pod, ip)
	if err != nil || !ok || got.Index != link.Attrs().Index || got.Name != name {
		t.Fatalf("with an address and a route to it: %+v %v %v", got, ok, err)
	}
	// An address whose route leads somewhere else, and one that only has a route: no
	// interface is taken for a pod's by an address alone.
	lo, err := netlink.LinkByName("lo")
	if err != nil {
		t.Fatal(err)
	}
	other := netip.MustParseAddr("198.51.100.78")
	elsewhere := &netlink.Route{LinkIndex: lo.Attrs().Index, Scope: netlink.SCOPE_LINK,
		Dst: &net.IPNet{IP: net.IP(other.AsSlice()), Mask: net.CIDRMask(32, 32)}}
	if err := netlink.RouteAdd(elsewhere); err != nil {
		lacking(t, "cannot add a route: %v", err)
	}
	t.Cleanup(func() { netlink.RouteDel(elsewhere) })
	if _, ok, err := h.Find(namespace, pod, other); ok || err != nil {
		t.Errorf("a name whose pod's address is routed elsewhere: %v %v", ok, err)
	}
	if _, ok, err := h.Find(namespace, "another", ip); ok || err != nil {
		t.Errorf("a pod with a routed address and no interface of its name: %v %v", ok, err)
	}
	// A pod's address routed over an interface that is not named with the prefix: the agent
	// was told the wrong prefix, and waiting would not end.
	if _, ok, err := h.Find(namespace, "another", other); ok || err == nil {
		t.Errorf("a pod whose address is routed over an interface of another prefix: %v %v, want an error", ok, err)
	}
}

// A prefix that is only the beginning of the CNI's does not pass for it.
func TestInterfaceNames(t *testing.T) {
	for prefix, names := range map[string]map[string]bool{
		"eni": {"enie49c350bad5": true, "eni32b6f2990db": true, "enie49c350bad": false, "enie49c350bad5a": false, "enig49c350bad5": false, "vlane49c350bad5": false},
		"en":  {"enie49c350bad5": false, "ene49c350bad5": true},
		"xyz": {"enie49c350bad5": false},
	} {
		h := &HostLinks{Prefix: prefix}
		for name, want := range names {
			if got := h.named(name); got != want {
				t.Errorf("prefix %q, interface %q: %v, want %v", prefix, name, got, want)
			}
		}
	}
}
