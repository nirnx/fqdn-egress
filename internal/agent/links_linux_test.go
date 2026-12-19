package agent

import (
	"fmt"
	"net"
	"net/netip"
	"os"
	"testing"

	"github.com/vishvananda/netlink"
)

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
	if got := (&HostLinks{}).Expected("a", "b"); got != "" {
		t.Errorf("without a prefix: %q", got)
	}
}

func TestFind(t *testing.T) {
	if os.Geteuid() != 0 {
		t.Skip("needs root")
	}
	h := &HostLinks{Prefix: "eni", Log: quiet()}
	namespace, pod := "links-test", fmt.Sprintf("pod-%d", os.Getpid())
	name := h.Expected(namespace, pod)
	veth := &netlink.Veth{LinkAttrs: netlink.LinkAttrs{Name: name}, PeerName: "p" + name[1:]}
	if err := netlink.LinkAdd(veth); err != nil {
		t.Skipf("cannot make a veth pair: %v", err)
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

	// By the route to its address, for a CNI with other names.
	if _, ok, _ := (&HostLinks{Log: quiet()}).Find(namespace, pod, ip); ok {
		t.Fatal("found by a route that is not there")
	}
	route := &netlink.Route{LinkIndex: link.Attrs().Index, Scope: netlink.SCOPE_LINK,
		Dst: &net.IPNet{IP: net.IP(ip.AsSlice()), Mask: net.CIDRMask(32, 32)}}
	if err := netlink.RouteAdd(route); err != nil {
		t.Skipf("cannot add a route: %v", err)
	}
	got, ok, err = (&HostLinks{Log: quiet()}).Find(namespace, pod, ip)
	if err != nil || !ok || got.Index != link.Attrs().Index || got.Name != name {
		t.Fatalf("by route: %+v %v %v", got, ok, err)
	}
	// Name and route agree.
	if _, ok, err := h.Find(namespace, pod, ip); !ok || err != nil {
		t.Fatalf("by name with a route: %v %v", ok, err)
	}
	// A route that leads to another interface than the one with the pod's name.
	lo, err := netlink.LinkByName("lo")
	if err != nil {
		t.Fatal(err)
	}
	other := netip.MustParseAddr("198.51.100.78")
	if err := netlink.RouteAdd(&netlink.Route{LinkIndex: lo.Attrs().Index, Scope: netlink.SCOPE_LINK,
		Dst: &net.IPNet{IP: net.IP(other.AsSlice()), Mask: net.CIDRMask(32, 32)}}); err == nil {
		if _, _, err := h.Find(namespace, pod, other); err == nil {
			t.Error("a name and a route that disagree were accepted")
		}
		if _, ok, _ := (&HostLinks{Log: quiet()}).Find(namespace, "another", other); ok {
			t.Error("a route through something that is no veth was taken for a pod's")
		}
	}
}
