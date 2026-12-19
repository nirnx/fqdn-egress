package agent

import (
	"bufio"
	"fmt"
	"net/netip"
	"os"
	"slices"
	"strings"
)

// DefaultDenied are the ranges no DNS answer opens unless an exception says otherwise: the
// four that AWS lets no VPC use, so no network a pod talks to is in them.
//
// Link-local is the one that matters. The services there run on the node itself (instance
// metadata with the node role's credentials, the node's own agents): no ingress
// NetworkPolicy and no security group stands in front of them, so the pod's egress rules
// are all there is, and a connection passed here goes around those. Any public name can be
// made to resolve there.
//
// The other three cost nothing and change nothing: a packet to loopback or to this host
// never leaves the pod, and nothing listens for TCP on a multicast address.
//
// Every other range is a network a service may live in, private or not: a VPC may use any
// of them. A name that resolves into the cluster, the VPC or a network peered with it (a
// VPC endpoint, a Service, an internal host) is learned like any other; Private is the
// list for whoever wants names to lead to the internet only.
var DefaultDenied = []string{
	"0.0.0.0/8",      // this host
	"127.0.0.0/8",    // loopback
	"169.254.0.0/16", // link-local: instance metadata, node-local services
	"224.0.0.0/4",    // multicast
}

// Private are the ranges of private networks: RFC 1918 and the shared address space, which
// EKS clusters use for pods. They are learned unless they are listed as denied.
var Private = []string{
	"10.0.0.0/8",
	"100.64.0.0/10",
	"172.16.0.0/12",
	"192.168.0.0/16",
}

// DeniedRanges gives the ranges no DNS answer can open and the exceptions inside them:
// DefaultDenied and more, and exceptions. More ranges never take the place of the default
// ones, so that denying one range more does not open link-local. An exception that
// is exactly a default range takes that range off the list, and stays an exception, for a
// wider range that is denied may hold it.
func DeniedRanges(more, exceptions []netip.Prefix) (denied, excepted []netip.Prefix, err error) {
	defaults, err := ParsePrefixes(DefaultDenied)
	if err != nil {
		return nil, nil, err
	}
	lifted := map[netip.Prefix]bool{}
	for _, e := range exceptions {
		if slices.Contains(defaults, e) && !slices.Contains(more, e) {
			lifted[e] = true
		}
		excepted = append(excepted, e)
	}
	for _, p := range defaults {
		if !lifted[p] {
			denied = append(denied, p)
		}
	}
	for _, p := range more {
		if !slices.Contains(denied, p) {
			denied = append(denied, p)
		}
	}
	return denied, excepted, nil
}

// ParsePrefixes reads a list of ranges.
func ParsePrefixes(list []string) ([]netip.Prefix, error) {
	var out []netip.Prefix
	for _, s := range list {
		s = strings.TrimSpace(s)
		if s == "" {
			continue
		}
		p, err := netip.ParsePrefix(s)
		if err != nil {
			return nil, err
		}
		if !p.Addr().Is4() {
			return nil, fmt.Errorf("%s: only IPv4 is supported", s)
		}
		out = append(out, p.Masked())
	}
	return out, nil
}

// ParseAddrs reads a list of IPv4 addresses.
func ParseAddrs(list []string) ([]netip.Addr, error) {
	var out []netip.Addr
	for _, s := range list {
		s = strings.TrimSpace(s)
		if s == "" {
			continue
		}
		a, err := netip.ParseAddr(s)
		if err != nil {
			return nil, err
		}
		if !a.Is4() {
			return nil, fmt.Errorf("%s: only IPv4 is supported", s)
		}
		out = append(out, a)
	}
	return out, nil
}

// ResolversFrom reads the name servers of a resolv.conf. An agent that runs on the host's
// network with the DNS policy ClusterFirstWithHostNet has the cluster's resolver there: the
// address the kubelet gives every pod.
func ResolversFrom(path string) ([]netip.Addr, error) {
	f, err := os.Open(path)
	if err != nil {
		return nil, err
	}
	defer f.Close()
	var out []netip.Addr
	sc := bufio.NewScanner(f)
	for sc.Scan() {
		fields := strings.Fields(sc.Text())
		if len(fields) < 2 || fields[0] != "nameserver" {
			continue
		}
		if a, err := netip.ParseAddr(fields[1]); err == nil && a.Is4() {
			out = append(out, a)
		}
	}
	if err := sc.Err(); err != nil {
		return nil, err
	}
	if len(out) == 0 {
		return nil, fmt.Errorf("%s names no IPv4 name server", path)
	}
	return out, nil
}
