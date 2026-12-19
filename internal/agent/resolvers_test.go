package agent

import (
	"net/netip"
	"slices"
	"testing"
)

// The default is the four ranges no VPC can use. Every other network is open, private,
// reserved or set aside for documentation alike: a VPC may be in any of them.
func TestDefaultDenied(t *testing.T) {
	ranges, err := ParsePrefixes(DefaultDenied)
	if err != nil {
		t.Fatal(err)
	}
	denied := func(s string) bool {
		a := netip.MustParseAddr(s)
		for _, r := range ranges {
			if r.Contains(a) {
				return true
			}
		}
		return false
	}
	for _, a := range []string{
		"0.1.2.3", "127.0.0.1", "127.255.255.255", "169.254.0.1", "169.254.169.254", "169.254.170.23", "169.254.20.10",
		"169.254.255.255", "224.0.0.1", "239.255.255.255",
	} {
		if !denied(a) {
			t.Errorf("%s is where no VPC can be and not denied", a)
		}
	}
	// Ranges nobody routes on the internet, which a private network may use all the same.
	for _, a := range []string{
		"192.0.0.8", "192.0.2.1", "192.88.99.1", "198.18.0.1", "198.19.0.1", "198.19.255.255", "198.51.100.1",
		"203.0.113.1", "240.0.0.1", "255.255.255.254",
	} {
		if denied(a) {
			t.Errorf("%s may be an address in a private network and is denied by default", a)
		}
	}
	// Private networks: a VPC endpoint, a Service, a pod, a host in a peered network.
	for _, a := range []string{
		"10.0.0.1", "10.1.2.3", "10.255.255.255", "100.64.0.1", "100.127.255.255", "172.16.0.1", "172.20.0.10",
		"172.31.255.255", "192.168.0.1", "192.168.255.255",
	} {
		if denied(a) {
			t.Errorf("%s is in a private network and denied by default", a)
		}
	}
	private, err := ParsePrefixes(Private)
	if err != nil {
		t.Fatal(err)
	}
	for _, a := range []string{"10.0.0.1", "10.255.255.255", "100.64.0.1", "100.127.255.255", "172.16.0.1", "172.31.255.255", "192.168.1.1"} {
		if !slices.ContainsFunc(private, func(p netip.Prefix) bool { return p.Contains(netip.MustParseAddr(a)) }) {
			t.Errorf("%s is not in the list of private ranges", a)
		}
	}
	for _, a := range []string{"9.255.255.255", "11.0.0.1", "100.63.255.255", "100.128.0.1", "172.15.255.255", "172.32.0.1", "192.167.255.255", "192.169.0.1", "169.254.169.254"} {
		if slices.ContainsFunc(private, func(p netip.Prefix) bool { return p.Contains(netip.MustParseAddr(a)) }) {
			t.Errorf("%s is in the list of private ranges", a)
		}
	}
	for _, a := range []string{
		"1.1.1.1", "8.8.8.8", "9.255.255.255", "11.0.0.1", "100.63.255.255", "100.128.0.1", "172.15.255.255", "172.32.0.1",
		"192.0.1.1", "192.0.3.1", "192.167.255.255", "192.169.0.1", "198.17.255.255", "198.20.0.1", "198.51.99.1",
		"203.0.112.1", "203.0.114.1", "223.255.255.255", "52.216.1.1", "140.82.112.4",
	} {
		if denied(a) {
			t.Errorf("%s is on the internet and denied", a)
		}
	}
}

// More denied ranges come on top of the default ones; only an exception takes one away.
func TestDeniedRanges(t *testing.T) {
	p := func(list ...string) []netip.Prefix {
		out, err := ParsePrefixes(list)
		if err != nil {
			t.Fatal(err)
		}
		return out
	}
	defaults := p(DefaultDenied...)
	has := func(list []netip.Prefix, s string) bool { return slices.Contains(list, netip.MustParsePrefix(s)) }

	denied, excepted, err := DeniedRanges(nil, nil)
	if err != nil || len(denied) != len(defaults) || len(excepted) != 0 {
		t.Fatalf("nothing said: %v %v %v", denied, excepted, err)
	}
	if has(denied, "10.0.0.0/8") || has(denied, "100.64.0.0/10") || has(denied, "172.16.0.0/12") || has(denied, "192.168.0.0/16") {
		t.Errorf("nothing said, and a private range is denied: %v", denied)
	}
	denied, excepted, _ = DeniedRanges(p("224.0.0.0/4", "8.8.8.0/24"), p("169.254.20.0/24"))
	if len(denied) != len(defaults)+1 || !has(denied, "8.8.8.0/24") || !has(denied, "224.0.0.0/4") || !has(denied, "169.254.0.0/16") {
		t.Errorf("one more range, and one that is a default already: %v", denied)
	}
	if len(excepted) != 1 || !has(excepted, "169.254.20.0/24") {
		t.Errorf("an exception inside a range: %v", excepted)
	}
	denied, excepted, _ = DeniedRanges(nil, p("224.0.0.0/4", "169.254.20.0/24"))
	if has(denied, "224.0.0.0/4") || len(denied) != len(defaults)-1 || len(excepted) != 2 || !has(excepted, "224.0.0.0/4") {
		t.Errorf("an exception that is a whole default range: %v %v", denied, excepted)
	}
	// Under a wider range that is denied, the default goes and the exception has to stay.
	denied, excepted, _ = DeniedRanges(p("0.0.0.0/0"), p("224.0.0.0/4"))
	if has(denied, "224.0.0.0/4") || !has(denied, "0.0.0.0/0") || !has(excepted, "224.0.0.0/4") {
		t.Errorf("an exception that is a default range under a wider denied one: %v %v", denied, excepted)
	}
	// Said both ways it is left for the datapath to refuse.
	denied, excepted, _ = DeniedRanges(p("224.0.0.0/4"), p("224.0.0.0/4"))
	if !has(denied, "224.0.0.0/4") || !has(excepted, "224.0.0.0/4") {
		t.Errorf("a range both denied and excepted: %v %v", denied, excepted)
	}
	// Names that lead to the internet only: the private ranges listed, and the endpoints'
	// subnet as the one exception.
	denied, excepted, _ = DeniedRanges(p(Private...), p("10.0.200.0/24"))
	if len(denied) != len(defaults)+len(Private) || !has(denied, "10.0.0.0/8") || !has(denied, "100.64.0.0/10") ||
		!has(denied, "172.16.0.0/12") || !has(denied, "192.168.0.0/16") || !has(denied, "169.254.0.0/16") {
		t.Errorf("the private ranges denied: %v", denied)
	}
	if len(excepted) != 1 || !has(excepted, "10.0.200.0/24") {
		t.Errorf("an exception inside a private range that is denied: %v", excepted)
	}
}
