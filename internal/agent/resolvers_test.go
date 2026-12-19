package agent

import (
	"net/netip"
	"slices"
	"testing"
)

// The default is everything that is not an address on the internet.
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
		"0.1.2.3", "10.0.0.1", "10.255.255.255", "100.64.0.1", "100.127.255.255", "127.0.0.1", "169.254.169.254",
		"169.254.170.23", "172.16.0.1", "172.31.255.255", "192.0.0.8", "192.0.2.1", "192.88.99.1", "192.168.1.1",
		"198.18.0.1", "198.19.255.255", "198.51.100.1", "203.0.113.1", "224.0.0.1", "239.255.255.255", "240.0.0.1",
		"255.255.255.255",
	} {
		if !denied(a) {
			t.Errorf("%s is not on the internet and not denied", a)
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
	denied, excepted, _ = DeniedRanges(p("198.51.100.0/24", "8.8.8.0/24"), p("10.9.0.0/24"))
	if len(denied) != len(defaults)+1 || !has(denied, "8.8.8.0/24") || !has(denied, "10.0.0.0/8") || !has(denied, "169.254.0.0/16") {
		t.Errorf("one more range, and one that is a default already: %v", denied)
	}
	if len(excepted) != 1 || !has(excepted, "10.9.0.0/24") {
		t.Errorf("an exception inside a range: %v", excepted)
	}
	denied, excepted, _ = DeniedRanges(nil, p("100.64.0.0/10", "10.9.0.0/24"))
	if has(denied, "100.64.0.0/10") || len(denied) != len(defaults)-1 || len(excepted) != 2 || !has(excepted, "100.64.0.0/10") {
		t.Errorf("an exception that is a whole default range: %v %v", denied, excepted)
	}
	// Under a wider range that is denied, the default goes and the exception has to stay.
	denied, excepted, _ = DeniedRanges(p("0.0.0.0/0"), p("10.0.0.0/8"))
	if has(denied, "10.0.0.0/8") || !has(denied, "0.0.0.0/0") || !has(excepted, "10.0.0.0/8") {
		t.Errorf("an exception that is a default range under a wider denied one: %v %v", denied, excepted)
	}
	// Said both ways it is left for the datapath to refuse.
	denied, excepted, _ = DeniedRanges(p("100.64.0.0/10"), p("100.64.0.0/10"))
	if !has(denied, "100.64.0.0/10") || !has(excepted, "100.64.0.0/10") {
		t.Errorf("a range both denied and excepted: %v %v", denied, excepted)
	}
}
