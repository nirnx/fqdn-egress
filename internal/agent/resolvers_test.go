package agent

import (
	"net/netip"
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
