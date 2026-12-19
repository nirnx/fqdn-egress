package dnsname

import (
	"strings"
	"testing"
)

func TestParse(t *testing.T) {
	good := map[string]Pattern{
		"api.github.com":             {Name: "api.github.com"},
		"API.GitHub.com.":            {Name: "api.github.com"},
		"*.s3.us-east-1.example.com": {Name: "s3.us-east-1.example.com", Wildcard: true},
		"_dmarc.example.com":         {Name: "_dmarc.example.com"},
		"a.b":                        {Name: "a.b"},
	}
	for in, want := range good {
		got, err := Parse(in)
		if err != nil || got != want {
			t.Errorf("Parse(%q) = %+v, %v; want %+v", in, got, err, want)
		}
	}
	bad := []string{
		"", "com", "*.com", "*", "a..b", "-a.example.com", "a-.example.com", "a.*.example.com",
		"*.*.example.com", "exa mple.com", "example.com/path", "*example.com",
		strings.Repeat("a", 64) + ".example.com",
		strings.Repeat("a", 30) + "." + strings.Repeat("b", 30) + ".example.com", // 74 bytes of wire
	}
	for _, in := range bad {
		if got, err := Parse(in); err == nil {
			t.Errorf("Parse(%q) = %+v, want an error", in, got)
		}
	}
}

func TestWireLimit(t *testing.T) {
	// 1+50 + 1+7 + 1+3 + 1 = 64: the longest that fits.
	fits := strings.Repeat("a", 50) + ".example.com"
	if _, err := Parse(fits); err != nil {
		t.Errorf("Parse of a %d-byte name: %v", len(fits)+2, err)
	}
	if _, err := Parse("a" + fits); err == nil {
		t.Error("a name of 65 wire bytes was accepted")
	}
}

func TestWire(t *testing.T) {
	p, err := Parse("Api.Example.com")
	if err != nil {
		t.Fatal(err)
	}
	w := p.Wire()
	want := "\x03api\x07example\x03com\x00"
	if string(w[:len(want)]) != want {
		t.Errorf("Wire = %q, want prefix %q", w[:len(want)], want)
	}
	for _, b := range w[len(want):] {
		if b != 0 {
			t.Fatalf("Wire is not zero padded: %q", w)
		}
	}
	if got := FromWire(w[:]); got != "api.example.com" {
		t.Errorf("FromWire = %q", got)
	}
}

func TestCovers(t *testing.T) {
	w, _ := Parse("*.example.com")
	for name, want := range map[string]bool{
		"a.example.com":     true,
		"a.b.example.com":   true,
		"example.com":       false,
		"notexample.com":    false,
		"a.example.com.org": false,
	} {
		if got := w.Covers(name); got != want {
			t.Errorf("%v.Covers(%q) = %v, want %v", w, name, got, want)
		}
	}
	exact, _ := Parse("a.example.com")
	if exact.Covers("b.a.example.com") {
		t.Error("an exact name covers nothing")
	}
}

func TestLabelCount(t *testing.T) {
	name := func(labels int) string { return strings.Repeat("a.", labels-1) + "b" }
	for _, c := range []struct {
		in string
		ok bool
	}{
		{name(MaxLabels), true},
		{name(MaxLabels + 1), false},
		// A wildcard stands for at least one label more than its suffix has.
		{"*." + name(MaxLabels-1), true},
		{"*." + name(MaxLabels), false},
	} {
		if _, err := Parse(c.in); (err == nil) != c.ok {
			t.Errorf("%s: err = %v, want ok = %v", c.in, err, c.ok)
		}
	}
}
