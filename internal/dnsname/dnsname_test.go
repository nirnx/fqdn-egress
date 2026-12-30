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
	}
	for _, in := range bad {
		if got, err := Parse(in); err == nil {
			t.Errorf("Parse(%q) = %+v, want an error", in, got)
		}
	}
}

// A name is as long as DNS lets one be, and a wildcard as long as the shortest name it
// covers can be.
func TestLength(t *testing.T) {
	// Labels of 63, 63, 63, 58 and 2: 253 characters, 255 bytes of wire.
	longest := strings.Repeat("a", 63) + "." + strings.Repeat("b", 63) + "." + strings.Repeat("c", 63) + "." + strings.Repeat("d", 58) + ".io"
	if len(longest) != MaxLen {
		t.Fatalf("the test's name has %d characters", len(longest))
	}
	p, err := Parse(longest)
	if err != nil {
		t.Fatalf("a name of %d characters: %v", len(longest), err)
	}
	w := p.Wire()
	if w[WireLen-2] != 0 || w[WireLen-3] != 'o' {
		t.Errorf("the longest name does not end where its wire format should: % x", w[WireLen-8:])
	}
	if got := FromWire(w[:]); got != longest {
		t.Errorf("FromWire of the longest name = %q", got)
	}
	if _, err := Parse(longest + "."); err != nil {
		t.Errorf("the dot at the end counted: %v", err)
	}
	if _, err := Parse("e" + longest); err == nil {
		t.Errorf("a name of %d characters was accepted", len(longest)+1)
	}

	// "*." and a suffix of 251: the name it stands for has one more label, of a character at least.
	suffix := longest[2:]
	if _, err := Parse("*." + suffix); err != nil {
		t.Errorf("a wildcard whose shortest name has %d characters: %v", len(suffix)+2, err)
	}
	if _, err := Parse("*.e" + suffix); err == nil {
		t.Error("a wildcard that no name can be under was accepted")
	}

	// What 1.3 and earlier refused: more than 62 characters.
	for _, name := range []string{
		"example-domain-111122223333.d.codeartifact.us-east-1.amazonaws.com",
		strings.Repeat("a", 30) + "." + strings.Repeat("b", 30) + ".example.com",
	} {
		if _, err := Parse(name); err != nil {
			t.Errorf("%s: %v", name, err)
		}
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
