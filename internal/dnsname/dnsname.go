// Package dnsname turns the names in a policy into what the eBPF programs compare: DNS wire
// format in lower case.
package dnsname

import (
	"fmt"
	"strings"
)

// WireLen is what a rule holds of a name or a wildcard's suffix: wire format with its
// terminator, zero padded. NAME_LEN in bpf/fqdn_egress.c. The longest name there is fits.
const WireLen = 256

// MaxLen is how long a name can be as it is written, without a dot at the end: 255 bytes
// in wire format, which is all DNS gives a name. A wildcard counts with its "*.", because
// the shortest name it covers is that much longer than its suffix.
const MaxLen = 253

// MaxLabels is how many labels the programs read of a question: MAX_QLABELS in
// bpf/fqdn_egress.c. A name may have that many, and a wildcard's suffix one fewer, because
// what it stands for is at least one more.
const MaxLabels = 16

// Pattern is one entry of a policy's fqdns: a name, or with Wildcard every name below it.
type Pattern struct {
	// Name is in lower case with no trailing dot. For a wildcard it is what follows "*.".
	Name     string
	Wildcard bool
}

// Parse reads a name such as "api.example.com" or a wildcard such as "*.example.com".
//
// A wildcard stands for one or more whole labels in front of its suffix, at any depth, and
// never for the suffix itself. Both forms need at least two labels, so that no rule covers a
// top-level domain.
func Parse(s string) (Pattern, error) {
	p := Pattern{Name: strings.ToLower(strings.TrimSuffix(s, "."))}
	if rest, ok := strings.CutPrefix(p.Name, "*."); ok {
		p.Name, p.Wildcard = rest, true
	}
	labels := strings.Split(p.Name, ".")
	if len(labels) < 2 {
		return Pattern{}, fmt.Errorf("%q: a name needs at least two labels", s)
	}
	if most := MaxLabels - btoi(p.Wildcard); len(labels) > most {
		return Pattern{}, fmt.Errorf("%q: more than %d labels", s, most)
	}
	for _, l := range labels {
		if err := checkLabel(l); err != nil {
			return Pattern{}, fmt.Errorf("%q: %w", s, err)
		}
	}
	if n := len(p.String()); n > MaxLen {
		return Pattern{}, fmt.Errorf("%q: %d characters, and no name has more than %d", s, n, MaxLen)
	}
	return p, nil
}

func btoi(b bool) int {
	if b {
		return 1
	}
	return 0
}

func checkLabel(l string) error {
	if l == "" {
		return fmt.Errorf("empty label")
	}
	if len(l) > 63 {
		return fmt.Errorf("label %q is longer than 63 characters", l)
	}
	if l[0] == '-' || l[len(l)-1] == '-' {
		return fmt.Errorf("label %q starts or ends with a hyphen", l)
	}
	for _, c := range []byte(l) {
		switch {
		case c >= 'a' && c <= 'z', c >= '0' && c <= '9', c == '-', c == '_':
		default:
			return fmt.Errorf("label %q has a character other than a letter, a digit, - or _", l)
		}
	}
	return nil
}

func (p Pattern) String() string {
	if p.Wildcard {
		return "*." + p.Name
	}
	return p.Name
}

// Wire is the name in DNS wire format, zero padded. p comes from Parse, so it fits.
func (p Pattern) Wire() [WireLen]byte {
	var w [WireLen]byte
	i := 0
	for _, l := range strings.Split(p.Name, ".") {
		w[i] = byte(len(l))
		i += 1 + copy(w[i+1:], l)
	}
	return w
}

// Covers reports whether the wildcard p covers the name: name lies below p's suffix.
func (p Pattern) Covers(name string) bool {
	return p.Wildcard && strings.HasSuffix(name, "."+p.Name)
}

// FromWire reads a wire-format name back, for display.
func FromWire(w []byte) string {
	var labels []string
	for i := 0; i < len(w) && w[i] != 0; {
		n := int(w[i])
		if i+1+n > len(w) {
			break
		}
		labels = append(labels, string(w[i+1:i+1+n]))
		i += 1 + n
	}
	return strings.Join(labels, ".")
}
