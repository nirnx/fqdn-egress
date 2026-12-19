// Package datapath loads the eBPF programs, attaches them to pods' interfaces and keeps
// their maps.
package datapath

import (
	"net/netip"
	"time"
)

// Options are fixed when the programs are loaded. Changing a map's size replaces the pinned
// maps, and with them what the programs had learned.
type Options struct {
	// PinPath is a directory on a BPF file system. The maps live there, so that an agent
	// that restarts finds the addresses and flows its predecessor's programs learned, and
	// so do the programs of every run that are still attached somewhere.
	PinPath string

	FlowIdle   time.Duration // a silent flow is forgotten after this
	FlowLinger time.Duration // and one that either side closed, after this
	// FlowRecheck is how long the programs take a flow's rule to be in force without
	// looking it up again: a connection outlives its rule by this long at most, should the
	// agent not have deleted the flow by then. At most a minute; the programs count it in
	// units of about 4 ms.
	FlowRecheck time.Duration
	QueryWait   time.Duration // a DNS answer later than this is ignored
	MinHold     time.Duration // an address stays at least this long, whatever its TTL
	MaxHold     time.Duration // and at most this long

	MaxNames     uint32
	MaxAddresses uint32
	MaxFlows     uint32
}

// Defaults are the values the programs are compiled with.
func Defaults(pinPath string) Options {
	return Options{
		PinPath:      pinPath,
		FlowIdle:     15 * time.Minute,
		FlowLinger:   time.Minute,
		FlowRecheck:  250 * time.Millisecond,
		QueryWait:    10 * time.Second,
		MinHold:      2 * time.Minute,
		MaxHold:      24 * time.Hour,
		MaxNames:     16384,
		MaxAddresses: 65536,
		MaxFlows:     65536,
	}
}

// CounterNames are the programs' counters in the order of enum counter in bpf/fqdn_egress.c.
var CounterNames = []string{
	"connections_passed",
	"flows_resumed",
	"packets_from_pod",
	"packets_to_pod",
	"dns_queries",
	"dns_answers",
	"dns_answers_matched",
	"dns_answers_matched_wildcard",
	"dns_addresses_stored",
	"dns_addresses_denied",
	"dns_answers_unsolicited",
	"dns_answers_truncated",
	"dns_answers_unparsed",
	"dns_answers_hairpin",
	"spoofed_packets_dropped",
	"dns_records_unrelated",
}

// MaxRanges is how many denied ranges and exceptions there can be, together.
const MaxRanges = 128

// Usage is what the maps hold after a collection.
type Usage struct {
	Names, Addresses, Flows int
}

// Address is one learned address of an interface.
type Address struct {
	Addr    netip.Addr
	Port    uint16
	Expires time.Duration // from now; negative when it has passed
}
