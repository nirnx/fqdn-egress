//go:build linux

package datapath

import (
	"encoding/binary"
	"errors"
	"fmt"
	"hash/fnv"
	"math/bits"
	"net"
	"net/netip"
	"os"
	"path/filepath"
	"strings"
	"time"

	"github.com/cilium/ebpf"
	"github.com/cilium/ebpf/link"
	"golang.org/x/sys/unix"

	"github.com/nirnx/fqdn-egress/internal/dnsname"
	"github.com/nirnx/fqdn-egress/internal/policy"
)

const (
	fromPod = "from_pod"
	toPod   = "to_pod"
)

// A generation is one program of this or an earlier run of the agent, kept open through its
// pin. An interface that still has an earlier run's program is found by the program's id.
type generation struct {
	prog   *ebpf.Program
	attach ebpf.AttachType
	pin    string
}

// Datapath is the programs and their maps. Its methods are not safe for concurrent use.
type Datapath struct {
	opts Options
	maps fqdnMaps

	// The programs of this run. Nil when the datapath was opened without loading them.
	progs map[ebpf.AttachType]*ebpf.Program
	ids   map[ebpf.AttachType]ebpf.ProgramID
	gens  map[ebpf.ProgramID]generation

	// What fqdn_names holds, by interface.
	names map[uint32]map[fqdnNameKey]fqdnNameVal

	// Reset says the pinned maps did not fit this version and were replaced.
	Reset bool
}

// Load loads the programs, reusing the maps pinned at opts.PinPath when they fit.
func Load(opts Options) (*Datapath, error) {
	if err := checkBPFFS(opts.PinPath); err != nil {
		return nil, err
	}
	spec, err := loadFqdn()
	if err != nil {
		return nil, fmt.Errorf("the embedded programs: %w", err)
	}
	for name, value := range map[string]any{
		"flow_idle_ns":   uint64(opts.FlowIdle.Nanoseconds()),
		"flow_linger_ns": uint64(min(opts.FlowLinger, opts.FlowIdle).Nanoseconds()),
		"query_wait_ns":  uint64(opts.QueryWait.Nanoseconds()),
		"min_hold_s":     uint32(opts.MinHold.Seconds()),
		"max_hold_s":     uint32(opts.MaxHold.Seconds()),
	} {
		v, ok := spec.Variables[name]
		if !ok {
			return nil, fmt.Errorf("the programs have no variable %s", name)
		}
		if err := v.Set(value); err != nil {
			return nil, fmt.Errorf("variable %s: %w", name, err)
		}
	}
	spec.Maps["fqdn_names"].MaxEntries = opts.MaxNames
	spec.Maps["fqdn_allowed"].MaxEntries = opts.MaxAddresses
	spec.Maps["fqdn_flows"].MaxEntries = opts.MaxFlows

	var objs fqdnObjects
	load := func() error {
		return spec.LoadAndAssign(&objs, &ebpf.CollectionOptions{Maps: ebpf.MapOptions{PinPath: opts.PinPath}})
	}
	reset := false
	err = load()
	if errors.Is(err, ebpf.ErrMapIncompatible) {
		// Another version's maps. The programs that are still attached keep the old ones
		// until they are replaced; what they learned does not carry over.
		for name, m := range spec.Maps {
			// Only the pinned ones have a file; bpffs answers EPERM for a name with a dot (.rodata).
			if m.Pinning != ebpf.PinByName {
				continue
			}
			if err := os.Remove(filepath.Join(opts.PinPath, name)); err != nil && !errors.Is(err, os.ErrNotExist) {
				return nil, err
			}
		}
		reset = true
		err = load()
	}
	if err != nil {
		var verr *ebpf.VerifierError
		if errors.As(err, &verr) {
			return nil, fmt.Errorf("the kernel's verifier refused a program: %+v", verr)
		}
		return nil, fmt.Errorf("loading the programs (they need Linux 6.6 or newer): %w", err)
	}

	d := &Datapath{
		opts:  opts,
		maps:  objs.fqdnMaps,
		Reset: reset,
		progs: map[ebpf.AttachType]*ebpf.Program{
			ebpf.AttachTCXIngress: objs.FqdnFromPod,
			ebpf.AttachTCXEgress:  objs.FqdnToPod,
		},
		ids: map[ebpf.AttachType]ebpf.ProgramID{},
	}
	if err := os.MkdirAll(d.progDir(), 0o700); err != nil {
		d.Close()
		return nil, err
	}
	for attach, prog := range d.progs {
		id, err := programID(prog)
		if err != nil {
			d.Close()
			return nil, err
		}
		d.ids[attach] = id
		if err := prog.Pin(filepath.Join(d.progDir(), fmt.Sprintf("%d_%s", id, hookName(attach)))); err != nil {
			d.Close()
			return nil, fmt.Errorf("pinning a program: %w", err)
		}
	}
	if err := d.openState(); err != nil {
		d.Close()
		return nil, err
	}
	return d, nil
}

// Open opens what an agent left pinned at pinPath, without loading programs: enough to read
// the maps and to detach.
func Open(pinPath string) (*Datapath, error) {
	if err := checkBPFFS(pinPath); err != nil {
		return nil, err
	}
	d := &Datapath{opts: Options{PinPath: pinPath}}
	for name, m := range map[string]**ebpf.Map{
		"fqdn_names":     &d.maps.FqdnNames,
		"fqdn_allowed":   &d.maps.FqdnAllowed,
		"fqdn_flows":     &d.maps.FqdnFlows,
		"fqdn_queries":   &d.maps.FqdnQueries,
		"fqdn_resolvers": &d.maps.FqdnResolvers,
		"fqdn_denied":    &d.maps.FqdnDenied,
		"fqdn_counters":  &d.maps.FqdnCounters,
	} {
		opened, err := ebpf.LoadPinnedMap(filepath.Join(pinPath, name), nil)
		if err != nil {
			d.Close()
			return nil, fmt.Errorf("%s: %w", name, err)
		}
		*m = opened
	}
	if err := d.openState(); err != nil {
		d.Close()
		return nil, err
	}
	return d, nil
}

func (d *Datapath) openState() error {
	d.gens = map[ebpf.ProgramID]generation{}
	entries, err := os.ReadDir(d.progDir())
	if err != nil && !errors.Is(err, os.ErrNotExist) {
		return err
	}
	for _, e := range entries {
		var attach ebpf.AttachType
		switch {
		case strings.HasSuffix(e.Name(), "_"+fromPod):
			attach = ebpf.AttachTCXIngress
		case strings.HasSuffix(e.Name(), "_"+toPod):
			attach = ebpf.AttachTCXEgress
		default:
			continue
		}
		pin := filepath.Join(d.progDir(), e.Name())
		prog, err := ebpf.LoadPinnedProgram(pin, nil)
		if err != nil {
			return fmt.Errorf("%s: %w", pin, err)
		}
		id, err := programID(prog)
		if err != nil {
			prog.Close()
			return err
		}
		d.gens[id] = generation{prog: prog, attach: attach, pin: pin}
	}

	d.names = map[uint32]map[fqdnNameKey]fqdnNameVal{}
	var k fqdnNameKey
	var v fqdnNameVal
	it := d.maps.FqdnNames.Iterate()
	for it.Next(&k, &v) {
		if d.names[k.Ifindex] == nil {
			d.names[k.Ifindex] = map[fqdnNameKey]fqdnNameVal{}
		}
		d.names[k.Ifindex][k] = v
	}
	return it.Err()
}

// Close lets go of the maps and programs. Programs that are attached keep running, and what
// is pinned stays.
func (d *Datapath) Close() {
	for _, g := range d.gens {
		g.prog.Close()
	}
	for _, p := range d.progs {
		p.Close()
	}
	for _, m := range []*ebpf.Map{d.maps.FqdnNames, d.maps.FqdnAllowed, d.maps.FqdnFlows, d.maps.FqdnQueries,
		d.maps.FqdnResolvers, d.maps.FqdnDenied, d.maps.FqdnCounters} {
		if m != nil {
			m.Close()
		}
	}
}

func (d *Datapath) progDir() string { return filepath.Join(d.opts.PinPath, "progs") }

func hookName(attach ebpf.AttachType) string {
	if attach == ebpf.AttachTCXIngress {
		return fromPod
	}
	return toPod
}

func programID(p *ebpf.Program) (ebpf.ProgramID, error) {
	info, err := p.Info()
	if err != nil {
		return 0, err
	}
	id, ok := info.ID()
	if !ok {
		return 0, errors.New("the kernel gave the program no id")
	}
	return id, nil
}

func checkBPFFS(path string) error {
	if err := os.MkdirAll(path, 0o700); err != nil {
		return err
	}
	var st unix.Statfs_t
	if err := unix.Statfs(path, &st); err != nil {
		return err
	}
	if st.Type != unix.BPF_FS_MAGIC {
		return fmt.Errorf("%s is not on a BPF file system: mount the host's /sys/fs/bpf into the container", path)
	}
	return nil
}

// ours lists the programs of this and earlier runs that are attached to one hook of an interface.
func (d *Datapath) ours(ifindex int, attach ebpf.AttachType) ([]ebpf.ProgramID, error) {
	res, err := link.QueryPrograms(link.QueryOptions{Target: ifindex, Attach: attach})
	if err != nil {
		return nil, err
	}
	var ids []ebpf.ProgramID
	for _, p := range res.Programs {
		if g, ok := d.gens[p.ID]; ok && g.attach == attach {
			ids = append(ids, p.ID)
		}
	}
	return ids, nil
}

// Attach makes sure this run's two programs are on the interface, ahead of everything else
// on its tcx hooks. A program of an earlier run is replaced in place, so no packet meets a
// hook without one.
func (d *Datapath) Attach(ifindex int) error {
	if d.progs == nil {
		return errors.New("opened without programs")
	}
	for attach, prog := range d.progs {
		ids, err := d.ours(ifindex, attach)
		if err != nil {
			return fmt.Errorf("%s: %w", hookName(attach), err)
		}
		have := false
		var old []ebpf.ProgramID
		for _, id := range ids {
			if id == d.ids[attach] {
				have = true
			} else {
				old = append(old, id)
			}
		}
		if !have {
			opts := link.RawAttachProgramOptions{Target: ifindex, Program: prog, Attach: attach, Anchor: link.Head()}
			if len(old) > 0 {
				opts.Anchor = link.ReplaceProgram(d.gens[old[0]].prog)
				old = old[1:]
			}
			if err := link.RawAttachProgram(opts); err != nil {
				return fmt.Errorf("%s: %w", hookName(attach), err)
			}
		}
		for _, id := range old {
			if err := d.detach(ifindex, attach, id); err != nil {
				return err
			}
		}
	}
	return nil
}

func (d *Datapath) detach(ifindex int, attach ebpf.AttachType, id ebpf.ProgramID) error {
	err := link.RawDetachProgram(link.RawDetachProgramOptions{Target: ifindex, Program: d.gens[id].prog, Attach: attach})
	if err != nil && !errors.Is(err, unix.ENOENT) {
		return fmt.Errorf("%s: %w", hookName(attach), err)
	}
	return nil
}

// Detach takes every program of this and earlier runs off the interface. An interface that
// is gone has none.
func (d *Datapath) Detach(ifindex int) error {
	for _, attach := range []ebpf.AttachType{ebpf.AttachTCXIngress, ebpf.AttachTCXEgress} {
		ids, err := d.ours(ifindex, attach)
		if err != nil {
			if errors.Is(err, unix.ENODEV) {
				return nil
			}
			return fmt.Errorf("%s: %w", hookName(attach), err)
		}
		for _, id := range ids {
			if err := d.detach(ifindex, attach, id); err != nil {
				return err
			}
		}
	}
	return nil
}

// Attached lists the interfaces of the host that carry a program of this or an earlier run,
// and whether every hook has this run's.
func (d *Datapath) Attached() (map[int]bool, error) {
	links, err := net.Interfaces()
	if err != nil {
		return nil, err
	}
	out := map[int]bool{}
	for _, l := range links {
		any, current := false, 0
		for _, attach := range []ebpf.AttachType{ebpf.AttachTCXIngress, ebpf.AttachTCXEgress} {
			ids, err := d.ours(l.Index, attach)
			if err != nil {
				continue // gone since it was listed
			}
			for _, id := range ids {
				any = true
				if d.ids != nil && id == d.ids[attach] {
					current++
				}
			}
		}
		if any {
			out[l.Index] = current == 2
		}
	}
	return out, nil
}

// PruneGenerations forgets the programs of earlier runs that no interface has any more.
func (d *Datapath) PruneGenerations() error {
	links, err := net.Interfaces()
	if err != nil {
		return err
	}
	inUse := map[ebpf.ProgramID]bool{}
	for _, l := range links {
		for _, attach := range []ebpf.AttachType{ebpf.AttachTCXIngress, ebpf.AttachTCXEgress} {
			ids, err := d.ours(l.Index, attach)
			if err != nil {
				continue
			}
			for _, id := range ids {
				inUse[id] = true
			}
		}
	}
	for id, g := range d.gens {
		if inUse[id] || (d.ids != nil && id == d.ids[g.attach]) {
			continue
		}
		if err := os.Remove(g.pin); err != nil && !errors.Is(err, os.ErrNotExist) {
			return err
		}
		g.prog.Close()
		delete(d.gens, id)
	}
	return nil
}

// Remove detaches every program from every interface and deletes what is pinned.
func (d *Datapath) Remove() error {
	attached, err := d.Attached()
	if err != nil {
		return err
	}
	for ifindex := range attached {
		if err := d.Detach(ifindex); err != nil {
			return err
		}
	}
	return os.RemoveAll(d.opts.PinPath)
}

func htons(v uint16) uint16 { return bits.ReverseBytes16(v) }

// be32 is an address as the programs see it: a __be32 read on a little-endian machine.
func be32(a netip.Addr) uint32 {
	b := a.As4()
	return binary.LittleEndian.Uint32(b[:])
}

func addrOf(v uint32) netip.Addr {
	var b [4]byte
	binary.LittleEndian.PutUint32(b[:], v)
	return netip.AddrFrom4(b)
}

// ruleNumber is what the programs write beside everything they learn or pass through a
// rule, so that the rule can take it along when it goes. It is a hash of the rule's name: the
// same after a restart, and two rules of one pod sharing a number would only mean that
// removing one also cuts what the other had opened.
func ruleNumber(k fqdnNameKey) uint32 {
	h := fnv.New32a()
	h.Write([]byte{k.Wildcard})
	h.Write(k.Name[:])
	return h.Sum32()
}

func nameEntries(ifindex uint32, rules policy.Rules) map[fqdnNameKey]fqdnNameVal {
	out := make(map[fqdnNameKey]fqdnNameVal, len(rules))
	for pat, ports := range rules {
		k := fqdnNameKey{Ifindex: ifindex, Name: pat.Wire()}
		if pat.Wildcard {
			k.Wildcard = 1
		}
		v := fqdnNameVal{Rule: ruleNumber(k)}
		for i, p := range ports {
			if i == len(v.Ports) {
				break
			}
			v.Ports[i] = htons(p)
		}
		out[k] = v
	}
	return out
}

func hasPort(v fqdnNameVal, port uint16) bool {
	for _, p := range v.Ports {
		if p == port {
			return true
		}
	}
	return false
}

// gone is a rule, or one port of it, that an interface no longer has.
type gone struct {
	rule uint32
	port uint16 // network byte order; 0: every port
}

// SetNames makes an interface's rules what rules says. A name or a port that is no longer
// there takes along the addresses learned for it and the flows opened through it; revoked
// says how many names or ports that was. The rest of the pod's connections go on.
func (d *Datapath) SetNames(ifindex uint32, rules policy.Rules) (revoked int, err error) {
	want := nameEntries(ifindex, rules)
	have := d.names[ifindex]
	var lost []gone
	for k, v := range want {
		old, existed := have[k]
		if existed && old == v {
			continue
		}
		if err := d.maps.FqdnNames.Put(&k, &v); err != nil {
			return len(lost), fmt.Errorf("writing a name: %w", err)
		}
		if have == nil {
			have = map[fqdnNameKey]fqdnNameVal{}
			d.names[ifindex] = have
		}
		if existed {
			for _, p := range old.Ports {
				if p != 0 && !hasPort(v, p) {
					lost = append(lost, gone{rule: old.Rule, port: p})
				}
			}
		}
		have[k] = v
	}
	for k, old := range have {
		if _, ok := want[k]; ok {
			continue
		}
		if err := d.maps.FqdnNames.Delete(&k); err != nil && !errors.Is(err, ebpf.ErrKeyNotExist) {
			return len(lost), fmt.Errorf("deleting a name: %w", err)
		}
		delete(have, k)
		lost = append(lost, gone{rule: old.Rule})
	}
	if len(have) == 0 {
		delete(d.names, ifindex)
	}
	if len(lost) == 0 {
		return 0, nil
	}
	// The rules went first, so nothing new is learned for them while this runs.
	hit := func(rule uint32, port uint16) bool {
		for _, g := range lost {
			if g.rule == rule && (g.port == 0 || g.port == port) {
				return true
			}
		}
		return false
	}
	if _, err := deleteWhere(d.maps.FqdnAllowed, func(k *fqdnAllowKey, v *fqdnAllowVal) bool {
		return k.Ifindex == ifindex && hit(v.Rule, k.Port)
	}); err != nil {
		return len(lost), err
	}
	_, err = deleteWhere(d.maps.FqdnFlows, func(k *fqdnFlowKey, v *fqdnFlowVal) bool {
		return k.Ifindex == ifindex && hit(v.Rule, k.PeerPort)
	})
	return len(lost), err
}

// Names is how many rules an interface has.
func (d *Datapath) Names(ifindex uint32) int { return len(d.names[ifindex]) }

// NamedInterfaces lists the interfaces that have rules.
func (d *Datapath) NamedInterfaces() []uint32 {
	out := make([]uint32, 0, len(d.names))
	for ifindex := range d.names {
		out = append(out, ifindex)
	}
	return out
}

// Rules gives an interface's rules back in readable form, for display.
func (d *Datapath) Rules(ifindex uint32) map[string][]uint16 {
	out := map[string][]uint16{}
	for k, v := range d.names[ifindex] {
		name := dnsname.FromWire(k.Name[:])
		if k.Wildcard == 1 {
			name = "*." + name
		}
		for _, p := range v.Ports {
			if p != 0 {
				out[name] = append(out[name], htons(p))
			}
		}
	}
	return out
}

// deleteWhere deletes the entries match picks. The kernel changes these maps while they are
// read, so a pass can miss an entry or end early; the next pass gets what this one left.
func deleteWhere[K, V any](m *ebpf.Map, match func(*K, *V) bool) (kept int, err error) {
	var (
		k      K
		v      V
		doomed []K
	)
	it := m.Iterate()
	for it.Next(&k, &v) {
		if match(&k, &v) {
			doomed = append(doomed, k)
		} else {
			kept++
		}
	}
	if err := it.Err(); err != nil && !errors.Is(err, ebpf.ErrIterationAborted) {
		return kept, err
	}
	for i := range doomed {
		if err := m.Delete(&doomed[i]); err != nil && !errors.Is(err, ebpf.ErrKeyNotExist) {
			return kept, err
		}
	}
	return kept, nil
}

// Purge forgets everything about an interface: rules, addresses, flows, queries.
func (d *Datapath) Purge(ifindex uint32) error {
	if _, err := d.SetNames(ifindex, nil); err != nil {
		return err
	}
	if _, err := deleteWhere(d.maps.FqdnAllowed, func(k *fqdnAllowKey, _ *fqdnAllowVal) bool { return k.Ifindex == ifindex }); err != nil {
		return err
	}
	if _, err := deleteWhere(d.maps.FqdnFlows, func(k *fqdnFlowKey, _ *fqdnFlowVal) bool { return k.Ifindex == ifindex }); err != nil {
		return err
	}
	_, err := deleteWhere(d.maps.FqdnQueries, func(k *fqdnQueryKey, _ *uint64) bool { return k.Ifindex == ifindex })
	return err
}

// Collect deletes what has expired and everything that belongs to an interface live does not
// know. The programs ignore expired entries by themselves; this keeps the maps from filling
// with them.
func (d *Datapath) Collect(live func(ifindex uint32) bool) (Usage, error) {
	var u Usage
	now := monotonic()
	for _, ifindex := range d.NamedInterfaces() {
		if !live(ifindex) {
			if _, err := d.SetNames(ifindex, nil); err != nil {
				return u, err
			}
		}
	}
	for _, m := range d.names {
		u.Names += len(m)
	}
	var err error
	if u.Addresses, err = deleteWhere(d.maps.FqdnAllowed, func(k *fqdnAllowKey, v *fqdnAllowVal) bool {
		return !live(k.Ifindex) || v.Until < now
	}); err != nil {
		return u, err
	}
	if u.Flows, err = deleteWhere(d.maps.FqdnFlows, func(k *fqdnFlowKey, f *fqdnFlowVal) bool {
		return !live(k.Ifindex) || f.Expires <= now
	}); err != nil {
		return u, err
	}
	wait := uint64(d.opts.QueryWait.Nanoseconds())
	_, err = deleteWhere(d.maps.FqdnQueries, func(k *fqdnQueryKey, asked *uint64) bool {
		return !live(k.Ifindex) || (now > *asked && now-*asked > wait)
	})
	return u, err
}

// monotonic is the clock bpf_ktime_get_ns reads.
func monotonic() uint64 {
	var ts unix.Timespec
	_ = unix.ClockGettime(unix.CLOCK_MONOTONIC, &ts)
	return uint64(ts.Nano())
}

// SetResolvers makes the set of resolvers whose answers the programs believe.
func (d *Datapath) SetResolvers(addrs []netip.Addr) error {
	want := map[uint32]bool{}
	for _, a := range addrs {
		if !a.Is4() {
			return fmt.Errorf("resolver %s: only IPv4 is supported", a)
		}
		want[be32(a)] = true
	}
	if _, err := deleteWhere(d.maps.FqdnResolvers, func(k *uint32, _ *uint8) bool { return !want[*k] }); err != nil {
		return err
	}
	one := uint8(1)
	for k := range want {
		if err := d.maps.FqdnResolvers.Put(&k, &one); err != nil {
			return err
		}
	}
	return nil
}

// SetDenied makes the ranges that no DNS answer can open, and the exceptions inside them.
// The longest prefix that holds an address decides.
func (d *Datapath) SetDenied(denied, exceptions []netip.Prefix) error {
	want := map[fqdnCidrKey]uint8{}
	for value, prefixes := range map[uint8][]netip.Prefix{1: denied, 0: exceptions} {
		for _, p := range prefixes {
			if !p.Addr().Is4() {
				return fmt.Errorf("range %s: only IPv4 is supported", p)
			}
			k := fqdnCidrKey{Prefixlen: uint32(p.Bits()), Addr: be32(p.Masked().Addr())}
			if old, ok := want[k]; ok && old != value {
				return fmt.Errorf("range %s is both denied and an exception", p)
			}
			want[k] = value
		}
	}
	if _, err := deleteWhere(d.maps.FqdnDenied, func(k *fqdnCidrKey, _ *uint8) bool {
		_, ok := want[*k]
		return !ok
	}); err != nil {
		return err
	}
	for k, v := range want {
		if err := d.maps.FqdnDenied.Put(&k, &v); err != nil {
			return err
		}
	}
	return nil
}

// Counters sums the programs' counters over the CPUs, by name.
func (d *Datapath) Counters() (map[string]uint64, error) {
	out := make(map[string]uint64, len(CounterNames))
	for i, name := range CounterNames {
		var perCPU []uint64
		key := uint32(i)
		if err := d.maps.FqdnCounters.Lookup(&key, &perCPU); err != nil {
			return nil, err
		}
		for _, v := range perCPU {
			out[name] += v
		}
	}
	return out, nil
}

// Addresses lists what an interface's pod has learned.
func (d *Datapath) Addresses(ifindex uint32) ([]Address, error) {
	var (
		k   fqdnAllowKey
		v   fqdnAllowVal
		out []Address
	)
	now := monotonic()
	it := d.maps.FqdnAllowed.Iterate()
	for it.Next(&k, &v) {
		if k.Ifindex == ifindex {
			out = append(out, Address{Addr: addrOf(k.Addr), Port: htons(k.Port), Expires: time.Duration(int64(v.Until) - int64(now))})
		}
	}
	if err := it.Err(); err != nil && !errors.Is(err, ebpf.ErrIterationAborted) {
		return out, err
	}
	return out, nil
}

// Flows counts an interface's open flows.
func (d *Datapath) Flows(ifindex uint32) (int, error) {
	var (
		k fqdnFlowKey
		f fqdnFlowVal
		n int
	)
	it := d.maps.FqdnFlows.Iterate()
	for it.Next(&k, &f) {
		if k.Ifindex == ifindex {
			n++
		}
	}
	if err := it.Err(); err != nil && !errors.Is(err, ebpf.ErrIterationAborted) {
		return n, err
	}
	return n, nil
}
