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
	"slices"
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

	// What fqdn_denied holds, and the prefix lengths in it, longest first.
	denied     map[fqdnCidrKey]uint8
	deniedBits []uint32

	// Reset says the pinned maps did not fit this version, or were left half replaced by a
	// start that was interrupted, and are new.
	Reset bool
}

// resetMark is a directory that exists while the pinned maps are being replaced. A BPF file
// system holds nothing but pins and directories, so a directory it is.
const resetMark = "resetting"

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
	// The maps are replaced all together or not at all: rules in a new map beside addresses
	// and flows in an old one would leave grants that no rule accounts for. The mark outlives
	// a start that is interrupted halfway, and the next one finishes the job.
	mark := filepath.Join(opts.PinPath, resetMark)
	drop := func() error {
		if err := os.Mkdir(mark, 0o700); err != nil && !errors.Is(err, os.ErrExist) {
			return err
		}
		for name, m := range spec.Maps {
			// Only the pinned ones have a file; bpffs answers EPERM for a name with a dot (.rodata).
			if m.Pinning != ebpf.PinByName {
				continue
			}
			if err := os.Remove(filepath.Join(opts.PinPath, name)); err != nil && !errors.Is(err, os.ErrNotExist) {
				return err
			}
		}
		return nil
	}
	reset := false
	if _, err := os.Stat(mark); err == nil {
		if err := drop(); err != nil {
			return nil, fmt.Errorf("finishing an interrupted replacement of the maps: %w", err)
		}
		reset = true
	}
	err = load()
	if errors.Is(err, ebpf.ErrMapIncompatible) {
		// Another version's maps. The programs that are still attached keep the old ones
		// until they are replaced; what they learned does not carry over.
		if err := drop(); err != nil {
			return nil, fmt.Errorf("replacing the maps of another version: %w", err)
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
	if reset {
		if err := os.Remove(mark); err != nil && !errors.Is(err, os.ErrNotExist) {
			d.Close()
			return nil, err
		}
	}
	return d, nil
}

// Open opens what an agent left pinned at pinPath, without loading programs: enough to
// find its programs on the host's interfaces and to remove everything. Maps that are not
// there, as after a start that failed halfway, are left out.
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
		"fqdn_owners":    &d.maps.FqdnOwners,
		"fqdn_counters":  &d.maps.FqdnCounters,
	} {
		opened, err := ebpf.LoadPinnedMap(filepath.Join(pinPath, name), nil)
		if errors.Is(err, os.ErrNotExist) {
			continue
		}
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
	if d.maps.FqdnNames == nil {
		return nil
	}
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
		d.maps.FqdnResolvers, d.maps.FqdnDenied, d.maps.FqdnOwners, d.maps.FqdnCounters, d.maps.FqdnWork} {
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

// hooks are the two hooks of an interface, in the order they are attached.
var hooks = []ebpf.AttachType{ebpf.AttachTCXIngress, ebpf.AttachTCXEgress}

// ours lists the programs of this and earlier runs that are attached to one hook of an
// interface. The error of an interface that is gone is unix.ENODEV.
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
// hook without one. When the second hook fails, a program this call put on the first comes
// off again: an interface has both or, of this run, neither.
func (d *Datapath) Attach(ifindex int) (err error) {
	if d.progs == nil {
		return errors.New("opened without programs")
	}
	var added []ebpf.AttachType
	defer func() {
		if err == nil {
			return
		}
		for _, attach := range added {
			_ = d.detach(ifindex, attach, d.ids[attach])
		}
	}()
	for _, attach := range hooks {
		prog := d.progs[attach]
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
			replaced := len(old) > 0
			if replaced {
				opts.Anchor = link.ReplaceProgram(d.gens[old[0]].prog)
				old = old[1:]
			}
			if err := link.RawAttachProgram(opts); err != nil {
				return fmt.Errorf("%s: %w", hookName(attach), err)
			}
			if !replaced {
				added = append(added, attach)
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
	if err != nil && !errors.Is(err, unix.ENOENT) && !errors.Is(err, unix.ENODEV) {
		return fmt.Errorf("%s: %w", hookName(attach), err)
	}
	return nil
}

// Detach takes every program of this and earlier runs off the interface. An interface that
// is gone has none.
func (d *Datapath) Detach(ifindex int) error {
	for _, attach := range hooks {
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

// attachments lists, for every interface of the host that carries a program of this or an
// earlier run, the programs it carries by hook. An interface that went while this looked is
// left out; any other failure to look is an error, because not having seen a program is
// not the same as there being none.
func (d *Datapath) attachments() (map[int]map[ebpf.AttachType][]ebpf.ProgramID, error) {
	links, err := net.Interfaces()
	if err != nil {
		return nil, err
	}
	out := map[int]map[ebpf.AttachType][]ebpf.ProgramID{}
	for _, l := range links {
		for _, attach := range hooks {
			ids, err := d.ours(l.Index, attach)
			if errors.Is(err, unix.ENODEV) {
				delete(out, l.Index)
				break
			}
			if err != nil {
				return nil, fmt.Errorf("the programs on %s: %w", l.Name, err)
			}
			if len(ids) == 0 {
				continue
			}
			if out[l.Index] == nil {
				out[l.Index] = map[ebpf.AttachType][]ebpf.ProgramID{}
			}
			out[l.Index][attach] = ids
		}
	}
	return out, nil
}

// Attached lists the interfaces of the host that carry a program of this or an earlier run,
// and whether every hook has this run's.
func (d *Datapath) Attached() (map[int]bool, error) {
	found, err := d.attachments()
	if err != nil {
		return nil, err
	}
	out := make(map[int]bool, len(found))
	for ifindex, byHook := range found {
		current := 0
		for attach, ids := range byHook {
			for _, id := range ids {
				if d.ids != nil && id == d.ids[attach] {
					current++
				}
			}
		}
		out[ifindex] = current == len(hooks)
	}
	return out, nil
}

// PruneGenerations forgets the programs of earlier runs that no interface has any more.
// It forgets nothing when it could not look at every interface: a program whose pin is gone
// can no longer be found or replaced.
func (d *Datapath) PruneGenerations() error {
	found, err := d.attachments()
	if err != nil {
		return err
	}
	inUse := map[ebpf.ProgramID]bool{}
	for _, byHook := range found {
		for _, ids := range byHook {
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
//
// What goes, goes first: nothing new is learned for it while the rest is done, and a map
// that is full has room for what comes. When this fails halfway, what was taken away stays
// away, and Collect removes whatever of it this did not get to.
func (d *Datapath) SetNames(ifindex uint32, rules policy.Rules) (revoked int, err error) {
	want := nameEntries(ifindex, rules)
	have := d.names[ifindex]
	var lost []gone
	for k, old := range have {
		v, stays := want[k]
		if !stays {
			if err := d.maps.FqdnNames.Delete(&k); err != nil && !errors.Is(err, ebpf.ErrKeyNotExist) {
				return d.revoke(ifindex, lost, fmt.Errorf("deleting a name: %w", err))
			}
			delete(have, k)
			lost = append(lost, gone{rule: old.Rule})
			continue
		}
		if old == v {
			continue
		}
		if err := d.maps.FqdnNames.Put(&k, &v); err != nil {
			return d.revoke(ifindex, lost, fmt.Errorf("writing a name: %w", err))
		}
		have[k] = v
		for _, p := range old.Ports {
			if p != 0 && !hasPort(v, p) {
				lost = append(lost, gone{rule: old.Rule, port: p})
			}
		}
	}
	for k, v := range want {
		if _, ok := have[k]; ok {
			continue
		}
		if err := d.maps.FqdnNames.Put(&k, &v); err != nil {
			if len(have) == 0 {
				delete(d.names, ifindex)
			}
			return d.revoke(ifindex, lost, fmt.Errorf("writing a name: %w", err))
		}
		if have == nil {
			have = map[fqdnNameKey]fqdnNameVal{}
			d.names[ifindex] = have
		}
		have[k] = v
	}
	if len(have) == 0 {
		delete(d.names, ifindex)
	}
	return d.revoke(ifindex, lost, nil)
}

// revoke removes what the rules and ports in lost had opened on an interface. cause is an
// error that stopped the caller; it is returned with whatever goes wrong here.
func (d *Datapath) revoke(ifindex uint32, lost []gone, cause error) (int, error) {
	if len(lost) == 0 {
		return 0, cause
	}
	hit := func(rule uint32, port uint16) bool {
		for _, g := range lost {
			if g.rule == rule && (g.port == 0 || g.port == port) {
				return true
			}
		}
		return false
	}
	_, err := d.editAllowed(func(k *fqdnAllowKey, v *fqdnAllowVal) bool {
		if k.Ifindex != ifindex {
			return false
		}
		changed := false
		for i := range v.Until {
			if v.Until[i] != 0 && hit(v.Rule[i], k.Port) {
				v.Until[i], v.Rule[i] = 0, 0
				changed = true
			}
		}
		return changed
	})
	_, ferr := deleteWhere(d.maps.FqdnFlows, func(k *fqdnFlowKey, v *fqdnFlowVal) bool {
		return k.Ifindex == ifindex && hit(v.Rule, k.PeerPort)
	})
	return len(lost), errors.Join(cause, err, ferr)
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
// An entry is looked at once more right before it goes, because the programs may have
// renewed it since the pass saw it.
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
		if err := m.Lookup(&doomed[i], &v); err != nil {
			if errors.Is(err, ebpf.ErrKeyNotExist) {
				continue
			}
			return kept, err
		}
		if !match(&doomed[i], &v) {
			kept++
			continue
		}
		if err := m.Delete(&doomed[i]); err != nil && !errors.Is(err, ebpf.ErrKeyNotExist) {
			return kept, err
		}
	}
	return kept, nil
}

// editAllowed goes over the learned addresses. edit empties the slots of an entry that
// should go and reports whether the entry has to be written back for it; an entry with no
// slot left is deleted either way. As in deleteWhere, an entry is read again right before
// it is changed.
func (d *Datapath) editAllowed(edit func(*fqdnAllowKey, *fqdnAllowVal) bool) (kept int, err error) {
	var (
		k      fqdnAllowKey
		v      fqdnAllowVal
		empty  fqdnAllowVal
		marked []fqdnAllowKey
	)
	it := d.maps.FqdnAllowed.Iterate()
	for it.Next(&k, &v) {
		if edit(&k, &v) || v.Until == empty.Until {
			marked = append(marked, k)
		} else {
			kept++
		}
	}
	if err := it.Err(); err != nil && !errors.Is(err, ebpf.ErrIterationAborted) {
		return kept, err
	}
	for i := range marked {
		if err := d.maps.FqdnAllowed.Lookup(&marked[i], &v); err != nil {
			if errors.Is(err, ebpf.ErrKeyNotExist) {
				continue
			}
			return kept, err
		}
		changed := edit(&marked[i], &v)
		switch {
		case v.Until == empty.Until:
			err = d.maps.FqdnAllowed.Delete(&marked[i])
		case changed:
			kept++
			err = d.maps.FqdnAllowed.Update(&marked[i], &v, ebpf.UpdateExist)
		default:
			kept++
		}
		if err != nil && !errors.Is(err, ebpf.ErrKeyNotExist) {
			return kept, err
		}
	}
	return kept, nil
}

// Claim says whose an interface's entries are from here on. When the maps hold entries of
// that interface for anyone else, as they can after a restart of the agent during which the
// pod was replaced, those are forgotten first: purged says so. owner is any 16 bytes that
// tell one pod from every other.
func (d *Datapath) Claim(ifindex uint32, owner [16]byte) (purged bool, err error) {
	var have fqdnOwnerVal
	err = d.maps.FqdnOwners.Lookup(&ifindex, &have)
	switch {
	case err == nil && have.Id == owner:
		return false, nil
	case err != nil && !errors.Is(err, ebpf.ErrKeyNotExist):
		return false, err
	}
	known := err == nil
	if known || d.Names(ifindex) > 0 {
		if err := d.Purge(ifindex); err != nil {
			return false, err
		}
		purged = true
	}
	v := fqdnOwnerVal{Id: owner}
	return purged, d.maps.FqdnOwners.Put(&ifindex, &v)
}

// Purge forgets everything about an interface: rules, addresses, flows, queries, owner.
func (d *Datapath) Purge(ifindex uint32) error {
	_, err := d.SetNames(ifindex, nil)
	_, aerr := d.editAllowed(func(k *fqdnAllowKey, v *fqdnAllowVal) bool {
		if k.Ifindex == ifindex {
			*v = fqdnAllowVal{}
		}
		return false
	})
	_, ferr := deleteWhere(d.maps.FqdnFlows, func(k *fqdnFlowKey, _ *fqdnFlowVal) bool { return k.Ifindex == ifindex })
	_, qerr := deleteWhere(d.maps.FqdnQueries, func(k *fqdnQueryKey, _ *fqdnQueryVal) bool { return k.Ifindex == ifindex })
	oerr := d.maps.FqdnOwners.Delete(&ifindex)
	if errors.Is(oerr, ebpf.ErrKeyNotExist) {
		oerr = nil
	}
	return errors.Join(err, aerr, ferr, qerr, oerr)
}

// Collect deletes what has expired, everything that belongs to an interface live does not
// know, and every address and flow that the rules of now do not account for: one whose rule
// or port has left its interface's rules, or whose address lies in a denied range. The
// programs ignore expired entries by themselves. The last part is what makes taking a
// permission away final: SetNames removes what a rule had opened, but it can fail halfway,
// the agent can stop in the middle of it, and a program that was already running can write
// an entry after SetNames looked. Whatever is left is gone after the next collection.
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
	// The ports each rule of each interface has now.
	current := make(map[uint32]map[uint32][]fqdnNameVal, len(d.names))
	for ifindex, names := range d.names {
		u.Names += len(names)
		byRule := make(map[uint32][]fqdnNameVal, len(names))
		for _, v := range names {
			byRule[v.Rule] = append(byRule[v.Rule], v)
		}
		current[ifindex] = byRule
	}
	vouched := func(ifindex, rule uint32, port uint16) bool {
		for _, v := range current[ifindex][rule] {
			if hasPort(v, port) {
				return true
			}
		}
		return false
	}

	var err error
	if u.Addresses, err = d.editAllowed(func(k *fqdnAllowKey, v *fqdnAllowVal) bool {
		dead := !live(k.Ifindex) || d.isDenied(k.Addr)
		changed := false
		for i := range v.Until {
			switch {
			case v.Until[i] == 0:
			case dead || !vouched(k.Ifindex, v.Rule[i], k.Port):
				v.Until[i], v.Rule[i] = 0, 0
				changed = true
			case v.Until[i] < now:
				// Run out: the programs take the slot when they need one. Writing the
				// entry back for it alone could undo what they wrote meanwhile.
				v.Until[i], v.Rule[i] = 0, 0
			}
		}
		return changed
	}); err != nil {
		return u, err
	}
	if u.Flows, err = deleteWhere(d.maps.FqdnFlows, func(k *fqdnFlowKey, f *fqdnFlowVal) bool {
		return !live(k.Ifindex) || f.Expires <= now || !vouched(k.Ifindex, f.Rule, k.PeerPort) || d.isDenied(k.PeerAddr)
	}); err != nil {
		return u, err
	}
	wait := uint64(d.opts.QueryWait.Nanoseconds())
	if _, err = deleteWhere(d.maps.FqdnQueries, func(k *fqdnQueryKey, q *fqdnQueryVal) bool {
		return !live(k.Ifindex) || (now > q.Asked && now-q.Asked > wait)
	}); err != nil {
		return u, err
	}
	_, err = deleteWhere(d.maps.FqdnOwners, func(ifindex *uint32, _ *fqdnOwnerVal) bool { return !live(*ifindex) })
	return u, err
}

// monotonic is the clock the programs date their entries by (they read it as of the last
// tick, so theirs is never ahead of this one).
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
// The longest prefix that holds an address decides. Addresses that were learned while the
// ranges were wider, and the flows to them, are removed: the programs ask about a range
// only when they learn an address.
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
	// What is denied first, then what is no longer: in between, more is refused, not less.
	for k, v := range want {
		if err := d.maps.FqdnDenied.Put(&k, &v); err != nil {
			return err
		}
	}
	if _, err := deleteWhere(d.maps.FqdnDenied, func(k *fqdnCidrKey, _ *uint8) bool {
		_, ok := want[*k]
		return !ok
	}); err != nil {
		return err
	}
	d.denied = want
	seen := map[uint32]bool{}
	d.deniedBits = d.deniedBits[:0]
	for k := range want {
		if !seen[k.Prefixlen] {
			seen[k.Prefixlen] = true
			d.deniedBits = append(d.deniedBits, k.Prefixlen)
		}
	}
	slices.SortFunc(d.deniedBits, func(a, b uint32) int { return int(b) - int(a) })

	if _, err := d.editAllowed(func(k *fqdnAllowKey, v *fqdnAllowVal) bool {
		if d.isDenied(k.Addr) {
			*v = fqdnAllowVal{}
		}
		return false
	}); err != nil {
		return err
	}
	_, err := deleteWhere(d.maps.FqdnFlows, func(k *fqdnFlowKey, _ *fqdnFlowVal) bool { return d.isDenied(k.PeerAddr) })
	return err
}

// isDenied is what the programs' lookup in fqdn_denied says about an address, which is in
// network byte order as they see it.
func (d *Datapath) isDenied(addr uint32) bool {
	host := bits.ReverseBytes32(addr)
	for _, n := range d.deniedBits {
		masked := host
		if n < 32 {
			masked &= ^uint32(0) << (32 - n)
		}
		if n == 0 {
			masked = 0
		}
		if v, ok := d.denied[fqdnCidrKey{Prefixlen: n, Addr: bits.ReverseBytes32(masked)}]; ok {
			return v != 0
		}
	}
	return false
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

// Snapshot is what the address and flow maps hold, by interface.
type Snapshot struct {
	Addresses map[uint32][]Address
	Flows     map[uint32]int
}

// Snapshot reads the address and flow maps once.
func (d *Datapath) Snapshot() (Snapshot, error) {
	out := Snapshot{Addresses: map[uint32][]Address{}, Flows: map[uint32]int{}}
	var (
		k  fqdnAllowKey
		v  fqdnAllowVal
		fk fqdnFlowKey
		f  fqdnFlowVal
	)
	now := monotonic()
	it := d.maps.FqdnAllowed.Iterate()
	for it.Next(&k, &v) {
		until := slices.Max(v.Until[:])
		if until == 0 {
			continue
		}
		out.Addresses[k.Ifindex] = append(out.Addresses[k.Ifindex],
			Address{Addr: addrOf(k.Addr), Port: htons(k.Port), Expires: time.Duration(int64(until) - int64(now))})
	}
	if err := it.Err(); err != nil && !errors.Is(err, ebpf.ErrIterationAborted) {
		return out, err
	}
	it = d.maps.FqdnFlows.Iterate()
	for it.Next(&fk, &f) {
		if f.Expires > now {
			out.Flows[fk.Ifindex]++
		}
	}
	if err := it.Err(); err != nil && !errors.Is(err, ebpf.ErrIterationAborted) {
		return out, err
	}
	return out, nil
}
