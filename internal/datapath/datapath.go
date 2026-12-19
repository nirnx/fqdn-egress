//go:build linux

package datapath

import (
	"encoding/binary"
	"errors"
	"fmt"
	"math/bits"
	"math/rand/v2"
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
	// The programs keep the time of a flow's last look at its rule in ticks that wrap after
	// 104 days, and rely on no flow staying silent in the table for anything like that.
	if opts.FlowIdle > 60*24*time.Hour || opts.FlowRecheck > time.Minute {
		return nil, fmt.Errorf("a flow's idle time of %s or the time between looks at its rule of %s: at most 60 days and a minute",
			opts.FlowIdle, opts.FlowRecheck)
	}
	// A negative time would reach the programs as a very long one.
	for _, d := range []time.Duration{opts.FlowIdle, opts.FlowLinger, opts.FlowRecheck, opts.QueryWait, opts.MinHold, opts.MaxHold} {
		if d < 0 {
			return nil, fmt.Errorf("a negative time among the options: %+v", opts)
		}
	}
	spec, err := loadFqdn()
	if err != nil {
		return nil, fmt.Errorf("the embedded programs: %w", err)
	}
	for name, value := range map[string]any{
		"flow_idle_ns":    uint64(opts.FlowIdle.Nanoseconds()),
		"flow_linger_ns":  uint64(min(opts.FlowLinger, opts.FlowIdle).Nanoseconds()),
		"flow_recheck_ns": uint64(opts.FlowRecheck.Nanoseconds()),
		"query_wait_ns":   uint64(opts.QueryWait.Nanoseconds()),
		"min_hold_s":      uint32(opts.MinHold.Seconds()),
		"max_hold_s":      uint32(opts.MaxHold.Seconds()),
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
	spec.Maps["fqdn_live"].MaxEntries = opts.MaxNames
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
		return nil, fmt.Errorf("loading the programs (they need Linux 6.6 or newer): %w", denied(err))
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
// denied says what a bare "permission denied" does not. Under SELinux a map or program has
// the level of the process that made it, and a policy can keep a process of another level
// off it (Bottlerocket's does: a container gets categories of its own unless its pod asks
// for a level). The next agent pod is such a process unless all of them run at one level.
func denied(err error) error {
	if !errors.Is(err, unix.EACCES) {
		return err
	}
	return fmt.Errorf("%w: with SELinux this is what the maps and programs of an agent that ran at another SELinux level answer; "+
		"every agent of a node has to run at one level (the chart's securityContext.seLinuxOptions), "+
		"and what an agent of another level left is deleted by a privileged process or goes with the node", err)
}

func Open(pinPath string) (*Datapath, error) {
	if err := checkBPFFS(pinPath); err != nil {
		return nil, err
	}
	d := &Datapath{opts: Options{PinPath: pinPath}}
	for name, m := range map[string]**ebpf.Map{
		"fqdn_names":     &d.maps.FqdnNames,
		"fqdn_live":      &d.maps.FqdnLive,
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
			return nil, fmt.Errorf("%s: %w", name, denied(err))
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
	if err := scan(d.maps.FqdnNames, func(k *fqdnNameKey, v *fqdnNameVal) {
		if d.names[k.Ifindex] == nil {
			d.names[k.Ifindex] = map[fqdnNameKey]fqdnNameVal{}
		}
		d.names[k.Ifindex][*k] = *v
	}); err != nil {
		return err
	}
	// The rules that count are the ones in the names map: a run that stopped between the two
	// writes, or an earlier version that had no such map, left them apart.
	return d.syncLive()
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
	for _, m := range []*ebpf.Map{d.maps.FqdnNames, d.maps.FqdnLive, d.maps.FqdnAllowed, d.maps.FqdnFlows, d.maps.FqdnQueries,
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
// hook without one. When the second hook fails, the first is put back as it was: a program
// this call added comes off, and one it replaced returns. An interface has both programs of
// this run or neither, never one of each run, which may not share their maps.
func (d *Datapath) Attach(ifindex int) (err error) {
	if d.progs == nil {
		return errors.New("opened without programs")
	}
	type swap struct {
		attach ebpf.AttachType
		old    ebpf.ProgramID
	}
	var (
		added   []ebpf.AttachType
		swapped []swap
	)
	defer func() {
		if err == nil {
			return
		}
		for _, attach := range added {
			_ = d.detach(ifindex, attach, d.ids[attach])
		}
		for _, s := range swapped {
			back := link.RawAttachProgramOptions{Target: ifindex, Program: d.gens[s.old].prog, Attach: s.attach,
				Anchor: link.ReplaceProgram(d.progs[s.attach])}
			if link.RawAttachProgram(back) != nil {
				// Not even that: better no program of ours on the hook than half of two runs.
				_ = d.detach(ifindex, s.attach, d.ids[s.attach])
			}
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
			var was ebpf.ProgramID
			if replaced {
				was = old[0]
				opts.Anchor = link.ReplaceProgram(d.gens[was].prog)
				old = old[1:]
			}
			if err := link.RawAttachProgram(opts); err != nil {
				return fmt.Errorf("%s: %w", hookName(attach), err)
			}
			if replaced {
				swapped = append(swapped, swap{attach, was})
			} else {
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

// Carries reports whether every hook of an interface has a program of this or an earlier
// run: what a pod is left with when this run's could not be put there.
func (d *Datapath) Carries(ifindex int) (bool, error) {
	for _, attach := range hooks {
		ids, err := d.ours(ifindex, attach)
		if errors.Is(err, unix.ENODEV) {
			return false, nil
		}
		if err != nil {
			return false, err
		}
		if len(ids) == 0 {
			return false, nil
		}
	}
	return true, nil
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

// nameEntries is what the names map should hold for an interface.
//
// Each rule has a number, which the programs write beside everything they learn or pass
// through it; fqdn_live says which numbers count. A rule keeps its number while it is there,
// through restarts and changes of its ports. A new rule gets a number no rule of the
// interface has, drawn at random: a name that left and comes back is a new rule, and what
// the old one had learned stays void.
func (d *Datapath) nameEntries(ifindex uint32, rules policy.Rules) map[fqdnNameKey]fqdnNameVal {
	have := d.names[ifindex]
	used := map[uint32]bool{0: true}
	for _, v := range have {
		used[v.Rule] = true
	}
	out := make(map[fqdnNameKey]fqdnNameVal, len(rules))
	for pat, ports := range rules {
		k := fqdnNameKey{Ifindex: ifindex, Name: pat.Wire()}
		if pat.Wildcard {
			k.Wildcard = 1
		}
		var v fqdnNameVal
		if old, ok := have[k]; ok {
			v.Rule = old.Rule
		} else {
			for used[v.Rule] {
				v.Rule = rand.Uint32()
			}
			used[v.Rule] = true
		}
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
// A rule or a port stops counting with one write to fqdn_live: the programs ask that map
// before they let an address open a connection, so nothing has to be found in the addresses
// and changed there, where the programs write too. The flows that were open are deleted.
// What goes, goes first. When this fails halfway, what was taken away stays away, and
// Collect sets right whatever of the rest this did not get to.
func (d *Datapath) SetNames(ifindex uint32, rules policy.Rules) (revoked int, err error) {
	want := d.nameEntries(ifindex, rules)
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
			lk := fqdnLiveKey{Ifindex: ifindex, Rule: old.Rule}
			if err := d.maps.FqdnLive.Delete(&lk); err != nil && !errors.Is(err, ebpf.ErrKeyNotExist) {
				return d.revoke(ifindex, lost, fmt.Errorf("retiring a rule: %w", err))
			}
			continue
		}
		if old == v {
			continue
		}
		// The ports changed. The ones that left stop counting before the name says so.
		if err := d.putLive(ifindex, v); err != nil {
			return d.revoke(ifindex, lost, err)
		}
		for _, p := range old.Ports {
			if p != 0 && !hasPort(v, p) {
				lost = append(lost, gone{rule: old.Rule, port: p})
			}
		}
		if err := d.maps.FqdnNames.Put(&k, &v); err != nil {
			return d.revoke(ifindex, lost, fmt.Errorf("writing a name: %w", err))
		}
		have[k] = v
	}
	for k, v := range want {
		if _, ok := have[k]; ok {
			continue
		}
		// The rule counts before the name can teach anything, so nothing learned waits.
		err := d.putLive(ifindex, v)
		if err == nil {
			if err = d.maps.FqdnNames.Put(&k, &v); err != nil {
				err = fmt.Errorf("writing a name: %w", err)
			}
		}
		if err != nil {
			if len(have) == 0 {
				delete(d.names, ifindex)
			}
			return d.revoke(ifindex, lost, err)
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

func (d *Datapath) putLive(ifindex uint32, v fqdnNameVal) error {
	lk := fqdnLiveKey{Ifindex: ifindex, Rule: v.Rule}
	lv := fqdnLiveVal{Ports: v.Ports}
	if err := d.maps.FqdnLive.Put(&lk, &lv); err != nil {
		return fmt.Errorf("writing a rule: %w", err)
	}
	return nil
}

// syncLive makes fqdn_live hold exactly the rules of the names this knows. What should not
// be there goes first.
func (d *Datapath) syncLive() error {
	if d.maps.FqdnLive == nil {
		return nil
	}
	want := map[fqdnLiveKey]fqdnLiveVal{}
	for ifindex, names := range d.names {
		for _, v := range names {
			want[fqdnLiveKey{Ifindex: ifindex, Rule: v.Rule}] = fqdnLiveVal{Ports: v.Ports}
		}
	}
	have := map[fqdnLiveKey]fqdnLiveVal{}
	if _, err := deleteWhere(d.maps.FqdnLive, func(k *fqdnLiveKey, v *fqdnLiveVal) bool {
		if _, ok := want[*k]; !ok {
			return true
		}
		have[*k] = *v
		return false
	}); err != nil {
		return err
	}
	for k, v := range want {
		if have[k] == v {
			continue
		}
		if err := d.maps.FqdnLive.Put(&k, &v); err != nil {
			return fmt.Errorf("writing a rule: %w", err)
		}
	}
	return nil
}

// revoke deletes the flows that the rules and ports in lost had opened on an interface,
// which cuts their connections at once. Their addresses stopped counting when fqdn_live
// was written, and a flow this misses stops within Options.FlowRecheck: the programs look
// its rule up again that often. cause is an error that stopped the caller; it is returned
// with whatever goes wrong here.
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
	_, err := deleteWhere(d.maps.FqdnFlows, func(k *fqdnFlowKey, v *fqdnFlowVal) bool {
		return k.Ifindex == ifindex && hit(v.Rule, k.PeerPort)
	})
	return len(lost), errors.Join(cause, err)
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

// scanBatch is how many entries scan asks the kernel for at a time, to begin with.
var scanBatch = 1024

// scan calls visit for every entry of a map.
//
// The programs change their maps while the agent reads them. Going through a hash map key
// by key starts over from the top whenever the key it stands on has gone meanwhile, and in
// a full map that is written all the time such a pass may never see the far end: whoever
// fills the connection table could keep the agent from finding entries there. So hash maps
// are read a bucket at a time, which the kernel does under the bucket's lock and without
// ever turning back: every entry that is there for the whole pass is seen, once. Other
// kinds of map, which only the agent writes, are gone through key by key.
func scan[K, V any](m *ebpf.Map, visit func(*K, *V)) error {
	if t := m.Type(); t != ebpf.Hash && t != ebpf.LRUHash {
		var (
			k K
			v V
		)
		it := m.Iterate()
		for it.Next(&k, &v) {
			visit(&k, &v)
		}
		return it.Err()
	}
	var cursor ebpf.MapBatchCursor
	size := scanBatch
	keys, values := make([]K, size), make([]V, size)
	for {
		n, err := m.BatchLookup(&cursor, keys, values, nil)
		if errors.Is(err, unix.ENOSPC) && n == 0 && size <= int(m.MaxEntries()) {
			// One bucket holds more than fits: the same bucket again, with more room.
			size *= 2
			keys, values = make([]K, size), make([]V, size)
			continue
		}
		for i := 0; i < n; i++ {
			visit(&keys[i], &values[i])
		}
		if errors.Is(err, ebpf.ErrKeyNotExist) {
			return nil // the last bucket
		}
		if err != nil {
			return err
		}
	}
}

// deleteWhere deletes the entries match picks, and counts the others. An entry is looked
// at once more right before it goes, because the programs may have renewed it since the
// pass saw it.
func deleteWhere[K, V any](m *ebpf.Map, match func(*K, *V) bool) (kept int, err error) {
	var (
		v      V
		doomed []K
	)
	if err := scan(m, func(k *K, v *V) {
		if match(k, v) {
			doomed = append(doomed, *k)
		} else {
			kept++
		}
	}); err != nil {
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

// Owner is whose an interface's entries are, as Claim was last told.
func (d *Datapath) Owner(ifindex uint32) (owner [16]byte, known bool, err error) {
	var have fqdnOwnerVal
	err = d.maps.FqdnOwners.Lookup(&ifindex, &have)
	if errors.Is(err, ebpf.ErrKeyNotExist) {
		return owner, false, nil
	}
	if err != nil {
		return owner, false, err
	}
	return have.Id, true, nil
}

// Purge forgets everything about an interface: rules, addresses, flows, queries, owner.
func (d *Datapath) Purge(ifindex uint32) error {
	_, err := d.SetNames(ifindex, nil)
	_, aerr := deleteWhere(d.maps.FqdnAllowed, func(k *fqdnAllowKey, _ *fqdnAllowVal) bool { return k.Ifindex == ifindex })
	_, ferr := deleteWhere(d.maps.FqdnFlows, func(k *fqdnFlowKey, _ *fqdnFlowVal) bool { return k.Ifindex == ifindex })
	_, qerr := deleteWhere(d.maps.FqdnQueries, func(k *fqdnQueryKey, _ *fqdnQueryVal) bool { return k.Ifindex == ifindex })
	oerr := d.maps.FqdnOwners.Delete(&ifindex)
	if errors.Is(oerr, ebpf.ErrKeyNotExist) {
		oerr = nil
	}
	return errors.Join(err, aerr, ferr, qerr, oerr)
}

// vouched says whether a rule of an interface has a port now.
func (d *Datapath) vouched() func(ifindex, rule uint32, port uint16) bool {
	current := make(map[fqdnLiveKey]fqdnNameVal, len(d.names))
	for ifindex, names := range d.names {
		for _, v := range names {
			current[fqdnLiveKey{Ifindex: ifindex, Rule: v.Rule}] = v
		}
	}
	return func(ifindex, rule uint32, port uint16) bool {
		v, ok := current[fqdnLiveKey{Ifindex: ifindex, Rule: rule}]
		return ok && port != 0 && hasPort(v, port)
	}
}

// counts says whether an address still opens connections: one of its slots has time left
// and a rule that is there.
func counts(k *fqdnAllowKey, v *fqdnAllowVal, now uint64, vouched func(ifindex, rule uint32, port uint16) bool) bool {
	for i := range v.Until {
		if v.Until[i] >= now && vouched(k.Ifindex, v.Rule[i], k.Port) {
			return true
		}
	}
	return false
}

// Collect tidies the maps and makes taking a permission away final.
//
// It forgets everything of an interface live does not know, sets fqdn_live to the rules of
// now (SetNames can fail halfway, and the agent can stop in the middle of it), and deletes
// the flows that have run out or that the rules of now do not account for, and the
// addresses and flows in a denied range.
//
// An address whose time has run out or whose rule is gone is left where it is: the programs
// do not count it, they take its place when they need one, and the map drops what was used
// least when it is full. Deleting it here could delete what a program renewed that instant.
// Usage counts the addresses that still open connections.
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
	for _, names := range d.names {
		u.Names += len(names)
	}
	if err := d.syncLive(); err != nil {
		return u, err
	}
	vouched := d.vouched()

	// No program writes the addresses of an interface that is gone, nor an address in a
	// denied range: those can be deleted.
	if _, err := deleteWhere(d.maps.FqdnAllowed, func(k *fqdnAllowKey, v *fqdnAllowVal) bool {
		if !live(k.Ifindex) || d.isDenied(k.Addr) {
			return true
		}
		if counts(k, v, now, vouched) {
			u.Addresses++
		}
		return false
	}); err != nil {
		return u, err
	}
	var err error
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
	// The map holds twice this, so that the ranges of before and of now fit in it together
	// while one set replaces the other.
	if len(want) > MaxRanges {
		return fmt.Errorf("%d denied ranges and exceptions: at most %d", len(want), MaxRanges)
	}
	// What is denied first, then what is no longer: in between, more is refused, not less.
	// The map has room for two whole sets. It can hold more than one old set when an
	// agent stopped in the middle of this; then the old ones go first after all, and what
	// a program learns meanwhile that the ranges of now deny is removed further down.
	obsolete := func() error {
		_, err := deleteWhere(d.maps.FqdnDenied, func(k *fqdnCidrKey, _ *uint8) bool {
			_, ok := want[*k]
			return !ok
		})
		return err
	}
	cleared := false
	for k, v := range want {
		err := d.maps.FqdnDenied.Put(&k, &v)
		if err != nil && !cleared && errors.Is(err, unix.ENOSPC) {
			cleared = true
			if err = obsolete(); err == nil {
				err = d.maps.FqdnDenied.Put(&k, &v)
			}
		}
		if err != nil {
			return fmt.Errorf("writing a denied range: %w", err)
		}
	}
	if err := obsolete(); err != nil {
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

	// The programs no longer learn these, so nothing renews an entry while it is deleted.
	if _, err := deleteWhere(d.maps.FqdnAllowed, func(k *fqdnAllowKey, _ *fqdnAllowVal) bool { return d.isDenied(k.Addr) }); err != nil {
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
	now := monotonic()
	vouched := d.vouched()
	if err := scan(d.maps.FqdnAllowed, func(k *fqdnAllowKey, v *fqdnAllowVal) {
		var until uint64
		for i := range v.Until {
			if v.Until[i] >= now && v.Until[i] > until && vouched(k.Ifindex, v.Rule[i], k.Port) {
				until = v.Until[i]
			}
		}
		if until == 0 {
			return
		}
		out.Addresses[k.Ifindex] = append(out.Addresses[k.Ifindex],
			Address{Addr: addrOf(k.Addr), Port: htons(k.Port), Expires: time.Duration(int64(until) - int64(now))})
	}); err != nil {
		return out, err
	}
	// A flow counts while its rule does: the programs pass nothing of it after that.
	err := scan(d.maps.FqdnFlows, func(k *fqdnFlowKey, f *fqdnFlowVal) {
		if f.Expires > now && vouched(k.Ifindex, f.Rule, k.PeerPort) {
			out.Flows[k.Ifindex]++
		}
	})
	return out, err
}
