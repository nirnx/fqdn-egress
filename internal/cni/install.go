package cni

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"log/slog"
	"os"
	"path/filepath"
	"reflect"
	"sort"
	"strings"
	"sync"
	"syscall"
	"time"

	"github.com/containernetworking/cni/libcni"
)

// The plugin of the AWS VPC CNI. This plugin only ever follows it: what it waits for are
// programs that go in front of that CNI's policy agent, and no other CNI's.
const awsType = "aws-cni"

// What the runtime takes for a CNI configuration, by the file's extension.
var confExtensions = map[string]bool{".conf": true, ".conflist": true, ".json": true}

// The largest configuration that is read. The VPC CNI's is a kilobyte.
const maxConf = 1 << 20

// What a file is called while it is on its way into a directory, or out of it. Nothing a
// runtime takes for a CNI configuration or a plugin.
const stagedSuffix = ".fqdn-egress-tmp"

// Installer keeps the plugin on a node: its binary among the host's CNI plugins, and its
// entry at the end of the chain the node's CNI configuration holds.
//
// The configuration is the AWS VPC CNI's, which writes it anew each time it starts. So the
// entry is not put there once: the directory is watched, and the entry goes back in
// whenever it is missing. A pod whose sandbox is made in between gets its programs the
// way pods did before there was a plugin, from the agent's watch on the interfaces.
type Installer struct {
	BinDir  string // the host's CNI plugin directory, as the agent sees it
	ConfDir string // the host's CNI configuration directory, as the agent sees it
	Plugin  string // the plugin's binary in the agent's own file system
	// Entry is the plugin's configuration in the chain, strings only. Its type is set here.
	Entry map[string]string
	Log   *slog.Logger

	mu      sync.Mutex
	file    string // the configuration that holds the entry; "" while none does
	problem string // why none does
	said    string // the last thing logged about it, so that it is said once
	binary  stamp
	blind   bool // the directory could not be watched, and that has been said

	// How long passes between two looks of the installer's own, with the directory
	// watched and without. Zero is the default; tests shorten them.
	lookWatching, lookBlind time.Duration
}

// stamp is enough of a file to tell that it was not touched since it was last looked at.
type stamp struct {
	dev, ino uint64
	size     int64
	written  time.Time
	changed  time.Time
	mode     fs.FileMode
}

func stampOf(info fs.FileInfo) stamp {
	s := stamp{size: info.Size(), written: info.ModTime(), changed: changedAt(info), mode: info.Mode()}
	if st, ok := info.Sys().(*syscall.Stat_t); ok {
		s.dev, s.ino = uint64(st.Dev), uint64(st.Ino)
	}
	return s
}

// changedAt is when a file was last changed in any way: written, renamed, given another
// mode or owner. Unlike the time it was written, nobody can set it.
func changedAt(info fs.FileInfo) time.Time {
	if st, ok := info.Sys().(*syscall.Stat_t); ok {
		return time.Unix(int64(st.Ctim.Sec), int64(st.Ctim.Nsec))
	}
	return info.ModTime()
}

// Installed reports whether the plugin was in the node's CNI configuration when the
// installer last looked, and in which file, or else why it was not.
func (i *Installer) Installed() (bool, string) {
	i.mu.Lock()
	defer i.mu.Unlock()
	if i.file != "" {
		return true, i.file
	}
	if i.problem == "" {
		return false, "it has not been looked for yet"
	}
	return false, i.problem
}

// Run installs the plugin and keeps it installed until ctx ends. It leaves the plugin in
// place then: pods that start while the next agent is on its way wait for it.
func (i *Installer) Run(ctx context.Context) {
	var (
		changes <-chan struct{}
		stop    = func() {}
	)
	defer func() { stop() }()
	for {
		if changes == nil {
			changes, stop = i.watch()
		}
		// With the watch, the look every few seconds is for what the watch does not
		// report: the binary.
		every, blind := i.looks()
		if changes == nil {
			every = blind
		}
		if !i.Ensure() {
			// What failed once fails again at once, and its own attempt made the changes
			// that would start the next: a moment's rest, and those are not counted.
			select {
			case <-ctx.Done():
				return
			case <-time.After(blind):
			}
			select {
			case _, open := <-changes:
				if !open {
					stop()
					changes, stop = nil, func() {}
				}
			default:
			}
			continue
		}
		timer := time.NewTimer(every)
		select {
		case <-ctx.Done():
			timer.Stop()
			return
		case _, open := <-changes:
			timer.Stop()
			if !open {
				// The watch ended. Without one the directory is looked at by the clock,
				// and another is tried each time.
				stop()
				changes, stop = nil, func() {}
			}
		case <-timer.C:
		}
	}
}

// looks are the times between two looks of the installer's own: with the directory
// watched, and without.
func (i *Installer) looks() (watching, blind time.Duration) {
	watching, blind = 5*time.Second, time.Second
	if i.lookWatching > 0 {
		watching = i.lookWatching
	}
	if i.lookBlind > 0 {
		blind = i.lookBlind
	}
	return watching, blind
}

func (i *Installer) watch() (<-chan struct{}, func()) {
	changes, stop, err := watch(i.ConfDir)
	if err != nil {
		if !i.blind {
			i.blind = true
			i.Log.Warn("the CNI configuration directory cannot be watched: it is looked at every second", "directory", i.ConfDir, "error", err)
		}
		return nil, func() {}
	}
	if i.blind {
		i.Log.Info("the CNI configuration directory is watched again", "directory", i.ConfDir)
	}
	i.blind = false
	return changes, stop
}

// Ensure puts the binary and the entry where they belong, if they are not there. It
// reports false when that failed in a way that looking again at once would not change.
func (i *Installer) Ensure() bool {
	file, err := i.ensure()
	i.mu.Lock()
	i.file, i.problem = file, ""
	if err != nil {
		i.file, i.problem = "", err.Error()
	}
	say := i.file + "\x00" + i.problem
	said := i.said
	i.said = say
	i.mu.Unlock()
	waiting := errors.Is(err, errNoConfiguration)
	if say == said {
		return err == nil || waiting
	}
	switch {
	case waiting:
		// As on every node that has just joined, until its CNI is up.
		i.Log.Info("the node has no CNI configuration yet: the CNI plugin goes into it when it appears", "confDir", i.ConfDir)
	case err != nil:
		i.Log.Warn("the CNI plugin is not in the node's CNI configuration: pods that start get their programs a moment after their interface appears, as without the plugin",
			"confDir", i.ConfDir, "error", err)
	default:
		i.Log.Info("the CNI plugin is in the node's CNI configuration", "file", file)
	}
	return err == nil || waiting
}

func (i *Installer) ensure() (string, error) {
	sweepStaged(i.BinDir)
	sweepStaged(i.ConfDir)
	// The binary first: an entry whose binary is missing fails every pod of the node.
	if err := i.ensureBinary(); err != nil {
		return "", fmt.Errorf("installing the plugin's binary: %w", err)
	}
	file, err := chainFile(i.ConfDir)
	if err != nil {
		return "", err
	}
	entry := map[string]any{"type": Type}
	for k, v := range i.Entry {
		entry[k] = v
	}
	wrote, err := rewrite(file, func(conf []byte) ([]byte, bool, error) {
		// A network can take plugins from files of their own as well. One that names this
		// plugin there has it already, and the agent adds no second.
		if named, err := beside(file, conf); err != nil {
			return nil, false, err
		} else if named != "" {
			return nil, false, fmt.Errorf("its network takes this plugin from %s already, a file the agent does not write", named)
		}
		return withPlugin(conf, entry)
	})
	if wrote {
		// Each time: the VPC CNI started and wrote its configuration, or somebody else did.
		i.Log.Info("put the CNI plugin at the end of the chain", "file", file)
	}
	if err != nil {
		return "", fmt.Errorf("%s: %w", file, err)
	}
	return file, nil
}

func (i *Installer) ensureBinary() error {
	dst := filepath.Join(i.BinDir, Type)
	if info, err := os.Lstat(dst); err == nil && i.binary != (stamp{}) && stampOf(info) == i.binary {
		return nil
	}
	i.binary = stamp{}
	info, err := binaryAt(i.Plugin, dst)
	if err != nil {
		return err
	}
	if info == nil {
		src, err := os.Open(i.Plugin)
		if err != nil {
			return err
		}
		defer src.Close()
		// Renamed into place: a plugin that is running goes on with the file it started
		// from, and no start finds half a binary.
		tmp, _, err := stage(dst, src, 0o755, nil)
		if err != nil {
			return err
		}
		if err := os.Rename(tmp, dst); err != nil {
			os.Remove(tmp)
			return err
		}
		i.Log.Info("installed the CNI plugin's binary", "path", dst)
		// What bears the name now is looked at like anything that is found there.
		placed, err := binaryAt(i.Plugin, dst)
		if err != nil {
			return err
		}
		if placed == nil {
			return errors.New("what is under the plugin's name is not the binary that was just put there: something else writes it")
		}
		info = placed
	}
	// On disk under its name before a chain names it, and that each time it is not known
	// to be: after a power cut the chain must not be the one of the two that is left.
	if err := syncDir(i.BinDir); err != nil {
		return err
	}
	// What is remembered is the file that was looked at, not whatever bears the name by
	// now: a file that took its place meanwhile, or the same file changed in any way, is
	// another one at the next look.
	i.binary = stampOf(info)
	return nil
}

// binaryAt returns what is under the plugin's name if that is the plugin, ready to be run:
// a file of its own, of the plugin's bytes, that may be run. A link is not: where it leads
// on the host is not where it leads from here. The file is looked at through one open
// descriptor, so all that is said of it is said of one file. nil: something else, or
// nothing.
func binaryAt(plugin, dst string) (fs.FileInfo, error) {
	src, err := os.Open(plugin)
	if err != nil {
		return nil, err
	}
	defer src.Close()
	want, err := sum(src)
	if err != nil {
		return nil, err
	}
	f, err := os.OpenFile(dst, os.O_RDONLY|syscall.O_NOFOLLOW|syscall.O_NONBLOCK, 0)
	// Nothing, a link, or a file the agent may not read (it has no right to read what its
	// mode does not let it): none of them is the plugin, and each can be replaced.
	if errors.Is(err, os.ErrNotExist) || errors.Is(err, syscall.ELOOP) || errors.Is(err, os.ErrPermission) {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	defer f.Close()
	info, err := f.Stat()
	if err != nil {
		return nil, err
	}
	if !info.Mode().IsRegular() || info.Mode().Perm() != 0o755 {
		return nil, nil
	}
	have, err := sum(f)
	if err != nil {
		return nil, err
	}
	if have != want {
		return nil, nil
	}
	return info, nil
}

func sum(r io.Reader) ([sha256.Size]byte, error) {
	var out [sha256.Size]byte
	h := sha256.New()
	if _, err := io.Copy(h, r); err != nil {
		return out, err
	}
	copy(out[:], h.Sum(nil))
	return out, nil
}

// stage writes a file beside path, whole and on disk, to take path's place, and returns
// its name and what it is. With like, the file gets that file's owner, or the staging
// fails: a configuration does not change hands for being edited.
func stage(path string, content io.Reader, mode fs.FileMode, like fs.FileInfo) (string, fs.FileInfo, error) {
	tmp, err := os.CreateTemp(filepath.Dir(path), "."+filepath.Base(path)+".*"+stagedSuffix)
	if err != nil {
		return "", nil, err
	}
	fail := func(err error) (string, fs.FileInfo, error) {
		tmp.Close()
		os.Remove(tmp.Name())
		return "", nil, err
	}
	if _, err := io.Copy(tmp, content); err != nil {
		return fail(err)
	}
	if err := tmp.Chmod(mode); err != nil {
		return fail(err)
	}
	if like != nil {
		if want, ok := like.Sys().(*syscall.Stat_t); ok {
			info, err := tmp.Stat()
			if err != nil {
				return fail(err)
			}
			if have, ok := info.Sys().(*syscall.Stat_t); ok && (have.Uid != want.Uid || have.Gid != want.Gid) {
				if err := tmp.Chown(int(want.Uid), int(want.Gid)); err != nil {
					return fail(fmt.Errorf("it belongs to %d:%d, and what the agent writes would not: %w", want.Uid, want.Gid, err))
				}
			}
		}
	}
	if err := tmp.Sync(); err != nil {
		return fail(err)
	}
	made, err := tmp.Stat()
	if err != nil {
		return fail(err)
	}
	if err := tmp.Close(); err != nil {
		os.Remove(tmp.Name())
		return "", nil, err
	}
	return tmp.Name(), made, nil
}

// staleAfter is how long a staged file has to have been left alone before it is swept.
var staleAfter = time.Minute

// sweepStaged removes what a process that stopped in the middle of a replacement left in
// a directory. Not what was touched in any way in the last minute: that may be on its way
// into place, or a file that was taken out of a configuration's place a moment ago.
func sweepStaged(dir string) {
	entries, err := os.ReadDir(dir)
	if err != nil {
		return
	}
	for _, e := range entries {
		if !strings.HasPrefix(e.Name(), ".") || !strings.HasSuffix(e.Name(), stagedSuffix) {
			continue
		}
		if info, err := e.Info(); err == nil && time.Since(changedAt(info)) > staleAfter {
			os.Remove(filepath.Join(dir, e.Name()))
		}
	}
}

// syncDir puts a directory's entries on disk, so that what was put into it is there after
// the host lost power. The binary needs that before a chain names it, and the chains before
// the binary goes. A chain that lost its entry that way gets it back when the agent starts.
func syncDir(dir string) error {
	d, err := os.Open(dir)
	if err != nil {
		return err
	}
	defer d.Close()
	return d.Sync()
}

// errNoConfiguration says the node's CNI has not written its configuration yet.
var errNoConfiguration = errors.New("no CNI configuration yet")

// chainFile is the configuration the runtime uses: the first by name among the files of
// the directory that it takes for one.
func chainFile(dir string) (string, error) {
	entries, err := os.ReadDir(dir)
	if errors.Is(err, os.ErrNotExist) {
		return "", fmt.Errorf("%w: there is no %s", errNoConfiguration, dir)
	}
	if err != nil {
		return "", err
	}
	var names []string
	for _, e := range entries {
		if !e.IsDir() && confExtensions[filepath.Ext(e.Name())] {
			names = append(names, e.Name())
		}
	}
	if len(names) == 0 {
		return "", fmt.Errorf("%w in %s", errNoConfiguration, dir)
	}
	sort.Strings(names)
	if filepath.Ext(names[0]) != ".conflist" {
		return "", fmt.Errorf("the node's CNI configuration %s is a single plugin, not a chain one can be added to", names[0])
	}
	return filepath.Join(dir, names[0]), nil
}

// readConf reads a configuration whole: the file of that name itself. Where a link of the
// name leads, seen from the agent, need not be where it leads on the host.
func readConf(path string) ([]byte, fs.FileInfo, error) {
	f, err := os.OpenFile(path, os.O_RDONLY|syscall.O_NOFOLLOW|syscall.O_NONBLOCK, 0)
	if err != nil {
		return nil, nil, err
	}
	defer f.Close()
	info, err := f.Stat()
	if err != nil {
		return nil, nil, err
	}
	if !info.Mode().IsRegular() {
		return nil, nil, errors.New("it is not a regular file")
	}
	conf, err := io.ReadAll(io.LimitReader(f, maxConf+1))
	if err != nil {
		return nil, nil, err
	}
	if len(conf) > maxConf {
		return nil, nil, fmt.Errorf("it is larger than %d bytes", maxConf)
	}
	return conf, info, nil
}

var (
	// betweenLooks, beforeExchange and beforeReturn stand in tests for the moments in which
	// a configuration's owner must not write and may: between the two reads of it, between
	// reading it and putting another in its place, and between finding that it was written
	// and putting it back.
	betweenLooks   = func() {}
	beforeExchange = func() {}
	beforeReturn   = func() {}
	// How long a configuration its owner is writing is given to be all there.
	settlePatience = 5 * time.Second
	// How many times in a row a configuration is edited anew because its owner wrote it
	// meanwhile.
	exchangeRounds = 4
)

// What a file that was taken out of a configuration's place is called when there is no
// telling any more whether it or the file in place is the newer one. It stays for a
// person to look at: nothing here reads, sweeps or overwrites it.
const keptSuffix = ".fqdn-egress-kept"

// rewrite puts what edit makes of a configuration in its place, unless that is what it is,
// and reports whether it did.
//
// The CNI that owns the file may write it at any time, into the file that is there, and
// not in one step. So the file is read once it is all there (whole), and the new file and
// the one in place change places in one step (replace): what was in place at that instant
// is at hand under the other name. If it is not the file that was read, as it was read,
// its owner wrote it in between, or is writing it: it goes back to its place as it is, and
// the edit starts over from what it holds then.
//
// edit is also shown every whole configuration that was read and was another at the next
// look: it was there for a runtime to read, if only for a moment, and the removal goes by
// what it has seen at all.
//
// What is left is the instant in which the owner has found the file by its name and not
// yet emptied it: a write that begins right there goes into a file that was compared
// already. The VPC CNI writes its configuration once each time it starts, the same words
// unless its own settings changed, and what it writes at its next start puts that right.
func rewrite(file string, edit func([]byte) ([]byte, bool, error)) (bool, error) {
	glimpse := func(conf []byte) { _, _, _ = edit(conf) }
	for round := 0; round < exchangeRounds; round++ {
		// A name that leads elsewhere is neither read as if it were the file nor replaced
		// by one: what the agent finds behind a link need not be what the host finds, and
		// whoever made the link would go on writing where it leads.
		if named, err := os.Lstat(file); err != nil {
			return false, err
		} else if !named.Mode().IsRegular() {
			return false, errors.New("it is not a regular file (a link?): the agent cannot read it as the host does, and does not edit it in place")
		}
		conf, info, err := whole(file, glimpse)
		if err != nil {
			return false, err
		}
		out, changed, err := edit(conf)
		if err != nil || !changed {
			return false, err
		}
		if len(out) > maxConf {
			return false, fmt.Errorf("with the change it would be larger than %d bytes", maxConf)
		}
		done, err := replace(file, known{conf: conf, info: info, read: true}, out)
		if err != nil || done {
			return done, err
		}
	}
	return false, errors.New("its owner wrote it each time it was about to be replaced")
}

// known is a file as it was seen: which file, and what it held.
type known struct {
	conf []byte
	info fs.FileInfo
	read bool // whether it could be read: what could not be is not the same as anything
}

// see is what a name leads to now.
func see(path string) known {
	info, err := os.Lstat(path)
	if err != nil || !info.Mode().IsRegular() {
		return known{info: info}
	}
	conf, _, err := readConf(path)
	return known{conf: conf, info: info, read: err == nil}
}

// is reports whether a file is the very one that was seen before, untouched: the same file,
// of the same mode and owner, last written at the same time, holding the same bytes.
func (k known) is(now known) bool {
	if !k.read || !now.read || !os.SameFile(k.info, now.info) || k.info.Mode() != now.info.Mode() || !k.info.ModTime().Equal(now.info.ModTime()) {
		return false
	}
	was, ok := k.info.Sys().(*syscall.Stat_t)
	is, also := now.info.Sys().(*syscall.Stat_t)
	if ok != also || ok && (was.Uid != is.Uid || was.Gid != is.Gid) {
		return false
	}
	return bytes.Equal(k.conf, now.conf)
}

// replace puts out in the place of a configuration that was read (was), and reports
// whether it did. It did not if the file was written, changed or replaced since it was
// read: then the file that was in place is in place again, as it is.
//
// The file with out and the one in place change places, and what came out is looked at. If
// it is the file that was read, untouched, it is done with and deleted. If not, it goes
// back to its place in a second exchange, and what comes out then should be the agent's
// own edit, untouched, which is deleted. So the agent deletes two files only: the one it
// read, unchanged since, and its own.
//
// What comes out of the second exchange may not be the edit: somebody wrote into the
// agent's file, or put another in its place, in the instant it was in place. Then two
// writers were at it at once, each with a file of its own, and nothing says which of the
// two is the newer. Both stay: one is in place, the other is put aside (keep).
func replace(file string, was known, out []byte) (bool, error) {
	tmp, made, err := stage(file, bytes.NewReader(out), was.info.Mode().Perm(), was.info)
	if err != nil {
		return false, err
	}
	edit := known{conf: out, info: made, read: true}
	beforeExchange()
	if err := exchange(tmp, file); err != nil {
		os.Remove(tmp)
		return false, fmt.Errorf("putting it in place: %w", err)
	}
	if was.is(see(tmp)) {
		os.Remove(tmp)
		return true, nil
	}
	beforeReturn()
	if err := exchange(tmp, file); err != nil {
		// Not %w: whatever this is, it is not "the configuration is gone".
		return false, keep(tmp, file, fmt.Sprintf("it was written while it was being replaced, and could not be put back (%v)", err))
	}
	if edit.is(see(tmp)) {
		os.Remove(tmp)
		return false, nil
	}
	return false, keep(tmp, file, "it was written by two at once while it was being replaced, and there is no telling which was the later")
}

// keep puts aside a file that was taken out of a configuration's place and is somebody's
// words: under a name of its own beside the configuration, never over a file that was put
// aside before. It returns the error to report, which says where the file is.
func keep(tmp, file, why string) error {
	for n := 1; n <= 99; n++ {
		kept := fmt.Sprintf("%s.%d%s", file, n, keptSuffix)
		err := renameNew(tmp, kept)
		if err == nil {
			return fmt.Errorf("%s: what was in its place and is not now is in %s, for a person to compare with it", why, kept)
		}
		if !errors.Is(err, os.ErrExist) {
			break
		}
	}
	return fmt.Errorf("%s: what was in its place and is not now could not be put aside, and is in %s until the agent sweeps that name, a minute after it was last touched", why, tmp)
}

// whole returns what a configuration holds once it is all there. Its owner empties the
// file as it opens it and fills it a moment later, and nothing short of all of a JSON text
// is one: a file that is none is being written, and is read again until it is one. On a
// node that has just joined that is the usual way to find it: the file's appearing is
// what the installer was waiting for. It is read twice, since a read that fell across a
// write can hold the beginning of one text and the end of another, and will hardly do so
// twice the same way; what is put in place of such a read is taken back out by the check
// after the exchange. Two reads that differ are both shown to glimpse where they are whole
// texts: each was there to be read. A file that stays half written is left for the next
// look.
func whole(path string, glimpse func([]byte)) ([]byte, fs.FileInfo, error) {
	deadline := time.Now().Add(settlePatience)
	for {
		conf, info, err := readConf(path)
		if err != nil {
			return nil, nil, err
		}
		if json.Valid(conf) {
			betweenLooks()
			again, _, err := readConf(path)
			if err == nil && bytes.Equal(again, conf) {
				return conf, info, nil
			}
			glimpse(conf)
			if err == nil && json.Valid(again) {
				glimpse(again)
			}
		}
		if time.Now().After(deadline) {
			return nil, nil, errors.New("it is not JSON: half written, or not a configuration at all")
		}
		time.Sleep(10 * time.Millisecond)
	}
}

// parse reads a configuration that is whole.
func parse(conf []byte) (map[string]any, []any, error) {
	dec := json.NewDecoder(bytes.NewReader(conf))
	dec.UseNumber()
	var doc map[string]any
	if err := dec.Decode(&doc); err != nil {
		return nil, nil, fmt.Errorf("it is not a JSON object: %w", err)
	}
	// A network can have all its plugins in files of their own, and none here.
	listed, has := doc["plugins"]
	if !has {
		return doc, nil, nil
	}
	plugins, ok := listed.([]any)
	if !ok {
		return nil, nil, errors.New("its plugins are no list")
	}
	return doc, plugins, nil
}

// typeOf is the plugin an entry of a chain names, the way the runtime reads it: its JSON
// decoder takes the key in any case. An entry that says it under more than one key names
// whichever the decoder comes to last, and no telling which here: clear is false.
func typeOf(plugin any) (name string, clear bool) {
	m, _ := plugin.(map[string]any)
	keys := 0
	for k, v := range m {
		if strings.EqualFold(k, "type") {
			name, _ = v.(string)
			keys++
		}
	}
	return name, keys <= 1
}

// errUnclear says an entry of a chain cannot be told from the plugin's, or from the VPC
// CNI's: nothing is taken out of such a chain, and nothing put in.
var errUnclear = errors.New("an entry of its chain has its type under more than one key, and may be any of them")

func render(doc map[string]any) ([]byte, error) {
	var out bytes.Buffer
	enc := json.NewEncoder(&out)
	enc.SetEscapeHTML(false)
	enc.SetIndent("", "  ")
	if err := enc.Encode(doc); err != nil {
		return nil, err
	}
	return out.Bytes(), nil
}

// withPlugin returns the configuration with entry as the last plugin of its chain, and
// whether that is a change. Everything else in it stays as it is.
func withPlugin(conf []byte, entry map[string]any) ([]byte, bool, error) {
	doc, plugins, err := parse(conf)
	if err != nil {
		return nil, false, err
	}
	mine, _ := entry["type"].(string)
	aws, kept := false, make([]any, 0, len(plugins)+1)
	for _, p := range plugins {
		name, clear := typeOf(p)
		if !clear {
			return nil, false, errUnclear
		}
		if name == mine {
			continue
		}
		aws = aws || name == awsType
		kept = append(kept, p)
	}
	if !aws {
		return nil, false, fmt.Errorf("its chain has no %s plugin: this plugin follows the AWS VPC CNI's and no other", awsType)
	}
	last := len(plugins) - 1
	if len(kept) == last && reflect.DeepEqual(plugins[last], any(entry)) {
		return conf, false, nil
	}
	doc["plugins"] = append(kept, entry)
	out, err := render(doc)
	return out, true, err
}

// withoutPlugin returns the configuration without the plugin, and whether that is a change.
func withoutPlugin(conf []byte) ([]byte, bool, error) {
	doc, plugins, err := parse(conf)
	if err != nil {
		return nil, false, err
	}
	kept := make([]any, 0, len(plugins))
	for _, p := range plugins {
		name, clear := typeOf(p)
		if !clear {
			return nil, false, errUnclear
		}
		if name != Type {
			kept = append(kept, p)
		}
	}
	if len(kept) == len(plugins) {
		return conf, false, nil
	}
	doc["plugins"] = kept
	out, err := render(doc)
	return out, true, err
}

// unchain takes the plugin's entry out of every chain of a directory that holds it. It
// returns the files the plugin may have been named in at any look (seen), whoever took
// the entry out in the end, since its owner may have in the same instant, and those it
// took the entry out of itself (taken). A chain that cannot be read may hold it, and so
// may the files a chain's network takes plugins from besides: those are errors.
func unchain(confDir string) (seen, taken []string, err error) {
	entries, err := os.ReadDir(confDir)
	if err != nil && !errors.Is(err, os.ErrNotExist) {
		return nil, nil, err
	}
	for _, e := range entries {
		// Only a chain can hold it, and a directory is none, whatever it is called.
		if e.IsDir() || filepath.Ext(e.Name()) != ".conflist" {
			continue
		}
		path := filepath.Join(confDir, e.Name())
		var (
			saw  bool
			last []byte
		)
		took, err := rewrite(path, func(conf []byte) ([]byte, bool, error) {
			out, changed, err := withoutPlugin(conf)
			// What cannot be told may have held it, and so may the files that the network
			// of this very text takes plugins from.
			named, doubt := beside(path, conf)
			saw = saw || changed || err != nil || named != "" || doubt != nil
			last = conf
			return out, changed, err
		})
		if saw {
			seen = append(seen, path)
		}
		if took {
			taken = append(taken, path)
		}
		// Gone since the directory was listed.
		if errors.Is(err, os.ErrNotExist) {
			continue
		}
		if err != nil {
			return seen, taken, fmt.Errorf("%s: %w", path, err)
		}
		if named, err := beside(path, last); err != nil {
			return seen, taken, fmt.Errorf("%s: %w", path, err)
		} else if named != "" {
			return seen, taken, fmt.Errorf("%s: its network takes the plugin from %s, a file the agent does not write", path, named)
		}
	}
	return seen, taken, nil
}

// beside returns a file that names the plugin among those the runtime adds to a chain from
// outside it: the *.conf files in a directory of the network's name beside the chain,
// each a plugin's configuration by itself, unless the chain says that it is all there is.
// The runtime's own reader says what the network is called and whether that is so; what
// that reader does not take, the runtime loads nothing for. The agent puts nothing into
// such a directory and takes nothing out. What cannot be read there, or is reached through
// a link, may name the plugin: that is an error.
func beside(chain string, conf []byte) (string, error) {
	network, err := libcni.NetworkConfFromBytes(conf)
	if err != nil || network.LoadOnlyInlinedPlugins {
		return "", nil
	}
	dir := filepath.Join(filepath.Dir(chain), network.Name)
	info, err := os.Lstat(dir)
	if errors.Is(err, os.ErrNotExist) {
		return "", nil
	}
	if err != nil {
		return "", err
	}
	if !info.IsDir() {
		return "", fmt.Errorf("%s, where the runtime looks for more plugins of the network, is no directory of its own (a link?): no telling from here what is in it", dir)
	}
	entries, err := os.ReadDir(dir)
	if err != nil {
		return "", err
	}
	for _, e := range entries {
		// As the runtime: files of that ending, and no directories.
		if e.IsDir() || filepath.Ext(e.Name()) != ".conf" {
			continue
		}
		file := filepath.Join(dir, e.Name())
		plugin, _, err := readConf(file)
		if err != nil {
			return "", fmt.Errorf("%s: %w", file, err)
		}
		var entry map[string]any
		if err := json.Unmarshal(plugin, &entry); err != nil {
			return "", fmt.Errorf("%s: %w", file, err)
		}
		if name, clear := typeOf(entry); name == Type || !clear {
			return file, nil
		}
	}
	return "", nil
}

// Remove takes the plugin off a node: its entry out of every chain that holds it, then its
// binary and what is left in the directory the agent and the plugin shared. It returns
// what it removed.
//
// A chain that names a binary that is not there fails the pods it is run for, and a
// runtime that read the chain a moment ago may still be working through it for some pod:
// it looks for each plugin's binary when it gets to it. So the binary goes only once no
// chain has named it for as long as grace, and stays, which is an error, with any doubt
// before that: a chain that cannot be read, an entry that came back while the time
// passed, ctx ending first. That makes a missing binary unlikely, not impossible: a
// sandbox that was longer than grace on its way through the plugins before this one fails,
// and the kubelet makes it again with the chain of then. What an earlier Remove left
// undone is done by the next.
func Remove(ctx context.Context, binDir, confDir, runDir string, grace time.Duration) (removed []string, err error) {
	sweepStaged(confDir)
	sweepStaged(binDir)
	_, taken, err := unchain(confDir)
	for _, file := range taken {
		removed = append(removed, "the entry in "+file)
	}
	if err != nil {
		return removed, fmt.Errorf("the plugin's binary stays while a chain may name it: %w", err)
	}
	var paths []string
	binary := filepath.Join(binDir, Type)
	if _, err := os.Lstat(binary); err == nil {
		select {
		case <-ctx.Done():
			return removed, fmt.Errorf("the plugin's binary stays: stopped before its chains had been without it for %s", grace)
		case <-time.After(grace):
		}
		// What took the entry out may not be the only one that writes there.
		seen, taken, err := unchain(confDir)
		for _, file := range taken {
			removed = append(removed, "the entry in "+file+", which was there again")
		}
		if err != nil {
			return removed, fmt.Errorf("the plugin's binary stays while a chain may name it: %w", err)
		}
		if len(seen) > 0 {
			return removed, errors.New("the plugin's binary stays: its entry came back while its chains were waited out")
		}
		if ctx.Err() != nil {
			return removed, errors.New("the plugin's binary stays: stopped before it could go")
		}
		// The chains' directory is on disk as it is now before the binary goes: after a
		// power cut, a chain the agent took the entry out of must not come back with it and
		// find no binary. That holds for what the agent changed; what others wrote there
		// is as durable as they made it.
		if err := syncDir(confDir); err != nil && !errors.Is(err, os.ErrNotExist) {
			return removed, fmt.Errorf("the plugin's binary stays: %w", err)
		}
		paths = append(paths, binary)
	} else if !errors.Is(err, os.ErrNotExist) {
		return removed, err
	}
	// A binary that was not there when this began is not waited for and not taken: whoever
	// put it there since may have a chain that names it.
	var errs []error
	if runDir != "" {
		for _, name := range []string{SocketFile, AliveFile, MissedFile} {
			paths = append(paths, filepath.Join(runDir, name))
		}
	}
	for _, path := range paths {
		switch err := os.Remove(path); {
		case err == nil:
			removed = append(removed, path)
		case !errors.Is(err, os.ErrNotExist):
			errs = append(errs, err)
		}
	}
	return removed, errors.Join(errs...)
}

// Remover takes the plugin off a node for an agent that goes on without it, and keeps at
// it until it is off.
type Remover struct {
	BinDir  string
	ConfDir string
	RunDir  string
	// Grace is how long the binary stays after its entry left the chains.
	Grace time.Duration
	Log   *slog.Logger

	mu      sync.Mutex
	off     bool
	problem string

	// retry is the time between two attempts. Zero is the default; tests shorten it.
	retry time.Duration
}

// Removed reports whether the plugin is off the node, or else why it is not yet.
func (r *Remover) Removed() (bool, string) {
	r.mu.Lock()
	defer r.mu.Unlock()
	if r.off {
		return true, ""
	}
	if r.problem == "" {
		return false, "it is being taken off"
	}
	return false, r.problem
}

// Run returns when the plugin is off the node, or ctx ends.
func (r *Remover) Run(ctx context.Context) {
	for {
		removed, err := Remove(ctx, r.BinDir, r.ConfDir, r.RunDir, r.Grace)
		for _, what := range removed {
			r.Log.Info("took the CNI plugin off the node", "removed", what)
		}
		r.mu.Lock()
		said := r.problem
		r.off, r.problem = err == nil, ""
		if err != nil {
			r.problem = err.Error()
		}
		r.mu.Unlock()
		if err == nil {
			r.Log.Info("the CNI plugin is off the node")
			return
		}
		if ctx.Err() != nil {
			return
		}
		if err.Error() != said {
			r.Log.Warn("the CNI plugin is not off the node yet, and that is tried again", "error", err)
		}
		retry := r.retry
		if retry == 0 {
			retry = 5 * time.Second
		}
		select {
		case <-ctx.Done():
			return
		case <-time.After(retry):
		}
	}
}
