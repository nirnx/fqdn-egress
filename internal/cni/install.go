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
	size int64
	time time.Time
	mode fs.FileMode
}

func stampOf(info fs.FileInfo) stamp { return stamp{info.Size(), info.ModTime(), info.Mode()} }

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
	sweepStaged(i.BinDir)
	sweepStaged(i.ConfDir)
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
	wrote, err := rewrite(file, func(conf []byte) ([]byte, bool, error) { return withPlugin(conf, entry) })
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
	if info, err := os.Stat(dst); err == nil && i.binary != (stamp{}) && stampOf(info) == i.binary {
		return nil
	}
	same, err := sameFile(i.Plugin, dst)
	if err != nil {
		return err
	}
	if !same {
		src, err := os.Open(i.Plugin)
		if err != nil {
			return err
		}
		defer src.Close()
		// Renamed into place: a plugin that is running goes on with the file it started
		// from, and no start finds half a binary.
		tmp, err := stage(dst, src, 0o755, nil)
		if err != nil {
			return err
		}
		if err := os.Rename(tmp, dst); err != nil {
			os.Remove(tmp)
			return err
		}
		if err := syncDir(i.BinDir); err != nil {
			return err
		}
		i.Log.Info("installed the CNI plugin's binary", "path", dst)
	}
	info, err := os.Stat(dst)
	if err != nil {
		return err
	}
	i.binary = stampOf(info)
	return nil
}

// sameFile reports whether b is a's bytes and may be run.
func sameFile(a, b string) (bool, error) {
	ia, err := os.Stat(a)
	if err != nil {
		return false, err
	}
	ib, err := os.Stat(b)
	if errors.Is(err, os.ErrNotExist) {
		return false, nil
	}
	if err != nil {
		return false, err
	}
	if ia.Size() != ib.Size() || ib.Mode().Perm() != 0o755 {
		return false, nil
	}
	sa, err := sum(a)
	if err != nil {
		return false, err
	}
	sb, err := sum(b)
	if err != nil {
		return false, err
	}
	return sa == sb, nil
}

func sum(path string) ([sha256.Size]byte, error) {
	var out [sha256.Size]byte
	f, err := os.Open(path)
	if err != nil {
		return out, err
	}
	defer f.Close()
	h := sha256.New()
	if _, err := io.Copy(h, f); err != nil {
		return out, err
	}
	copy(out[:], h.Sum(nil))
	return out, nil
}

// stage writes a file beside path, whole and on disk, to take path's place, and returns
// its name. With like, the file gets that file's owner, or the staging fails: a
// configuration does not change hands for being edited.
func stage(path string, content io.Reader, mode fs.FileMode, like fs.FileInfo) (string, error) {
	tmp, err := os.CreateTemp(filepath.Dir(path), "."+filepath.Base(path)+".*"+stagedSuffix)
	if err != nil {
		return "", err
	}
	fail := func(err error) (string, error) {
		tmp.Close()
		os.Remove(tmp.Name())
		return "", err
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
	if err := tmp.Close(); err != nil {
		os.Remove(tmp.Name())
		return "", err
	}
	return tmp.Name(), nil
}

// sweepStaged removes what a process that stopped in the middle of a replacement left in
// a directory. Not what is a minute old or less: that may be another's, on its way.
func sweepStaged(dir string) {
	entries, err := os.ReadDir(dir)
	if err != nil {
		return
	}
	for _, e := range entries {
		if !strings.HasPrefix(e.Name(), ".") || !strings.HasSuffix(e.Name(), stagedSuffix) {
			continue
		}
		if info, err := e.Info(); err == nil && time.Since(info.ModTime()) > time.Minute {
			os.Remove(filepath.Join(dir, e.Name()))
		}
	}
}

// syncDir puts a directory's entries on disk, so that what was put into it is there after
// the host lost power.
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

// readConf reads a configuration whole.
func readConf(path string) ([]byte, fs.FileInfo, error) {
	f, err := os.Open(path)
	if err != nil {
		return nil, nil, err
	}
	defer f.Close()
	info, err := f.Stat()
	if err != nil {
		return nil, nil, err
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
	// beforeExchange stands in tests for the moment between reading a configuration and
	// putting another in its place, which is when its owner must not write and may.
	beforeExchange = func() {}
	// How long a file that was taken out of its place while its owner was writing it is
	// given to become a whole configuration.
	settlePatience = 5 * time.Second
	// How many times in a row a configuration is put in place of one that turned out to
	// have been written meanwhile.
	exchangeRounds = 4
)

// rewrite puts what edit makes of a configuration in its place, unless that is what it is,
// and reports whether it wrote.
//
// The CNI that owns the file may write it at any time, into the file that is there, and
// not in one step. A file that cannot be read as JSON is half written and is left for the
// next look. And nothing its owner writes is lost: the new file and the one in place
// change places in one step, so what was in place at that instant, whatever it was by
// then, is at hand under the other name. If it is not what was read, its owner wrote it
// in between (or is still writing: a writer that had it open goes on in the same file):
// then that is the newest there is, and once it is whole it is edited and put in place in
// its turn.
func rewrite(file string, edit func([]byte) ([]byte, bool, error)) (wrote bool, err error) {
	conf, info, err := readConf(file)
	if err != nil {
		return false, err
	}
	out, changed, err := edit(conf)
	if err != nil || !changed {
		return false, err
	}
	// expect is what the file in place holds, as far as is known here. failed is what
	// edit made of something that had to be put in place all the same.
	var failed error
	expect := conf
	for round := 0; round < exchangeRounds; round++ {
		tmp, err := stage(file, bytes.NewReader(out), info.Mode().Perm(), info)
		if err != nil {
			return wrote, err
		}
		beforeExchange()
		if err := exchange(tmp, file); err != nil {
			os.Remove(tmp)
			return wrote, fmt.Errorf("putting it in place: %w", err)
		}
		wrote = true
		// tmp is now the file that was in place.
		was, err := settled(tmp, expect)
		os.Remove(tmp)
		if err != nil {
			return wrote, fmt.Errorf("its owner wrote it while it was being replaced, and what it wrote is lost until it writes again: %w", err)
		}
		if bytes.Equal(was, expect) {
			if err := syncDir(filepath.Dir(file)); err != nil {
				return wrote, err
			}
			return wrote, failed
		}
		expect = out
		// Whatever edit makes of it, it goes in place: it is the owner's last word.
		if out, _, failed = edit(was); failed != nil {
			out = was
		}
	}
	return wrote, errors.New("its owner wrote it each time it was replaced")
}

// settled returns what a file that was taken out of its place holds once nobody writes it
// any more. That is at once if it holds what it is expected to. Otherwise its owner wrote
// it, and may not be done: it truncated the file as it opened it, and what is not a whole
// configuration yet is none, since nothing short of all of a JSON text is one.
func settled(path string, expect []byte) ([]byte, error) {
	deadline := time.Now().Add(settlePatience)
	for {
		conf, _, err := readConf(path)
		if err != nil {
			return nil, err
		}
		if bytes.Equal(conf, expect) {
			return conf, nil
		}
		_, _, err = parse(conf)
		if err == nil {
			return conf, nil
		}
		if time.Now().After(deadline) {
			return nil, err
		}
		time.Sleep(20 * time.Millisecond)
	}
}

func parse(conf []byte) (map[string]any, []any, error) {
	dec := json.NewDecoder(bytes.NewReader(conf))
	dec.UseNumber()
	var doc map[string]any
	if err := dec.Decode(&doc); err != nil {
		return nil, nil, fmt.Errorf("not JSON (half written?): %w", err)
	}
	if _, err := dec.Token(); err != io.EOF {
		return nil, nil, errors.New("not JSON: something follows the configuration")
	}
	plugins, ok := doc["plugins"].([]any)
	if !ok {
		return nil, nil, errors.New("it has no list of plugins")
	}
	return doc, plugins, nil
}

func typeOf(plugin any) string {
	m, _ := plugin.(map[string]any)
	t, _ := m["type"].(string)
	return t
}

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
		switch typeOf(p) {
		case mine:
			continue
		case awsType:
			aws = true
		}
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
		if typeOf(p) != Type {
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

// How long a chain that cannot be read is given to become one that can.
var unchainPatience = 2 * time.Second

// unchain takes the plugin's entry out of every chain of a directory that holds it, and
// returns the files it was in. A chain that cannot be read may hold it: that is an error.
func unchain(ctx context.Context, confDir string) ([]string, error) {
	entries, err := os.ReadDir(confDir)
	if err != nil && !errors.Is(err, os.ErrNotExist) {
		return nil, err
	}
	var from []string
	for _, e := range entries {
		// Only a chain can hold it.
		if e.IsDir() || filepath.Ext(e.Name()) != ".conflist" {
			continue
		}
		file := filepath.Join(confDir, e.Name())
		// Its owner may be writing it: again after a moment, for a while.
		wrote, err := rewrite(file, withoutPlugin)
		for until := time.Now().Add(unchainPatience); err != nil && time.Now().Before(until) && ctx.Err() == nil; {
			time.Sleep(50 * time.Millisecond)
			var again bool
			again, err = rewrite(file, withoutPlugin)
			wrote = wrote || again
		}
		if wrote {
			from = append(from, file)
		}
		if err != nil && !errors.Is(err, os.ErrNotExist) {
			return from, fmt.Errorf("%s: %w", file, err)
		}
	}
	return from, nil
}

// Remove takes the plugin off a node: its entry out of every chain that holds it, then its
// binary and what is left in the directory the agent and the plugin shared. It returns
// what it removed.
//
// The binary goes only once no chain has named it for as long as grace. A chain that names
// a binary that is not there fails every pod of the node, and a runtime that read the chain
// a moment ago may still be working through it for some pod, and looks for each plugin's
// binary when it gets to it. So with any doubt the binary stays, and that is an error: a
// chain that cannot be read, an entry that came back while the time passed, ctx ending
// before it has. What an earlier Remove left undone is done by the next.
func Remove(ctx context.Context, binDir, confDir, runDir string, grace time.Duration) (removed []string, err error) {
	sweepStaged(confDir)
	sweepStaged(binDir)
	from, err := unchain(ctx, confDir)
	for _, file := range from {
		removed = append(removed, "the entry in "+file)
	}
	if err != nil {
		return removed, fmt.Errorf("the plugin's binary stays while a chain may name it: %w", err)
	}
	binary := filepath.Join(binDir, Type)
	if _, err := os.Lstat(binary); err == nil {
		select {
		case <-ctx.Done():
			return removed, fmt.Errorf("the plugin's binary stays: stopped before its chains had been without it for %s", grace)
		case <-time.After(grace):
		}
		// What took the entry out may not be the only one that writes there.
		again, err := unchain(ctx, confDir)
		for _, file := range again {
			removed = append(removed, "the entry in "+file+", which was there again")
		}
		if err != nil {
			return removed, fmt.Errorf("the plugin's binary stays while a chain may name it: %w", err)
		}
		if len(again) > 0 {
			return removed, errors.New("the plugin's binary stays: its entry came back while its chains were waited out")
		}
	} else if !errors.Is(err, os.ErrNotExist) {
		return removed, err
	}
	var errs []error
	paths := []string{binary}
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
