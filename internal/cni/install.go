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
	"sync"
	"syscall"
	"time"
)

// The plugin of the AWS VPC CNI. This plugin only ever follows it: what it waits for are
// programs that go in front of that CNI's policy agent, and no other CNI's.
const awsType = "aws-cni"

// What the runtime takes for a CNI configuration, by the file's extension.
var confExtensions = map[string]bool{".conf": true, ".conflist": true, ".json": true}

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
	// Changed, if set before Run, is called whenever the plugin gets into the node's CNI
	// configuration or drops out of it.
	Changed func()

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

// Installed reports whether the plugin is in the node's CNI configuration now, and in
// which file, or else why it is not.
func (i *Installer) Installed() (bool, string) {
	i.mu.Lock()
	defer i.mu.Unlock()
	if i.file != "" {
		return true, i.file
	}
	return false, i.problem
}

// Run installs the plugin and keeps it installed until ctx ends. It leaves the plugin in
// place then: pods that start while the next agent is on its way wait for it.
func (i *Installer) Run(ctx context.Context) {
	var (
		changes <-chan struct{}
		stop    = func() {}
		watched fs.FileInfo
	)
	defer func() { stop() }()
	for {
		// The directory as it is now. One that was made after the agent started, or that
		// took another's place, is the one to watch from here on.
		if info, err := os.Stat(i.ConfDir); err != nil || watched == nil || !os.SameFile(info, watched) {
			stop()
			changes, stop, watched = nil, func() {}, nil
			if err == nil {
				if changes, stop = i.watch(); changes != nil {
					watched = info
				}
			}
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
			case <-changes:
			default:
			}
			continue
		}
		timer := time.NewTimer(every)
		select {
		case <-ctx.Done():
			timer.Stop()
			return
		case <-changes:
			timer.Stop()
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
	was := i.file
	i.file, i.problem = file, ""
	if err != nil {
		i.file, i.problem = "", err.Error()
	}
	say := i.file + "\x00" + i.problem
	said := i.said
	i.said = say
	i.mu.Unlock()
	if (was == "") != (file == "") && i.Changed != nil {
		i.Changed()
	}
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
		syncDir(i.BinDir)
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

// stage writes a file beside path, whole and on disk, to be renamed into path's place, and
// returns its name. The name is nothing a runtime takes for a CNI configuration or a
// plugin. With like, the file gets that file's owner, or the staging fails: a
// configuration does not change hands for being edited.
func stage(path string, content io.Reader, mode fs.FileMode, like fs.FileInfo) (string, error) {
	tmp, err := os.CreateTemp(filepath.Dir(path), "."+filepath.Base(path)+".*.fqdn-egress-tmp")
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

// syncDir puts a directory's entries on disk, so that what was renamed into it is there
// after the host lost power. Where that cannot be done there is nothing more to do.
func syncDir(dir string) {
	if d, err := os.Open(dir); err == nil {
		_ = d.Sync()
		d.Close()
	}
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

// errChanged says a configuration was written by someone else while it was being edited.
var errChanged = errors.New("it was written again meanwhile")

// beforeRename stands in tests for the moment between the last look at a configuration
// and its replacement, which is when its owner must not write and may.
var beforeRename = func() {}

// rewrite replaces a configuration by what edit makes of it, unless that is what it is,
// and reports whether it wrote.
//
// The CNI that owns the file may write it at any time, into the file that is there and not
// in one step. So a file that cannot be read as JSON is half written and is left for the
// next look, and so is one that changed between being read and being replaced. The
// replacement is staged before that last look, so that only the rename follows it. What
// the owner writes in the instant between the two goes into a file that is in the
// directory no more: it is still open here, is seen to have changed, and is edited and put
// in place in its turn.
func rewrite(file string, edit func([]byte) ([]byte, bool, error)) (wrote bool, err error) {
	src, err := os.Open(file)
	if err != nil {
		return false, err
	}
	defer src.Close()
	read, err := src.Stat()
	if err != nil {
		return false, err
	}
	// What the path has to lead to for the replacement to go ahead: at first the file that
	// was read, later the one that was put in its place.
	inPlace := read
	for round := 0; ; round++ {
		conf, err := io.ReadAll(io.NewSectionReader(src, 0, 1<<20))
		if err != nil {
			return wrote, err
		}
		out, changed, err := edit(conf)
		if err != nil || !changed {
			return wrote, err
		}
		tmp, err := stage(file, bytes.NewReader(out), read.Mode().Perm(), read)
		if err != nil {
			return wrote, err
		}
		now, err := os.Stat(file)
		if err == nil && (!os.SameFile(inPlace, now) || stampOf(inPlace) != stampOf(now)) {
			err = errChanged
		}
		if err != nil {
			os.Remove(tmp)
			return wrote, err
		}
		beforeRename()
		if err := os.Rename(tmp, file); err != nil {
			os.Remove(tmp)
			return wrote, err
		}
		syncDir(filepath.Dir(file))
		wrote = true
		if inPlace, err = os.Stat(file); err != nil {
			return wrote, err
		}
		// The file that was read, as it is now. Nobody else can reach it any more, so once
		// it has stopped changing, it has for good.
		after, err := src.Stat()
		if err != nil {
			return wrote, err
		}
		if stampOf(after) == stampOf(read) {
			return wrote, nil
		}
		if round == 3 {
			return wrote, errChanged
		}
		// Its owner may still be writing: until it reads as a configuration, for a moment.
		for try := 0; try < 50; try++ {
			conf, err := io.ReadAll(io.NewSectionReader(src, 0, 1<<20))
			if err == nil {
				if _, _, err = parse(conf); err == nil {
					break
				}
			}
			time.Sleep(20 * time.Millisecond)
		}
		if read, err = src.Stat(); err != nil {
			return wrote, err
		}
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

// Remove takes the plugin off a node: its entry out of every chain that holds it, then,
// after grace, its binary and what is left of the directory the agent and the plugin
// shared. It returns what it removed.
//
// The binary goes only when no chain names it: one that could not be looked at may. And it
// goes later than the entry, because a runtime that read the chain a moment ago may still
// be working through it for some pod, and looks for each plugin's binary when it gets to
// it.
func Remove(binDir, confDir, runDir string, grace time.Duration) ([]string, error) {
	var removed []string
	entries, err := os.ReadDir(confDir)
	if err != nil && !errors.Is(err, os.ErrNotExist) {
		return nil, fmt.Errorf("the configurations in %s cannot be listed, so the plugin's binary stays: %w", confDir, err)
	}
	took := false
	for _, e := range entries {
		if e.IsDir() || filepath.Ext(e.Name()) != ".conflist" {
			continue
		}
		file := filepath.Join(confDir, e.Name())
		was := false
		edit := func(conf []byte) ([]byte, bool, error) {
			out, changed, err := withoutPlugin(conf)
			// A file that cannot be read and does not so much as mention the plugin is
			// nobody's to judge here.
			if err != nil && !bytes.Contains(conf, []byte("fqdn")) {
				return conf, false, nil
			}
			was = was || changed
			return out, changed, err
		}
		// The owner of the file may be writing it: again after a moment, and after two
		// seconds of that it is an error.
		_, err := rewrite(file, edit)
		for try := 0; err != nil && try < 20; try++ {
			time.Sleep(100 * time.Millisecond)
			_, err = rewrite(file, edit)
		}
		if err != nil {
			return removed, fmt.Errorf("%s: %w: the plugin's binary stays while a chain may name it", file, err)
		}
		if was {
			removed = append(removed, "the entry in "+file)
			took = true
		}
	}
	if took && grace > 0 {
		time.Sleep(grace)
	}
	var errs []error
	paths := []string{filepath.Join(binDir, Type)}
	if runDir != "" {
		for _, name := range []string{SocketFile, AliveFile, MissedFile, MissedFile + ".read"} {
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
