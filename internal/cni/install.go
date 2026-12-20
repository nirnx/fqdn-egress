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
}

// stamp is enough of a file to tell that it was not touched since it was last compared.
type stamp struct {
	size int64
	time time.Time
}

func stampOf(info fs.FileInfo) stamp { return stamp{info.Size(), info.ModTime()} }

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
	changes := watch(ctx, i.ConfDir, i.Log)
	// With the watch, the look every few seconds is for what the watch cannot see: the
	// binary, and a directory that was replaced as a whole.
	every := 5 * time.Second
	if changes == nil {
		every = time.Second
	}
	ticker := time.NewTicker(every)
	defer ticker.Stop()
	for {
		i.Ensure()
		select {
		case <-ctx.Done():
			return
		case <-changes:
		case <-ticker.C:
		}
	}
}

// Ensure puts the binary and the entry where they belong, if they are not there.
func (i *Installer) Ensure() {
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
	if say == said {
		return
	}
	if errors.Is(err, errNoConfiguration) {
		// As on every node that has just joined, until its CNI is up.
		i.Log.Info("the node has no CNI configuration yet: the CNI plugin goes into it when it appears", "confDir", i.ConfDir)
		return
	}
	if err != nil {
		i.Log.Warn("the CNI plugin is not in the node's CNI configuration: pods that start get their programs a moment after their interface appears, as without the plugin",
			"confDir", i.ConfDir, "error", err)
		return
	}
	i.Log.Info("the CNI plugin is in the node's CNI configuration", "file", file)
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
	err = rewrite(file, func(conf []byte) ([]byte, bool, error) { return withPlugin(conf, entry) })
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
		if err := replace(dst, src, 0o755); err != nil {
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
	if ia.Size() != ib.Size() || ib.Mode().Perm()&0o111 == 0 {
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

// replace writes a file beside path and renames it into path's place. The name it has
// meanwhile is nothing a runtime takes for a CNI configuration or a plugin.
func replace(path string, content io.Reader, mode fs.FileMode) error {
	tmp, err := os.CreateTemp(filepath.Dir(path), "."+filepath.Base(path)+".*.fqdn-egress-tmp")
	if err != nil {
		return err
	}
	defer os.Remove(tmp.Name())
	if _, err := io.Copy(tmp, content); err != nil {
		tmp.Close()
		return err
	}
	if err := tmp.Chmod(mode); err != nil {
		tmp.Close()
		return err
	}
	if err := tmp.Sync(); err != nil {
		tmp.Close()
		return err
	}
	if err := tmp.Close(); err != nil {
		return err
	}
	return os.Rename(tmp.Name(), path)
}

// chainFile is the configuration the runtime uses: the first by name among the files of
// the directory that it takes for one.
func chainFile(dir string) (string, error) {
	entries, err := os.ReadDir(dir)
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

// errNoConfiguration says the node's CNI has not written its configuration yet.
var errNoConfiguration = errors.New("no CNI configuration yet")

// errChanged says a configuration was written by someone else while it was being edited.
var errChanged = errors.New("it was written again meanwhile")

// rewrite replaces a configuration by what edit makes of it, unless that is what it is.
// The CNI that owns the file may write it at any time, and not in one step: a file that
// cannot be read as JSON is half written and is left for the next look, and so is one
// that changed between being read and being replaced.
func rewrite(file string, edit func([]byte) ([]byte, bool, error)) error {
	before, err := os.Stat(file)
	if err != nil {
		return err
	}
	conf, err := os.ReadFile(file)
	if err != nil {
		return err
	}
	out, changed, err := edit(conf)
	if err != nil || !changed {
		return err
	}
	now, err := os.Stat(file)
	if err != nil {
		return err
	}
	if !os.SameFile(before, now) || stampOf(before) != stampOf(now) {
		return errChanged
	}
	return replace(file, bytes.NewReader(out), before.Mode().Perm())
}

func parse(conf []byte) (map[string]any, []any, error) {
	dec := json.NewDecoder(bytes.NewReader(conf))
	dec.UseNumber()
	var doc map[string]any
	if err := dec.Decode(&doc); err != nil {
		return nil, nil, fmt.Errorf("not JSON (half written?): %w", err)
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

// Remove takes the plugin off a node: its entry out of every chain that holds it, then its
// binary, then what is left of the directory the agent and the plugin shared. It returns
// what it removed.
func Remove(binDir, confDir, runDir string) ([]string, error) {
	var (
		removed []string
		errs    []error
	)
	entries, err := os.ReadDir(confDir)
	if err != nil && !errors.Is(err, os.ErrNotExist) {
		errs = append(errs, err)
	}
	for _, e := range entries {
		if e.IsDir() || filepath.Ext(e.Name()) != ".conflist" {
			continue
		}
		file := filepath.Join(confDir, e.Name())
		was := false
		edit := func(conf []byte) ([]byte, bool, error) {
			// A file that does not name the plugin is nobody's to judge here.
			if !bytes.Contains(conf, []byte(`"`+Type+`"`)) {
				return conf, false, nil
			}
			out, changed, err := withoutPlugin(conf)
			was = changed
			return out, changed, err
		}
		// The owner of the file may be writing it: once more after a moment, then it is
		// an error. An entry that stays would be asked for a binary that is gone.
		err := rewrite(file, edit)
		for try := 0; err != nil && try < 20; try++ {
			time.Sleep(100 * time.Millisecond)
			err = rewrite(file, edit)
		}
		if err != nil {
			// With its entry still in a chain the binary stays: a pod could not start
			// otherwise.
			return removed, errors.Join(append(errs, fmt.Errorf("%s: %w", file, err))...)
		}
		if was {
			removed = append(removed, "the entry in "+file)
		}
	}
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
