package cni

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"log/slog"
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"sync"
	"sync/atomic"
	"syscall"
	"testing"
	"time"
)

// What the AWS VPC CNI writes, with a number no float holds to see that nothing of the
// file is read as one.
const awsConf = `{
  "cniVersion": "0.4.0",
  "name": "aws-cni",
  "disableCheck": true,
  "serial": 12345678901234567890,
  "plugins": [
    {
      "name": "aws-cni",
      "type": "aws-cni",
      "vethPrefix": "eni",
      "mtu": "9001",
      "podSGEnforcingMode": "strict",
      "pluginLogFile": "/var/log/aws-routed-eni/plugin.log",
      "pluginLogLevel": "DEBUG",
      "capabilities": {"io.kubernetes.cri.pod-annotations": true}
    },
    {
      "name": "egress-cni",
      "type": "egress-cni",
      "mtu": "9001",
      "enabled": "false",
      "ipam": {"type": "host-local", "ranges": [[{"subnet": "fd00::ac:00/118"}]], "routes": [{"dst": "::/0"}]}
    },
    {
      "type": "portmap",
      "capabilities": {"portMappings": true},
      "snat": true
    }
  ]
}`

func quiet() *slog.Logger { return slog.New(slog.NewTextHandler(io.Discard, nil)) }

type node struct {
	t         *testing.T
	bin, conf string
	plugin    string
}

func newNode(t *testing.T) *node {
	t.Helper()
	root := t.TempDir()
	n := &node{t: t, bin: filepath.Join(root, "bin"), conf: filepath.Join(root, "net.d"), plugin: filepath.Join(root, "image", "fqdn-egress-cni")}
	for _, dir := range []string{n.bin, n.conf, filepath.Dir(n.plugin)} {
		if err := os.MkdirAll(dir, 0o755); err != nil {
			t.Fatal(err)
		}
	}
	n.write(n.plugin, "the plugin, version 1")
	return n
}

func (n *node) write(path, content string) {
	n.t.Helper()
	if err := os.WriteFile(path, []byte(content), 0o644); err != nil {
		n.t.Fatal(err)
	}
}

func (n *node) read(path string) string {
	n.t.Helper()
	b, err := os.ReadFile(path)
	if err != nil {
		n.t.Fatal(err)
	}
	return string(b)
}

func (n *node) file(name string) string { return filepath.Join(n.conf, name) }

func (n *node) installer(entry map[string]string) *Installer {
	if entry == nil {
		entry = map[string]string{"dir": "/run/fqdn-egress", "timeout": "10s"}
	}
	return &Installer{BinDir: n.bin, ConfDir: n.conf, Plugin: n.plugin, Entry: entry, Log: quiet()}
}

// plugins is the chain of a configuration, as it reads.
func (n *node) plugins(path string) []map[string]any {
	n.t.Helper()
	var doc struct {
		Plugins []map[string]any `json:"plugins"`
	}
	if err := json.Unmarshal([]byte(n.read(path)), &doc); err != nil {
		n.t.Fatalf("%s is no JSON: %v", path, err)
	}
	return doc.Plugins
}

func types(plugins []map[string]any) string {
	var names []string
	for _, p := range plugins {
		names = append(names, p["type"].(string))
	}
	return strings.Join(names, " ")
}

func TestThePluginFollowsTheVPCCNI(t *testing.T) {
	n := newNode(t)
	n.write(n.file("10-aws.conflist"), awsConf)
	i := n.installer(nil)
	i.Ensure()

	if ok, where := i.Installed(); !ok || where != n.file("10-aws.conflist") {
		t.Fatalf("installed %v in %q", ok, where)
	}
	got := n.plugins(n.file("10-aws.conflist"))
	if types(got) != "aws-cni egress-cni portmap fqdn-egress" {
		t.Fatalf("the chain is %q", types(got))
	}
	want := map[string]any{"type": "fqdn-egress", "dir": "/run/fqdn-egress", "timeout": "10s"}
	if !reflect.DeepEqual(got[3], want) {
		t.Errorf("the entry is %v, want %v", got[3], want)
	}
	// Everything else is as the CNI wrote it.
	var before, after map[string]any
	for doc, text := range map[*map[string]any]string{&before: awsConf, &after: n.read(n.file("10-aws.conflist"))} {
		dec := json.NewDecoder(strings.NewReader(text))
		dec.UseNumber()
		if err := dec.Decode(doc); err != nil {
			t.Fatal(err)
		}
	}
	after["plugins"] = after["plugins"].([]any)[:3]
	if !reflect.DeepEqual(before, after) {
		t.Errorf("the rest of the configuration changed:\n%v\n%v", before, after)
	}
	if !strings.Contains(n.read(n.file("10-aws.conflist")), "12345678901234567890") {
		t.Error("a number of the configuration was not kept as it was written")
	}

	bin := filepath.Join(n.bin, Type)
	if n.read(bin) != "the plugin, version 1" {
		t.Error("the binary on the host is not the plugin")
	}
	if info, _ := os.Stat(bin); info.Mode().Perm() != 0o755 {
		t.Errorf("the binary's mode is %v", info.Mode().Perm())
	}
	if info, _ := os.Stat(n.file("10-aws.conflist")); info.Mode().Perm() != 0o644 {
		t.Errorf("the configuration's mode is %v, and was 0644", info.Mode().Perm())
	}
	// Nothing is left beside them that a runtime could take for a configuration or a plugin.
	for _, dir := range []string{n.bin, n.conf} {
		entries, _ := os.ReadDir(dir)
		if len(entries) != 1 {
			t.Errorf("%s holds %d files, want one", dir, len(entries))
		}
	}
}

func TestWhatIsRightIsLeftAlone(t *testing.T) {
	n := newNode(t)
	n.write(n.file("10-aws.conflist"), awsConf)
	i := n.installer(nil)
	i.Ensure()
	conf, _ := os.Stat(n.file("10-aws.conflist"))
	bin, _ := os.Stat(filepath.Join(n.bin, Type))
	for round := 0; round < 3; round++ {
		i.Ensure()
		// Another agent, as after a restart: it has compared nothing yet.
		n.installer(nil).Ensure()
	}
	conf2, _ := os.Stat(n.file("10-aws.conflist"))
	bin2, _ := os.Stat(filepath.Join(n.bin, Type))
	if !os.SameFile(conf, conf2) {
		t.Error("a configuration that held the entry was written again")
	}
	if !os.SameFile(bin, bin2) {
		t.Error("a binary that was the plugin was written again")
	}
}

// The VPC CNI writes its configuration anew whenever it starts, into the file that is
// there. The entry is back before anyone had to look for it.
func TestTheEntryComesBack(t *testing.T) {
	n := newNode(t)
	n.write(n.file("10-aws.conflist"), awsConf)
	i := n.installer(nil)
	// Nobody looks by the clock here: what follows is the watch's doing.
	i.lookWatching, i.lookBlind = time.Hour, time.Hour
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan struct{})
	go func() { i.Run(ctx); close(done) }()
	defer func() { cancel(); <-done }()

	has := func() bool {
		b, err := os.ReadFile(n.file("10-aws.conflist"))
		return err == nil && bytes.Contains(b, []byte(`"fqdn-egress"`))
	}
	within := func(d time.Duration, what string) {
		t.Helper()
		deadline := time.Now().Add(d)
		for !has() {
			if time.Now().After(deadline) {
				t.Fatalf("%s: the entry was not there within %s", what, d)
			}
			time.Sleep(2 * time.Millisecond)
		}
	}
	within(10*time.Second, "at the start")
	for round := 0; round < 5; round++ {
		n.write(n.file("10-aws.conflist"), awsConf)
		within(10*time.Second, "after the CNI wrote its configuration")
	}
	// A file that is renamed into place, as other tools write it.
	n.write(filepath.Join(n.conf, "new"), awsConf)
	if err := os.Rename(filepath.Join(n.conf, "new"), n.file("10-aws.conflist")); err != nil {
		t.Fatal(err)
	}
	within(10*time.Second, "after the configuration was replaced")
	if got := types(n.plugins(n.file("10-aws.conflist"))); got != "aws-cni egress-cni portmap fqdn-egress" {
		t.Errorf("the chain is %q", got)
	}
}

func TestAnEntryOfOtherSettingsIsReplaced(t *testing.T) {
	n := newNode(t)
	n.write(n.file("10-aws.conflist"), awsConf)
	n.installer(nil).Ensure()
	n.installer(map[string]string{"dir": "/run/elsewhere", "timeout": "30s"}).Ensure()
	got := n.plugins(n.file("10-aws.conflist"))
	if types(got) != "aws-cni egress-cni portmap fqdn-egress" {
		t.Fatalf("the chain is %q", types(got))
	}
	if got[3]["timeout"] != "30s" || got[3]["dir"] != "/run/elsewhere" {
		t.Errorf("the entry is %v", got[3])
	}
}

func TestNoPlaceForThePlugin(t *testing.T) {
	settlePatience = 100 * time.Millisecond
	defer func() { settlePatience = 5 * time.Second }()
	other := strings.ReplaceAll(awsConf, `"type": "aws-cni"`, `"type": "some-cni"`)
	for name, tc := range map[string]struct {
		files map[string]string
		why   string
	}{
		"no configuration yet":   {nil, "no CNI configuration yet"},
		"another CNI's chain":    {map[string]string{"10-other.conflist": other}, "no aws-cni plugin"},
		"half written":           {map[string]string{"10-aws.conflist": awsConf[:len(awsConf)/2]}, "not JSON"},
		"nothing in it":          {map[string]string{"10-aws.conflist": ""}, "not JSON"},
		"not a chain at all":     {map[string]string{"10-aws.conflist": `["aws-cni"]`}, "not a JSON object"},
		"a single plugin":        {map[string]string{"10-aws.conf": `{"cniVersion":"0.4.0","type":"aws-cni"}`}, "single plugin"},
		"no chain in the file":   {map[string]string{"10-aws.conflist": `{"cniVersion":"0.4.0","name":"x"}`}, "no list of plugins"},
		"more than one document": {map[string]string{"10-aws.conflist": awsConf + "\n}"}, "not JSON"},
		"the first is another's": {map[string]string{"05-other.conflist": other, "10-aws.conflist": awsConf}, "no aws-cni plugin"},
	} {
		t.Run(name, func(t *testing.T) {
			n := newNode(t)
			for file, content := range tc.files {
				n.write(n.file(file), content)
			}
			i := n.installer(nil)
			i.Ensure()
			ok, why := i.Installed()
			if ok || !strings.Contains(why, tc.why) {
				t.Fatalf("installed %v: %q, want it to say %q", ok, why, tc.why)
			}
			for file, content := range tc.files {
				if n.read(n.file(file)) != content {
					t.Errorf("%s was changed", file)
				}
			}
		})
	}
}

// The runtime goes by the first configuration. If that is a chain with the VPC CNI in it
// under another name, as when another CNI is chained to it, the entry goes there.
func TestTheFirstConfigurationCounts(t *testing.T) {
	n := newNode(t)
	n.write(n.file("05-chained.conflist"), awsConf)
	n.write(n.file("10-aws.conflist"), awsConf)
	i := n.installer(nil)
	i.Ensure()
	if ok, where := i.Installed(); !ok || where != n.file("05-chained.conflist") {
		t.Fatalf("installed %v in %q", ok, where)
	}
	if n.read(n.file("10-aws.conflist")) != awsConf {
		t.Error("a configuration the runtime does not use was changed")
	}
}

func TestAConfigurationThatAppears(t *testing.T) {
	n := newNode(t)
	i := n.installer(nil)
	i.Ensure()
	if ok, _ := i.Installed(); ok {
		t.Fatal("installed with no configuration")
	}
	// The binary is there all the same: it has to be before the entry is.
	if n.read(filepath.Join(n.bin, Type)) != "the plugin, version 1" {
		t.Error("the binary was not installed ahead of the configuration")
	}
	n.write(n.file("10-aws.conflist"), awsConf)
	i.Ensure()
	if ok, _ := i.Installed(); !ok {
		t.Fatal("not installed once there is a configuration")
	}
	if err := os.Remove(n.file("10-aws.conflist")); err != nil {
		t.Fatal(err)
	}
	i.Ensure()
	if ok, _ := i.Installed(); ok {
		t.Fatal("installed after the configuration went")
	}
}

// On a node that has just joined, the installer is told of the configuration the moment
// its file is made, which is before its owner has written a word into it. It waits for the
// words: looking again later would leave the first pods of the node without the plugin.
func TestAConfigurationThatIsBeingWritten(t *testing.T) {
	for name, begin := range map[string]string{"nothing in it yet": "", "half of it": awsConf[:len(awsConf)/2]} {
		t.Run(name, func(t *testing.T) {
			n := newNode(t)
			file := n.file("10-aws.conflist")
			f, err := os.OpenFile(file, os.O_WRONLY|os.O_CREATE|os.O_TRUNC, 0o644)
			if err != nil {
				t.Fatal(err)
			}
			if _, err := f.WriteString(begin); err != nil {
				t.Fatal(err)
			}
			done := make(chan struct{})
			go func() {
				defer close(done)
				defer f.Close()
				time.Sleep(150 * time.Millisecond)
				_, _ = f.WriteString(awsConf[len(begin):])
			}()
			i := n.installer(nil)
			if !i.Ensure() {
				t.Error("a configuration that was being written counts as one that failed")
			}
			<-done
			if ok, why := i.Installed(); !ok {
				t.Fatalf("not installed: %s", why)
			}
			if got := types(n.plugins(file)); got != "aws-cni egress-cni portmap fqdn-egress" {
				t.Errorf("the chain is %q", got)
			}
		})
	}
}

// And the same when the plugin is taken off: a chain its owner is writing is waited for,
// not taken for one that cannot be read.
func TestRemoveWaitsForAChainThatIsBeingWritten(t *testing.T) {
	n := newNode(t)
	file := n.file("10-aws.conflist")
	n.write(file, awsConf)
	n.installer(nil).Ensure()
	with := n.read(file)
	f, err := os.OpenFile(file, os.O_WRONLY|os.O_TRUNC, 0o644)
	if err != nil {
		t.Fatal(err)
	}
	done := make(chan struct{})
	go func() {
		defer close(done)
		defer f.Close()
		time.Sleep(150 * time.Millisecond)
		_, _ = f.WriteString(with)
	}()
	removed, err := Remove(context.Background(), n.bin, n.conf, "", 0)
	<-done
	if err != nil {
		t.Fatalf("removed %q, error %v", removed, err)
	}
	if got := types(n.plugins(file)); got != "aws-cni egress-cni portmap" {
		t.Errorf("the chain is %q", got)
	}
	if _, err := os.Stat(filepath.Join(n.bin, Type)); !os.IsNotExist(err) {
		t.Errorf("the binary is still there: %v", err)
	}
}

func TestTheBinaryIsKept(t *testing.T) {
	n := newNode(t)
	n.write(n.file("10-aws.conflist"), awsConf)
	i := n.installer(nil)
	i.Ensure()
	bin := filepath.Join(n.bin, Type)

	if err := os.Remove(bin); err != nil {
		t.Fatal(err)
	}
	i.Ensure()
	if n.read(bin) != "the plugin, version 1" {
		t.Error("a binary that was deleted did not come back")
	}
	// An earlier version's, or anybody's.
	n.write(bin, "something else altogether")
	i.Ensure()
	if n.read(bin) != "the plugin, version 1" {
		t.Error("a binary that is not the plugin was left in its place")
	}
	// The same bytes, of the same time, that nobody may run.
	if err := os.Chmod(bin, 0o644); err != nil {
		t.Fatal(err)
	}
	i.Ensure()
	if info, _ := os.Stat(bin); info.Mode().Perm() != 0o755 {
		t.Errorf("the binary's mode is %v", info.Mode().Perm())
	}
	// A new version of the agent brings its own.
	n.write(n.plugin, "the plugin, version 2")
	n.installer(nil).Ensure()
	if n.read(bin) != "the plugin, version 2" {
		t.Error("the next agent's binary did not replace the earlier one")
	}
}

func TestWithoutABinaryThereIsNoEntry(t *testing.T) {
	n := newNode(t)
	n.write(n.file("10-aws.conflist"), awsConf)
	i := n.installer(nil)
	i.Plugin = filepath.Join(t.TempDir(), "missing")
	i.Ensure()
	if ok, why := i.Installed(); ok || !strings.Contains(why, "binary") {
		t.Fatalf("installed %v: %q", ok, why)
	}
	if n.read(n.file("10-aws.conflist")) != awsConf {
		t.Error("the entry was added though its binary is not on the host")
	}
}

// staged is what is left of a replacement in the node's directories.
func (n *node) staged() []string {
	var left []string
	for _, dir := range []string{n.bin, n.conf} {
		entries, _ := os.ReadDir(dir)
		for _, e := range entries {
			if strings.HasSuffix(e.Name(), stagedSuffix) {
				left = append(left, filepath.Join(dir, e.Name()))
			}
		}
	}
	return left
}

// during has the configuration's owner do something each time the installer is about to
// put a file in its place, and returns how often that was.
func during(t *testing.T, do func(call int)) *int {
	t.Helper()
	calls := new(int)
	beforeExchange = func() { *calls++; do(*calls) }
	t.Cleanup(func() { beforeExchange = func() {} })
	return calls
}

// returning has somebody write each time the installer is about to put a file that was
// written back in its place, and returns how often that was.
func returning(t *testing.T, do func(call int)) *int {
	t.Helper()
	calls := new(int)
	beforeReturn = func() { *calls++; do(*calls) }
	t.Cleanup(func() { beforeReturn = func() {} })
	return calls
}

func mtu(value string) string {
	return strings.ReplaceAll(awsConf, `"mtu": "9001"`, `"mtu": "`+value+`"`)
}

// The VPC CNI writes its configuration into the file that is there, whenever it starts. If
// it does so in the instant between the installer's reading the file and putting another
// in its place, its words would go into a file nobody reads any more. The two files change
// places in one step, the installer looks at the one it took out, and when that is not what
// it had read, the file goes back to its place as it is and the edit starts over from it.
func TestTheOwnersWriteIsNotLost(t *testing.T) {
	for name, tc := range map[string]struct {
		owner     func(t *testing.T, path string, call int)
		mtu       string
		exchanges int
	}{
		"in one go": {func(t *testing.T, path string, call int) {
			if call == 1 {
				if err := os.WriteFile(path, []byte(mtu("1500")), 0o644); err != nil {
					t.Error(err)
				}
			}
		}, "1500", 2},
		// As it really does: the file is emptied as it is opened, and filled a little later.
		"in two steps": {func(t *testing.T, path string, call int) {
			if call != 1 {
				return
			}
			f, err := os.OpenFile(path, os.O_WRONLY|os.O_TRUNC, 0o644)
			if err != nil {
				t.Error(err)
				return
			}
			conf := mtu("1500")
			_, _ = f.WriteString(conf[:len(conf)/3])
			go func() {
				defer f.Close()
				time.Sleep(150 * time.Millisecond)
				_, _ = f.WriteString(conf[len(conf)/3:])
			}()
		}, "1500", 2},
		// As other tools write: a new file, renamed into place.
		"by a rename": {func(t *testing.T, path string, call int) {
			if call != 1 {
				return
			}
			next := filepath.Join(filepath.Dir(path), "next")
			if err := os.WriteFile(next, []byte(mtu("1500")), 0o644); err != nil {
				t.Error(err)
			}
			if err := os.Rename(next, path); err != nil {
				t.Error(err)
			}
		}, "1500", 2},
		// What it writes is what was there, as at each of its starts: a write all the same,
		// which the file goes back for.
		"with what was there": {func(t *testing.T, path string, call int) {
			if call != 1 {
				return
			}
			if err := os.WriteFile(path, []byte(awsConf), 0o644); err != nil {
				t.Error(err)
			}
			// Where the kernel's clock for files is coarse, two writes a moment apart
			// bear the same time: this one is a later one.
			later := time.Now().Add(time.Second)
			if err := os.Chtimes(path, later, later); err != nil {
				t.Error(err)
			}
		}, "9001", 2},
		// What it writes needs no edit: it goes back to its place, and that is all.
		"with the entry in it": {func(t *testing.T, path string, call int) {
			if call != 1 {
				return
			}
			conf, _, err := withPlugin([]byte(mtu("1500")), map[string]any{"type": Type, "dir": "/run/fqdn-egress", "timeout": "10s"})
			if err != nil {
				t.Error(err)
			}
			if err := os.WriteFile(path, conf, 0o644); err != nil {
				t.Error(err)
			}
		}, "1500", 1},
		// Two writes in one tick of the kernel's clock for files bear the same time: what
		// the file holds tells them apart then, and nothing else does.
		"at the time the file bore already": {func(t *testing.T, path string, call int) {
			if call != 1 {
				return
			}
			was, err := os.Stat(path)
			if err != nil {
				t.Error(err)
				return
			}
			if err := os.WriteFile(path, []byte(mtu("1500")), 0o644); err != nil {
				t.Error(err)
			}
			if err := os.Chtimes(path, was.ModTime(), was.ModTime()); err != nil {
				t.Error(err)
			}
		}, "1500", 2},
		// And again the next time round.
		"twice": {func(t *testing.T, path string, call int) {
			if call <= 2 {
				if err := os.WriteFile(path, []byte(mtu([]string{"1500", "1400"}[call-1])), 0o644); err != nil {
					t.Error(err)
				}
			}
		}, "1400", 3},
	} {
		t.Run(name, func(t *testing.T) {
			n := newNode(t)
			file := n.file("10-aws.conflist")
			n.write(file, awsConf)
			exchanges := during(t, func(call int) { tc.owner(t, file, call) })
			i := n.installer(nil)
			i.Ensure()
			if ok, why := i.Installed(); !ok {
				t.Fatalf("not installed: %s", why)
			}
			got := n.plugins(file)
			if types(got) != "aws-cni egress-cni portmap fqdn-egress" {
				t.Fatalf("the chain is %q", types(got))
			}
			if got[0]["mtu"] != tc.mtu || got[1]["mtu"] != tc.mtu {
				t.Errorf("what the CNI wrote last is not what is in place: mtu %v and %v, want %s", got[0]["mtu"], got[1]["mtu"], tc.mtu)
			}
			if *exchanges != tc.exchanges {
				t.Errorf("a file was put in place %d times, want %d", *exchanges, tc.exchanges)
			}
			if left := n.staged(); len(left) != 0 {
				t.Errorf("left behind: %q", left)
			}
		})
	}
}

// The same when the plugin is taken out of the chain.
func TestTheOwnersWriteIsNotLostToARemoval(t *testing.T) {
	n := newNode(t)
	file := n.file("10-aws.conflist")
	n.write(file, awsConf)
	n.installer(nil).Ensure()
	exchanges := during(t, func(call int) {
		if call == 1 {
			// Without the entry already: the edit has nothing to do, the file is not in place.
			n.write(file, mtu("1500"))
		}
	})
	if _, err := Remove(context.Background(), n.bin, n.conf, "", 0); err != nil {
		t.Fatal(err)
	}
	got := n.plugins(file)
	if types(got) != "aws-cni egress-cni portmap" || got[0]["mtu"] != "1500" {
		t.Errorf("the chain is %q with mtu %v", types(got), got[0]["mtu"])
	}
	if *exchanges != 1 {
		t.Errorf("a file was put in place %d times, want once", *exchanges)
	}
}

// What its owner wrote meanwhile may be something the plugin has no place in. It is back
// in its place as it was written: the very file, not a copy of what it held.
func TestTheOwnersWriteGoesBackAsItIs(t *testing.T) {
	other := strings.ReplaceAll(awsConf, `"type": "aws-cni"`, `"type": "some-cni"`)
	n := newNode(t)
	file := n.file("10-aws.conflist")
	n.write(file, awsConf)
	exchanges := during(t, func(call int) {
		if call == 1 {
			n.write(file, other)
		}
	})
	before, err := os.Stat(file)
	if err != nil {
		t.Fatal(err)
	}
	i := n.installer(nil)
	i.Ensure()
	if ok, why := i.Installed(); ok || !strings.Contains(why, "no aws-cni plugin") {
		t.Fatalf("installed %v: %q, want it to say that the chain has no aws-cni plugin", ok, why)
	}
	if got := n.read(file); got != other {
		t.Errorf("what the owner wrote is not what is in place:\n%s", got)
	}
	if after, err := os.Stat(file); err != nil || !os.SameFile(before, after) {
		t.Errorf("the file in place is not the one its owner wrote into: %v", err)
	}
	if *exchanges != 1 {
		t.Errorf("a file was put in place %d times, want once", *exchanges)
	}
	if left := n.staged(); len(left) != 0 {
		t.Errorf("left behind: %q", left)
	}
}

// An owner that writes each time its file is about to be replaced is not kept up with for
// ever, and one that never finishes its file is not waited for for ever. What is in place
// then is its owner's file with its owner's last word, and the next look starts from there.
func TestAnOwnerThatDoesNotLetGo(t *testing.T) {
	settlePatience = 200 * time.Millisecond
	defer func() { settlePatience = 5 * time.Second }()
	for name, tc := range map[string]struct {
		owner func(path string, call int) error
		why   string
		left  string
	}{
		"writes each time": {func(path string, call int) error {
			return os.WriteFile(path, []byte(mtu(fmt.Sprint(1500+call))), 0o644)
		}, "each time", mtu(fmt.Sprint(1500 + exchangeRounds))},
		"never finishes": {func(path string, call int) error {
			if call > 1 {
				return nil
			}
			f, err := os.OpenFile(path, os.O_WRONLY|os.O_TRUNC, 0o644)
			if err != nil {
				return err
			}
			defer f.Close()
			_, err = f.WriteString(awsConf[:len(awsConf)/2])
			return err
		}, "not JSON", awsConf[:len(awsConf)/2]},
	} {
		t.Run(name, func(t *testing.T) {
			n := newNode(t)
			file := n.file("10-aws.conflist")
			n.write(file, awsConf)
			before, err := os.Stat(file)
			if err != nil {
				t.Fatal(err)
			}
			during(t, func(call int) {
				if err := tc.owner(file, call); err != nil {
					t.Error(err)
				}
			})
			i := n.installer(nil)
			if i.Ensure() {
				t.Error("it counts as done")
			}
			if ok, why := i.Installed(); ok || !strings.Contains(why, tc.why) {
				t.Errorf("installed %v: %q, want it to say %q", ok, why, tc.why)
			}
			if got := n.read(file); got != tc.left {
				t.Errorf("what is in place is not what its owner wrote last:\n%s", got)
			}
			if after, err := os.Stat(file); err != nil || !os.SameFile(before, after) {
				t.Errorf("the file in place is not its owner's: %v", err)
			}
			if left := n.staged(); len(left) != 0 {
				t.Errorf("left behind: %q", left)
			}
			// The owner is done: the next look finds a configuration to go by.
			beforeExchange = func() {}
			n.write(file, mtu("1400"))
			i.Ensure()
			if ok, why := i.Installed(); !ok {
				t.Errorf("not installed afterwards: %s", why)
			}
			if got := n.plugins(file); types(got) != "aws-cni egress-cni portmap fqdn-egress" || got[0]["mtu"] != "1400" {
				t.Errorf("afterwards the chain is %q with mtu %v", types(got), got[0]["mtu"])
			}
		})
	}
}

// Between finding that a configuration was written and putting it back in its place there
// is another instant, in which the file in place is the agent's own. What somebody writes
// right then, into that file or over it, is newer than all the rest: it is what stays, and
// the edit starts over from it.
func TestAWriteWhileAFileGoesBack(t *testing.T) {
	for name, third := range map[string]func(t *testing.T, path string){
		"into the file in place": func(t *testing.T, path string) {
			if err := os.WriteFile(path, []byte(mtu("1300")), 0o644); err != nil {
				t.Error(err)
			}
		},
		"a file renamed into its place": func(t *testing.T, path string) {
			next := filepath.Join(filepath.Dir(path), "next")
			if err := os.WriteFile(next, []byte(mtu("1300")), 0o644); err != nil {
				t.Error(err)
			}
			if err := os.Rename(next, path); err != nil {
				t.Error(err)
			}
		},
	} {
		t.Run(name, func(t *testing.T) {
			n := newNode(t)
			file := n.file("10-aws.conflist")
			n.write(file, awsConf)
			during(t, func(call int) {
				if call == 1 {
					n.write(file, mtu("1500"))
				}
			})
			returns := returning(t, func(call int) {
				if call == 1 {
					third(t, file)
				}
			})
			i := n.installer(nil)
			i.Ensure()
			if ok, why := i.Installed(); !ok {
				t.Fatalf("not installed: %s", why)
			}
			got := n.plugins(file)
			if types(got) != "aws-cni egress-cni portmap fqdn-egress" {
				t.Fatalf("the chain is %q", types(got))
			}
			if got[0]["mtu"] != "1300" || got[1]["mtu"] != "1300" {
				t.Errorf("what was written last is not what is in place: mtu %v and %v", got[0]["mtu"], got[1]["mtu"])
			}
			if *returns != 2 {
				t.Errorf("a file went back to its place %d times, want twice", *returns)
			}
			if _, err := os.Lstat(file + keptSuffix); !os.IsNotExist(err) {
				t.Errorf("a file was put aside: %v", err)
			}
			if left := n.staged(); len(left) != 0 {
				t.Errorf("left behind: %q", left)
			}
		})
	}
}

// Somebody who writes each time a file goes back is not kept up with for ever either.
// Nothing that was written last is deleted then: one of the two last words is in place,
// the other is put aside under a name nothing reads, and the error says where.
func TestAFileThatIsWrittenEachTimeItGoesBack(t *testing.T) {
	n := newNode(t)
	file := n.file("10-aws.conflist")
	n.write(file, awsConf)
	during(t, func(call int) { n.write(file, mtu("1500")) })
	returning(t, func(call int) { n.write(file, mtu(fmt.Sprint(1300+call))) })
	i := n.installer(nil)
	if i.Ensure() {
		t.Error("it counts as done")
	}
	if ok, why := i.Installed(); ok || !strings.Contains(why, "each time it was put back") || !strings.Contains(why, file+keptSuffix) {
		t.Errorf("installed %v: %q, want it to say what happened and where the other file is", ok, why)
	}
	last, before := fmt.Sprint(1300+returnRounds), fmt.Sprint(1300+returnRounds-1)
	if got := n.plugins(file)[0]["mtu"]; got != last {
		t.Errorf("in place is mtu %v, want the last word, %s", got, last)
	}
	if got := n.plugins(file + keptSuffix)[0]["mtu"]; got != before {
		t.Errorf("put aside is mtu %v, want the word before the last, %s", got, before)
	}
	if left := n.staged(); len(left) != 0 {
		t.Errorf("left behind: %q", left)
	}
	// Whoever it was is done: the next look goes by what is in place.
	beforeExchange, beforeReturn = func() {}, func() {}
	i.Ensure()
	if ok, why := i.Installed(); !ok {
		t.Errorf("not installed afterwards: %s", why)
	}
	if got := n.plugins(file); types(got) != "aws-cni egress-cni portmap fqdn-egress" || got[0]["mtu"] != last {
		t.Errorf("afterwards the chain is %q with mtu %v", types(got), got[0]["mtu"])
	}
}

// A file of the same words is not the same file, and a file that was given another mode or
// owner is not the file that was read. Whatever its owner did to it in that instant is its
// owner's choice: it is not deleted for holding what was expected, it goes back to its
// place, and what the agent puts there after that is as its owner left it.
func TestTheSameWordsAreNotTheSameFile(t *testing.T) {
	another := func(t *testing.T, file string, mode os.FileMode, at time.Time) {
		next := filepath.Join(filepath.Dir(file), "next")
		if err := os.WriteFile(next, []byte(awsConf), mode); err != nil {
			t.Error(err)
		}
		if !at.IsZero() {
			if err := os.Chtimes(next, at, at); err != nil {
				t.Error(err)
			}
		}
		if err := os.Rename(next, file); err != nil {
			t.Error(err)
		}
	}
	for name, tc := range map[string]struct {
		owner    func(t *testing.T, file string, was os.FileInfo)
		mode     os.FileMode
		uid      uint32
		needRoot bool
	}{
		"another file, of another mode": {func(t *testing.T, file string, was os.FileInfo) {
			another(t, file, 0o600, time.Time{})
		}, 0o600, 0, false},
		// Nothing but which file it is tells it from the one that was read.
		"another file, of the same mode and time": {func(t *testing.T, file string, was os.FileInfo) {
			another(t, file, was.Mode().Perm(), was.ModTime())
		}, 0o644, 0, false},
		"the same file, of another mode": {func(t *testing.T, file string, was os.FileInfo) {
			if err := os.Chmod(file, 0o600); err != nil {
				t.Error(err)
			}
		}, 0o600, 0, false},
		"the same file, of another owner": {func(t *testing.T, file string, was os.FileInfo) {
			if err := os.Chown(file, 4321, 8765); err != nil {
				t.Error(err)
			}
		}, 0o644, 4321, true},
	} {
		t.Run(name, func(t *testing.T) {
			if tc.needRoot && os.Geteuid() != 0 {
				t.Skip("only root gives a file away")
			}
			n := newNode(t)
			file := n.file("10-aws.conflist")
			n.write(file, awsConf)
			was, err := os.Stat(file)
			if err != nil {
				t.Fatal(err)
			}
			exchanges := during(t, func(call int) {
				if call == 1 {
					tc.owner(t, file, was)
				}
			})
			i := n.installer(nil)
			i.Ensure()
			if ok, why := i.Installed(); !ok {
				t.Fatalf("not installed: %s", why)
			}
			if got := types(n.plugins(file)); got != "aws-cni egress-cni portmap fqdn-egress" {
				t.Errorf("the chain is %q", got)
			}
			info, err := os.Stat(file)
			if err != nil {
				t.Fatal(err)
			}
			if info.Mode().Perm() != tc.mode {
				t.Errorf("the file in place has mode %v, want the one its owner gave it, %v", info.Mode().Perm(), tc.mode)
			}
			if st := info.Sys().(*syscall.Stat_t); st.Uid != tc.uid && os.Geteuid() == 0 {
				t.Errorf("the file in place belongs to %d, want %d", st.Uid, tc.uid)
			}
			if *exchanges != 2 {
				t.Errorf("a file was put in place %d times, want twice: the file that came out was not the one that was read", *exchanges)
			}
			if left := n.staged(); len(left) != 0 {
				t.Errorf("left behind: %q", left)
			}
		})
	}
}

// And a link that took the file's place in that instant is back in its place, and is not
// edited: the next look says so.
func TestALinkThatTakesTheFilesPlace(t *testing.T) {
	n := newNode(t)
	file := n.file("10-aws.conflist")
	n.write(file, awsConf)
	target := filepath.Join(t.TempDir(), "current.conflist")
	n.write(target, awsConf)
	during(t, func(call int) {
		if call != 1 {
			return
		}
		if err := os.Remove(file); err != nil {
			t.Error(err)
		}
		if err := os.Symlink(target, file); err != nil {
			t.Error(err)
		}
	})
	i := n.installer(nil)
	if i.Ensure() {
		t.Error("it counts as done")
	}
	if ok, why := i.Installed(); ok || !strings.Contains(why, "not a regular file") {
		t.Errorf("installed %v: %q", ok, why)
	}
	if info, err := os.Lstat(file); err != nil || info.Mode()&os.ModeSymlink == 0 {
		t.Errorf("the link is not in its place: %v", err)
	}
	if n.read(target) != awsConf {
		t.Error("what the link leads to was changed")
	}
	if left := n.staged(); len(left) != 0 {
		t.Errorf("left behind: %q", left)
	}
}

// The runtime runs what the plugin's name leads to on the host. A link of that name, even
// one that reads as the right binary from where the agent looks, is replaced by the binary.
func TestALinkIsNoBinary(t *testing.T) {
	n := newNode(t)
	n.write(n.file("10-aws.conflist"), awsConf)
	binary := filepath.Join(n.bin, Type)
	// From here the link leads to the very plugin, ready to be run.
	elsewhere := filepath.Join(t.TempDir(), "fqdn-egress-cni")
	n.write(elsewhere, n.read(n.plugin))
	if err := os.Chmod(elsewhere, 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(elsewhere, binary); err != nil {
		t.Fatal(err)
	}
	i := n.installer(nil)
	i.Ensure()
	if ok, why := i.Installed(); !ok {
		t.Fatalf("not installed: %s", why)
	}
	if info, err := os.Lstat(binary); err != nil || !info.Mode().IsRegular() {
		t.Fatalf("under the plugin's name is no file of its own: %v", err)
	}
	if n.read(binary) != n.read(n.plugin) {
		t.Error("the binary is not the plugin")
	}
	if info, err := os.Lstat(elsewhere); err != nil || !info.Mode().IsRegular() {
		t.Errorf("what the link led to was touched: %v", err)
	}
}

// An entry that names its plugin under two keys names whichever the runtime's decoder
// comes to last, and there is no telling here which that is. A chain with one gets no
// entry and loses none, and the binary stays.
func TestAnEntryThatMayBeAnything(t *testing.T) {
	for name, entry := range map[string]string{
		"the plugin or another": `{"Type": "fqdn-egress", "type": "portmap"}`,
		"the plugin or none":    `{"type": "", "TYPE": "fqdn-egress"}`,
		"the VPC CNI's or not":  `{"type": "aws-cni", "tYpe": "some-cni"}`,
	} {
		t.Run(name, func(t *testing.T) {
			conf := `{"cniVersion": "0.4.0", "name": "aws-cni", "plugins": [{"type": "aws-cni"}, ` + entry + `]}`
			n := newNode(t)
			file, binary := n.file("10-aws.conflist"), filepath.Join(n.bin, Type)
			n.write(file, conf)
			i := n.installer(nil)
			if i.Ensure() {
				t.Error("it counts as done")
			}
			if ok, why := i.Installed(); ok || !strings.Contains(why, "more than one key") {
				t.Errorf("installed %v: %q", ok, why)
			}
			if _, err := Remove(context.Background(), n.bin, n.conf, "", 0); err == nil || !strings.Contains(err.Error(), "more than one key") {
				t.Errorf("the removal's error is %v", err)
			}
			if n.read(file) != conf {
				t.Errorf("the chain was changed:\n%s", n.read(file))
			}
			if _, err := os.Stat(binary); err != nil {
				t.Errorf("the binary went: %v", err)
			}
		})
	}
}

// A configuration that is a link to a file elsewhere is not replaced by a file: whoever
// made the link would go on writing where it leads. And one that would be too large to be
// read again with the plugin's entry in it is left as it is.
func TestWhatIsNotEditedInPlace(t *testing.T) {
	withEntry, _, err := withPlugin([]byte(awsConf), map[string]any{"type": Type, "dir": "/run/fqdn-egress", "timeout": "10s"})
	if err != nil {
		t.Fatal(err)
	}
	// Whatever it leads to from where the agent looks: also to a chain that reads as done.
	for name, held := range map[string]string{"a link": awsConf, "a link to a chain with the entry": string(withEntry)} {
		t.Run(name, func(t *testing.T) {
			n := newNode(t)
			target := filepath.Join(n.t.TempDir(), "current.conflist")
			n.write(target, held)
			if err := os.Symlink(target, n.file("10-aws.conflist")); err != nil {
				t.Fatal(err)
			}
			i := n.installer(nil)
			if i.Ensure() {
				t.Error("it counts as done")
			}
			if ok, why := i.Installed(); ok || !strings.Contains(why, "not a regular file") {
				t.Errorf("installed %v: %q", ok, why)
			}
			if info, err := os.Lstat(n.file("10-aws.conflist")); err != nil || info.Mode()&os.ModeSymlink == 0 {
				t.Errorf("the link is no link any more: %v", err)
			}
			if n.read(target) != held {
				t.Error("what the link leads to was changed")
			}
		})
	}
	t.Run("too large with the entry", func(t *testing.T) {
		n := newNode(t)
		almost := `{"cniVersion":"0.4.0","name":"aws-cni","pad":"` + strings.Repeat("x", maxConf-100) + `","plugins":[{"type":"aws-cni"}]}`
		if len(almost) > maxConf {
			t.Fatalf("the test's configuration is %d bytes", len(almost))
		}
		n.write(n.file("10-aws.conflist"), almost)
		i := n.installer(nil)
		i.Ensure()
		if ok, why := i.Installed(); ok || !strings.Contains(why, "would be larger than") {
			t.Errorf("installed %v: %q", ok, why)
		}
		if n.read(n.file("10-aws.conflist")) != almost {
			t.Error("it was changed")
		}
	})
}

// A watch on a directory that is deleted or moved away is over, and says so: the kernel
// reports that in an event, after which there is nothing to read, for ever.
func TestAWatchSaysWhenItIsOver(t *testing.T) {
	for name, away := range map[string]func(dir string) error{
		"deleted":    os.Remove,
		"moved away": func(dir string) error { return os.Rename(dir, dir+".old") },
	} {
		t.Run(name, func(t *testing.T) {
			dir := filepath.Join(t.TempDir(), "net.d")
			if err := os.Mkdir(dir, 0o755); err != nil {
				t.Fatal(err)
			}
			changes, stop, err := watch(dir)
			if err != nil {
				t.Fatal(err)
			}
			defer stop()
			if err := away(dir); err != nil {
				t.Fatal(err)
			}
			deadline := time.After(10 * time.Second)
			for {
				select {
				case _, open := <-changes:
					if !open {
						return
					}
				case <-deadline:
					t.Fatal("the watch goes on though its directory is gone")
				}
			}
		})
	}
}

// A directory that is deleted and made again is another one to the kernel. The installer
// notices that its watch is over and watches the one that is there.
func TestTheDirectoryIsMadeAgain(t *testing.T) {
	n := newNode(t)
	file := n.file("10-aws.conflist")
	n.write(file, awsConf)
	i := n.installer(nil)
	said := &sayings{}
	i.Log = slog.New(slog.NewTextHandler(said, nil))
	// By the clock only where there is nothing to watch.
	i.lookWatching, i.lookBlind = time.Hour, 20*time.Millisecond
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan struct{})
	go func() { i.Run(ctx); close(done) }()
	defer func() { cancel(); <-done }()
	soon := func(what string, is func() bool) {
		t.Helper()
		for deadline := time.Now().Add(10 * time.Second); !is(); time.Sleep(2 * time.Millisecond) {
			if time.Now().After(deadline) {
				t.Fatalf("%s: not so", what)
			}
		}
	}
	has := func() bool {
		b, err := os.ReadFile(file)
		return err == nil && bytes.Contains(b, []byte(`"fqdn-egress"`))
	}
	soon("the entry is there at the start", has)
	if err := os.RemoveAll(n.conf); err != nil {
		t.Fatal(err)
	}
	soon("the installer says that it has nothing to watch", func() bool { return said.has("cannot be watched") })
	if err := os.Mkdir(n.conf, 0o755); err != nil {
		t.Fatal(err)
	}
	n.write(file, awsConf)
	soon("the entry is in the directory that was made again", has)
	soon("the installer says that it watches again", func() bool { return said.has("is watched again") })
	// And from then on it is told, with its next look by the clock an hour away.
	for round := 0; round < 3; round++ {
		n.write(file, awsConf)
		soon("the entry is back after the CNI wrote its configuration in the new directory", has)
	}
	if got := said.count("cannot be watched"); got != 1 {
		t.Errorf("the watch was lost %d times, want once", got)
	}
}

// sayings is what a logger wrote, for a test to read while the logger goes on.
type sayings struct {
	mu sync.Mutex
	b  bytes.Buffer
}

func (s *sayings) Write(p []byte) (int, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.b.Write(p)
}

func (s *sayings) has(what string) bool { return s.count(what) > 0 }

func (s *sayings) count(what string) int {
	s.mu.Lock()
	defer s.mu.Unlock()
	return strings.Count(s.b.String(), what)
}

func TestAConfigurationKeepsWhatItIs(t *testing.T) {
	n := newNode(t)
	file := n.file("10-aws.conflist")
	n.write(file, awsConf)
	if err := os.Chmod(file, 0o600); err != nil {
		t.Fatal(err)
	}
	root := os.Geteuid() == 0
	if root {
		if err := os.Chown(file, 4321, 8765); err != nil {
			t.Fatal(err)
		}
	}
	n.installer(nil).Ensure()
	info, err := os.Stat(file)
	if err != nil {
		t.Fatal(err)
	}
	if info.Mode().Perm() != 0o600 {
		t.Errorf("its mode is %v, and was 0600", info.Mode().Perm())
	}
	if st := info.Sys().(*syscall.Stat_t); root && (st.Uid != 4321 || st.Gid != 8765) {
		t.Errorf("it belongs to %d:%d, and belonged to 4321:8765", st.Uid, st.Gid)
	}
	if got := types(n.plugins(file)); got != "aws-cni egress-cni portmap fqdn-egress" {
		t.Errorf("the chain is %q", got)
	}

	// One that is no configuration by its size is not read, let alone written.
	big := newNode(t)
	huge := `{"cniVersion": "0.4.0", "name": "aws-cni", "pad": "` + strings.Repeat("x", maxConf) + `", "plugins": [{"type": "aws-cni"}]}`
	big.write(big.file("10-aws.conflist"), huge)
	i := big.installer(nil)
	i.Ensure()
	if ok, why := i.Installed(); ok || !strings.Contains(why, "larger than") {
		t.Errorf("installed %v: %q", ok, why)
	}
	if big.read(big.file("10-aws.conflist")) != huge {
		t.Error("it was changed")
	}
}

// What a process that stopped in the middle of a replacement left behind goes when the
// next one starts. Not what is new: that may be on its way into place.
func TestLeftoversAreSwept(t *testing.T) {
	n := newNode(t)
	n.write(n.file("10-aws.conflist"), awsConf)
	old := filepath.Join(n.conf, ".10-aws.conflist.123"+stagedSuffix)
	fresh := filepath.Join(n.bin, ".fqdn-egress.456"+stagedSuffix)
	other := filepath.Join(n.conf, ".something-else")
	for _, path := range []string{old, fresh, other} {
		n.write(path, "x")
	}
	long := time.Now().Add(-time.Hour)
	for _, path := range []string{old, other} {
		if err := os.Chtimes(path, long, long); err != nil {
			t.Fatal(err)
		}
	}
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	n.installer(nil).Run(ctx)
	if _, err := os.Stat(old); !os.IsNotExist(err) {
		t.Errorf("an old leftover stays: %v", err)
	}
	for _, path := range []string{fresh, other} {
		if _, err := os.Stat(path); err != nil {
			t.Errorf("%s went: %v", filepath.Base(path), err)
		}
	}
}

func TestRemove(t *testing.T) {
	n := newNode(t)
	n.write(n.file("10-aws.conflist"), awsConf)
	// A single plugin's configuration is no chain and holds no entry, whatever is in it.
	n.write(n.file("99-other.conf"), `{"plugins": [`)
	run := filepath.Join(t.TempDir(), "run")
	if err := os.MkdirAll(run, 0o755); err != nil {
		t.Fatal(err)
	}
	n.write(filepath.Join(run, AliveFile), "")
	n.write(filepath.Join(run, MissedFile), "")
	n.installer(nil).Ensure()

	ctx := context.Background()
	removed, err := Remove(ctx, n.bin, n.conf, run, 0)
	if err != nil {
		t.Fatal(err)
	}
	if len(removed) != 4 {
		t.Errorf("removed %q, want the entry, the binary and two files", removed)
	}
	if got := types(n.plugins(n.file("10-aws.conflist"))); got != "aws-cni egress-cni portmap" {
		t.Errorf("the chain is %q", got)
	}
	if _, err := os.Stat(filepath.Join(n.bin, Type)); !os.IsNotExist(err) {
		t.Errorf("the binary is still there: %v", err)
	}
	if n.read(n.file("99-other.conf")) != `{"plugins": [` {
		t.Error("another configuration was changed")
	}
	if left, _ := os.ReadDir(run); len(left) != 0 {
		t.Errorf("%d files are left in the shared directory", len(left))
	}

	// With nothing left there is nothing to wait for.
	removed, err = Remove(ctx, n.bin, n.conf, run, time.Hour)
	if err != nil || len(removed) != 0 {
		t.Errorf("a second time: removed %q, error %v", removed, err)
	}
	// Directories that are not there are clean.
	if _, err := Remove(ctx, filepath.Join(n.bin, "none"), filepath.Join(n.conf, "none"), "", time.Hour); err != nil {
		t.Errorf("with nothing there: %v", err)
	}
}

// A chain that names a binary that is not there fails every pod of its node. So the
// binary stays wherever a chain may name it.
func TestRemoveKeepsTheBinaryWhileAChainMayNameIt(t *testing.T) {
	settlePatience = 200 * time.Millisecond
	defer func() { settlePatience = 5 * time.Second }()
	for name, spoil := range map[string]func(n *node) string{
		// Its owner is halfway through writing it, and stays there.
		"a chain that is half written": func(n *node) string {
			held := n.read(n.file("10-aws.conflist"))
			n.write(n.file("10-aws.conflist"), held[:len(held)-20])
			return n.conf
		},
		// Somebody's, and no telling what it would name if it could be read.
		"another chain that cannot be read": func(n *node) string {
			n.write(n.file("50-other.conflist"), `{"plugins": [`)
			return n.conf
		},
		// On the host it may lead to a chain; from where the agent looks, it leads nowhere.
		"a chain that is a link the agent cannot follow": func(n *node) string {
			if err := os.Symlink("../elsewhere/current.conflist", n.file("05-linked.conflist")); err != nil {
				n.t.Fatal(err)
			}
			return n.conf
		},
		"chains that cannot be listed": func(n *node) string {
			notADirectory := filepath.Join(n.t.TempDir(), "net.d")
			n.write(notADirectory, "")
			return notADirectory
		},
	} {
		t.Run(name, func(t *testing.T) {
			n := newNode(t)
			n.write(n.file("10-aws.conflist"), awsConf)
			n.installer(nil).Ensure()
			conf := spoil(n)
			if _, err := Remove(context.Background(), n.bin, conf, "", 0); err == nil {
				t.Fatal("no error though a chain may still name the plugin")
			}
			if _, err := os.Stat(filepath.Join(n.bin, Type)); err != nil {
				t.Errorf("the binary went: %v", err)
			}
		})
	}
}

// A runtime that read the chain a moment ago may be halfway through it for some pod, and
// looks for each plugin's binary when it gets to it: the binary goes later than the entry.
func TestRemoveLeavesTheBinaryForAWhile(t *testing.T) {
	n := newNode(t)
	file, binary := n.file("10-aws.conflist"), filepath.Join(n.bin, Type)
	n.write(file, awsConf)
	n.installer(nil).Ensure()
	entryGone := func() {
		t.Helper()
		for deadline := time.Now().Add(10 * time.Second); strings.Contains(n.read(file), `"fqdn-egress"`); time.Sleep(5 * time.Millisecond) {
			if time.Now().After(deadline) {
				t.Fatal("the entry stays")
			}
		}
	}

	// It is stopped while the time passes: the binary stays, and that is an error.
	ctx, cancel := context.WithCancel(context.Background())
	stopped := make(chan error, 1)
	go func() { _, err := Remove(ctx, n.bin, n.conf, "", time.Hour); stopped <- err }()
	entryGone()
	if _, err := os.Stat(binary); err != nil {
		t.Fatalf("the binary went with the entry: %v", err)
	}
	cancel()
	if err := <-stopped; err == nil {
		t.Error("no error from a removal that was stopped before the binary went")
	}
	if _, err := os.Stat(binary); err != nil {
		t.Fatalf("the binary went though the removal was stopped: %v", err)
	}

	// The next one finds no entry, and cannot know how long it has been gone: it waits too.
	began := time.Now()
	removed, err := Remove(context.Background(), n.bin, n.conf, "", 300*time.Millisecond)
	if err != nil || len(removed) != 1 {
		t.Fatalf("removed %q, error %v", removed, err)
	}
	if took := time.Since(began); took < 300*time.Millisecond {
		t.Errorf("the binary went after %s, with 300ms to wait", took)
	}
	if _, err := os.Stat(binary); !os.IsNotExist(err) {
		t.Errorf("the binary is still there in the end: %v", err)
	}
}

// An entry that is put back while the binary waits its time out (an agent that still runs
// with the plugin) goes again, and the binary stays for another round.
func TestRemoveSeesAnEntryThatCameBack(t *testing.T) {
	n := newNode(t)
	file, binary := n.file("10-aws.conflist"), filepath.Join(n.bin, Type)
	n.write(file, awsConf)
	i := n.installer(nil)
	i.Ensure()
	done := make(chan error, 1)
	go func() { _, err := Remove(context.Background(), n.bin, n.conf, "", 2*time.Second); done <- err }()
	for deadline := time.Now().Add(10 * time.Second); strings.Contains(n.read(file), `"fqdn-egress"`); time.Sleep(5 * time.Millisecond) {
		if time.Now().After(deadline) {
			t.Fatal("the entry stays")
		}
	}
	i.Ensure()
	if !strings.Contains(n.read(file), `"fqdn-egress"`) {
		t.Fatal("the entry was not put back")
	}
	if err := <-done; err == nil || !strings.Contains(err.Error(), "came back") {
		t.Errorf("error %v", err)
	}
	if strings.Contains(n.read(file), `"fqdn-egress"`) {
		t.Error("the entry that came back is still there")
	}
	if _, err := os.Stat(binary); err != nil {
		t.Errorf("the binary went: %v", err)
	}
	if _, err := Remove(context.Background(), n.bin, n.conf, "", 0); err != nil {
		t.Fatal(err)
	}
	if _, err := os.Stat(binary); !os.IsNotExist(err) {
		t.Errorf("the binary is still there in the end: %v", err)
	}
}

// The entry that came back may be taken out by the chain's owner in the very instant the
// removal is about to: it was there all the same, a runtime may have read it, and the
// binary stays for another round.
func TestRemoveSeesAnEntryItsOwnerTookOut(t *testing.T) {
	n := newNode(t)
	file, binary := n.file("10-aws.conflist"), filepath.Join(n.bin, Type)
	n.write(file, awsConf)
	i := n.installer(nil)
	i.Ensure()
	var back atomic.Bool
	beforeExchange = func() {
		if back.Load() {
			if err := os.WriteFile(file, []byte(mtu("1500")), 0o644); err != nil {
				t.Error(err)
			}
		}
	}
	t.Cleanup(func() { beforeExchange = func() {} })
	done := make(chan error, 1)
	go func() { _, err := Remove(context.Background(), n.bin, n.conf, "", 2*time.Second); done <- err }()
	for deadline := time.Now().Add(10 * time.Second); strings.Contains(n.read(file), `"fqdn-egress"`); time.Sleep(5 * time.Millisecond) {
		if time.Now().After(deadline) {
			t.Fatal("the entry stays")
		}
	}
	i.Ensure()
	if !strings.Contains(n.read(file), `"fqdn-egress"`) {
		t.Fatal("the entry was not put back")
	}
	back.Store(true)
	if err := <-done; err == nil || !strings.Contains(err.Error(), "came back") {
		t.Errorf("error %v", err)
	}
	if got := n.plugins(file); types(got) != "aws-cni egress-cni portmap" || got[0]["mtu"] != "1500" {
		t.Errorf("the chain is %q with mtu %v, want what its owner wrote", types(got), got[0]["mtu"])
	}
	if _, err := os.Stat(binary); err != nil {
		t.Errorf("the binary went: %v", err)
	}
}

// The runtime also takes plugins of a network from files of their own, in a directory of
// the network's name beside its chain. The agent puts nothing there and takes nothing out
// of it: while a file there names the plugin, or cannot be read, the binary stays.
func TestRemoveLooksAtANetworksOwnPlugins(t *testing.T) {
	for name, tc := range map[string]struct {
		file, content string
		link, stays   bool
	}{
		"the plugin":                   {"90-names.conf", `{"type": "fqdn-egress"}`, false, true},
		"the plugin, spelled its way":  {"90-names.conf", `{"Type": "fqdn\u002degress"}`, false, true},
		"the plugin or another":        {"90-names.conf", `{"Type": "fqdn-egress", "type": "portmap"}`, false, true},
		"no telling":                   {"90-names.conf", `{"type": `, false, true},
		"another plugin":               {"90-names.conf", `{"type": "portmap"}`, false, false},
		"a file the runtime passes by": {"notes.txt", `{"type": "fqdn-egress"}`, false, false},
		// What a link leads to here need not be what it leads to on the host.
		"a link, to another plugin from here": {"90-names.conf", `{"type": "portmap"}`, true, true},
	} {
		t.Run(name, func(t *testing.T) {
			n := newNode(t)
			n.write(n.file("10-aws.conflist"), awsConf)
			n.installer(nil).Ensure()
			dir := filepath.Join(n.conf, "aws-cni")
			if err := os.Mkdir(dir, 0o755); err != nil {
				t.Fatal(err)
			}
			if tc.link {
				target := filepath.Join(t.TempDir(), "target.conf")
				n.write(target, tc.content)
				if err := os.Symlink(target, filepath.Join(dir, tc.file)); err != nil {
					t.Fatal(err)
				}
			} else {
				n.write(filepath.Join(dir, tc.file), tc.content)
			}
			_, err := Remove(context.Background(), n.bin, n.conf, "", 0)
			_, there := os.Stat(filepath.Join(n.bin, Type))
			switch {
			case tc.stays && err == nil:
				t.Error("no error though a file may still name the plugin")
			case tc.stays && there != nil:
				t.Errorf("the binary went: %v", there)
			case !tc.stays && err != nil:
				t.Errorf("error %v", err)
			case !tc.stays && !os.IsNotExist(there):
				t.Errorf("the binary is still there: %v", there)
			}
			if n.read(filepath.Join(dir, tc.file)) != tc.content {
				t.Error("the file was changed")
			}
		})
	}
}

// The plugin's entry as another writer may spell it, and as the runtime reads it all the
// same: the value in escapes, the key in any case.
func TestRemoveReadsTheEntryAsTheRuntimeDoes(t *testing.T) {
	for name, entry := range map[string]string{
		"an escape in the value": `{"type": "fqdn\u002degress", "dir": "/run/fqdn-egress"}`,
		"a capital in the key":   `{"Type": "fqdn-egress", "dir": "/run/fqdn-egress"}`,
	} {
		t.Run(name, func(t *testing.T) {
			n := newNode(t)
			n.write(n.file("10-aws.conflist"), `{"cniVersion": "0.4.0", "name": "aws-cni", "plugins": [{"type": "aws-cni"}, `+entry+`]}`)
			n.write(filepath.Join(n.bin, Type), "the plugin")
			removed, err := Remove(context.Background(), n.bin, n.conf, "", 0)
			if err != nil || len(removed) != 2 {
				t.Fatalf("removed %q, error %v", removed, err)
			}
			if got := types(n.plugins(n.file("10-aws.conflist"))); got != "aws-cni" {
				t.Errorf("the chain is %q", got)
			}
		})
	}
}

// An agent that goes on without the plugin keeps at it until the plugin is off its node,
// and says why it is not yet.
func TestARemoverKeepsAtIt(t *testing.T) {
	settlePatience = 50 * time.Millisecond
	defer func() { settlePatience = 5 * time.Second }()
	n := newNode(t)
	file := n.file("10-aws.conflist")
	n.write(file, awsConf)
	n.installer(nil).Ensure()
	whole := n.read(file)
	n.write(file, whole[:len(whole)-20])

	r := &Remover{BinDir: n.bin, ConfDir: n.conf, Log: quiet(), retry: 20 * time.Millisecond}
	if off, why := r.Removed(); off || why == "" {
		t.Errorf("before it began: off %v, %q", off, why)
	}
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	done := make(chan struct{})
	go func() { r.Run(ctx); close(done) }()
	for deadline := time.Now().Add(10 * time.Second); ; time.Sleep(5 * time.Millisecond) {
		if off, why := r.Removed(); !off && strings.Contains(why, "10-aws.conflist") {
			break
		}
		if time.Now().After(deadline) {
			t.Fatal("it does not say which chain keeps it")
		}
	}
	if _, err := os.Stat(filepath.Join(n.bin, Type)); err != nil {
		t.Fatalf("the binary went: %v", err)
	}
	// Its owner finishes the file.
	n.write(file, whole)
	select {
	case <-done:
	case <-time.After(10 * time.Second):
		t.Fatal("it never finished")
	}
	if off, why := r.Removed(); !off {
		t.Errorf("not off: %s", why)
	}
	if got := types(n.plugins(file)); got != "aws-cni egress-cni portmap" {
		t.Errorf("the chain is %q", got)
	}
	if _, err := os.Stat(filepath.Join(n.bin, Type)); !os.IsNotExist(err) {
		t.Errorf("the binary is still there: %v", err)
	}
}
