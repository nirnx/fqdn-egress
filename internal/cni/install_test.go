package cni

import (
	"bytes"
	"context"
	"encoding/json"
	"io"
	"log/slog"
	"os"
	"path/filepath"
	"reflect"
	"strings"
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
		entry = map[string]string{"dir": "/run/fqdn-egress", "timeout": "10s", "failurePolicy": "Ignore"}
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
	changed := 0
	i.Changed = func() { changed++ }
	i.Ensure()

	if ok, where := i.Installed(); !ok || where != n.file("10-aws.conflist") {
		t.Fatalf("installed %v in %q", ok, where)
	}
	if changed != 1 {
		t.Errorf("told of a change %d times, want once", changed)
	}
	got := n.plugins(n.file("10-aws.conflist"))
	if types(got) != "aws-cni egress-cni portmap fqdn-egress" {
		t.Fatalf("the chain is %q", types(got))
	}
	want := map[string]any{"type": "fqdn-egress", "dir": "/run/fqdn-egress", "timeout": "10s", "failurePolicy": "Ignore"}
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
	within(2*time.Second, "at the start")
	for round := 0; round < 5; round++ {
		n.write(n.file("10-aws.conflist"), awsConf)
		// Well inside the seconds the installer lets pass between two looks of its own.
		within(time.Second, "after the CNI wrote its configuration")
	}
	// A file that is renamed into place, as other tools write it.
	n.write(filepath.Join(n.conf, "new"), awsConf)
	if err := os.Rename(filepath.Join(n.conf, "new"), n.file("10-aws.conflist")); err != nil {
		t.Fatal(err)
	}
	within(time.Second, "after the configuration was replaced")
	if got := types(n.plugins(n.file("10-aws.conflist"))); got != "aws-cni egress-cni portmap fqdn-egress" {
		t.Errorf("the chain is %q", got)
	}
}

func TestAnEntryOfOtherSettingsIsReplaced(t *testing.T) {
	n := newNode(t)
	n.write(n.file("10-aws.conflist"), awsConf)
	n.installer(nil).Ensure()
	n.installer(map[string]string{"dir": "/run/fqdn-egress", "timeout": "30s", "failurePolicy": "Fail"}).Ensure()
	got := n.plugins(n.file("10-aws.conflist"))
	if types(got) != "aws-cni egress-cni portmap fqdn-egress" {
		t.Fatalf("the chain is %q", types(got))
	}
	if got[3]["timeout"] != "30s" || got[3]["failurePolicy"] != "Fail" {
		t.Errorf("the entry is %v", got[3])
	}
}

func TestNoPlaceForThePlugin(t *testing.T) {
	other := strings.ReplaceAll(awsConf, `"type": "aws-cni"`, `"type": "some-cni"`)
	for name, tc := range map[string]struct {
		files map[string]string
		why   string
	}{
		"no configuration yet":   {nil, "no CNI configuration yet"},
		"another CNI's chain":    {map[string]string{"10-other.conflist": other}, "no aws-cni plugin"},
		"half written":           {map[string]string{"10-aws.conflist": awsConf[:len(awsConf)/2]}, "not JSON"},
		"a single plugin":        {map[string]string{"10-aws.conf": `{"cniVersion":"0.4.0","type":"aws-cni"}`}, "single plugin"},
		"no chain in the file":   {map[string]string{"10-aws.conflist": `{"cniVersion":"0.4.0","name":"x"}`}, "no list of plugins"},
		"more than one document": {map[string]string{"10-aws.conflist": awsConf + "\n}"}, "something follows"},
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
	changed := 0
	i.Changed = func() { changed++ }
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
	if ok, _ := i.Installed(); !ok || changed != 1 {
		t.Fatalf("installed %v, told of %d changes", ok, changed)
	}
	if err := os.Remove(n.file("10-aws.conflist")); err != nil {
		t.Fatal(err)
	}
	i.Ensure()
	if ok, _ := i.Installed(); ok || changed != 2 {
		t.Fatalf("installed %v after the configuration went, told of %d changes", ok, changed)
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

func TestRemove(t *testing.T) {
	n := newNode(t)
	n.write(n.file("10-aws.conflist"), awsConf)
	// A configuration that is nobody's business here, and cannot even be read.
	n.write(n.file("99-broken.conflist"), `{"plugins": [`)
	run := filepath.Join(t.TempDir(), "run")
	if err := os.MkdirAll(run, 0o755); err != nil {
		t.Fatal(err)
	}
	n.write(filepath.Join(run, AliveFile), "")
	n.write(filepath.Join(run, MissedFile), "")
	n.installer(nil).Ensure()

	removed, err := Remove(n.bin, n.conf, run, 0)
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
	if n.read(n.file("99-broken.conflist")) != `{"plugins": [` {
		t.Error("another configuration was changed")
	}
	if left, _ := os.ReadDir(run); len(left) != 0 {
		t.Errorf("%d files are left in the shared directory", len(left))
	}

	removed, err = Remove(n.bin, n.conf, run, time.Hour)
	if err != nil || len(removed) != 0 {
		t.Errorf("a second time: removed %q, error %v", removed, err)
	}
	// Directories that are not there are clean.
	if _, err := Remove(filepath.Join(n.bin, "none"), filepath.Join(n.conf, "none"), "", time.Hour); err != nil {
		t.Errorf("with nothing there: %v", err)
	}
}

// The binary stays for as long as a chain names it: a pod could not start otherwise.
func TestRemoveKeepsTheBinaryWhileAnEntryStays(t *testing.T) {
	n := newNode(t)
	n.write(n.file("10-aws.conflist"), awsConf)
	n.installer(nil).Ensure()
	held := n.read(n.file("10-aws.conflist"))
	// Its owner is halfway through writing it, and stays there.
	n.write(n.file("10-aws.conflist"), held[:len(held)-20])

	if _, err := Remove(n.bin, n.conf, "", 0); err == nil {
		t.Fatal("no error though the entry could not be taken out")
	}
	if _, err := os.Stat(filepath.Join(n.bin, Type)); err != nil {
		t.Errorf("the binary went while a chain still names it: %v", err)
	}
}

// The VPC CNI writes its configuration into the file that is there. If it does so in the
// instant between the installer's last look at the file and the rename that replaces it,
// its words go into a file nobody reads any more: the installer sees that, and puts them
// in place with the entry.
func TestTheOwnersWriteIsNotLost(t *testing.T) {
	newer := strings.ReplaceAll(awsConf, `"mtu": "9001"`, `"mtu": "1500"`)
	for name, write := range map[string]func(path string){
		"in one go": func(path string) {
			if err := os.WriteFile(path, []byte(newer), 0o644); err != nil {
				t.Error(err)
			}
		},
		// As it really does: the file is emptied, and filled a little later.
		"in two steps": func(path string) {
			f, err := os.OpenFile(path, os.O_WRONLY|os.O_TRUNC, 0o644)
			if err != nil {
				t.Error(err)
				return
			}
			_, _ = f.WriteString(newer[:len(newer)/3])
			go func() {
				defer f.Close()
				time.Sleep(150 * time.Millisecond)
				_, _ = f.WriteString(newer[len(newer)/3:])
			}()
		},
	} {
		t.Run(name, func(t *testing.T) {
			n := newNode(t)
			n.write(n.file("10-aws.conflist"), awsConf)
			times := 0
			beforeRename = func() {
				if times++; times == 1 {
					write(n.file("10-aws.conflist"))
				}
			}
			defer func() { beforeRename = func() {} }()
			i := n.installer(nil)
			i.Ensure()
			if ok, why := i.Installed(); !ok {
				t.Fatalf("not installed: %s", why)
			}
			got := n.plugins(n.file("10-aws.conflist"))
			if types(got) != "aws-cni egress-cni portmap fqdn-egress" {
				t.Fatalf("the chain is %q", types(got))
			}
			if got[0]["mtu"] != "1500" || got[1]["mtu"] != "1500" {
				t.Errorf("what the CNI wrote meanwhile is lost: mtu %v and %v", got[0]["mtu"], got[1]["mtu"])
			}
			if times != 2 {
				t.Errorf("the configuration was replaced %d times, want twice", times)
			}
		})
	}
}

func TestADirectoryThatIsMadeLaterOrReplaced(t *testing.T) {
	n := newNode(t)
	// As the agent sees it: the directory above is mounted, the one for the configurations
	// is not there yet.
	if err := os.Remove(n.conf); err != nil {
		t.Fatal(err)
	}
	i := n.installer(nil)
	// Nobody looks by the clock while there is a directory to watch: what follows is the
	// watch's doing.
	i.lookWatching, i.lookBlind = time.Hour, 50*time.Millisecond
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan struct{})
	go func() { i.Run(ctx); close(done) }()
	defer func() { cancel(); <-done }()
	within := func(what string) {
		t.Helper()
		deadline := time.Now().Add(5 * time.Second)
		for {
			b, err := os.ReadFile(n.file("10-aws.conflist"))
			if err == nil && bytes.Contains(b, []byte(`"fqdn-egress"`)) {
				return
			}
			if time.Now().After(deadline) {
				t.Fatalf("%s: the entry is not there", what)
			}
			time.Sleep(5 * time.Millisecond)
		}
	}
	time.Sleep(200 * time.Millisecond)
	if ok, why := i.Installed(); ok || !strings.Contains(why, "no CNI configuration yet") {
		t.Fatalf("with no directory: installed %v, %q", ok, why)
	}
	if err := os.Mkdir(n.conf, 0o755); err != nil {
		t.Fatal(err)
	}
	n.write(n.file("10-aws.conflist"), awsConf)
	within("in a directory that was made later")

	// Another directory in its place, as when somebody clears the node's CNI state.
	if err := os.Rename(n.conf, n.conf+".old"); err != nil {
		t.Fatal(err)
	}
	if err := os.Mkdir(n.conf, 0o755); err != nil {
		t.Fatal(err)
	}
	n.write(n.file("10-aws.conflist"), awsConf)
	within("in a directory that took the place of the first")
	// And that one is watched in its turn.
	time.Sleep(300 * time.Millisecond)
	n.write(n.file("10-aws.conflist"), awsConf)
	within("after a write into the directory that took its place")
}

// A configuration that cannot be looked at may name the plugin: its binary stays.
func TestRemoveGoesByWhatItCouldRead(t *testing.T) {
	n := newNode(t)
	n.write(n.file("10-aws.conflist"), awsConf)
	n.installer(nil).Ensure()
	notADirectory := filepath.Join(t.TempDir(), "net.d")
	n.write(notADirectory, "")
	if removed, err := Remove(n.bin, notADirectory, "", 0); err == nil || len(removed) != 0 {
		t.Fatalf("removed %q, error %v", removed, err)
	}
	if _, err := os.Stat(filepath.Join(n.bin, Type)); err != nil {
		t.Errorf("the binary went though the configurations could not be listed: %v", err)
	}
}

// A runtime that read the chain a moment ago may be halfway through it: the binary is
// still there when it gets to the plugin.
func TestRemoveLeavesTheBinaryForAWhile(t *testing.T) {
	n := newNode(t)
	n.write(n.file("10-aws.conflist"), awsConf)
	n.installer(nil).Ensure()
	done := make(chan error, 1)
	go func() { _, err := Remove(n.bin, n.conf, "", 600*time.Millisecond); done <- err }()
	deadline := time.Now().Add(5 * time.Second)
	for bytes.Contains([]byte(n.read(n.file("10-aws.conflist"))), []byte(`"fqdn-egress"`)) {
		if time.Now().After(deadline) {
			t.Fatal("the entry stays")
		}
		time.Sleep(5 * time.Millisecond)
	}
	time.Sleep(200 * time.Millisecond)
	if _, err := os.Stat(filepath.Join(n.bin, Type)); err != nil {
		t.Errorf("the binary went with the entry: %v", err)
	}
	if err := <-done; err != nil {
		t.Fatal(err)
	}
	if _, err := os.Stat(filepath.Join(n.bin, Type)); !os.IsNotExist(err) {
		t.Errorf("the binary is still there in the end: %v", err)
	}
}

// The plugin's name as another writer may spell it.
func TestRemoveReadsTheNameAsJSON(t *testing.T) {
	n := newNode(t)
	n.write(n.file("10-aws.conflist"), `{"cniVersion": "0.4.0", "name": "aws-cni", "plugins": [
		{"type": "aws-cni"}, {"type": "fqdn\u002degress", "dir": "/run/fqdn-egress"}]}`)
	n.write(filepath.Join(n.bin, Type), "the plugin")
	removed, err := Remove(n.bin, n.conf, "", 0)
	if err != nil || len(removed) != 2 {
		t.Fatalf("removed %q, error %v", removed, err)
	}
	if got := types(n.plugins(n.file("10-aws.conflist"))); got != "aws-cni" {
		t.Errorf("the chain is %q", got)
	}
}
