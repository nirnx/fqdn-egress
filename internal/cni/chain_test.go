package cni

import (
	"context"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/containernetworking/cni/libcni"
	current "github.com/containernetworking/cni/pkg/types/100"
)

var built struct {
	once        sync.Once
	dir         string
	plugin, aws string
	err         error
}

// binaries builds the plugin, and a stand-in for the VPC CNI's, once for all tests.
func binaries(t *testing.T) (plugin, aws string) {
	t.Helper()
	built.once.Do(func() {
		built.dir, built.err = os.MkdirTemp("", "fqdn-egress-cni-test")
		if built.err != nil {
			return
		}
		built.plugin = filepath.Join(built.dir, "fqdn-egress-cni")
		built.aws = filepath.Join(built.dir, "aws-cni")
		for out, pkg := range map[string]string{
			built.plugin: "github.com/nirnx/fqdn-egress/cmd/fqdn-egress-cni",
			built.aws:    "./testdata/awscni",
		} {
			cmd := exec.Command("go", "build", "-o", out, pkg)
			cmd.Env = append(os.Environ(), "CGO_ENABLED=0")
			if msg, err := cmd.CombinedOutput(); err != nil {
				built.err = fmt.Errorf("building %s: %v\n%s", pkg, err, msg)
				return
			}
		}
	})
	if built.err != nil {
		t.Fatal(built.err)
	}
	return built.plugin, built.aws
}

func TestMain(m *testing.M) {
	code := m.Run()
	if built.dir != "" {
		os.RemoveAll(built.dir)
	}
	os.Exit(code)
}

// A node as a runtime sees it: the plugins the VPC CNI and the agent put there, and the
// configuration the two of them wrote.
type runtimeNode struct {
	*node
	t   *testing.T
	run string
	cni *libcni.CNIConfig
}

func newRuntimeNode(t *testing.T, cniVersion string, entry map[string]string) *runtimeNode {
	t.Helper()
	plugin, aws := binaries(t)
	n := newNode(t)
	n.plugin = plugin
	bin, err := os.ReadFile(aws)
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(n.bin, "aws-cni"), bin, 0o755); err != nil {
		t.Fatal(err)
	}
	n.write(n.file("10-aws.conflist"), fmt.Sprintf(`{"cniVersion": %q, "name": "aws-cni", "plugins": [
		{"name": "aws-cni", "type": "aws-cni", "vethPrefix": "eni", "mtu": "9001"}]}`, cniVersion))
	run := t.TempDir()
	if entry == nil {
		entry = map[string]string{}
	}
	entry["dir"] = run
	i := n.installer(entry)
	i.Ensure()
	if ok, why := i.Installed(); !ok {
		t.Fatalf("the plugin is not in the chain: %s", why)
	}
	return &runtimeNode{node: n, t: t, run: run, cni: libcni.NewCNIConfigWithCacheDir([]string{n.bin}, t.TempDir(), nil)}
}

func (n *runtimeNode) list() *libcni.NetworkConfigList {
	n.t.Helper()
	list, err := libcni.ConfListFromFile(n.file("10-aws.conflist"))
	if err != nil {
		n.t.Fatalf("the runtime cannot read the configuration: %v", err)
	}
	return list
}

func sandbox(name string) *libcni.RuntimeConf {
	return &libcni.RuntimeConf{
		ContainerID: "sandbox-of-" + name, NetNS: "/var/run/netns/cni-" + name, IfName: "eth0",
		Args: [][2]string{{"IgnoreUnknown", "1"}, {"K8S_POD_NAMESPACE", "shop"}, {"K8S_POD_NAME", name},
			{"K8S_POD_INFRA_CONTAINER_ID", "sandbox-of-" + name}, {"K8S_POD_UID", "uid-of-" + name}},
	}
}

// The whole of it, as a container runtime runs it: the chain the installer wrote, read by
// the CNI library, with the plugin's binary the installer put in place, for every version
// of the CNI specification a configuration may name.
func TestInARuntimesHands(t *testing.T) {
	for _, cniVersion := range []string{"0.3.1", "0.4.0", "1.0.0", "1.1.0"} {
		t.Run(cniVersion, func(t *testing.T) {
			n := newRuntimeNode(t, cniVersion, nil)
			var (
				mu    sync.Mutex
				asked []Request
			)
			ln, err := Listen(n.run)
			if err != nil {
				t.Fatal(err)
			}
			ctx, cancel := context.WithCancel(context.Background())
			done := make(chan struct{})
			go func() {
				Serve(ctx, ln, func(_ context.Context, req Request) Response {
					mu.Lock()
					defer mu.Unlock()
					asked = append(asked, req)
					return Response{Result: Covered, Names: 2}
				}, quiet())
				close(done)
			}()
			defer func() { cancel(); <-done }()

			list := n.list()
			if got := len(list.Plugins); got != 2 || list.Plugins[1].Network.Type != Type {
				t.Fatalf("the runtime reads a chain of %d plugins", got)
			}
			rt := sandbox("web-1")
			res, err := n.cni.AddNetworkList(context.Background(), list, rt)
			if err != nil {
				t.Fatalf("ADD: %v", err)
			}
			// The runtime gets what the VPC CNI's plugin reported, through this one, in the
			// version of the specification the configuration names.
			if res.Version() != cniVersion {
				t.Errorf("the result is of version %s", res.Version())
			}
			result, err := current.NewResultFromResult(res)
			if err != nil {
				t.Fatal(err)
			}
			if len(result.Interfaces) != 3 || result.Interfaces[0].Name != "eni0123456789a" || result.Interfaces[1].Sandbox != rt.NetNS {
				t.Errorf("the interfaces of the result: %+v", result.Interfaces)
			}
			if len(result.IPs) != 1 || result.IPs[0].Address.String() != "10.0.3.7/32" {
				t.Errorf("the addresses of the result: %+v", result.IPs)
			}
			mu.Lock()
			if len(asked) != 1 {
				t.Fatalf("the agent was asked %d times", len(asked))
			}
			q := asked[0]
			mu.Unlock()
			if q.Namespace != "shop" || q.Name != "web-1" || q.UID != "uid-of-web-1" || q.Interface != "eni0123456789a" || q.Sandbox != "sandbox-of-web-1" {
				t.Errorf("the agent was asked %+v", q)
			}

			// The rest of a sandbox's life asks the agent nothing, though it is there.
			// CHECK came with 0.4.0 of the specification.
			if cniVersion != "0.3.1" {
				if err := n.cni.CheckNetworkList(context.Background(), list, rt); err != nil {
					t.Errorf("CHECK: %v", err)
				}
			}
			if err := n.cni.GCNetworkList(context.Background(), list, &libcni.GCArgs{}); err != nil {
				t.Errorf("GC: %v", err)
			}
			if err := n.cni.GetStatusNetworkList(context.Background(), list); err != nil {
				t.Errorf("STATUS: %v", err)
			}
			if err := n.cni.DelNetworkList(context.Background(), list, rt); err != nil {
				t.Errorf("DEL: %v", err)
			}
			mu.Lock()
			defer mu.Unlock()
			if len(asked) != 1 {
				t.Errorf("the agent was asked %d times in all", len(asked))
			}
		})
	}
}

// What a kubelet shows for a pod that may not start: the plugin's own words.
func TestARuntimeIsToldWhy(t *testing.T) {
	n := newRuntimeNode(t, "0.4.0", map[string]string{"timeout": "300ms", "failurePolicy": "Fail"})
	_, err := n.cni.AddNetworkList(context.Background(), n.list(), sandbox("web-1"))
	if err == nil {
		t.Fatal("the sandbox was made with no agent to vouch for the pod")
	}
	for _, part := range []string{`type="fqdn-egress"`, "failurePolicy Fail", "did not answer within 300ms"} {
		if !strings.Contains(err.Error(), part) {
			t.Errorf("the error does not say %q: %v", part, err)
		}
	}
}

// With nobody to ask, and nobody lately, pods start as they did before there was a plugin,
// and at once. And once the plugin is taken off the node, the chain is the VPC CNI's again.
func TestARuntimeWithoutAnAgent(t *testing.T) {
	n := newRuntimeNode(t, "0.4.0", nil)
	began := time.Now()
	if _, err := n.cni.AddNetworkList(context.Background(), n.list(), sandbox("web-1")); err != nil {
		t.Fatalf("ADD: %v", err)
	}
	if took := time.Since(began); took > 3*time.Second {
		t.Errorf("the sandbox took %s", took)
	}
	notes, err := Drain(filepath.Join(n.run, MissedFile))
	if err != nil || len(notes) != 1 || notes[0].Name != "web-1" {
		t.Errorf("notes %+v, %v", notes, err)
	}

	// A runtime that read the chain before the plugin left it still finds the binary.
	old := n.list()
	leaving := make(chan error, 1)
	go func() { _, err := Remove(n.bin, n.conf, n.run, 700*time.Millisecond); leaving <- err }()
	for len(n.list().Plugins) != 1 {
		time.Sleep(5 * time.Millisecond)
	}
	if _, err := n.cni.AddNetworkList(context.Background(), old, sandbox("web-3")); err != nil {
		t.Errorf("ADD through a chain read before the plugin left it: %v", err)
	}
	if err := n.cni.DelNetworkList(context.Background(), old, sandbox("web-3")); err != nil {
		t.Errorf("DEL through a chain read before the plugin left it: %v", err)
	}
	if err := <-leaving; err != nil {
		t.Fatal(err)
	}
	list := n.list()
	if len(list.Plugins) != 1 || list.Plugins[0].Network.Type != "aws-cni" {
		t.Fatalf("the chain after the plugin was removed: %d plugins", len(list.Plugins))
	}
	if _, err := n.cni.AddNetworkList(context.Background(), list, sandbox("web-2")); err != nil {
		t.Fatalf("ADD without the plugin: %v", err)
	}
}
