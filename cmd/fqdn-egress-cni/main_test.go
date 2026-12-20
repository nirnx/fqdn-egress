package main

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
	"testing"
	"time"

	"github.com/containernetworking/cni/pkg/skel"

	"github.com/nirnx/fqdn-egress/internal/cni"
)

// What the AWS VPC CNI's plugin hands to the next one for a pod.
const prevResult = `{
  "cniVersion": "0.4.0",
  "interfaces": [
    {"name": "eni0123456789a"},
    {"name": "eth0", "sandbox": "/var/run/netns/cni-1", "mac": "254"},
    {"name": "dummy0123456789a", "mac": "0"}
  ],
  "ips": [{"version": "4", "interface": 1, "address": "10.0.3.7/32", "gateway": "169.254.1.1"}],
  "dns": {}
}`

const k8sArgs = "IgnoreUnknown=1;K8S_POD_NAMESPACE=shop;K8S_POD_NAME=web-1;K8S_POD_INFRA_CONTAINER_ID=abc;K8S_POD_UID=u1"

func stdin(dir string, more ...string) []byte {
	extra := ""
	for i := 0; i+1 < len(more); i += 2 {
		extra += fmt.Sprintf(`, %q: %q`, more[i], more[i+1])
	}
	return []byte(fmt.Sprintf(`{"cniVersion": "0.4.0", "name": "aws-cni", "type": "fqdn-egress", "dir": %q%s, "prevResult": %s}`, dir, extra, prevResult))
}

// agent answers in dir until the test ends, and remembers what it was asked.
type agent struct {
	mu    sync.Mutex
	asked []cni.Request
}

func (a *agent) questions() []cni.Request {
	a.mu.Lock()
	defer a.mu.Unlock()
	return append([]cni.Request(nil), a.asked...)
}

func (a *agent) start(t *testing.T, dir string, answer cni.Response) {
	t.Helper()
	ln, err := cni.Listen(dir)
	if err != nil {
		t.Error(err)
		return
	}
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan struct{})
	go func() {
		cni.Serve(ctx, ln, func(_ context.Context, req cni.Request) cni.Response {
			a.mu.Lock()
			a.asked = append(a.asked, req)
			a.mu.Unlock()
			return answer
		}, slog.New(slog.NewTextHandler(io.Discard, nil)))
		close(done)
	}()
	t.Cleanup(func() { cancel(); <-done })
}

func add4(t *testing.T, conf []byte, args string) (string, time.Duration, error) {
	t.Helper()
	var out bytes.Buffer
	began := time.Now()
	err := run(&skel.CmdArgs{ContainerID: "abc", Netns: "/var/run/netns/cni-1", IfName: "eth0", Args: args, StdinData: conf}, &out)
	return out.String(), time.Since(began), err
}

// same reports whether the plugin printed the result it was given.
func same(t *testing.T, printed string) {
	t.Helper()
	var got, want any
	if err := json.Unmarshal([]byte(printed), &got); err != nil {
		t.Fatalf("printed %q: %v", printed, err)
	}
	if err := json.Unmarshal([]byte(prevResult), &want); err != nil {
		t.Fatal(err)
	}
	if !reflect.DeepEqual(got, want) {
		t.Errorf("the result was not passed on as it came:\n%s", printed)
	}
}

func notes(t *testing.T, dir string) []cni.Missed {
	t.Helper()
	n, err := cni.Drain(filepath.Join(dir, cni.MissedFile))
	if err != nil {
		t.Fatal(err)
	}
	return n
}

func TestAPodWaitsForTheAgentsWord(t *testing.T) {
	for _, answer := range []cni.Response{{Result: cni.Covered, Names: 2}, {Result: cni.Nothing}} {
		dir := t.TempDir()
		var a agent
		a.start(t, dir, answer)
		out, _, err := add4(t, stdin(dir), k8sArgs)
		if err != nil {
			t.Fatal(err)
		}
		same(t, out)
		asked := a.questions()
		if len(asked) != 1 {
			t.Fatalf("the agent was asked %d times", len(asked))
		}
		q := asked[0]
		if q.Namespace != "shop" || q.Name != "web-1" || q.UID != "u1" || q.Interface != "eni0123456789a" || q.Sandbox != "abc" {
			t.Errorf("the agent was asked %+v", q)
		}
		if q.WaitMillis < 9000 || q.WaitMillis > 10000 {
			t.Errorf("the plugin said it waits %d ms, with a timeout of 10s", q.WaitMillis)
		}
		if n := notes(t, dir); len(n) != 0 {
			t.Errorf("a note about a pod the agent answered for: %+v", n)
		}
	}
}

// No agent has run on the node for long, or ever: the pod starts at once, and a note says
// that it did.
func TestNoAgentAndNoneLately(t *testing.T) {
	dir := t.TempDir()
	out, took, err := add4(t, stdin(dir), k8sArgs)
	if err != nil {
		t.Fatal(err)
	}
	same(t, out)
	if took > time.Second {
		t.Errorf("waited %s for an agent that is not there", took)
	}
	n := notes(t, dir)
	if len(n) != 1 || n[0].Namespace != "shop" || n[0].Name != "web-1" || n[0].UID != "u1" || !strings.Contains(n[0].Reason, "no agent has run") {
		t.Errorf("notes %+v", n)
	}

	// A sign of life from long ago is none.
	alive := filepath.Join(dir, cni.AliveFile)
	if err := cni.Touch(alive); err != nil {
		t.Fatal(err)
	}
	old := time.Now().Add(-time.Hour)
	if err := os.Chtimes(alive, old, old); err != nil {
		t.Fatal(err)
	}
	if _, took, err := add4(t, stdin(dir), k8sArgs); err != nil || took > time.Second {
		t.Errorf("with an agent an hour gone: %v after %s", err, took)
	}
}

// An agent that ran a moment ago is being replaced: the pod waits for the next one.
func TestWaitsForAnAgentOnItsWay(t *testing.T) {
	dir := t.TempDir()
	if err := cni.Touch(filepath.Join(dir, cni.AliveFile)); err != nil {
		t.Fatal(err)
	}
	var a agent
	go func() {
		time.Sleep(400 * time.Millisecond)
		a.start(t, dir, cni.Response{Result: cni.Covered, Names: 1})
	}()
	out, took, err := add4(t, stdin(dir), k8sArgs)
	if err != nil {
		t.Fatal(err)
	}
	same(t, out)
	if took < 400*time.Millisecond || took > 3*time.Second {
		t.Errorf("the pod started after %s; the agent came after 400ms", took)
	}
	if len(a.questions()) != 1 {
		t.Errorf("the agent was asked %d times", len(a.questions()))
	}
	if n := notes(t, dir); len(n) != 0 {
		t.Errorf("a note about a pod that waited for its agent: %+v", n)
	}
}

func TestAnAgentThatDoesNotCome(t *testing.T) {
	dir := t.TempDir()
	if err := cni.Touch(filepath.Join(dir, cni.AliveFile)); err != nil {
		t.Fatal(err)
	}
	// Ignore: the pod starts after the time it was given, and a note says so.
	out, took, err := add4(t, stdin(dir, "timeout", "500ms"), k8sArgs)
	if err != nil {
		t.Fatal(err)
	}
	same(t, out)
	if took < 450*time.Millisecond || took > 2*time.Second {
		t.Errorf("the pod started after %s, with a timeout of 500ms", took)
	}
	if n := notes(t, dir); len(n) != 1 || !strings.Contains(n[0].Reason, "did not answer within 500ms") {
		t.Errorf("notes %+v", n)
	}

	// Fail: it does not start.
	out, took, err = add4(t, stdin(dir, "timeout", "500ms", "failurePolicy", "Fail"), k8sArgs)
	if err == nil || !strings.Contains(err.Error(), "failurePolicy Fail") || !strings.Contains(err.Error(), "did not answer within 500ms") {
		t.Errorf("error %v", err)
	}
	if out != "" {
		t.Errorf("a result was printed for a pod that may not start: %s", out)
	}
	if took < 450*time.Millisecond {
		t.Errorf("gave up after %s, with a timeout of 500ms", took)
	}
	if n := notes(t, dir); len(n) != 0 {
		t.Errorf("a note about a pod that did not start: %+v", n)
	}
}

// With Fail, an agent that is long gone is waited for all the same: pods may not start
// without one.
func TestFailWaitsForAnAgentLongGone(t *testing.T) {
	dir := t.TempDir()
	_, took, err := add4(t, stdin(dir, "timeout", "400ms", "failurePolicy", "Fail"), k8sArgs)
	if err == nil {
		t.Fatal("the pod started with no agent")
	}
	if took < 350*time.Millisecond {
		t.Errorf("gave up after %s, with a timeout of 400ms", took)
	}
}

func TestTheAgentCannotSay(t *testing.T) {
	dir := t.TempDir()
	var a agent
	a.start(t, dir, cni.Response{Result: cni.Unknown, Message: "the policies cannot be read"})

	out, took, err := add4(t, stdin(dir), k8sArgs)
	if err != nil {
		t.Fatal(err)
	}
	same(t, out)
	if took > 2*time.Second || len(a.questions()) != 1 {
		t.Errorf("asked %d times in %s: the agent's answer is final", len(a.questions()), took)
	}
	if n := notes(t, dir); len(n) != 1 || !strings.Contains(n[0].Reason, "the policies cannot be read") {
		t.Errorf("notes %+v", n)
	}

	_, _, err = add4(t, stdin(dir, "failurePolicy", "Fail"), k8sArgs)
	if err == nil || !strings.Contains(err.Error(), "the policies cannot be read") {
		t.Errorf("error %v", err)
	}
}

func TestWhatIsNoPodIsNotAskedAbout(t *testing.T) {
	dir := t.TempDir()
	var a agent
	a.start(t, dir, cni.Response{Result: cni.Unknown})
	for _, args := range []string{"", "IgnoreUnknown=1", "K8S_POD_NAME=web-1"} {
		out, _, err := add4(t, stdin(dir, "failurePolicy", "Fail"), args)
		if err != nil {
			t.Fatalf("with the arguments %q: %v", args, err)
		}
		same(t, out)
	}
	if len(a.questions()) != 0 {
		t.Errorf("the agent was asked %d times", len(a.questions()))
	}
}

func TestConfiguration(t *testing.T) {
	dir := t.TempDir()
	for name, conf := range map[string][]byte{
		"not chained":          []byte(`{"cniVersion": "0.4.0", "name": "aws-cni", "type": "fqdn-egress"}`),
		"no JSON":              []byte(`{`),
		"a timeout of nothing": stdin(dir, "timeout", "0s"),
		"a long timeout":       stdin(dir, "timeout", "3m"),
		"no timeout":           stdin(dir, "timeout", "soon"),
		"an unknown policy":    stdin(dir, "failurePolicy", "Sometimes"),
		"no time of absence":   stdin(dir, "absentAfter", "-1s"),
	} {
		if out, _, err := add4(t, conf, k8sArgs); err == nil || out != "" {
			t.Errorf("%s: error %v, printed %q", name, err, out)
		}
	}
	// What the agent writes into the chain is taken.
	c, err := load(stdin(dir, "timeout", "30s", "failurePolicy", "Fail"))
	if err != nil || c.timeout != 30*time.Second || c.FailurePolicy != Fail || c.absentAfter != 2*time.Minute || c.Dir != dir {
		t.Errorf("configuration %+v, %v", c, err)
	}
}

func TestTheRestIsNothing(t *testing.T) {
	// DEL, CHECK and the others ask nobody and need no agent.
	if err := nothing(&skel.CmdArgs{StdinData: stdin(t.TempDir())}); err != nil {
		t.Error(err)
	}
	if got := podOf(k8sArgs); got != (pod{"shop", "web-1", "u1"}) {
		t.Errorf("the pod of the arguments is %+v", got)
	}
}
