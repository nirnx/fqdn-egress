// fqdn-egress-cni is fqdn-egress's CNI plugin. The agent puts it on the host under the name
// fqdn-egress, at the end of the AWS VPC CNI's chain.
//
// It changes nothing about a pod's network. While a pod's sandbox is being made it asks the
// node's agent whether the pod is ready to start, and returns when the agent has put the
// programs on the pod's interface, or says that no policy selects the pod. The runtime
// starts no container before that, so a pod never reads a DNS answer the programs did not
// see. What it got from the plugin before it, it passes on as it is.
package main

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strings"
	"time"

	"github.com/containernetworking/cni/pkg/skel"
	"github.com/containernetworking/cni/pkg/types"
	current "github.com/containernetworking/cni/pkg/types/100"
	cniversion "github.com/containernetworking/cni/pkg/version"

	"github.com/nirnx/fqdn-egress/internal/cni"
)

// version is set when the binary is built.
var version = "dev"

const (
	// Ignore lets a pod start when the agent did not give its word in time. Its programs
	// come when the agent does, as they did before there was a plugin.
	Ignore = "Ignore"
	// Fail refuses the sandbox then; the kubelet tries again.
	Fail = "Fail"
)

// conf is the plugin's entry in the chain.
type conf struct {
	types.PluginConf
	// Dir is the directory the agent and the plugin share: the agent's socket, the file
	// that says the agent runs, and the plugin's notes.
	Dir string `json:"dir"`
	// Timeout is the longest a pod's start waits for the agent.
	Timeout string `json:"timeout"`
	// FailurePolicy is what happens when the agent did not give its word: Ignore or Fail.
	FailurePolicy string `json:"failurePolicy"`
	// AbsentAfter: with Ignore, an agent that has not run for this long is not waited
	// for at all. A node whose agent was taken away does not slow every pod down for it.
	AbsentAfter string `json:"absentAfter"`

	timeout, absentAfter time.Duration
}

func load(stdin []byte) (*conf, error) {
	c := &conf{Dir: "/run/fqdn-egress", Timeout: "10s", FailurePolicy: Ignore, AbsentAfter: "2m"}
	if err := json.Unmarshal(stdin, c); err != nil {
		return nil, fmt.Errorf("fqdn-egress: reading the configuration: %w", err)
	}
	var err error
	if c.timeout, err = time.ParseDuration(c.Timeout); err != nil || c.timeout <= 0 || c.timeout > 2*time.Minute {
		return nil, fmt.Errorf("fqdn-egress: timeout %q is not a time between nothing and two minutes", c.Timeout)
	}
	if c.absentAfter, err = time.ParseDuration(c.AbsentAfter); err != nil || c.absentAfter <= 0 {
		return nil, fmt.Errorf("fqdn-egress: absentAfter %q is not a time", c.AbsentAfter)
	}
	if c.FailurePolicy != Ignore && c.FailurePolicy != Fail {
		return nil, fmt.Errorf("fqdn-egress: failurePolicy %q is neither %s nor %s", c.FailurePolicy, Ignore, Fail)
	}
	return c, nil
}

type pod struct{ namespace, name, uid string }

// podOf reads the pod out of what a Kubernetes runtime passes as CNI_ARGS.
func podOf(args string) pod {
	var p pod
	for _, pair := range strings.Split(args, ";") {
		k, v, _ := strings.Cut(pair, "=")
		switch k {
		case "K8S_POD_NAMESPACE":
			p.namespace = v
		case "K8S_POD_NAME":
			p.name = v
		case "K8S_POD_UID":
			p.uid = v
		}
	}
	return p
}

// made is what the plugins before this one reported of the pod's network: the host's end
// of its interface, which is the first interface that is in no sandbox (the VPC CNI also
// lists one that does not exist, to keep a number in; it is named dummy), and the pod's
// IPv4 address.
func made(prev types.Result) (hostEnd, address string) {
	result, err := current.NewResultFromResult(prev)
	if err != nil {
		return "", ""
	}
	for _, i := range result.Interfaces {
		if i.Sandbox == "" && !strings.HasPrefix(i.Name, "dummy") {
			hostEnd = i.Name
			break
		}
	}
	for _, ip := range result.IPs {
		if v4 := ip.Address.IP.To4(); v4 != nil {
			address = v4.String()
			break
		}
	}
	return hostEnd, address
}

func add(args *skel.CmdArgs) error { return run(args, os.Stdout) }

func run(args *skel.CmdArgs, out io.Writer) error {
	c, err := load(args.StdinData)
	if err != nil {
		return err
	}
	if c.RawPrevResult == nil {
		return errors.New("fqdn-egress: this plugin makes no network of its own; it follows the AWS VPC CNI's plugin in a chain")
	}
	if err := cniversion.ParsePrevResult(&c.PluginConf); err != nil {
		return fmt.Errorf("fqdn-egress: reading the result of the plugin before: %w", err)
	}
	// Whatever calls this without naming a pod is no kubelet, and no policy selects it.
	if p := podOf(args.Args); p.namespace != "" && p.name != "" {
		hostEnd, address := made(c.PrevResult)
		if err := c.wait(p, hostEnd, address, args.ContainerID); err != nil {
			return err
		}
	}
	result, err := c.PrevResult.GetAsVersion(c.CNIVersion)
	if err != nil {
		return err
	}
	return result.PrintTo(out)
}

// wait returns nil when the pod may start.
func (c *conf) wait(p pod, hostEnd, address, sandbox string) error {
	socket := filepath.Join(c.Dir, cni.SocketFile)
	alive := filepath.Join(c.Dir, cni.AliveFile)
	deadline := time.Now().Add(c.timeout)
	why := "the agent did not answer within " + c.Timeout
	for {
		// An agent that ran a moment ago is being replaced and will be back. One that has
		// shown no sign of life for long is not waited for, nor asked: it may still hold
		// its socket and never answer. Unless pods may not start without it.
		if c.FailurePolicy == Ignore && !cni.Alive(alive, c.absentAfter) {
			why = "no agent has shown a sign of life on this node for " + c.AbsentAfter
			break
		}
		left := time.Until(deadline)
		if left <= 0 {
			break
		}
		ctx, cancel := context.WithDeadline(context.Background(), deadline)
		resp, err := cni.Ask(ctx, socket, cni.Request{
			Namespace: p.namespace, Name: p.name, UID: p.uid, Interface: hostEnd, Address: address, Sandbox: sandbox,
			WaitMillis: left.Milliseconds(),
		})
		cancel()
		if err == nil {
			if resp.Result != cni.Unknown {
				return nil
			}
			// The agent took the time it had. Asking again would not change its mind.
			why = "the agent could not say that the pod is ready: " + resp.Message
			break
		}
		// No agent, or one that stopped before it had an answer: the next one is asked.
		why = fmt.Sprintf("the agent did not answer within %s: %v", c.Timeout, err)
		time.Sleep(min(100*time.Millisecond, max(time.Until(deadline), 0)))
	}
	if c.FailurePolicy == Fail {
		return fmt.Errorf("fqdn-egress: the pod may not start without the agent's word (failurePolicy %s): %s", Fail, why)
	}
	// Nobody reads what a plugin prints when it succeeds: the agent finds this note.
	_ = cni.Note(filepath.Join(c.Dir, cni.MissedFile), cni.Missed{
		Time: time.Now().UTC(), Namespace: p.namespace, Name: p.name, UID: p.uid, Reason: why,
	})
	return nil
}

// nothing is the answer to everything but ADD: the programs go with the interface, and
// the agent sees that for itself.
func nothing(*skel.CmdArgs) error { return nil }

func main() {
	skel.PluginMainFuncs(skel.CNIFuncs{Add: add, Del: nothing, Check: nothing, GC: nothing, Status: nothing},
		cniversion.All, "fqdn-egress "+version)
}
