// Package cni is what the agent and its CNI plugin share: the question the plugin asks
// while a pod's sandbox is being made, the socket it is asked over, and the plugin's place
// in the node's CNI configuration.
//
// The plugin is chained behind the AWS VPC CNI's. The runtime starts no container of a pod
// before every plugin of the chain has returned, so a plugin that returns once the agent
// has put the programs on the pod's interface makes sure the pod never sends a packet, or
// reads a DNS answer, without them.
package cni

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"time"
)

// Type is the plugin's type in a CNI configuration, and so the name of its binary.
const Type = "fqdn-egress"

// The files of the directory the agent and the plugin share. It has the same path for
// both: the plugin runs on the host, the agent mounts the host's directory.
const (
	SocketFile = "cni.sock"
	AliveFile  = "alive"
	MissedFile = "missed.log"
)

// Version of the question. A plugin that an older agent left on the host may ask a newer
// agent, and the other way round: fields are only ever added.
const Version = 1

// Request is the plugin's question: is this pod, whose interface has just been made,
// ready to start?
type Request struct {
	Version   int    `json:"version"`
	Namespace string `json:"namespace"`
	Name      string `json:"name"`
	UID       string `json:"uid,omitempty"`
	// Interface is the host's end of the pod's veth pair, as the plugin before this one
	// reported it. Empty when it reported none.
	Interface string `json:"interface,omitempty"`
	// Address is the pod's IPv4 address, as the plugin before this one reported it. A
	// sandbox that is made again for a pod has a new one before the API shows it.
	Address string `json:"address,omitempty"`
	Sandbox string `json:"sandbox,omitempty"`
	// WaitMillis is how long the plugin still waits for the answer.
	WaitMillis int64 `json:"waitMillis"`
}

// Result is the agent's answer.
type Result string

const (
	// Covered: policies select the pod, and the programs are on its interface with their
	// rules.
	Covered Result = "covered"
	// Nothing: no policy selects the pod, so there is nothing to put on its interface.
	Nothing Result = "nothing"
	// Unknown: the agent cannot say, or could not do it. Message says why.
	Unknown Result = "unknown"
)

type Response struct {
	Result  Result `json:"result"`
	Names   int    `json:"names,omitempty"`
	Message string `json:"message,omitempty"`
}

// maxMessage bounds one question or answer on the wire.
const maxMessage = 64 << 10

// Ask sends one question to the agent's socket and reads its answer. It returns an error
// when the agent could not be asked or did not answer before ctx ended; the answer may
// still be Unknown.
func Ask(ctx context.Context, socket string, req Request) (Response, error) {
	var d net.Dialer
	conn, err := d.DialContext(ctx, "unix", socket)
	if err != nil {
		return Response{}, err
	}
	defer conn.Close()
	if deadline, ok := ctx.Deadline(); ok {
		_ = conn.SetDeadline(deadline)
	}
	// A context that ends without a deadline still ends the wait.
	done := make(chan struct{})
	defer close(done)
	go func() {
		select {
		case <-ctx.Done():
			_ = conn.SetDeadline(time.Unix(1, 0))
		case <-done:
		}
	}()

	req.Version = Version
	if err := json.NewEncoder(conn).Encode(req); err != nil {
		return Response{}, fmt.Errorf("asking the agent: %w", err)
	}
	var resp Response
	if err := json.NewDecoder(io.LimitReader(conn, maxMessage)).Decode(&resp); err != nil {
		if errors.Is(err, io.EOF) {
			return Response{}, errors.New("the agent closed the connection without an answer")
		}
		return Response{}, fmt.Errorf("reading the agent's answer: %w", err)
	}
	switch resp.Result {
	case Covered, Nothing, Unknown:
	default:
		return Response{}, fmt.Errorf("the agent answered %q, which this plugin does not know", resp.Result)
	}
	return resp, nil
}
