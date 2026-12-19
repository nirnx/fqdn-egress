package agent

import (
	"context"
	"crypto/sha1"
	"encoding/hex"
	"errors"
	"fmt"
	"log/slog"
	"net"
	"net/netip"
	"strings"
	"time"

	"github.com/vishvananda/netlink"
	"golang.org/x/sys/unix"
)

// HostLinks finds pods' interfaces in the host's network namespace, the way the AWS VPC CNI
// makes them: the host's end of a pod's veth pair is named by Prefix and the first eleven
// hex digits of the SHA-1 of "<namespace>.<name>", and the host's main routing table has a
// route to the pod's address over it.
//
// The name is known before the pod has an address, so the programs can be on the interface
// by the time the first container starts. It says which pod name the interface is for, not
// which pod: the next sandbox of a pod, and the next pod of a StatefulSet, get an interface
// of the same name. So once the API shows an address for the pod, the route to that address
// has to lead over the interface, or the interface is not taken for this pod's.
type HostLinks struct {
	Prefix string
	Log    *slog.Logger
}

// Expected is the name a pod's interface has.
func (h *HostLinks) Expected(namespace, name string) string {
	sum := sha1.Sum([]byte(namespace + "." + name))
	return h.Prefix + hex.EncodeToString(sum[:])[:11]
}

// named reports a name of the shape Expected gives: the prefix and eleven hex digits. A
// prefix that is only the beginning of the CNI's ("en" for "eni") does not pass for it.
func (h *HostLinks) named(name string) bool {
	rest, ok := strings.CutPrefix(name, h.Prefix)
	if !ok || len(rest) != 11 {
		return false
	}
	for _, c := range rest {
		if !(c >= '0' && c <= '9' || c >= 'a' && c <= 'f') {
			return false
		}
	}
	return true
}

func (h *HostLinks) Find(namespace, name string, ip netip.Addr) (Link, bool, error) {
	want := h.Expected(namespace, name)
	l, err := netlink.LinkByName(want)
	var missing netlink.LinkNotFoundError
	if errors.As(err, &missing) {
		// A pod that has an address has an interface, and the host a route to the address
		// over it. A route over an interface that is not named the way this agent names
		// them says it looks for names the CNI does not give: an error, not something to
		// wait for. (Over an interface that is named that way, the address is another
		// pod's by now, and this pod's sandbox is being made again.)
		if ip.IsValid() {
			if routed, ok, rerr := routeTo(ip); rerr == nil && ok {
				if other, lerr := netlink.LinkByIndex(routed); lerr == nil && !h.named(other.Attrs().Name) {
					return Link{}, false, fmt.Errorf("the route to the pod's address %s leads over %s, while the agent looks for %s: is -veth-prefix (%q) the VPC CNI's AWS_VPC_K8S_CNI_VETHPREFIX?",
						ip, other.Attrs().Name, want, h.Prefix)
				}
			}
		}
		return Link{}, false, nil
	}
	if err != nil {
		return Link{}, false, err
	}
	if l.Type() != "veth" {
		return Link{}, false, fmt.Errorf("%s is a %s, not a veth", want, l.Type())
	}
	if ip.IsValid() {
		routed, ok, err := routeTo(ip)
		if err != nil {
			return Link{}, false, err
		}
		if !ok || routed != l.Attrs().Index {
			return Link{}, false, nil
		}
	}
	return Link{Index: l.Attrs().Index, Name: want}, true, nil
}

// routeTo is the interface of the host route to exactly this address in the main table.
func routeTo(ip netip.Addr) (ifindex int, ok bool, err error) {
	dst := &net.IPNet{IP: net.IP(ip.AsSlice()), Mask: net.CIDRMask(32, 32)}
	routes, err := netlink.RouteListFiltered(netlink.FAMILY_V4,
		&netlink.Route{Dst: dst, Table: unix.RT_TABLE_MAIN}, netlink.RT_FILTER_DST|netlink.RT_FILTER_TABLE)
	if err != nil {
		return 0, false, fmt.Errorf("the routes to %s: %w", ip, err)
	}
	for _, r := range routes {
		if r.LinkIndex > 0 {
			return r.LinkIndex, true, nil
		}
	}
	return 0, false, nil
}

// Watch calls f for every change to the host's interfaces until ctx ends. It calls up(true)
// each time its subscription is in place, since events may have been missed before that
// (the kernel drops them when the socket's buffer is full), and up(false) when it broke.
func (h *HostLinks) Watch(ctx context.Context, f func(LinkEvent), up func(bool)) {
	for ctx.Err() == nil {
		updates := make(chan netlink.LinkUpdate, 256)
		done := make(chan struct{})
		err := netlink.LinkSubscribeWithOptions(updates, done, netlink.LinkSubscribeOptions{
			ErrorCallback: func(err error) {
				// Closing the subscription at the end makes its last read fail: that is no break.
				if ctx.Err() == nil {
					h.Log.Warn("the watch on the host's interfaces broke", "error", err)
				}
			},
		})
		if err != nil {
			h.Log.Warn("cannot watch the host's interfaces", "error", err)
		} else {
			up(true) // and whatever changed while nobody watched is looked for
		loop:
			for {
				select {
				case <-ctx.Done():
					close(done)
					return
				case u, open := <-updates:
					if !open {
						break loop
					}
					f(LinkEvent{Name: u.Attrs().Name, Index: u.Attrs().Index, Gone: u.Header.Type == unix.RTM_DELLINK})
				}
			}
			up(false)
			close(done)
		}
		select {
		case <-ctx.Done():
		case <-time.After(time.Second):
		}
	}
}
