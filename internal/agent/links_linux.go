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
	"time"

	"github.com/vishvananda/netlink"
	"golang.org/x/sys/unix"
)

// HostLinks finds pods' interfaces in the host's network namespace.
//
// With a prefix it first tries the name the AWS VPC CNI gives the host's end of a pod's veth
// pair: the prefix and the first eleven hex digits of the SHA-1 of "<namespace>.<name>".
// That name is known before the pod has an address, so the programs can be on the interface
// by the time the first container starts. Otherwise, and for any other CNI that routes a
// pod's address to its interface, it follows the host's route to the pod's address.
type HostLinks struct {
	Prefix string
	Log    *slog.Logger
}

// Expected is the name a pod's interface should have, or "" when there is no telling.
func (h *HostLinks) Expected(namespace, name string) string {
	if h.Prefix == "" {
		return ""
	}
	sum := sha1.Sum([]byte(namespace + "." + name))
	return h.Prefix + hex.EncodeToString(sum[:])[:11]
}

func (h *HostLinks) Find(namespace, name string, ip netip.Addr) (Link, bool, error) {
	routed, hasRoute := 0, false
	if ip.IsValid() {
		var err error
		if routed, hasRoute, err = routeTo(ip); err != nil {
			return Link{}, false, err
		}
	}
	if want := h.Expected(namespace, name); want != "" {
		l, err := netlink.LinkByName(want)
		var missing netlink.LinkNotFoundError
		switch {
		case err == nil:
			if l.Type() != "veth" {
				return Link{}, false, fmt.Errorf("%s is a %s, not a veth", want, l.Type())
			}
			if hasRoute && routed != l.Attrs().Index {
				return Link{}, false, fmt.Errorf("%s has the pod's name but the route to %s leads elsewhere", want, ip)
			}
			return Link{Index: l.Attrs().Index, Name: want}, true, nil
		case !errors.As(err, &missing):
			return Link{}, false, err
		}
	}
	if !hasRoute {
		return Link{}, false, nil
	}
	l, err := netlink.LinkByIndex(routed)
	if err != nil {
		var missing netlink.LinkNotFoundError
		if errors.As(err, &missing) {
			return Link{}, false, nil
		}
		return Link{}, false, err
	}
	// A route through anything else (the node's own interface, a tunnel) is not a pod's.
	if l.Type() != "veth" {
		return Link{}, false, nil
	}
	return Link{Index: routed, Name: l.Attrs().Name}, true, nil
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

// Watch calls f for every change to the host's interfaces until ctx ends, and lost whenever
// events may have been missed (the kernel drops them when the socket's buffer is full).
func (h *HostLinks) Watch(ctx context.Context, f func(LinkEvent), lost func()) {
	for ctx.Err() == nil {
		updates := make(chan netlink.LinkUpdate, 256)
		done := make(chan struct{})
		err := netlink.LinkSubscribeWithOptions(updates, done, netlink.LinkSubscribeOptions{
			ErrorCallback: func(err error) { h.Log.Warn("the watch on the host's interfaces broke", "error", err) },
		})
		if err != nil {
			h.Log.Warn("cannot watch the host's interfaces", "error", err)
		} else {
			lost() // whatever changed while nobody watched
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
			close(done)
		}
		select {
		case <-ctx.Done():
		case <-time.After(time.Second):
		}
	}
}
