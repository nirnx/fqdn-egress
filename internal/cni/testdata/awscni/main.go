// awscni stands in for the AWS VPC CNI's plugin in tests: it makes no network, and
// reports for every pod what that plugin reports, by the names it would give.
package main

import (
	"encoding/json"
	"net"

	"github.com/containernetworking/cni/pkg/skel"
	"github.com/containernetworking/cni/pkg/types"
	current "github.com/containernetworking/cni/pkg/types/100"
	"github.com/containernetworking/cni/pkg/version"
)

func add(args *skel.CmdArgs) error {
	var conf types.PluginConf
	if err := json.Unmarshal(args.StdinData, &conf); err != nil {
		return err
	}
	container := 1
	result := &current.Result{
		CNIVersion: current.ImplementedSpecVersion,
		Interfaces: []*current.Interface{
			{Name: "eni0123456789a"},
			{Name: args.IfName, Sandbox: args.Netns, Mac: "254"},
			{Name: "dummy0123456789a", Mac: "0"},
		},
		IPs: []*current.IPConfig{{
			Interface: &container,
			Address:   net.IPNet{IP: net.IPv4(10, 0, 3, 7), Mask: net.CIDRMask(32, 32)},
			Gateway:   net.IPv4(169, 254, 1, 1),
		}},
	}
	return types.PrintResult(result, conf.CNIVersion)
}

func nothing(*skel.CmdArgs) error { return nil }

func main() {
	skel.PluginMainFuncs(skel.CNIFuncs{Add: add, Del: nothing, Check: nothing, GC: nothing, Status: nothing}, version.All, "a stand-in for aws-cni")
}
