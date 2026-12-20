// fqdn-egress lets pods reach what their FQDNEgressPolicy names, by the addresses their own
// DNS answers held. See README.md.
package main

import (
	"context"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"log/slog"
	"net"
	"net/http"
	"os"
	"os/signal"
	"path/filepath"
	"sort"
	"strings"
	"sync"
	"sync/atomic"
	"syscall"
	"text/tabwriter"
	"time"

	corev1 "k8s.io/api/core/v1"
	"k8s.io/apimachinery/pkg/util/validation"
	"k8s.io/client-go/dynamic"
	"k8s.io/client-go/kubernetes"
	"k8s.io/client-go/kubernetes/scheme"
	typedcorev1 "k8s.io/client-go/kubernetes/typed/core/v1"
	"k8s.io/client-go/rest"
	"k8s.io/client-go/tools/clientcmd"
	"k8s.io/client-go/tools/record"

	"github.com/nirnx/fqdn-egress/internal/agent"
	"github.com/nirnx/fqdn-egress/internal/cni"
	"github.com/nirnx/fqdn-egress/internal/datapath"
)

// version is set when the binary is built.
var version = "dev"

const usage = `fqdn-egress <command> [flags]

  agent     run on a node: keep its pods in step with the FQDNEgressPolicy objects
  status    show what the agent of this node has in force
  cleanup   take the programs off every interface of this node and delete their maps
  version   print the version

Run a command with -h for its flags.
`

func main() {
	if len(os.Args) < 2 {
		fmt.Fprint(os.Stderr, usage)
		os.Exit(2)
	}
	var err error
	switch os.Args[1] {
	case "agent":
		err = runAgent(os.Args[2:])
	case "status":
		err = runStatus(os.Args[2:])
	case "cleanup":
		err = runCleanup(os.Args[2:])
	case "version", "-v", "--version":
		fmt.Println(version)
	case "-h", "--help", "help":
		fmt.Print(usage)
	default:
		fmt.Fprint(os.Stderr, usage)
		os.Exit(2)
	}
	if err != nil {
		if !errors.Is(err, flag.ErrHelp) {
			fmt.Fprintln(os.Stderr, "fqdn-egress:", err)
		}
		os.Exit(1)
	}
}

// list is a flag that takes comma-separated values and may be given more than once.
type list []string

func (l *list) String() string { return strings.Join(*l, ",") }
func (l *list) Set(v string) error {
	for _, part := range strings.Split(v, ",") {
		if part = strings.TrimSpace(part); part != "" {
			*l = append(*l, part)
		}
	}
	return nil
}

const defaultPinPath = "/sys/fs/bpf/fqdn-egress"

// pluginGrace is how long the CNI plugin's binary stays on a node after its entry left the
// chain: a runtime that read the chain a moment before may still be working through it
// for some pod.
const pluginGrace = 15 * time.Second

func logger(level string) (*slog.Logger, error) {
	var l slog.Level
	if err := l.UnmarshalText([]byte(level)); err != nil {
		return nil, fmt.Errorf("log level %q: %w", level, err)
	}
	return slog.New(slog.NewJSONHandler(os.Stderr, &slog.HandlerOptions{Level: l})), nil
}

func runAgent(args []string) error {
	fs := flag.NewFlagSet("fqdn-egress agent", flag.ContinueOnError)
	opts := datapath.Defaults(defaultPinPath)
	var (
		nodeName   = fs.String("node-name", os.Getenv("NODE_NAME"), "this node's name in the cluster (default: $NODE_NAME)")
		kubeconfig = fs.String("kubeconfig", "", "a kubeconfig file (default: the pod's own service account)")
		listen     = fs.String("listen", ":9647", "where /metrics, /healthz, /readyz and /status are served")
		logLevel   = fs.String("log-level", "info", "debug, info, warn or error")
		resync     = fs.Duration("resync", 30*time.Second, "how often every pod is gone over again and the maps are swept")
		vethPrefix = fs.String("veth-prefix", "eni", "the AWS VPC CNI's prefix of pods' host interfaces (its AWS_VPC_K8S_CNI_VETHPREFIX)")
		staleAfter = fs.Duration("stale-policies-after", 0, "for how long the policies that were last read stay in force while the API cannot be asked for them; after that no pod has rules until it can (0: for as long as it takes)")
		resolvConf = fs.String("resolv-conf", "/etc/resolv.conf", "where the resolvers are read from when -resolver is not given")
		startTaint = fs.String("startup-taint", "", "the key of a taint the agent takes off its own node once it is ready there, for nodes that join with it so that no pod lands before the agent can cover it (default: none; needs get and patch on nodes)")
		cniBin     = fs.String("cni-bin-dir", "", "the host's directory of CNI plugins as this process sees it. With -cni-conf-dir, the agent keeps its CNI plugin on the node, and a pod's start waits for the agent to put the programs on its interface (default: no plugin)")
		cniConf    = fs.String("cni-conf-dir", "", "the host's directory of CNI configurations as this process sees it")
		cniRun     = fs.String("cni-run-dir", "/run/fqdn-egress", "a directory the agent and its CNI plugin share: the same directory of the host, under the same path, for both")
		cniPlugin  = fs.String("cni-plugin", "/usr/local/bin/fqdn-egress-cni", "the CNI plugin's binary, which the agent copies to the host")
		cniTimeout = fs.Duration("cni-timeout", 10*time.Second, "the longest a pod's start waits for the agent")
		cniFailure = fs.String("cni-failure-policy", "Ignore", "what becomes of a pod when the agent did not give its word in that time: Ignore lets it start, Fail makes the kubelet try again")
		cniRemove  = fs.Bool("cni-remove", false, "with -cni-bin-dir and -cni-conf-dir: take the CNI plugin off the node instead of keeping it there, for an agent that goes on without it")
		resolvers  list
		denied     list
		allowed    list
	)
	fs.Var(&resolvers, "resolver", "an address whose DNS answers are believed; may be repeated (default: the name servers of -resolv-conf)")
	fs.Var(&denied, "denied-cidr", "one more range no DNS answer can open, besides link-local, loopback, this host and multicast; the private ranges are open unless listed here; may be repeated")
	fs.Var(&allowed, "allowed-cidr", "an exception inside a denied range, or a whole default range; may be repeated")
	fs.StringVar(&opts.PinPath, "bpffs", opts.PinPath, "a directory on the host's BPF file system, where the maps are kept across restarts")
	fs.DurationVar(&opts.FlowIdle, "flow-idle", opts.FlowIdle, "a connection that has been silent this long is forgotten")
	fs.DurationVar(&opts.FlowLinger, "flow-linger", opts.FlowLinger, "a connection either side has closed is forgotten after this")
	fs.DurationVar(&opts.MinHold, "min-hold", opts.MinHold, "an address stays allowed at least this long after the answer that held it, whatever its TTL")
	fs.DurationVar(&opts.MaxHold, "max-hold", opts.MaxHold, "and at most this long")
	fs.DurationVar(&opts.QueryWait, "query-wait", opts.QueryWait, "a DNS answer that comes later than this after its query is ignored")
	maxNames := fs.Uint("max-names", uint(opts.MaxNames), "names and wildcards of all pods of the node together")
	maxAddresses := fs.Uint("max-addresses", uint(opts.MaxAddresses), "learned addresses of all pods of the node together")
	maxFlows := fs.Uint("max-flows", uint(opts.MaxFlows), "open connections of all pods of the node together")
	if err := fs.Parse(args); err != nil {
		return err
	}
	opts.MaxNames, opts.MaxAddresses, opts.MaxFlows = uint32(*maxNames), uint32(*maxAddresses), uint32(*maxFlows)

	log, err := logger(*logLevel)
	if err != nil {
		return err
	}
	if *nodeName == "" {
		return errors.New("-node-name or $NODE_NAME must name this node")
	}
	if *vethPrefix == "" {
		return errors.New("-veth-prefix must not be empty: pods' interfaces are found by their names")
	}
	// Before anything that is pinned is touched: a negative time would reach the programs
	// as a very long one.
	for name, d := range map[string]time.Duration{
		"-resync": *resync, "-flow-idle": opts.FlowIdle, "-flow-linger": opts.FlowLinger,
		"-min-hold": opts.MinHold, "-max-hold": opts.MaxHold, "-query-wait": opts.QueryWait,
	} {
		if d < time.Second || d > 30*24*time.Hour {
			return fmt.Errorf("%s is %s: it must be between a second and 30 days", name, d)
		}
	}
	if opts.MinHold > opts.MaxHold {
		return fmt.Errorf("-min-hold (%s) is more than -max-hold (%s)", opts.MinHold, opts.MaxHold)
	}
	if *staleAfter < 0 {
		return fmt.Errorf("-stale-policies-after is %s: it cannot be negative", *staleAfter)
	}
	if *startTaint != "" {
		if problems := validation.IsQualifiedName(*startTaint); len(problems) > 0 {
			return fmt.Errorf("-startup-taint %q is no taint key: %s", *startTaint, strings.Join(problems, "; "))
		}
	}
	withPlugin := (*cniBin != "" || *cniConf != "") && !*cniRemove
	if *cniRemove && (*cniBin == "" || *cniConf == "") {
		return errors.New("-cni-remove needs -cni-bin-dir and -cni-conf-dir: the plugin is taken out of what they hold")
	}
	if withPlugin {
		if *cniBin == "" || *cniConf == "" {
			return errors.New("-cni-bin-dir and -cni-conf-dir go together: the plugin needs its binary and its place in the chain")
		}
		if !filepath.IsAbs(*cniRun) {
			return fmt.Errorf("-cni-run-dir %q is no absolute path", *cniRun)
		}
		if *cniTimeout < time.Second || *cniTimeout > 2*time.Minute {
			return fmt.Errorf("-cni-timeout is %s: it must be between a second and two minutes", *cniTimeout)
		}
		if *cniFailure != "Ignore" && *cniFailure != "Fail" {
			return fmt.Errorf("-cni-failure-policy %q is neither Ignore nor Fail", *cniFailure)
		}
	}
	if *maxNames < 1 || *maxAddresses < 1 || *maxFlows < 1 || *maxNames > 1<<24 || *maxAddresses > 1<<24 || *maxFlows > 1<<24 {
		return errors.New("-max-names, -max-addresses and -max-flows must each be between 1 and 16777216")
	}
	trusted, err := agent.ParseAddrs(resolvers)
	if err != nil {
		return fmt.Errorf("-resolver: %w", err)
	}
	if len(trusted) == 0 {
		if trusted, err = agent.ResolversFrom(*resolvConf); err != nil {
			return fmt.Errorf("no -resolver given and none found: %w", err)
		}
	}
	more, err := agent.ParsePrefixes(denied)
	if err != nil {
		return fmt.Errorf("-denied-cidr: %w", err)
	}
	exceptions, err := agent.ParsePrefixes(allowed)
	if err != nil {
		return fmt.Errorf("-allowed-cidr: %w", err)
	}
	deniedRanges, exceptions, err := agent.DeniedRanges(more, exceptions)
	if err != nil {
		return err
	}

	cfg, err := kubeConfig(*kubeconfig)
	if err != nil {
		return err
	}
	cfg.UserAgent = "fqdn-egress/" + version
	reach, apiAddress, err := agent.Reacher(cfg)
	if err != nil {
		return err
	}
	kube, err := kubernetes.NewForConfig(cfg)
	if err != nil {
		return err
	}
	dyn, err := dynamic.NewForConfig(cfg)
	if err != nil {
		return err
	}

	dp, err := datapath.Load(opts)
	if err != nil {
		return err
	}
	defer dp.Close()
	if dp.Reset {
		log.Warn("the maps of an earlier version did not fit, or were left half replaced, and are new: connections that were open through the old ones end when their pods are gone over")
	}
	if err := dp.SetResolvers(trusted); err != nil {
		return fmt.Errorf("setting the resolvers: %w", err)
	}
	if err := dp.SetDenied(deniedRanges, exceptions); err != nil {
		return fmt.Errorf("setting the denied ranges: %w", err)
	}
	log.Info("loaded", "version", version, "node", *nodeName, "bpffs", opts.PinPath,
		"resolvers", fmt.Sprint(trusted), "denied", fmt.Sprint(deniedRanges), "exceptions", fmt.Sprint(exceptions),
		"api", apiAddress, "startupTaint", *startTaint, "cniPlugin", withPlugin)

	ctx, stop := signal.NotifyContext(context.Background(), syscall.SIGTERM, syscall.SIGINT)
	defer stop()

	broadcaster := record.NewBroadcaster()
	broadcaster.StartRecordingToSink(&typedcorev1.EventSinkImpl{Interface: kube.CoreV1().Events("")})
	defer broadcaster.Shutdown()
	recorder := broadcaster.NewRecorder(scheme.Scheme, corev1.EventSource{Component: "fqdn-egress", Host: *nodeName})

	metrics := agent.NewMetrics(version, opts)
	links := &agent.HostLinks{Prefix: *vethPrefix, Log: log}
	a := agent.New(log, dp, links, recorder, metrics)
	metrics.CountEvents(a)
	run := agent.RunConfig{
		NodeName: *nodeName, Resync: *resync, StaleAfter: *staleAfter, Kube: kube, Dynamic: dyn, Watcher: links, Log: log,
		Reach: reach, StartupTaint: *startTaint,
	}
	var installer *cni.Installer
	if withPlugin {
		installer = &cni.Installer{
			BinDir: *cniBin, ConfDir: *cniConf, Plugin: *cniPlugin, Log: log,
			Entry: map[string]string{"dir": *cniRun, "timeout": cniTimeout.String(), "failurePolicy": *cniFailure},
		}
		run.Installed = installer.Installed
		metrics.WatchPlugin(installer.Installed)
	}
	runner, err := agent.Start(ctx, a, run)
	if err != nil {
		return err
	}
	if *cniRemove {
		// An agent that was told to do without the plugin takes it off its node: an entry
		// that stayed would hold every pod's start for an agent that no longer answers it,
		// and with the failure policy Fail would hold it for good.
		go func() {
			removed, err := cni.Remove(*cniBin, *cniConf, *cniRun, pluginGrace)
			for _, what := range removed {
				log.Info("took the CNI plugin off the node", "removed", what)
			}
			if err != nil {
				log.Error("taking the CNI plugin off the node", "error", err)
			}
		}()
	}
	// The plugin's side: what answers it works on the maps, so it is waited for like the
	// runner before they are closed.
	var plugin sync.WaitGroup
	if withPlugin {
		// The socket and the sign of life come before the plugin's place in the chain: a
		// plugin that is asked for a pod finds an agent to wait for, even one that has
		// read nothing yet.
		ln, err := cni.Listen(*cniRun)
		if err != nil {
			stop()
			runner.Wait()
			return fmt.Errorf("the CNI plugin's socket: %w", err)
		}
		installer.Changed = runner.Kick
		alive := filepath.Join(*cniRun, cni.AliveFile)
		plugin.Add(4)
		go func() { defer plugin.Done(); cni.Serve(ctx, ln, runner.Cover, log) }()
		go func() { defer plugin.Done(); cni.Beat(ctx, alive, 5*time.Second, log) }()
		go func() { defer plugin.Done(); installer.Run(ctx) }()
		go func() {
			defer plugin.Done()
			// What the plugin noted while no agent could be told.
			missed := filepath.Join(*cniRun, cni.MissedFile)
			ticker := time.NewTicker(*resync)
			defer ticker.Stop()
			for {
				notes, err := cni.Drain(missed)
				if err != nil {
					log.Warn("reading the CNI plugin's notes", "file", missed, "error", err)
				}
				runner.Missed(notes)
				select {
				case <-ctx.Done():
					return
				case <-ticker.C:
				}
			}
		}()
	}
	// The programs stay on the interfaces and their maps stay pinned when the agent stops:
	// pods keep what they have until the next agent takes over. `cleanup` is what removes them.
	err = agent.Serve(ctx, *listen, a, metrics, runner, *resync, log)
	// Whatever made the server stop, nothing may still be working on the maps when they
	// are closed.
	stop()
	runner.Wait()
	plugin.Wait()
	log.Info("stopping; the programs stay in place")
	return err
}

func kubeConfig(path string) (*rest.Config, error) {
	if path != "" {
		return clientcmd.BuildConfigFromFlags("", path)
	}
	cfg, err := rest.InClusterConfig()
	if err != nil {
		return nil, fmt.Errorf("no -kubeconfig and not in a pod: %w", err)
	}
	return cfg, nil
}

func runStatus(args []string) error {
	fs := flag.NewFlagSet("fqdn-egress status", flag.ContinueOnError)
	addr := fs.String("agent", "127.0.0.1:9647", "the agent's address")
	asJSON := fs.Bool("json", false, "print everything as JSON")
	pod := fs.String("pod", "", "show only this pod (namespace/name), with its addresses")
	if err := fs.Parse(args); err != nil {
		return err
	}
	host, port, err := net.SplitHostPort(*addr)
	if err != nil {
		return err
	}
	if host == "" {
		host = "127.0.0.1"
	}
	client := &http.Client{Timeout: 10 * time.Second}
	resp, err := client.Get("http://" + net.JoinHostPort(host, port) + "/status")
	if err != nil {
		return err
	}
	defer resp.Body.Close()
	body, err := io.ReadAll(resp.Body)
	if err != nil {
		return err
	}
	if resp.StatusCode != http.StatusOK {
		return fmt.Errorf("the agent answered %s: %s", resp.Status, strings.TrimSpace(string(body)))
	}
	if *asJSON {
		_, err := os.Stdout.Write(body)
		return err
	}
	var st agent.Status
	if err := json.Unmarshal(body, &st); err != nil {
		return err
	}
	w := tabwriter.NewWriter(os.Stdout, 0, 4, 2, ' ', 0)
	defer w.Flush()
	if *pod != "" {
		for _, p := range st.Pods {
			if p.Pod != *pod {
				continue
			}
			fmt.Fprintf(w, "POD\t%s\nINTERFACE\t%s (%d)\nPROGRAMS\t%s\nSINCE\t%s\nFLOWS\t%d\n", p.Pod, p.Interface, p.Ifindex, programs(p.Attached), p.Since.Format(time.RFC3339), p.Flows)
			if p.Problems != "" {
				fmt.Fprintf(w, "PROBLEMS\t%s\n", p.Problems)
			}
			names := make([]string, 0, len(p.Rules))
			for n := range p.Rules {
				names = append(names, n)
			}
			sort.Strings(names)
			fmt.Fprintln(w, "\nNAME\tPORTS")
			for _, n := range names {
				fmt.Fprintf(w, "%s\t%s\n", n, strings.Trim(fmt.Sprint(p.Rules[n]), "[]"))
			}
			fmt.Fprintln(w, "\nADDRESS\tPORT\tEXPIRES IN")
			for _, a := range p.Addresses {
				fmt.Fprintf(w, "%s\t%d\t%ds\n", a.Address, a.Port, a.ExpiresIn)
			}
			return nil
		}
		for _, p := range st.WithoutInterface {
			if p.Pod == *pod {
				return fmt.Errorf("a policy selects %s, but the agent has found no interface for it since %s: nothing is in force for it", p.Pod, p.Since.Format(time.RFC3339))
			}
		}
		for _, p := range st.Failing {
			if p.Pod == *pod {
				return fmt.Errorf("the agent fails for %s since %s: %s", p.Pod, p.Since.Format(time.RFC3339), p.Error)
			}
		}
		return fmt.Errorf("the agent has no programs on a pod %s", *pod)
	}
	fmt.Fprintln(w, "POD\tINTERFACE\tPROGRAMS\tNAMES\tADDRESSES\tFLOWS")
	for _, p := range st.Pods {
		fmt.Fprintf(w, "%s\t%s\t%s\t%d\t%d\t%d\n", p.Pod, p.Interface, programs(p.Attached), len(p.Rules), len(p.Addresses), p.Flows)
	}
	for _, p := range st.WithoutInterface {
		fmt.Fprintf(w, "%s\t%s\t%s\t-\t-\t-\n", p.Pod, "NOT FOUND", programs(false))
	}
	if len(st.Failing) > 0 {
		fmt.Fprintln(w, "\nFAILING\tSINCE\tERROR")
		for _, p := range st.Failing {
			fmt.Fprintf(w, "%s\t%s\t%s\n", p.Pod, p.Since.Format(time.RFC3339), p.Error)
		}
	}
	// The rows above are read now; these totals are of the last sweep, so they trail a little.
	fmt.Fprintf(w, "\nMAPS AT THE LAST SWEEP\tnames %d\taddresses %d\tflows %d\n\n", st.Usage.Names, st.Usage.Addresses, st.Usage.Flows)
	for _, name := range datapath.CounterNames {
		fmt.Fprintf(w, "%s\t%d\n", name, st.Counters[name])
	}
	return nil
}

// programs says whether a pod carries them.
func programs(attached bool) string {
	if attached {
		return "attached"
	}
	return "NOT ATTACHED"
}

func runCleanup(args []string) error {
	fs := flag.NewFlagSet("fqdn-egress cleanup", flag.ContinueOnError)
	pinPath := fs.String("bpffs", defaultPinPath, "the directory the agent keeps its maps in")
	cniBin := fs.String("cni-bin-dir", "", "the host's directory of CNI plugins as this process sees it: with -cni-conf-dir, the agent's CNI plugin is taken off the node as well")
	cniConf := fs.String("cni-conf-dir", "", "the host's directory of CNI configurations as this process sees it")
	cniRun := fs.String("cni-run-dir", "", "the directory the agent and its CNI plugin shared")
	wait := fs.Bool("wait", false, "stay running afterwards, for a DaemonSet that cleans every node")
	listen := fs.String("listen", "", "with -wait: where /readyz says when this node is clean, and /healthz that the command runs")
	if err := fs.Parse(args); err != nil {
		return err
	}
	ctx, stop := signal.NotifyContext(context.Background(), syscall.SIGTERM, syscall.SIGINT)
	defer stop()

	// A DaemonSet's pod is ready when its node is clean and not before, so that a rollout
	// that has finished means every node is.
	var clean atomic.Bool
	if *wait && *listen != "" {
		mux := http.NewServeMux()
		mux.HandleFunc("/healthz", func(w http.ResponseWriter, _ *http.Request) { fmt.Fprintln(w, "ok") })
		mux.HandleFunc("/readyz", func(w http.ResponseWriter, _ *http.Request) {
			if !clean.Load() {
				http.Error(w, "still cleaning up", http.StatusServiceUnavailable)
				return
			}
			fmt.Fprintln(w, "ok")
		})
		ln, err := net.Listen("tcp", *listen)
		if err != nil {
			return err
		}
		srv := &http.Server{Handler: mux, ReadHeaderTimeout: 5 * time.Second}
		go func() { _ = srv.Serve(ln) }()
		defer srv.Close()
	}

	// The plugin first: with no agent left to ask, it would hold every pod's start for
	// nothing.
	if *cniBin != "" || *cniConf != "" {
		if *cniBin == "" || *cniConf == "" {
			return errors.New("-cni-bin-dir and -cni-conf-dir go together")
		}
		removed, err := cni.Remove(*cniBin, *cniConf, *cniRun, pluginGrace)
		for _, what := range removed {
			fmt.Println("removed", what)
		}
		if err != nil {
			return fmt.Errorf("taking the CNI plugin off the node: %w", err)
		}
		if len(removed) == 0 {
			fmt.Println("no CNI plugin to remove")
		}
	}
	if _, err := os.Stat(*pinPath); errors.Is(err, os.ErrNotExist) {
		fmt.Println("nothing to clean up:", *pinPath, "does not exist")
	} else {
		dp, err := datapath.Open(*pinPath)
		if err != nil {
			return fmt.Errorf("%s cannot be opened (%w): delete it by hand once no interface carries the programs", *pinPath, err)
		}
		attached, err := dp.Attached()
		if err != nil {
			dp.Close()
			return err
		}
		if err := dp.Remove(); err != nil {
			dp.Close()
			return err
		}
		dp.Close()
		fmt.Printf("took the programs off %d interfaces and deleted %s\n", len(attached), *pinPath)
	}
	clean.Store(true)
	if *wait {
		<-ctx.Done()
	}
	return nil
}
