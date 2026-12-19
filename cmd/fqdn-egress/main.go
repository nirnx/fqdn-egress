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
	"sort"
	"strings"
	"syscall"
	"text/tabwriter"
	"time"

	corev1 "k8s.io/api/core/v1"
	"k8s.io/client-go/dynamic"
	"k8s.io/client-go/kubernetes"
	"k8s.io/client-go/kubernetes/scheme"
	typedcorev1 "k8s.io/client-go/kubernetes/typed/core/v1"
	"k8s.io/client-go/rest"
	"k8s.io/client-go/tools/clientcmd"
	"k8s.io/client-go/tools/record"

	"github.com/nirnx/fqdn-egress/internal/agent"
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
		vethPrefix = fs.String("veth-prefix", "eni", "the AWS VPC CNI's prefix of pods' host interfaces, to find one by its name before the pod has an address; empty: only by the host's route to the pod's address")
		resolvConf = fs.String("resolv-conf", "/etc/resolv.conf", "where the resolvers are read from when -resolver is not given")
		resolvers  list
		denied     list
		allowed    list
	)
	fs.Var(&resolvers, "resolver", "an address whose DNS answers are believed; may be repeated (default: the name servers of -resolv-conf)")
	fs.Var(&denied, "denied-cidr", "a range no DNS answer can open; may be repeated (default: every range that is not on the internet)")
	fs.Var(&allowed, "allowed-cidr", "an exception inside a denied range, such as the subnets of VPC endpoints; may be repeated")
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
	trusted, err := agent.ParseAddrs(resolvers)
	if err != nil {
		return fmt.Errorf("-resolver: %w", err)
	}
	if len(trusted) == 0 {
		if trusted, err = agent.ResolversFrom(*resolvConf); err != nil {
			return fmt.Errorf("no -resolver given and none found: %w", err)
		}
	}
	if len(denied) == 0 {
		denied = agent.DefaultDenied
	}
	deniedRanges, err := agent.ParsePrefixes(denied)
	if err != nil {
		return fmt.Errorf("-denied-cidr: %w", err)
	}
	exceptions, err := agent.ParsePrefixes(allowed)
	if err != nil {
		return fmt.Errorf("-allowed-cidr: %w", err)
	}

	cfg, err := kubeConfig(*kubeconfig)
	if err != nil {
		return err
	}
	cfg.UserAgent = "fqdn-egress/" + version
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
		log.Warn("the maps of an earlier version did not fit and were replaced: connections that were open through it end when their pods are gone over")
	}
	if err := dp.SetResolvers(trusted); err != nil {
		return fmt.Errorf("setting the resolvers: %w", err)
	}
	if err := dp.SetDenied(deniedRanges, exceptions); err != nil {
		return fmt.Errorf("setting the denied ranges: %w", err)
	}
	log.Info("loaded", "version", version, "node", *nodeName, "bpffs", opts.PinPath,
		"resolvers", fmt.Sprint(trusted), "denied", fmt.Sprint(deniedRanges), "exceptions", fmt.Sprint(exceptions))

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
	runner, err := agent.Start(ctx, a, agent.RunConfig{
		NodeName: *nodeName, Resync: *resync, Kube: kube, Dynamic: dyn, Watcher: links, Log: log,
	})
	if err != nil {
		return err
	}
	// The programs stay on the interfaces and their maps stay pinned when the agent stops:
	// pods keep what they have until the next agent takes over. `cleanup` is what removes them.
	err = agent.Serve(ctx, *listen, a, metrics, runner, *resync, log)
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
			fmt.Fprintf(w, "POD\t%s\nINTERFACE\t%s (%d)\nSINCE\t%s\nFLOWS\t%d\n", p.Pod, p.Interface, p.Ifindex, p.Since.Format(time.RFC3339), p.Flows)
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
		return fmt.Errorf("the agent has no programs on a pod %s", *pod)
	}
	fmt.Fprintln(w, "POD\tINTERFACE\tNAMES\tADDRESSES\tFLOWS")
	for _, p := range st.Pods {
		fmt.Fprintf(w, "%s\t%s\t%d\t%d\t%d\n", p.Pod, p.Interface, len(p.Rules), len(p.Addresses), p.Flows)
	}
	fmt.Fprintf(w, "\nMAPS\tnames %d\taddresses %d\tflows %d\n\n", st.Usage.Names, st.Usage.Addresses, st.Usage.Flows)
	for _, name := range datapath.CounterNames {
		fmt.Fprintf(w, "%s\t%d\n", name, st.Counters[name])
	}
	return nil
}

func runCleanup(args []string) error {
	fs := flag.NewFlagSet("fqdn-egress cleanup", flag.ContinueOnError)
	pinPath := fs.String("bpffs", defaultPinPath, "the directory the agent keeps its maps in")
	wait := fs.Bool("wait", false, "stay running afterwards, for a DaemonSet that cleans every node")
	if err := fs.Parse(args); err != nil {
		return err
	}
	if _, err := os.Stat(*pinPath); errors.Is(err, os.ErrNotExist) {
		fmt.Println("nothing to clean up:", *pinPath, "does not exist")
	} else {
		dp, err := datapath.Open(*pinPath)
		if err != nil {
			// What is there is not a whole set of maps, as after a start that failed
			// halfway. Programs can only be found through their pins, which Remove uses.
			return fmt.Errorf("%s is not what an agent leaves behind (%w): delete it by hand once no interface carries the programs", *pinPath, err)
		}
		attached, err := dp.Attached()
		if err != nil {
			return err
		}
		if err := dp.Remove(); err != nil {
			return err
		}
		dp.Close()
		fmt.Printf("took the programs off %d interfaces and deleted %s\n", len(attached), *pinPath)
	}
	if *wait {
		ctx, stop := signal.NotifyContext(context.Background(), syscall.SIGTERM, syscall.SIGINT)
		defer stop()
		<-ctx.Done()
	}
	return nil
}
