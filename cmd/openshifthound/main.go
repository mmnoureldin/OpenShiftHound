// Command openshifthound collects OpenShift data for attack-path analysis in
// BloodHound. This file is only the command-line front end: it parses flags,
// builds API clients and calls the internal packages that do the work.
//
// GO LEARNING NOTES
//   - A program's entry point is func main() in package main.
//   - By convention executables live in cmd/<name>/main.go, and reusable code
//     lives in other packages (here internal/...). `go build ./cmd/openshifthound`
//     produces the binary.
//   - We use only the standard "flag" package for the CLI to keep dependencies
//     minimal. Larger tools often use github.com/spf13/cobra instead.
//
// COMMANDS
//
//	openshifthound whoami    show identity and what it may list (read-only, quick)
//	openshifthound collect   collect raw data into a folder
//	openshifthound version   print the version
package main

import (
	"context"
	"encoding/csv"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"log/slog"
	"net/url"
	"os"
	"os/exec"
	"os/signal"
	"path"
	"path/filepath"
	"regexp"
	"sort"
	"strings"
	"syscall"
	"text/tabwriter"
	"time"

	apierrors "k8s.io/apimachinery/pkg/api/errors"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/labels"
	"k8s.io/apimachinery/pkg/runtime/schema"
	k8syaml "k8s.io/apimachinery/pkg/util/yaml"
	"k8s.io/client-go/dynamic"
	"k8s.io/client-go/kubernetes"
	"k8s.io/client-go/metadata"
	"k8s.io/client-go/rest"

	"github.com/mmnoureldin/OpenShiftHound/internal/analyzer"
	"github.com/mmnoureldin/OpenShiftHound/internal/auth"
	"github.com/mmnoureldin/OpenShiftHound/internal/collector"
	"github.com/mmnoureldin/OpenShiftHound/internal/credscan"
	"github.com/mmnoureldin/OpenShiftHound/internal/graph"
	"github.com/mmnoureldin/OpenShiftHound/internal/identity"
)

// version is replaced at build time with:
//
//	go build -ldflags "-X main.version=v0.1.0" ./cmd/openshifthound
//
// (-X sets a string variable in a package; the Makefile does this from git tags.)
var version = "dev"

// tokenEnv lets users pass a token without putting it on the command line,
// where it would be visible in shell history and to other users via `ps`.
const tokenEnv = "OPENSHIFTHOUND_TOKEN"

func main() {
	// os.Args[0] is the program name; os.Args[1] is the sub-command.
	if len(os.Args) < 2 {
		usage()
		os.Exit(2)
	}

	// NotifyContext returns a context that is cancelled when the user
	// presses Ctrl+C (SIGINT) or the process is asked to stop (SIGTERM).
	// Every API call receives this ctx, so in-flight work stops promptly.
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()

	var err error
	switch os.Args[1] {
	case "whoami":
		err = runWhoAmI(ctx, os.Args[2:])
	case "check", "preflight":
		err = runCheck(ctx, os.Args[2:])
	case "collect":
		err = runCollect(ctx, os.Args[2:])
	case "analyze", "analyse":
		err = runAnalyze(ctx, os.Args[2:])
	case "scan":
		err = runScan(ctx, os.Args[2:])
	case "matrix":
		err = runMatrix(ctx, os.Args[2:])
	case "report":
		err = runReport(ctx, os.Args[2:])
	case "version", "--version", "-v":
		fmt.Println("openshifthound", version)
	case "help", "-h", "--help":
		usage()
	default:
		fmt.Fprintf(os.Stderr, "unknown command %q\n\n", os.Args[1])
		usage()
		os.Exit(2)
	}

	if err != nil {
		// flag.ErrHelp means the user asked for -h; the flag package
		// already printed the help, so exit quietly.
		if errors.Is(err, flag.ErrHelp) {
			os.Exit(0)
		}
		fmt.Fprintln(os.Stderr, "error:", err)
		// NOTE: os.Exit skips deferred calls (stop() above). That's fine
		// here because the process is ending anyway.
		os.Exit(1)
	}
}

func usage() {
	fmt.Fprint(os.Stderr, `openshifthound - collect OpenShift data for attack-path analysis

Usage:
  openshifthound <command> [flags]

Commands:
  check     Preflight: verify the cluster is reachable, you are authenticated,
            and the required APIs are served and listable (run this first)
  whoami    Show the current identity and which resources it may list
  collect   Collect raw cluster data into an output folder
  analyze   Turn a collection folder into BloodHound OpenGraph JSON
  scan      Scan manifest files/folders (YAML or JSON) for hardcoded secrets
            offline, without a cluster
  matrix    Compare pods as a capability matrix (CSV/Markdown): who can read
            secrets, escape to node, run as root, reach Tier Zero, ...
  report    Per-pod compromise assessment mapped to MITRE ATT&CK: what an
            attacker can do if a pod is compromised (escalation, lateral
            movement, credential access, persistence)
  version   Print the version

Typical flow:
  oc login https://api.<cluster>:6443
  openshifthound check            # is the cluster reachable and listable?
  openshifthound collect          # read the cluster into a folder
  openshifthound analyze <folder> # -> openshifthound-graph.json for BloodHound

Offline (no binary on the cluster): gather with the oc CLI, then analyze:
  ./scripts/oc-dump.sh ./dump         (Linux/macOS; needs oc + jq)
  pwsh ./scripts/oc-dump.ps1 ./dump   (Windows; needs oc)
  openshifthound analyze ./dump

Note: 'collect'/'oc-dump' + 'analyze' build the attack graph; 'scan' is a
separate, offline check for hardcoded secrets in manifest files.

Authentication (tried in this order):
  1. --server + --token (or the OPENSHIFTHOUND_TOKEN environment variable)
  2. In-cluster service account (when running inside a pod)
  3. Your kubeconfig: whatever 'oc login' saved (or --kubeconfig / --context)

Run 'openshifthound <command> -h' for the flags of a command.
`)
}

// ---------------------------------------------------------------------------
// Shared flags and client setup
// ---------------------------------------------------------------------------

// common holds the flags every command accepts.
type common struct {
	auth    auth.Options
	verbose bool
}

// addCommonFlags registers the shared flags on a FlagSet.
//
// GO NOTE: fs.StringVar(&x, ...) passes a POINTER to x. When fs.Parse runs it
// writes the parsed value straight into our struct field.
// The flag package accepts both -flag and --flag.
func addCommonFlags(fs *flag.FlagSet) *common {
	c := &common{}
	fs.StringVar(&c.auth.Server, "server", "", "API server URL, e.g. https://api.cluster.example.com:6443 (use with --token)")
	fs.StringVar(&c.auth.Token, "token", "", "bearer token (prefer the "+tokenEnv+" env var to keep it out of shell history)")
	fs.StringVar(&c.auth.CAFile, "certificate-authority", "", "PEM file with the cluster CA, to verify the server certificate")
	fs.BoolVar(&c.auth.Insecure, "insecure-skip-tls-verify", false, "do not verify the server certificate (labs only)")
	fs.StringVar(&c.auth.Kubeconfig, "kubeconfig", "", "kubeconfig file (default: $KUBECONFIG or ~/.kube/config)")
	fs.StringVar(&c.auth.Context, "context", "", "kubeconfig context to use (default: current context)")
	fs.BoolVar(&c.verbose, "verbose", false, "debug logging")
	return c
}

// clients bundles the three API clients we use. They share one rest.Config
// (and therefore one connection pool and rate limiter settings).
type clients struct {
	cfg    *rest.Config
	source auth.Source
	cs     kubernetes.Interface // typed client: identity checks, discovery, server version
	dyn    dynamic.Interface    // generic client: reads any resource as JSON
	meta   metadata.Interface   // metadata-only client: Secrets without values
}

func (c *common) connect(log *slog.Logger) (*clients, error) {
	// Fall back to the environment variable when --token wasn't given.
	if c.auth.Token == "" {
		c.auth.Token = os.Getenv(tokenEnv)
	}
	c.auth.UserAgent = "openshifthound/" + version
	c.auth.QPS, c.auth.Burst = 50, 100

	cfg, source, err := auth.BuildConfig(c.auth)
	if err != nil {
		return nil, err
	}
	if cfg.Insecure {
		log.Warn("TLS verification is DISABLED: the connection could be intercepted. Use only in labs.")
	}
	log.Debug("connecting", "server", cfg.Host, "auth", source)

	cs, err := kubernetes.NewForConfig(cfg)
	if err != nil {
		return nil, err
	}
	dyn, err := dynamic.NewForConfig(cfg)
	if err != nil {
		return nil, err
	}
	meta, err := metadata.NewForConfig(cfg)
	if err != nil {
		return nil, err
	}
	return &clients{cfg: cfg, source: source, cs: cs, dyn: dyn, meta: meta}, nil
}

func newLogger(verbose bool) *slog.Logger {
	level := slog.LevelInfo
	if verbose {
		level = slog.LevelDebug
	}
	// Logs go to stderr so stdout stays clean for real output (e.g. --json).
	return slog.New(slog.NewTextHandler(os.Stderr, &slog.HandlerOptions{Level: level}))
}

// whoAmI wraps identity.WhoAmI with a clearer message for bad tokens.
func whoAmI(ctx context.Context, cl *clients) (identity.Identity, error) {
	id, err := identity.WhoAmI(ctx, cl.cs, cl.dyn)
	if err != nil && apierrors.IsUnauthorized(err) {
		return id, fmt.Errorf("the server rejected the credentials (401): token expired or invalid? (auth source: %s)", cl.source)
	}
	return id, err
}

// groupResources converts targets into the form identity.CanList expects.
func groupResources(targets []collector.Target) []schema.GroupResource {
	out := make([]schema.GroupResource, 0, len(targets))
	for _, t := range targets {
		out = append(out, schema.GroupResource{Group: t.Group, Resource: t.Resource})
	}
	return out
}

// ---------------------------------------------------------------------------
// whoami
// ---------------------------------------------------------------------------

func runWhoAmI(ctx context.Context, args []string) error {
	// Each sub-command gets its own FlagSet. ContinueOnError makes Parse
	// return an error instead of calling os.Exit itself.
	fs := flag.NewFlagSet("whoami", flag.ContinueOnError)
	c := addCommonFlags(fs)
	asJSON := fs.Bool("json", false, "print JSON instead of a table")
	fs.Usage = func() {
		fmt.Fprintln(os.Stderr, "Usage: openshifthound whoami [flags]")
		fmt.Fprintln(os.Stderr, "Show the current identity and which resources it may list.\n\nFlags:")
		fs.PrintDefaults()
	}
	if err := fs.Parse(args); err != nil {
		return err
	}
	log := newLogger(c.verbose)

	cl, err := c.connect(log)
	if err != nil {
		return err
	}
	id, err := whoAmI(ctx, cl)
	if err != nil {
		return err
	}
	access := identity.CanList(ctx, cl.cs, groupResources(collector.DefaultTargets))

	if *asJSON { // fs.Bool returned a *bool, so we dereference it with *
		// An anonymous struct: handy for one-off JSON shapes.
		out := struct {
			Server     string            `json:"server"`
			AuthSource string            `json:"authSource"`
			Identity   identity.Identity `json:"identity"`
			Access     []identity.Access `json:"access"`
		}{cl.cfg.Host, string(cl.source), id, access}
		enc := json.NewEncoder(os.Stdout)
		enc.SetIndent("", "  ")
		return enc.Encode(out)
	}

	fmt.Printf("Server:      %s\n", cl.cfg.Host)
	fmt.Printf("Auth source: %s\n", cl.source)
	fmt.Printf("User:        %s\n", id.Username)
	fmt.Printf("Groups:      %s\n", strings.Join(id.Groups, ", "))
	fmt.Println()

	// tabwriter aligns columns separated by \t.
	tw := tabwriter.NewWriter(os.Stdout, 0, 0, 2, ' ', 0)
	fmt.Fprintln(tw, "RESOURCE\tCAN LIST\tNOTE")
	allowed := 0
	for _, a := range access {
		name := a.Resource
		if a.Group != "" {
			name += "." + a.Group
		}
		can, note := "no", a.Reason
		if a.Allowed {
			can = "yes"
			allowed++
		}
		if a.Error != "" {
			can, note = "?", a.Error
		}
		fmt.Fprintf(tw, "%s\t%s\t%s\n", name, can, note)
	}
	tw.Flush()
	fmt.Printf("\n%d of %d resource types listable cluster-wide.\n", allowed, len(access))
	return nil
}

// ---------------------------------------------------------------------------
// collect
// ---------------------------------------------------------------------------

func runCollect(ctx context.Context, args []string) error {
	fs := flag.NewFlagSet("collect", flag.ContinueOnError)
	c := addCommonFlags(fs)
	output := fs.String("output", "", "output folder (default: ./openshifthound-<host>-<UTC time>)")
	workers := fs.Int("workers", 4, "resource types collected in parallel")
	pageSize := fs.Int64("page-size", 500, "objects per API request")
	skipSecrets := fs.Bool("skip-secrets", false, "do not collect Secret metadata at all")
	only := fs.String("only", "", "comma-separated resources to collect, e.g. pods,securitycontextconstraints.security.openshift.io")
	exclude := fs.String("exclude", "", "comma-separated resources to skip")
	zipOut := fs.Bool("zip", false, "pack the output folder into <folder>.zip and remove the folder")
	scanCM := fs.Bool("scan-configmaps", false, "read ConfigMap data to detect hardcoded credentials (only redacted findings are written, never values)")
	includeHistory := fs.Bool("include-history", false, "also collect retained revisions (ReplicaSets, ReplicationControllers, ControllerRevisions) so analyze can find secrets in past workload revisions")
	listTargets := fs.Bool("list-targets", false, "print the resource names --only/--exclude accept, then exit")
	nsFallback := fs.Bool("namespace-fallback", true, "when a namespaced resource can't be listed cluster-wide, try each visible namespace")
	// SCOPING: restrict namespaced resources to specific projects. Cluster-scoped
	// objects (ClusterRoles, ClusterRoleBindings, SCCs, nodes, users, OAuth, ...)
	// are ALWAYS collected regardless, because RBAC/SCC resolution needs them to
	// reason about even a single project. --namespace is accepted both as a
	// comma-separated list and repeated; -n is a short alias for the same slice.
	var namespaces, excludeNS multiFlag
	fs.Var(&namespaces, "namespace", "project(s) to scope namespaced resources to; repeatable or comma-separated, globs allowed (cluster-scoped objects are always collected)")
	fs.Var(&namespaces, "n", "alias for --namespace")
	fs.Var(&excludeNS, "exclude-namespace", "project(s) to skip; repeatable or comma-separated, globs allowed (e.g. 'openshift-*,kube-*')")
	nsSelector := fs.String("namespace-selector", "", "collect only projects whose labels match this selector (e.g. 'env=prod,tier!=system')")
	nsRegex := fs.String("namespace-regex", "", "collect only projects whose name matches this regular expression")
	namespacedOnly := fs.Bool("namespaced-only", false, "skip cluster-scoped objects entirely (warning: weakens RBAC/SCC resolution)")
	fs.Usage = func() {
		fmt.Fprintln(os.Stderr, "Usage: openshifthound collect [flags]")
		fmt.Fprintln(os.Stderr, "Collect raw cluster data into an output folder (read-only; Secret and\nConfigMap bodies are never written, only metadata).\n\nFlags:")
		fs.PrintDefaults()
	}
	if err := fs.Parse(args); err != nil {
		return err
	}
	// Validate the selector/regex early so a typo fails before connecting.
	var nsLabelSel labels.Selector
	if *nsSelector != "" {
		sel, err := labels.Parse(*nsSelector)
		if err != nil {
			return fmt.Errorf("invalid --namespace-selector %q: %w", *nsSelector, err)
		}
		nsLabelSel = sel
	}
	var nsNameRE *regexp.Regexp
	if *nsRegex != "" {
		re, err := regexp.Compile(*nsRegex)
		if err != nil {
			return fmt.Errorf("invalid --namespace-regex %q: %w", *nsRegex, err)
		}
		nsNameRE = re
	}
	// A project scope is in force if any namespace filter was given.
	scoped := len(namespaces.values()) > 0 || len(excludeNS.values()) > 0 || nsLabelSel != nil || nsNameRE != nil

	// --list-targets needs no cluster connection.
	if *listTargets {
		tw := tabwriter.NewWriter(os.Stdout, 0, 0, 2, ' ', 0)
		fmt.Fprintln(tw, "NAME\tWHY")
		for _, t := range collector.DefaultTargets {
			fmt.Fprintf(tw, "%s\t%s\n", collector.TargetName(t), t.Why)
		}
		return tw.Flush()
	}

	// Base target set: the defaults, plus retained revisions when the user asks
	// for history. --only/--exclude still apply to the combined set.
	base := collector.DefaultTargets
	if *includeHistory {
		base = append(append([]collector.Target{}, base...), collector.HistoryTargets...)
	}
	// Apply --only/--exclude before connecting, so typos fail fast.
	targets, dropped, err := collector.FilterTargets(base, splitList(*only), splitList(*exclude))
	if err != nil {
		return err
	}
	log := newLogger(c.verbose)
	started := time.Now().UTC()

	// 1. Connect and find out who we are. A 401 here stops the run early.
	cl, err := c.connect(log)
	if err != nil {
		return err
	}
	id, err := whoAmI(ctx, cl)
	if err != nil {
		return err
	}
	log.Info("authenticated", "user", id.Username, "auth", cl.source, "server", cl.cfg.Host)

	serverVersion := ""
	if v, err := cl.cs.Discovery().ServerVersion(); err == nil {
		serverVersion = v.GitVersion
	}

	// 2. Discovery: which of our targets does this cluster serve?
	resolved, missing, warnings, err := collector.Resolve(cl.cs.Discovery(), targets)
	if err != nil {
		return err
	}
	for _, t := range dropped {
		missing = append(missing, collector.Missing{Group: t.Group, Resource: t.Resource, Reason: "filtered out by --only/--exclude"})
	}

	// 3. Access: drop targets we may not list (saves pointless 403s) and
	//    record why, so the analyzer knows the data is partial.
	access := identity.CanList(ctx, cl.cs, groupResources(targets))
	allowed := make(map[schema.GroupResource]identity.Access, len(access))
	for _, a := range access {
		allowed[schema.GroupResource{Group: a.Group, Resource: a.Resource}] = a
	}

	// Namespaces visible to us, fetched only if the fallback is needed.
	// GO NOTE: a closure (function literal) can capture local variables such
	// as "visible" and "fetched"; here it gives us a lazy, fetch-once helper.
	var visible []string
	fetched := false
	visibleNamespaces := func() []string {
		if !fetched {
			fetched = true
			var src string
			visible, src = listVisibleNamespaces(ctx, cl.dyn)
			log.Info("namespace fallback", "visibleNamespaces", len(visible), "source", src)
		}
		return visible
	}

	// Resolve the explicit project scope, if any namespace filter was given.
	// This only limits which projects' NAMESPACED objects we read; cluster-scoped
	// objects are always collected below.
	var scopeNS []string
	if scoped {
		scopeNS = resolveScopeNamespaces(ctx, cl.dyn, log, namespaces.values(), excludeNS.values(), nsLabelSel, nsNameRE)
		log.Info("scoped collection", "projects", strings.Join(scopeNS, ","),
			"note", "cluster-scoped objects still collected in full")
		warnings = append(warnings, "scoped to projects: "+strings.Join(scopeNS, ", ")+
			" (namespaced resources only; cluster-scoped objects collected in full)")
		if len(scopeNS) == 0 {
			log.Warn("no projects matched the namespace scope; no namespaced resources will be collected")
		}
	}
	if *namespacedOnly {
		warnings = append(warnings, "--namespaced-only: cluster-scoped objects skipped; RBAC/SCC resolution is partial")
		log.Warn("--namespaced-only set: cluster-scoped objects (ClusterRoles, bindings, SCCs, nodes, ...) skipped; attack paths through them will be missed")
	}

	var toCollect []collector.ResolvedTarget
	for _, t := range resolved {
		a := allowed[schema.GroupResource{Group: t.Group, Resource: t.Resource}]
		switch {
		case *namespacedOnly && !t.Namespaced:
			missing = append(missing, collector.Missing{Group: t.Group, Resource: t.Resource, Reason: "skipped by --namespaced-only"})
		case t.Group == "" && t.Resource == "secrets" && *skipSecrets:
			missing = append(missing, collector.Missing{Group: t.Group, Resource: t.Resource, Reason: "skipped by --skip-secrets"})
		case scoped && t.Namespaced:
			// EXPLICIT PROJECT SCOPE: list this namespaced resource only in the
			// matched projects. We go per-namespace even when cluster-wide
			// listing is allowed, so nothing outside the scope is read. An empty
			// scope means nothing matched the filters, so skip it on record.
			if len(scopeNS) == 0 {
				missing = append(missing, collector.Missing{Group: t.Group, Resource: t.Resource, Reason: "no projects matched the namespace scope"})
				break
			}
			t.Namespaces = scopeNS
			toCollect = append(toCollect, t)
		case !a.Allowed && a.Error == "" && t.Namespaced && *nsFallback && len(visibleNamespaces()) > 0:
			// LOW-PRIVILEGE FALLBACK: not allowed cluster-wide, but the user
			// may still read it inside the projects they belong to.
			t.Namespaces = visibleNamespaces()
			toCollect = append(toCollect, t)
		case !a.Allowed && a.Error == "":
			missing = append(missing, collector.Missing{Group: t.Group, Resource: t.Resource, Reason: "not allowed to list cluster-wide"})
		default:
			// Allowed, or the access check itself failed: try anyway and
			// let the real API call decide.
			toCollect = append(toCollect, t)
		}
	}
	for _, m := range missing {
		log.Warn("not collected", "resource", m.Resource, "group", m.Group, "reason", m.Reason)
	}

	// 4. Collect.
	dir := *output
	if dir == "" {
		dir = defaultOutputDir(cl.cfg.Host, started)
	}
	if err := os.MkdirAll(dir, 0o750); err != nil {
		return err
	}
	log.Info("collecting", "resourceTypes", len(toCollect), "output", dir)

	col := collector.New(cl.dyn, cl.meta, collector.Options{
		OutputDir: dir, Workers: *workers, PageSize: *pageSize, ScanConfigMaps: *scanCM,
	}, log)
	results := col.Run(ctx, toCollect)

	// 5. Manifest: always written, even after Ctrl+C, so partial runs are
	//    still self-describing.
	m := collector.Manifest{
		ManifestVersion: collector.ManifestVersion,
		Tool:            "openshifthound",
		ToolVersion:     version,
		StartedAt:       started,
		FinishedAt:      time.Now().UTC(),
		Server:          cl.cfg.Host,
		ServerVersion:   serverVersion,
		AuthSource:      string(cl.source),
		Identity:        id,
		Access:          access,
		Missing:         missing,
		Warnings:        warnings,
		Results:         results,
	}
	if err := collector.WriteManifest(dir, m); err != nil {
		return fmt.Errorf("writing manifest: %w", err)
	}

	// 6. Summary.
	complete, objects := 0, 0
	for _, r := range results {
		objects += r.Count
		if r.Complete {
			complete++
		}
	}
	log.Info("done", "complete", fmt.Sprintf("%d/%d", complete, len(results)),
		"objects", objects, "notCollected", len(missing), "output", dir)

	// 7. Optional zip. The folder is removed only after the archive was
	//    written successfully, so a failure never loses data.
	if *zipOut {
		archive := strings.TrimRight(dir, `/\`) + ".zip"
		if err := collector.ZipDir(dir, archive); err != nil {
			return fmt.Errorf("zipping output (folder kept): %w", err)
		}
		if err := os.RemoveAll(dir); err != nil {
			return fmt.Errorf("zip written to %s but removing the folder failed: %w", archive, err)
		}
		log.Info("zipped", "archive", archive)
	}

	if ctx.Err() != nil {
		return errors.New("interrupted: output is partial (see manifest.json)")
	}
	return nil
}

// ---------------------------------------------------------------------------
// check (preflight)
// ---------------------------------------------------------------------------

// criticalResources are the resources collection needs to produce a meaningful
// graph. If none of these are listable, there is no point collecting.
var criticalResources = []schema.GroupResource{
	{Group: "rbac.authorization.k8s.io", Resource: "clusterroles"},
	{Group: "rbac.authorization.k8s.io", Resource: "clusterrolebindings"},
	{Group: "rbac.authorization.k8s.io", Resource: "roles"},
	{Group: "rbac.authorization.k8s.io", Resource: "rolebindings"},
	{Group: "security.openshift.io", Resource: "securitycontextconstraints"},
	{Group: "", Resource: "pods"},
	{Group: "", Resource: "serviceaccounts"},
}

// coreResources are the subset without which the graph has essentially no
// attack paths. Missing any of these is a hard failure.
var coreResources = map[string]bool{
	"clusterroles.rbac.authorization.k8s.io":        true,
	"clusterrolebindings.rbac.authorization.k8s.io": true,
	"pods": true,
	"securitycontextconstraints.security.openshift.io": true,
}

type checkStep struct {
	Name   string `json:"name"`
	Status string `json:"status"` // PASS | WARN | FAIL
	Detail string `json:"detail,omitempty"`
}

func grName(gr schema.GroupResource) string {
	if gr.Group == "" {
		return gr.Resource
	}
	return gr.Resource + "." + gr.Group
}

func runCheck(ctx context.Context, args []string) error {
	fs := flag.NewFlagSet("check", flag.ContinueOnError)
	c := addCommonFlags(fs)
	asJSON := fs.Bool("json", false, "print the result as JSON")
	fs.Usage = func() {
		fmt.Fprintln(os.Stderr, "Usage: openshifthound check [flags]")
		fmt.Fprintln(os.Stderr, "Preflight: verify the cluster is reachable, you are authenticated, and the\nrequired APIs are served and listable. Exits non-zero if not ready.\n\nFlags:")
		fs.PrintDefaults()
	}
	if err := fs.Parse(args); err != nil {
		return err
	}
	log := newLogger(c.verbose)

	var steps []checkStep
	ready := true
	add := func(name, status, detail string) {
		steps = append(steps, checkStep{name, status, detail})
		if status == "FAIL" {
			ready = false
		}
	}

	// 1. Connect (build the client config from the auth chain).
	cl, err := c.connect(log)
	if err != nil {
		add("Connect", "FAIL", err.Error())
		return reportCheck(steps, ready, "", "", nil, *asJSON)
	}
	add("Connect", "PASS", "auth source: "+string(cl.source))

	// 2. API server reachable (and TLS valid).
	serverVersion := ""
	if v, verr := cl.cs.Discovery().ServerVersion(); verr != nil {
		add("API server reachable", "FAIL", verr.Error())
		return reportCheck(steps, ready, cl.cfg.Host, "", nil, *asJSON)
	} else {
		serverVersion = v.GitVersion
		add("API server reachable", "PASS", cl.cfg.Host+" ("+serverVersion+")")
	}

	// 3. Authentication works.
	id, err := whoAmI(ctx, cl)
	if err != nil {
		add("Authentication", "FAIL", err.Error())
		return reportCheck(steps, ready, cl.cfg.Host, serverVersion, nil, *asJSON)
	}
	add("Authentication", "PASS", "user: "+id.Username)

	// 4. Required APIs are served by this cluster.
	resolved, _, _, derr := collector.Resolve(cl.cs.Discovery(), collector.DefaultTargets)
	if derr != nil {
		add("API discovery", "WARN", derr.Error())
	}
	served := map[string]bool{}
	for _, r := range resolved {
		served[grName(schema.GroupResource{Group: r.Group, Resource: r.Resource})] = true
	}
	var missingCore, missingOther []string
	for _, gr := range criticalResources {
		if !served[grName(gr)] {
			if coreResources[grName(gr)] {
				missingCore = append(missingCore, grName(gr))
			} else {
				missingOther = append(missingOther, grName(gr))
			}
		}
	}
	switch {
	case len(missingCore) > 0:
		add("Required APIs served", "FAIL", "core APIs not served: "+strings.Join(missingCore, ", "))
	case len(missingOther) > 0:
		add("Required APIs served", "WARN", "not served: "+strings.Join(missingOther, ", "))
	default:
		add("Required APIs served", "PASS", "all core RBAC/SCC/pod APIs present")
	}

	// 5. Access: can we list the critical resources?
	access := identity.CanList(ctx, cl.cs, criticalResources)
	var allowed, denied []string
	deniedCore := false
	for _, a := range access {
		n := grName(schema.GroupResource{Group: a.Group, Resource: a.Resource})
		if a.Allowed {
			allowed = append(allowed, n)
		} else {
			denied = append(denied, n)
			if coreResources[n] {
				deniedCore = true
			}
		}
	}
	switch {
	case len(allowed) == 0:
		add("List access", "FAIL", "cannot list any required resource (need cluster-reader or deploy/rbac.yaml)")
	case deniedCore:
		add("List access", "WARN", "core resource not listable cluster-wide: "+strings.Join(denied, ", ")+" (namespace fallback may still apply)")
	case len(denied) > 0:
		add("List access", "WARN", "not listable: "+strings.Join(denied, ", "))
	default:
		add("List access", "PASS", "all required resources listable")
	}

	return reportCheck(steps, ready, cl.cfg.Host, serverVersion, &id, *asJSON)
}

// reportCheck prints the preflight result and returns a non-nil error when the
// run is not ready (so the process exits non-zero).
func reportCheck(steps []checkStep, ready bool, server, version string, id *identity.Identity, asJSON bool) error {
	if asJSON {
		out := struct {
			Ready         bool               `json:"ready"`
			Server        string             `json:"server,omitempty"`
			ServerVersion string             `json:"serverVersion,omitempty"`
			Identity      *identity.Identity `json:"identity,omitempty"`
			Checks        []checkStep        `json:"checks"`
		}{ready, server, version, id, steps}
		enc := json.NewEncoder(os.Stdout)
		enc.SetIndent("", "  ")
		_ = enc.Encode(out)
	} else {
		tw := tabwriter.NewWriter(os.Stdout, 0, 0, 2, ' ', 0)
		for _, s := range steps {
			fmt.Fprintf(tw, "[%s]\t%s\t%s\n", s.Status, s.Name, s.Detail)
		}
		tw.Flush()
		fmt.Println()
		if ready {
			fmt.Println("READY — the cluster is reachable and collection can proceed. Next: openshifthound collect")
		} else {
			fmt.Println("NOT READY — fix the FAIL item(s) above before collecting.")
		}
	}
	if !ready {
		return errors.New("preflight checks failed")
	}
	return nil
}

// ---------------------------------------------------------------------------
// analyze
// ---------------------------------------------------------------------------

func runAnalyze(ctx context.Context, args []string) error {
	fs := flag.NewFlagSet("analyze", flag.ContinueOnError)
	verbose := fs.Bool("verbose", false, "debug logging")
	output := fs.String("output", "", "output file (default: <folder>/openshifthound-graph.json)")
	// Analysis-time scoping: shrink the output graph from one full collection.
	var focus multiFlag
	fs.Var(&focus, "focus", "keep only the subgraph touching these project(s): their nodes, what those can reach up to Tier Zero, and direct predecessors; repeatable or comma-separated")
	minSev := fs.String("min-severity", "", "drop edges below this severity: info|medium|high|critical")
	tierZeroOnly := fs.Bool("tier-zero-only", false, "keep only nodes on an attack path that reaches Tier Zero")
	var imageFindings multiFlag
	fs.Var(&imageFindings, "image-findings", "Trivy JSON report(s) to ingest: links image secret findings onto the workloads that run the image; a file, folder or glob, repeatable")
	fs.Usage = func() {
		fmt.Fprintln(os.Stderr, "Usage: openshifthound analyze [flags] <collection-folder>")
		fmt.Fprintln(os.Stderr, "Turn a collection folder into BloodHound OpenGraph JSON.\n\nFlags:")
		fs.PrintDefaults()
	}
	if err := fs.Parse(args); err != nil {
		return err
	}
	if *minSev != "" && !graph.SeverityKnown(*minSev) {
		return fmt.Errorf("invalid --min-severity %q: want info, medium, high or critical", *minSev)
	}
	if fs.NArg() != 1 {
		fs.Usage()
		return errors.New("expected exactly one collection folder")
	}
	_ = ctx
	log := newLogger(*verbose)
	dir := fs.Arg(0)

	col, err := analyzer.Load(dir)
	if err != nil {
		return err
	}
	log.Info("loaded", "folder", dir, "collectedAs", col.Manifest.Identity.Username,
		"server", col.Manifest.Server)
	// A partial collection makes a partial graph; say so once.
	incomplete := len(col.Manifest.Missing)
	for _, r := range col.Manifest.Results {
		if !r.Complete {
			incomplete++
		}
	}
	if incomplete > 0 {
		log.Warn("collection has gaps; the graph is a partial view (see manifest.json 'missing')",
			"gaps", incomplete)
	}

	g := analyzer.Analyze(col, log)

	// Ingest external image-scanner (Trivy) findings before scoping, so the
	// filters below apply to them too.
	if specs := imageFindings.values(); len(specs) > 0 {
		reports, err := loadTrivyReports(specs)
		if err != nil {
			return err
		}
		linked, unmatched := analyzer.AttachImageFindings(col, g, reports)
		log.Info("image findings ingested", "reports", len(reports), "secretsLinked", linked, "imagesUnmatched", unmatched)
		if unmatched > 0 {
			log.Warn("some scanned images matched no workload in this collection (check the image refs match what is deployed)", "count", unmatched)
		}
	}

	// Apply analysis-time scoping in order: focus to a project subgraph first,
	// then narrow to Tier Zero paths, then drop low-severity edges.
	if scope := focus.values(); len(scope) > 0 {
		seeds := g.FocusNamespaces(scope)
		log.Info("focused", "namespaces", strings.Join(scope, ","), "seedNodes", seeds)
		if seeds == 0 {
			log.Warn("no nodes found in the focus namespaces; graph is empty (check the names and that they were collected)")
		}
	}
	if *tierZeroOnly {
		tz := g.TierZeroOnly()
		log.Info("tier-zero-only", "tierZeroNodes", tz)
		if tz == 0 {
			log.Warn("no Tier Zero nodes in this graph; --tier-zero-only left it empty")
		}
	}
	if *minSev != "" {
		removed := g.MinSeverity(*minSev)
		log.Info("min-severity filter", "threshold", *minSev, "edgesRemoved", removed)
	}

	out := *output
	if out == "" {
		out = filepath.Join(dir, "openshifthound-graph.json")
	}
	if err := g.WriteOpenGraph(out); err != nil {
		return fmt.Errorf("writing graph: %w", err)
	}

	nodes, edges := g.Stats()
	nTotal, eTotal := 0, 0
	for _, c := range nodes {
		nTotal += c
	}
	for _, c := range edges {
		eTotal += c
	}
	log.Info("graph written", "file", out, "nodes", nTotal, "edges", eTotal)
	fmt.Printf("Wrote %s\n  %d nodes, %d edges\n", out, nTotal, eTotal)
	fmt.Println("Upload it in BloodHound CE under Administration -> File Ingest.")
	return nil
}

// defaultOutputDir builds e.g. "openshifthound-api.ocp.example.com-20261209T105200Z".
//
// GO NOTE: Go formats times with a REFERENCE DATE instead of %Y-%m-%d codes.
// The reference is Mon Jan 2 15:04:05 MST 2006 (1 2 3 4 5 6 7), so the layout
// "20060102T150405Z" means YYYYMMDDTHHMMSSZ.
func defaultOutputDir(server string, t time.Time) string {
	host := "cluster"
	if u, err := url.Parse(server); err == nil && u.Hostname() != "" {
		host = u.Hostname()
	}
	return fmt.Sprintf("openshifthound-%s-%s", host, t.Format("20060102T150405Z"))
}

// splitList turns "a, b,,c" into ["a" "b" "c"]. An empty string gives nil.
func splitList(s string) []string {
	var out []string
	for _, part := range strings.Split(s, ",") {
		if p := strings.TrimSpace(part); p != "" {
			out = append(out, p)
		}
	}
	return out
}

// multiFlag is a flag.Value that may be given more than once and also accepts a
// comma-separated list each time (so `-n a,b -n c` yields a, b, c). It is how
// --namespace collects several projects. Duplicates are removed by values().
//
// GO NOTE: implementing the two-method flag.Value interface (String + Set) lets
// a custom type be used with fs.Var, unlike fs.String which takes one value.
type multiFlag []string

func (m *multiFlag) String() string { return strings.Join(*m, ",") }

func (m *multiFlag) Set(v string) error {
	*m = append(*m, splitList(v)...)
	return nil
}

// values returns the accumulated entries with duplicates removed, order kept.
func (m multiFlag) values() []string {
	seen := make(map[string]bool, len(m))
	var out []string
	for _, v := range m {
		if !seen[v] {
			seen[v] = true
			out = append(out, v)
		}
	}
	return out
}

// listVisibleNamespaces returns the namespaces the current identity can see.
//
// OpenShift's "projects" API is special: ANY authenticated user may list it,
// and the server filters the answer down to the projects that user has access
// to. That makes it the right source for low-privilege runs. If it fails we
// try plain namespaces (which needs cluster-wide permission).
// The second return value says which source answered, for the log.
func listVisibleNamespaces(ctx context.Context, dyn dynamic.Interface) ([]string, string) {
	sources := []struct {
		name string
		gvr  schema.GroupVersionResource
	}{
		{"projects", schema.GroupVersionResource{Group: "project.openshift.io", Version: "v1", Resource: "projects"}},
		{"namespaces", schema.GroupVersionResource{Group: "", Version: "v1", Resource: "namespaces"}},
	}
	for _, src := range sources {
		list, err := dyn.Resource(src.gvr).List(ctx, metav1.ListOptions{})
		if err != nil {
			continue
		}
		names := make([]string, 0, len(list.Items))
		for _, item := range list.Items {
			names = append(names, item.GetName())
		}
		sort.Strings(names)
		return names, src.name
	}
	return nil, "none (projects and namespaces both unreadable)"
}

// listNamespaceLabels returns the visible projects along with their labels,
// which --namespace-selector needs. Like listVisibleNamespaces it prefers the
// OpenShift projects API (visible to any authenticated user) and falls back to
// namespaces. The second return value names the source, for the log.
func listNamespaceLabels(ctx context.Context, dyn dynamic.Interface) (map[string]map[string]string, string) {
	sources := []struct {
		name string
		gvr  schema.GroupVersionResource
	}{
		{"projects", schema.GroupVersionResource{Group: "project.openshift.io", Version: "v1", Resource: "projects"}},
		{"namespaces", schema.GroupVersionResource{Group: "", Version: "v1", Resource: "namespaces"}},
	}
	for _, src := range sources {
		list, err := dyn.Resource(src.gvr).List(ctx, metav1.ListOptions{})
		if err != nil {
			continue
		}
		out := make(map[string]map[string]string, len(list.Items))
		for _, item := range list.Items {
			out[item.GetName()] = item.GetLabels()
		}
		return out, src.name
	}
	return nil, "none (projects and namespaces both unreadable)"
}

// resolveScopeNamespaces turns the --namespace / --exclude-namespace /
// --namespace-selector / --namespace-regex filters into the concrete list of
// projects whose namespaced objects should be collected.
//
// Fast path: a plain --namespace list with no globs and no other filter is used
// verbatim, so a scoped run needs no extra API call. Otherwise we fetch the
// visible projects (with labels if a selector is set) and apply, in order:
// include (literals/globs) -> label selector -> name regex -> exclude.
func resolveScopeNamespaces(ctx context.Context, dyn dynamic.Interface, log *slog.Logger,
	include, exclude []string, sel labels.Selector, re *regexp.Regexp) []string {

	if len(include) > 0 && !hasGlob(include) && len(exclude) == 0 && sel == nil && re == nil {
		return include
	}

	nsLabels, src := listNamespaceLabels(ctx, dyn)
	log.Info("resolving namespace scope", "projectsVisible", len(nsLabels), "source", src)

	names := make([]string, 0, len(nsLabels))
	for n := range nsLabels {
		names = append(names, n)
	}
	sort.Strings(names)

	base := names
	if len(include) > 0 {
		base = matchAny(base, include) // literals and globs against the visible set
	}
	if sel != nil {
		kept := base[:0]
		for _, n := range base {
			if sel.Matches(labels.Set(nsLabels[n])) {
				kept = append(kept, n)
			}
		}
		base = kept
	}
	if re != nil {
		kept := make([]string, 0, len(base))
		for _, n := range base {
			if re.MatchString(n) {
				kept = append(kept, n)
			}
		}
		base = kept
	}
	if len(exclude) > 0 {
		base = removeAny(base, exclude)
	}
	return base
}

// hasGlob reports whether any pattern contains a shell wildcard.
func hasGlob(patterns []string) bool {
	for _, p := range patterns {
		if strings.ContainsAny(p, "*?[") {
			return true
		}
	}
	return false
}

// globMatch matches a name against a pattern: an exact string, or a shell glob
// (path.Match) when the pattern has wildcards. A malformed pattern never matches.
func globMatch(pattern, name string) bool {
	if strings.ContainsAny(pattern, "*?[") {
		ok, err := path.Match(pattern, name)
		return err == nil && ok
	}
	return pattern == name
}

// matchAny returns the names that match at least one pattern, order preserved.
func matchAny(names, patterns []string) []string {
	var out []string
	for _, n := range names {
		for _, p := range patterns {
			if globMatch(p, n) {
				out = append(out, n)
				break
			}
		}
	}
	return out
}

// removeAny returns the names that match none of the patterns.
func removeAny(names, patterns []string) []string {
	var out []string
	for _, n := range names {
		drop := false
		for _, p := range patterns {
			if globMatch(p, n) {
				drop = true
				break
			}
		}
		if !drop {
			out = append(out, n)
		}
	}
	return out
}

// ---------------------------------------------------------------------------
// scan: offline hardcoded-secret scan of manifest files (no cluster)
// ---------------------------------------------------------------------------

// scanHit is one redacted finding from a manifest file.
type scanHit struct {
	File      string `json:"file"`
	Kind      string `json:"kind,omitempty"`
	Name      string `json:"name,omitempty"`
	Namespace string `json:"namespace,omitempty"`
	Path      string `json:"path"`     // JSON-ish path to the field, e.g. spec.containers[0].env[2].value
	Detector  string `json:"detector"` // which rule fired
	Preview   string `json:"preview"`  // masked, never the value
}

// runScan walks the given files/folders (YAML or JSON manifests) and reports
// credential-shaped values, without ever touching a cluster. It is the offline
// counterpart to --scan-configmaps and the analyzer's hardcoded-secret pass,
// using the same detectors (internal/credscan). Only redacted findings are
// printed — never the value.
func runScan(_ context.Context, args []string) error {
	fs := flag.NewFlagSet("scan", flag.ContinueOnError)
	asJSON := fs.Bool("json", false, "print findings as JSON")
	verbose := fs.Bool("verbose", false, "debug logging")
	fs.Usage = func() {
		fmt.Fprintln(os.Stderr, "Usage: openshifthound scan [flags] <path> [<path>...]")
		fmt.Fprintln(os.Stderr, "Scan manifest files or folders (YAML/JSON) for hardcoded secrets, offline.\nFolders are walked for *.yaml, *.yml and *.json. Only redacted findings are\nprinted — never the value.\n\nFlags:")
		fs.PrintDefaults()
	}
	if err := fs.Parse(args); err != nil {
		return err
	}
	if fs.NArg() < 1 {
		fs.Usage()
		return errors.New("expected one or more files or folders to scan")
	}
	log := newLogger(*verbose)

	var files []string
	for _, p := range fs.Args() {
		info, err := os.Stat(p)
		if err != nil {
			return err
		}
		if info.IsDir() {
			err = filepath.WalkDir(p, func(path string, d os.DirEntry, err error) error {
				if err != nil {
					return err
				}
				if d.IsDir() {
					return nil
				}
				switch strings.ToLower(filepath.Ext(path)) {
				case ".yaml", ".yml", ".json":
					files = append(files, path)
				}
				return nil
			})
			if err != nil {
				return err
			}
		} else {
			files = append(files, p)
		}
	}

	var hits []scanHit
	for _, f := range files {
		fh, err := scanManifestFile(f)
		if err != nil {
			log.Warn("skipped file", "file", f, "error", err.Error())
			continue
		}
		hits = append(hits, fh...)
	}

	if *asJSON {
		enc := json.NewEncoder(os.Stdout)
		enc.SetIndent("", "  ")
		return enc.Encode(hits)
	}
	if len(hits) == 0 {
		fmt.Printf("Scanned %d file(s): no hardcoded secrets detected.\n", len(files))
		return nil
	}
	tw := tabwriter.NewWriter(os.Stdout, 0, 0, 2, ' ', 0)
	fmt.Fprintln(tw, "FILE\tOBJECT\tPATH\tDETECTOR\tPREVIEW")
	for _, h := range hits {
		obj := h.Kind
		if h.Name != "" {
			obj += "/" + h.Name
		}
		fmt.Fprintf(tw, "%s\t%s\t%s\t%s\t%s\n", h.File, obj, h.Path, h.Detector, h.Preview)
	}
	tw.Flush()
	fmt.Printf("\n%d finding(s) across %d file(s).\n", len(hits), len(files))
	return nil
}

// scanManifestFile decodes a YAML or JSON file (possibly a multi-document YAML
// stream) and scans every object for credential-shaped strings.
func scanManifestFile(path string) ([]scanHit, error) {
	f, err := os.Open(path)
	if err != nil {
		return nil, err
	}
	defer f.Close()

	var out []scanHit
	dec := k8syaml.NewYAMLOrJSONDecoder(f, 4096)
	for {
		var obj map[string]any
		if err := dec.Decode(&obj); err != nil {
			if errors.Is(err, io.EOF) {
				break
			}
			return out, err
		}
		if len(obj) == 0 {
			continue
		}
		kind, _ := obj["kind"].(string)
		meta, _ := obj["metadata"].(map[string]any)
		name, _ := meta["name"].(string)
		ns, _ := meta["namespace"].(string)

		seen := map[string]bool{}
		add := func(p, detector, value string) {
			k := p + "\x00" + detector
			if seen[k] {
				return
			}
			seen[k] = true
			out = append(out, scanHit{
				File: path, Kind: kind, Name: name, Namespace: ns,
				Path: p, Detector: detector, Preview: credscan.Mask(value),
			})
		}
		walkManifest(obj, "", "", add)
	}
	return out, nil
}

// walkManifest recursively visits every string in a decoded manifest. key is
// the field name nearest the value (used for the key-name heuristic); for a
// {name, value} pair (a container env var) the sibling "name" is used as the
// key so NAMED but un-patterned secrets are still caught.
func walkManifest(node any, path, key string, add func(p, detector, value string)) {
	switch v := node.(type) {
	case map[string]any:
		// Special case: an env var entry carries its own name.
		envName, hasName := v["name"].(string)
		envVal, hasVal := v["value"].(string)
		if hasName && hasVal {
			if det := credscan.DetectKeyValue(envName, envVal); det != "" {
				add(join(path, "value"), det, envVal)
			}
		}
		for k, child := range v {
			walkManifest(child, join(path, k), k, add)
		}
	case []any:
		for i, child := range v {
			walkManifest(child, path+"["+itoa(i)+"]", key, add)
		}
	case string:
		if det := credscan.DetectKeyValue(key, v); det != "" {
			add(path, det, v)
		}
	}
}

func join(path, key string) string {
	if path == "" {
		return key
	}
	return path + "." + key
}

func itoa(n int) string {
	if n == 0 {
		return "0"
	}
	var b []byte
	for n > 0 {
		b = append([]byte{byte('0' + n%10)}, b...)
		n /= 10
	}
	return string(b)
}

// loadTrivyReports expands the given specs (each a file, a folder, or a glob)
// into JSON files and parses every one into image reports.
func loadTrivyReports(specs []string) ([]analyzer.ImageReport, error) {
	var files []string
	for _, spec := range specs {
		info, err := os.Stat(spec)
		if err == nil && info.IsDir() {
			err = filepath.WalkDir(spec, func(path string, d os.DirEntry, err error) error {
				if err != nil {
					return err
				}
				if !d.IsDir() && strings.EqualFold(filepath.Ext(path), ".json") {
					files = append(files, path)
				}
				return nil
			})
			if err != nil {
				return nil, err
			}
			continue
		}
		if err == nil {
			files = append(files, spec) // a plain file
			continue
		}
		// Not a direct path: treat as a glob.
		matches, gerr := filepath.Glob(spec)
		if gerr != nil {
			return nil, gerr
		}
		if len(matches) == 0 {
			return nil, fmt.Errorf("no such file, folder or glob match: %s", spec)
		}
		files = append(files, matches...)
	}

	var reports []analyzer.ImageReport
	for _, f := range files {
		data, err := os.ReadFile(f)
		if err != nil {
			return nil, err
		}
		rs, err := analyzer.ParseTrivyReports(data)
		if err != nil {
			return nil, fmt.Errorf("parsing %s: %w", f, err)
		}
		reports = append(reports, rs...)
	}
	return reports, nil
}

// ---------------------------------------------------------------------------
// matrix: pod capability comparison (CSV / Markdown)
// ---------------------------------------------------------------------------

// runMatrix builds a pod-by-capability matrix from a collection folder, so you
// can spot differences between pods (secret access, node escape, run-as-root,
// Tier Zero reach, ...). Output is CSV by default, or Markdown with --format md.
func runMatrix(_ context.Context, args []string) error {
	fs := flag.NewFlagSet("matrix", flag.ContinueOnError)
	output := fs.String("output", "", "write to this file instead of stdout")
	format := fs.String("format", "csv", "output format: csv or md")
	onlyDiff := fs.Bool("only-diff", false, "show only capabilities that differ across pods")
	verbose := fs.Bool("verbose", false, "debug logging")
	fs.Usage = func() {
		fmt.Fprintln(os.Stderr, "Usage: openshifthound matrix [flags] <collection-folder>")
		fmt.Fprintln(os.Stderr, "Compare pods as a capability matrix (pods in columns, capabilities in rows).\n\nFlags:")
		fs.PrintDefaults()
	}
	if err := fs.Parse(args); err != nil {
		return err
	}
	if *format != "csv" && *format != "md" {
		return fmt.Errorf("invalid --format %q: want csv or md", *format)
	}
	if fs.NArg() != 1 {
		fs.Usage()
		return errors.New("expected exactly one collection folder")
	}
	log := newLogger(*verbose)

	col, err := analyzer.Load(fs.Arg(0))
	if err != nil {
		return err
	}
	g := analyzer.Analyze(col, log)
	m := analyzer.BuildPodMatrix(col, g)

	if len(m.Pods) == 0 {
		return errors.New("no pods found in the collection (was it collected with pods, and scoped to the right namespace?)")
	}

	var w io.Writer = os.Stdout
	if *output != "" {
		f, err := os.Create(*output)
		if err != nil {
			return err
		}
		defer f.Close()
		w = f
	}

	rows := m.Rows
	if *onlyDiff {
		rows = nil
		for _, r := range m.Rows {
			if r.Differs {
				rows = append(rows, r)
			}
		}
	}

	if *format == "md" {
		writeMatrixMarkdown(w, m.Pods, rows)
	} else {
		if err := writeMatrixCSV(w, m.Pods, rows); err != nil {
			return err
		}
	}
	if *output != "" {
		fmt.Fprintf(os.Stderr, "Wrote %s (%d pods x %d capabilities)\n", *output, len(m.Pods), len(rows))
	}
	return nil
}

func writeMatrixCSV(w io.Writer, pods []string, rows []analyzer.MatrixRow) error {
	cw := csv.NewWriter(w)
	header := append([]string{"Group", "Capability"}, pods...)
	header = append(header, "Differs")
	if err := cw.Write(header); err != nil {
		return err
	}
	for _, r := range rows {
		rec := append([]string{r.Group, r.Capability}, r.Values...)
		rec = append(rec, boolYesNo(r.Differs))
		if err := cw.Write(rec); err != nil {
			return err
		}
	}
	cw.Flush()
	return cw.Error()
}

func writeMatrixMarkdown(w io.Writer, pods []string, rows []analyzer.MatrixRow) {
	fmt.Fprintf(w, "| Group | Capability | %s | Differs |\n", strings.Join(pods, " | "))
	fmt.Fprintf(w, "|---|---|%s|---|\n", strings.Repeat("---|", len(pods)))
	for _, r := range rows {
		fmt.Fprintf(w, "| %s | %s | %s | %s |\n", r.Group, r.Capability, strings.Join(r.Values, " | "), boolYesNo(r.Differs))
	}
}

func boolYesNo(b bool) string {
	if b {
		return "yes"
	}
	return "no"
}

// ---------------------------------------------------------------------------
// report: per-pod compromise assessment mapped to MITRE ATT&CK
// ---------------------------------------------------------------------------

func runReport(_ context.Context, args []string) error {
	fs := flag.NewFlagSet("report", flag.ContinueOnError)
	pod := fs.String("pod", "", "pod to assess, as namespace/name (omit with --all)")
	all := fs.Bool("all", false, "assess every pod in the collection")
	output := fs.String("output", "", "write to this file instead of stdout")
	validate := fs.Bool("validate", false, "emit an in-pod validation script (run it yourself via oc exec/oc debug) instead of the report")
	run := fs.Bool("run", false, "LIVE: exec into the pod with oc and run the validation checks now (needs oc on PATH and exec access)")
	verbose := fs.Bool("verbose", false, "debug logging")
	fs.Usage = func() {
		fmt.Fprintln(os.Stderr, "Usage: openshifthound report (--pod <ns>/<name> | --all) [flags] <collection-folder>")
		fmt.Fprintln(os.Stderr, "If a pod is compromised, what can the attacker do? Grouped by MITRE ATT&CK.\n\nFlags:")
		fs.PrintDefaults()
	}
	if err := fs.Parse(args); err != nil {
		return err
	}
	if fs.NArg() != 1 {
		fs.Usage()
		return errors.New("expected exactly one collection folder")
	}
	if *pod == "" && !*all {
		fs.Usage()
		return errors.New("give --pod <ns>/<name> or --all")
	}
	if (*validate || *run) && *pod == "" {
		return errors.New("--validate and --run need a single --pod <ns>/<name>")
	}
	log := newLogger(*verbose)
	col, err := analyzer.Load(fs.Arg(0))
	if err != nil {
		return err
	}
	g := analyzer.Analyze(col, log)

	var w io.Writer = os.Stdout
	if *output != "" {
		f, err := os.Create(*output)
		if err != nil {
			return err
		}
		defer f.Close()
		w = f
	}

	// --validate / --run operate on a single pod.
	if *validate || *run {
		a, ok := analyzer.AssessPod(col, g, *pod)
		if !ok {
			return fmt.Errorf("pod %q not found in the collection", *pod)
		}
		script := buildValidationScript(a)
		if *run {
			return runValidationLive(a, script)
		}
		fmt.Fprint(w, script)
		if *output != "" {
			fmt.Fprintf(os.Stderr, "Wrote %s — run it inside the pod:\n  oc exec -n %s %s -- sh -c \"$(cat %s)\"\n", *output, a.Namespace, a.Pod, *output)
		}
		return nil
	}

	if *all {
		for _, a := range analyzer.AssessAllPods(col, g) {
			writePodReport(w, a)
		}
		return nil
	}
	a, ok := analyzer.AssessPod(col, g, *pod)
	if !ok {
		return fmt.Errorf("pod %q not found in the collection (use namespace/name; try --all to list)", *pod)
	}
	writePodReport(w, a)
	return nil
}

// caniArgs maps a capability edge to `kubectl auth can-i` arguments and a
// SelfSubjectAccessReview (verb, resource, group, subresource) for the curl path.
var caniArgs = map[string][4]string{
	graph.EdgeCanReadSecret:           {"get", "secrets", "", ""},
	graph.EdgeCanGetToken:             {"create", "serviceaccounts", "", "token"},
	graph.EdgeCanExec:                 {"create", "pods", "", "exec"},
	graph.EdgeCanCreatePods:           {"create", "pods", "", ""},
	graph.EdgeCanManageWorkload:       {"update", "deployments", "apps", ""},
	graph.EdgeCanImpersonate:          {"impersonate", "users", "", ""},
	graph.EdgeCanEscalate:             {"escalate", "clusterroles", "rbac.authorization.k8s.io", ""},
	graph.EdgeCanBind:                 {"create", "clusterrolebindings", "rbac.authorization.k8s.io", ""},
	graph.EdgeCanUseSCC:               {"use", "securitycontextconstraints", "security.openshift.io", ""},
	graph.EdgeCanCreateServiceAccount: {"create", "serviceaccounts", "", ""},
	graph.EdgeCanCreateProject:        {"create", "projectrequests", "project.openshift.io", ""},
	graph.EdgeCanInstallOperator:      {"create", "subscriptions", "operators.coreos.com", ""},
	graph.EdgeCanWriteNodeConfig:      {"create", "machineconfigs", "machineconfiguration.openshift.io", ""},
	graph.EdgeCanMintCloudCred:        {"get", "credentialsrequests", "cloudcredential.openshift.io", ""},
}

// buildValidationScript produces a read-only POSIX sh script that, run inside
// the container (the attacker's position after RCE), confirms the capabilities
// the static analysis predicted — using the pod's own mounted token.
func buildValidationScript(a analyzer.PodAssessment) string {
	var b strings.Builder
	p := func(f string, args ...any) { fmt.Fprintf(&b, f+"\n", args...) }
	p("#!/bin/sh")
	p("# OpenShiftHound in-pod validation for %s/%s (service account: %s)", a.Namespace, a.Pod, a.ServiceAccount)
	p("# Run INSIDE the container (oc exec / oc debug). Read-only; makes no changes.")
	p("SA=/var/run/secrets/kubernetes.io/serviceaccount")
	p(`API="https://${KUBERNETES_SERVICE_HOST}:${KUBERNETES_SERVICE_PORT_HTTPS:-443}"`)
	p(`TOKEN="$(cat $SA/token 2>/dev/null)"; NS="$(cat $SA/namespace 2>/dev/null)"; CA="$SA/ca.crt"`)
	p(`say(){ printf '\n== %%s ==\n' "$1"; }`)
	// cani helper: prefer kubectl (in-cluster), else SelfSubjectAccessReview via curl.
	p(`cani(){ # verb resource group subresource`)
	p(`  if command -v kubectl >/dev/null 2>&1; then r="$2"; [ -n "$3" ] && r="$2.$3"; [ -n "$4" ] && r="$r/$4"; kubectl auth can-i "$1" "$r" 2>/dev/null; return; fi`)
	p(`  [ -z "$TOKEN" ] && { echo "no token"; return; }`)
	p(`  body="{\"kind\":\"SelfSubjectAccessReview\",\"apiVersion\":\"authorization.k8s.io/v1\",\"spec\":{\"resourceAttributes\":{\"verb\":\"$1\",\"resource\":\"$2\",\"group\":\"$3\",\"subresource\":\"$4\"}}}"`)
	p(`  curl -s -m 5 --cacert "$CA" -H "Authorization: Bearer $TOKEN" -H 'Content-Type: application/json' -X POST "$API/apis/authorization.k8s.io/v1/selfsubjectaccessreviews" -d "$body" 2>/dev/null | grep -o '"allowed":[a-z]*' || echo "check failed (no curl?)"; }`)

	p(`say "Foothold (what RCE gives you immediately)"`)
	p(`echo "identity: $(id 2>/dev/null)"`)
	p(`if [ -n "$TOKEN" ]; then echo "SA token: PRESENT at $SA/token (namespace $NS) -> you can act as %s"; else echo "SA token: NOT mounted"; fi`, a.ServiceAccount)
	p(`echo "Secret-looking env vars:"; env | grep -iE 'pass|secret|token|key|cred' | sed 's/=.*/=<redacted>/' || echo "  none"`)
	p(`echo "Mounted secret volumes:"; mount 2>/dev/null | grep -i secret || echo "  none"`)

	p(`say "Network / lateral"`)
	p(`curl -s -m 3 http://169.254.169.254/ >/dev/null 2>&1 && echo "cloud metadata 169.254.169.254: REACHABLE" || echo "cloud metadata: not reachable"`)
	for _, rp := range a.ReachablePods {
		p(`echo "predicted reachable pod: %s (test: nc -vz <ip> <port>)"`, rp)
	}

	// Predicted capability confirmations (SA token's effective rights).
	if len(a.SACaps) > 0 {
		p(`say "Predicted RBAC capabilities (confirmed with THIS pod's token)"`)
		for _, cap := range a.SACaps {
			if args, ok := caniArgs[cap]; ok {
				label := shortCap(cap)
				p(`printf '%%-34s ' "%s:"; cani %q %q %q %q`, label, args[0], args[1], args[2], args[3])
			}
		}
	}

	p(`say "Node-escape indicators"`)
	p(`echo "effective capabilities: $(grep CapEff /proc/self/status 2>/dev/null)"`)
	p(`echo "runtime sockets:"; ls -l /var/run/docker.sock /run/crio/crio.sock /run/containerd/containerd.sock 2>/dev/null || echo "  none"`)
	p(`echo "host mounts:"; mount 2>/dev/null | grep -iE ' /host| on /host' || echo "  none obvious"`)
	if a.Privileged {
		p(`echo "NOTE: pod spec is PRIVILEGED -> host escape is expected to work."`)
	}

	p(`say "Summary (from static analysis)"`)
	p(`echo "Reaches Tier Zero (cluster-admin): %s"`, yn(a.ReachesTierZero))
	return b.String()
}

// shortCap turns an edge kind into a short human label for the script output.
func shortCap(edge string) string {
	m := map[string]string{
		graph.EdgeCanReadSecret: "read secrets", graph.EdgeCanGetToken: "mint SA tokens",
		graph.EdgeCanExec: "exec into pods", graph.EdgeCanCreatePods: "create pods",
		graph.EdgeCanManageWorkload: "modify workloads", graph.EdgeCanImpersonate: "impersonate",
		graph.EdgeCanEscalate: "RBAC escalate", graph.EdgeCanBind: "create bindings",
		graph.EdgeCanUseSCC: "use privileged SCC", graph.EdgeCanCreateServiceAccount: "create service accounts",
		graph.EdgeCanCreateProject: "create projects", graph.EdgeCanInstallOperator: "install operators",
		graph.EdgeCanWriteNodeConfig: "write node config", graph.EdgeCanMintCloudCred: "mint cloud creds",
	}
	if s, ok := m[edge]; ok {
		return s
	}
	return edge
}

// runValidationLive execs the validation script inside the pod via `oc`.
func runValidationLive(a analyzer.PodAssessment, script string) error {
	if _, err := exec.LookPath("oc"); err != nil {
		return errors.New("oc not found on PATH (required for --run); use --validate to emit the script and run it yourself")
	}
	fmt.Fprintf(os.Stderr, "LIVE: exec'ing read-only checks inside %s/%s via oc...\n", a.Namespace, a.Pod)
	cmd := exec.Command("oc", "exec", "-n", a.Namespace, a.Pod, "--", "sh", "-c", script)
	cmd.Stdout = os.Stdout
	cmd.Stderr = os.Stderr
	return cmd.Run()
}

func writePodReport(w io.Writer, a analyzer.PodAssessment) {
	fmt.Fprintf(w, "# Compromise assessment: %s/%s\n\n", a.Namespace, a.Pod)
	fmt.Fprintf(w, "- Service account: `%s`\n", a.ServiceAccount)
	fmt.Fprintf(w, "- SA token mounted (RCE = instant token theft): %s\n", yn(a.AutomountsToken))
	fmt.Fprintf(w, "- Runs as root: %s · Privileged: %s\n", yn(a.RunsAsRoot), yn(a.Privileged))
	fmt.Fprintf(w, "- Ingress restricted by NetworkPolicy: %s\n", yn(a.NetworkIsolated))
	fmt.Fprintf(w, "- **Reaches Tier Zero (cluster-admin): %s**\n\n", yn(a.ReachesTierZero))

	if len(a.Items) == 0 {
		fmt.Fprintf(w, "_No elevated actions detected for this pod's identity._\n\n")
	} else {
		// Group items by tactic, preserving sorted order.
		lastTactic := ""
		for _, it := range a.Items {
			if it.Tactic != lastTactic {
				fmt.Fprintf(w, "## %s\n\n", it.Tactic)
				lastTactic = it.Tactic
			}
			fmt.Fprintf(w, "- **%s** — %s\n", it.Technique, it.Action)
		}
		fmt.Fprintln(w)
	}

	if len(a.ReachablePods) > 0 {
		fmt.Fprintf(w, "## Lateral Movement (TA0008)\n\n")
		fmt.Fprintf(w, "- Network-reachable pods (NetworkPolicy ingress): %s\n", strings.Join(a.ReachablePods, ", "))
	}
	if len(a.CoLocatedPods) > 0 {
		if len(a.ReachablePods) == 0 {
			fmt.Fprintf(w, "## Lateral Movement (TA0008)\n\n")
		}
		fmt.Fprintf(w, "- Pods co-located on an escapable node (token theft after host escape): %s\n", strings.Join(a.CoLocatedPods, ", "))
	}
	if len(a.ReachablePods) > 0 || len(a.CoLocatedPods) > 0 {
		fmt.Fprintln(w)
	}
	fmt.Fprintln(w, "---")
}

func yn(b bool) string {
	if b {
		return "yes"
	}
	return "no"
}
