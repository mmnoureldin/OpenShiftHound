// Package auth turns command-line options into a *rest.Config: the object
// client-go uses to know WHERE the API server is and HOW to authenticate to it.
//
// GO LEARNING NOTES
//   - A "package" is a folder of .go files that share one namespace. The package
//     name (here "auth") is what callers write before exported names: auth.Options.
//   - Anything starting with an UPPERCASE letter is exported (public). Lowercase
//     names are private to the package. There are no public/private keywords.
//   - "internal/" is a special folder name: packages under it can only be
//     imported by code inside this module, so outsiders can't depend on them.
//
// LOGIC OVERVIEW
// OpenShift accepts three kinds of credentials, and we try them in this order:
//
//  1. Explicit flags (--server + --token). Highest priority because the user
//     typed them on purpose for this run (e.g. a token obtained during a pentest).
//  2. In-cluster config. When running as a Pod, Kubernetes mounts a service
//     account token at /var/run/secrets/kubernetes.io/serviceaccount/token and
//     sets KUBERNETES_SERVICE_HOST/PORT. client-go reads these for us.
//  3. Kubeconfig. Whatever `oc login` (or `kubectl`) saved in $KUBECONFIG or
//     ~/.kube/config. This also covers client certificates (e.g. the installer's
//     system:admin kubeconfig).
//
// The tool never asks for, or handles, a username/password. Logging in (with
// MFA, SSO, an identity provider...) is left to `oc login`; we only consume the
// resulting token. That keeps passwords out of this tool entirely.
package auth

// "import" lists the packages this file uses. Standard-library packages have
// short paths ("errors", "fmt"); third-party ones use their full module path.
import (
	"errors"
	"fmt"
	"os"

	"k8s.io/client-go/rest"            // rest.Config + in-cluster helper
	"k8s.io/client-go/tools/clientcmd" // kubeconfig loading (same logic oc/kubectl use)
)

// Source records which of the three methods produced the config. It is a
// "named type" built on string: it behaves like a string but the compiler
// treats it as its own type, so you can't accidentally pass any random string.
type Source string

// const blocks declare compile-time constants. These are the only valid Sources.
const (
	SourceFlags      Source = "flags (--server/--token)"
	SourceInCluster  Source = "in-cluster service account"
	SourceKubeconfig Source = "kubeconfig"
)

// Options holds every authentication-related flag. A struct is Go's way of
// grouping fields; there are no classes. Methods can be attached to any type.
//
// The `zero value` of a struct (all fields "", false, 0) is meaningful in Go:
// an empty Options means "no flags given, fall back to in-cluster/kubeconfig".
type Options struct {
	Server     string // API server URL, e.g. https://api.cluster.example.com:6443
	Token      string // bearer token (OAuth "sha256~..." or a service account JWT)
	CAFile     string // PEM file with the cluster CA, used to verify the server's TLS cert
	Insecure   bool   // skip TLS verification (labs only; we warn loudly)
	Kubeconfig string // explicit kubeconfig path; empty = default rules ($KUBECONFIG, ~/.kube/config)
	Context    string // kubeconfig context to use; empty = current-context

	// QPS and Burst are client-side rate limits. client-go's defaults (5 QPS,
	// burst 10) are very slow for a full collection; we raise them but keep
	// them modest so we don't hammer a production API server.
	QPS   float32
	Burst int

	// UserAgent is sent with every request and shows up in the OpenShift audit
	// log. We deliberately identify ourselves so defenders can see what ran.
	UserAgent string
}

// Validate checks for contradictory or incomplete flags BEFORE we try to
// connect, so the user gets a clear message instead of a confusing TLS error.
//
// (o Options) before the name makes this a METHOD on Options. "o" is the
// receiver, like "self"/"this" in other languages.
//
// Go functions return errors as normal values (no exceptions). By convention
// the error is the last return value and nil means "no error".
func (o Options) Validate() error {
	if o.Token != "" && o.Server == "" {
		return errors.New("--token requires --server (the API URL, e.g. https://api.cluster.example.com:6443)")
	}
	if o.Server != "" && o.Token == "" {
		return errors.New("--server requires --token; to use your `oc login` session, omit both flags")
	}
	// client-go itself refuses this combination; we catch it early with a clearer message.
	if o.Insecure && o.CAFile != "" {
		return errors.New("--insecure-skip-tls-verify and --certificate-authority cannot be used together")
	}
	if o.CAFile != "" {
		// os.Stat returns file info or an error; "_" discards the value we don't need.
		if _, err := os.Stat(o.CAFile); err != nil {
			// %w "wraps" the original error so callers can still inspect it with errors.Is/As.
			return fmt.Errorf("cannot read --certificate-authority file: %w", err)
		}
	}
	return nil
}

// BuildConfig returns a ready-to-use *rest.Config and which Source produced it.
//
// Go functions can return multiple values. "*rest.Config" is a POINTER to a
// rest.Config: callers share one object instead of copying the whole struct.
func BuildConfig(o Options) (*rest.Config, Source, error) {
	if err := o.Validate(); err != nil {
		return nil, "", err
	}

	// These three variables are assigned in the if/else chain below.
	// "var x T" declares x with T's zero value (nil for pointers, "" for strings).
	var (
		cfg    *rest.Config
		source Source
		err    error
	)

	switch {
	// --- 1. Explicit flags -------------------------------------------------
	case o.Token != "":
		// &rest.Config{...} creates a struct and takes its address (a pointer).
		cfg = &rest.Config{
			Host:        o.Server,
			BearerToken: o.Token, // sent as "Authorization: Bearer <token>"
			TLSClientConfig: rest.TLSClientConfig{
				CAFile:   o.CAFile,
				Insecure: o.Insecure,
			},
		}
		source = SourceFlags

	// --- 2. In-cluster -----------------------------------------------------
	// We only try in-cluster when no explicit kubeconfig/context was requested;
	// asking for a specific kubeconfig means the user wants that one.
	case o.Kubeconfig == "" && o.Context == "" && inCluster():
		cfg, err = rest.InClusterConfig()
		if err != nil {
			return nil, "", fmt.Errorf("in-cluster config: %w", err)
		}
		source = SourceInCluster

	// --- 3. Kubeconfig -----------------------------------------------------
	default:
		// Loading rules = where to look. The defaults honour $KUBECONFIG (which
		// may list several files) and then ~/.kube/config, exactly like `oc`.
		rules := clientcmd.NewDefaultClientConfigLoadingRules()
		if o.Kubeconfig != "" {
			rules.ExplicitPath = o.Kubeconfig
		}
		// Overrides = values that win over whatever the file says.
		overrides := &clientcmd.ConfigOverrides{CurrentContext: o.Context}
		if o.Insecure {
			overrides.ClusterInfo.InsecureSkipTLSVerify = true
		}
		if o.CAFile != "" {
			overrides.ClusterInfo.CertificateAuthority = o.CAFile
		}
		// "NonInteractive" = never prompt on the terminal for credentials.
		cfg, err = clientcmd.NewNonInteractiveDeferredLoadingClientConfig(rules, overrides).ClientConfig()
		if err != nil {
			// IsEmptyConfig tells "no kubeconfig at all" apart from other
			// problems, so we can print a friendlier hint for that case.
			if clientcmd.IsEmptyConfig(err) {
				return nil, "", errors.New("no credentials found: run `oc login` first, or pass --server and --token")
			}
			return nil, "", fmt.Errorf("loading kubeconfig: %w", err)
		}
		// A kubeconfig that says insecure-skip-tls-verify and ALSO has a CA
		// makes client-go fail; drop the CA in that case (insecure wins).
		if cfg.Insecure {
			cfg.CAFile, cfg.CAData = "", nil
		}
		source = SourceKubeconfig
	}

	// Settings applied whatever the source.
	if o.QPS > 0 {
		cfg.QPS = o.QPS
	}
	if o.Burst > 0 {
		cfg.Burst = o.Burst
	}
	if o.UserAgent != "" {
		cfg.UserAgent = o.UserAgent
	}
	return cfg, source, nil
}

// inCluster reports whether we appear to run inside a Pod. These two
// environment variables are injected into every container by Kubernetes.
// (Lowercase name = private helper, only usable inside this package.)
func inCluster() bool {
	return os.Getenv("KUBERNETES_SERVICE_HOST") != "" && os.Getenv("KUBERNETES_SERVICE_PORT") != ""
}
