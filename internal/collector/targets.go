// Package collector reads raw objects from the OpenShift API and writes them to
// disk as JSON. It does NO analysis: turning the raw data into attack-path
// edges is a separate, offline step (the future "analyzer"). Keeping the two
// apart means you can re-run the analysis many times without touching the
// cluster again, and debug it from the saved files.
//
// This file (targets.go) is just the list of WHAT to collect and WHY each
// resource matters for attack paths. It is the best place to start reading.
package collector

// Target is one resource type to collect, identified by API group + resource.
//
// We deliberately do NOT hard-code the API version (v1, v1beta1...). The
// collector asks the server which version it prefers (see discovery.go), so
// the same binary works across OpenShift releases.
type Target struct {
	Group    string // "" = the core group (pods, secrets, ...). Otherwise e.g. "security.openshift.io"
	Resource string // plural, lowercase resource name as used in the URL, e.g. "securitycontextconstraints"

	// MetadataOnly means "fetch names, labels and annotations, never the body".
	// Used for Secrets so the collector never downloads credential values.
	MetadataOnly bool

	// Why explains the attack-path relevance. It is copied into the output
	// manifest so the raw data documents itself.
	Why string
}

// DefaultTargets is everything the collector reads by default.
//
// GO NOTE: this is a package-level variable holding a "slice literal":
// []Target{ {...}, {...} }. Inside the braces we can omit the type name for
// each element because Go infers it from the slice type.
var DefaultTargets = []Target{
	// ---------------------------------------------------------------- RBAC ---
	// RBAC decides who may do what. Almost every attack-path edge is derived
	// from (cluster)roles + (cluster)rolebindings.
	{Group: "rbac.authorization.k8s.io", Resource: "clusterroles", Why: "cluster-wide permission sets (incl. aggregated roles)"},
	{Group: "rbac.authorization.k8s.io", Resource: "clusterrolebindings", Why: "who holds cluster-wide permissions"},
	{Group: "rbac.authorization.k8s.io", Resource: "roles", Why: "namespace-scoped permission sets"},
	{Group: "rbac.authorization.k8s.io", Resource: "rolebindings", Why: "who holds permissions inside each namespace"},

	// ---------------------------------------------------------------- SCCs ---
	// SecurityContextConstraints are OpenShift's admission control for pod
	// privileges. `use` on a permissive SCC (privileged, hostaccess,
	// hostmount-anyuid...) usually means "can become root on a node".
	{Group: "security.openshift.io", Resource: "securitycontextconstraints", Why: "pod privilege policies; permissive SCC => node escape"},

	// ------------------------------------------------------------ Identity ---
	{Group: "user.openshift.io", Resource: "users", Why: "OpenShift users"},
	{Group: "user.openshift.io", Resource: "groups", Why: "OpenShift groups (incl. LDAP/OIDC-synced)"},
	{Group: "user.openshift.io", Resource: "identities", Why: "links identity-provider accounts to users"},
	{Group: "config.openshift.io", Resource: "oauths", Why: "configured identity providers"},
	{Group: "oauth.openshift.io", Resource: "oauthclients", Why: "OAuth clients that can obtain tokens"},

	// ------------------------------------------------- Namespaces/projects ---
	{Group: "", Resource: "namespaces", Why: "namespace inventory and labels"},
	{Group: "project.openshift.io", Resource: "projects", Why: "OpenShift view of namespaces (requester, display name)"},

	// ----------------------------------------------------------- Workloads ---
	{Group: "", Resource: "pods", Why: "running workloads, mounted SA tokens, host access, admitting SCC annotation"},
	{Group: "", Resource: "serviceaccounts", Why: "workload identities"},
	{Group: "", Resource: "nodes", Why: "node inventory (escape targets)"},
	{Group: "", Resource: "secrets", MetadataOnly: true, Why: "which secrets exist (SA tokens, pull secrets) - names only, never values"},
	{Group: "apps", Resource: "deployments", Why: "workload templates (who can modify => code exec)"},
	{Group: "apps", Resource: "daemonsets", Why: "workloads on every node"},
	{Group: "apps", Resource: "statefulsets", Why: "workload templates"},
	{Group: "batch", Resource: "jobs", Why: "workload templates"},
	{Group: "batch", Resource: "cronjobs", Why: "scheduled workload templates"},
	{Group: "apps.openshift.io", Resource: "deploymentconfigs", Why: "legacy OpenShift workload templates (deprecated but common)"},

	// ---------------------------------------------------- Builds and images ---
	// Docker/custom strategy builds run privileged; image push rights allow
	// poisoning images that privileged workloads later pull.
	{Group: "build.openshift.io", Resource: "buildconfigs", Why: "build strategies (docker/custom builds run privileged)"},
	{Group: "build.openshift.io", Resource: "builds", Why: "build history and service accounts used"},
	{Group: "image.openshift.io", Resource: "imagestreams", Why: "internal registry images (push => image poisoning)"},

	// ------------------------------------------------------------ Exposure ---
	{Group: "route.openshift.io", Resource: "routes", Why: "externally exposed services (entry points)"},

	// ----------------------------------------------------------- Operators ---
	// Creating a Subscription can install an operator whose service account
	// is cluster-admin-equivalent.
	{Group: "operators.coreos.com", Resource: "subscriptions", Why: "installed operators"},
	{Group: "operators.coreos.com", Resource: "installplans", Why: "operator install approvals"},
	{Group: "operators.coreos.com", Resource: "clusterserviceversions", Why: "operator permissions requested"},
	{Group: "operators.coreos.com", Resource: "operatorgroups", Why: "operator target namespaces"},

	// ------------------------------------------------- Nodes and cluster ---
	{Group: "machineconfiguration.openshift.io", Resource: "machineconfigs", Why: "write access => root on every node in a pool"},
	{Group: "machineconfiguration.openshift.io", Resource: "machineconfigpools", Why: "which nodes each MachineConfig reaches"},
	{Group: "admissionregistration.k8s.io", Resource: "mutatingwebhookconfigurations", Why: "can rewrite any object on creation"},
	{Group: "admissionregistration.k8s.io", Resource: "validatingwebhookconfigurations", Why: "admission controls in place"},

	// --------------------------------------------------------------- Cloud ---
	// The Cloud Credential Operator turns CredentialsRequests into cloud
	// secrets: the bridge from OpenShift to AWS/Azure/GCP identities.
	{Group: "cloudcredential.openshift.io", Resource: "credentialsrequests", Why: "cloud credentials minted for components (pivot to AWS/Azure/GCP)"},
	{Group: "config.openshift.io", Resource: "infrastructures", Why: "cloud platform and cluster name"},
	{Group: "config.openshift.io", Resource: "clusterversions", Why: "OpenShift version"},
}

// SecretTypes are the Secret "type" values we tag when collecting Secret
// metadata. The metadata API returns no type field, so the collector asks the
// server once per type using a field selector (type=<value>) and labels the
// results. Anything not matched is reported as "unknown".
var SecretTypes = []string{
	"kubernetes.io/service-account-token", // long-lived SA tokens: direct identity theft
	"kubernetes.io/dockerconfigjson",      // registry credentials
	"kubernetes.io/dockercfg",             // legacy registry credentials (OpenShift creates these per SA)
	"kubernetes.io/tls",
	"kubernetes.io/basic-auth",
	"kubernetes.io/ssh-auth",
	"bootstrap.kubernetes.io/token",
	"Opaque",
}
