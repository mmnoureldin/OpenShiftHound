package collector

// discovery.go maps our Target list (group + resource) onto what THIS
// cluster actually serves.
//
// WHY DISCOVERY
// Every Kubernetes/OpenShift API server publishes a catalogue at /api and
// /apis listing each group, its versions, and its resources (this is what
// `oc api-resources` prints). Clusters differ: DeploymentConfigs may be
// disabled, OLM or the Cloud Credential Operator may be absent, and versions
// change between releases. Asking first means we never hard-fail on a
// missing API: we just record it as "not present on this cluster".

import (
	"fmt"
	"strings"

	"k8s.io/apimachinery/pkg/runtime/schema"
	"k8s.io/client-go/discovery"
)

// ResolvedTarget is a Target plus the details discovery told us.
//
// GO NOTE: "Target" with no field name is EMBEDDING. ResolvedTarget gets all
// of Target's fields directly (rt.Group, rt.Resource...) - Go's composition
// alternative to inheritance.
type ResolvedTarget struct {
	Target
	Version    string // server-preferred version, e.g. "v1"
	Kind       string // e.g. "SecurityContextConstraints"
	Namespaced bool   // true for pods/roles..., false for nodes/clusterroles...

	// Namespaces, when set, switches to the low-privilege fallback: list
	// this resource one namespace at a time instead of cluster-wide. The
	// caller fills it in for namespaced resources it may not list cluster-wide.
	Namespaces []string
}

// GVR builds the GroupVersionResource the dynamic client needs.
func (r ResolvedTarget) GVR() schema.GroupVersionResource {
	return schema.GroupVersionResource{Group: r.Group, Version: r.Version, Resource: r.Resource}
}

// Missing explains why a Target could not be collected.
type Missing struct {
	Group    string `json:"group"`
	Resource string `json:"resource"`
	Reason   string `json:"reason"`
}

// Resolve looks up every target in the server's discovery catalogue.
//
// It returns three things: targets we can collect, targets we can't (with a
// reason), and warnings about API groups the server failed to describe.
func Resolve(dc discovery.DiscoveryInterface, targets []Target) ([]ResolvedTarget, []Missing, []string, error) {
	var warnings []string

	// ServerPreferredResources returns, for every API group, the resources
	// at the version the server prefers. If an aggregated API (e.g. a broken
	// metrics server) is down, it returns PARTIAL results plus an error of
	// type ErrGroupDiscoveryFailed. That is common on real clusters, so we
	// keep the partial results and turn the failure into a warning.
	lists, err := discovery.ServerPreferredResources(dc)
	if err != nil {
		if discovery.IsGroupDiscoveryFailedError(err) {
			warnings = append(warnings, fmt.Sprintf("some API groups could not be discovered: %v", err))
		} else {
			return nil, nil, nil, fmt.Errorf("API discovery failed: %w", err)
		}
	}

	// Build a lookup table: "group/resource" -> resolved details.
	// GO NOTE: map[K]V is Go's hash map. make() creates an empty one.
	index := make(map[string]ResolvedTarget)
	for _, list := range lists {
		// GroupVersion is a string like "security.openshift.io/v1" or "v1" (core).
		gv, err := schema.ParseGroupVersion(list.GroupVersion)
		if err != nil {
			continue // skip anything unparseable rather than failing the run
		}
		for _, res := range list.APIResources {
			// Subresources look like "pods/log" or "pods/exec". We only want
			// the top-level resources.
			if strings.Contains(res.Name, "/") {
				continue
			}
			// Some resources can't be listed at all (e.g. "create-only"
			// review APIs). Skip them so they are reported as missing.
			if !hasVerb(res.Verbs, "list") {
				continue
			}
			index[gv.Group+"/"+res.Name] = ResolvedTarget{
				Target:     Target{Group: gv.Group, Resource: res.Name},
				Version:    gv.Version,
				Kind:       res.Kind,
				Namespaced: res.Namespaced,
			}
		}
	}

	var resolved []ResolvedTarget
	var missing []Missing
	for _, t := range targets {
		// "value, ok := map[key]" is the comma-ok idiom: ok reports whether
		// the key was present (a missing key otherwise returns the zero value).
		found, ok := index[t.Group+"/"+t.Resource]
		if !ok {
			missing = append(missing, Missing{Group: t.Group, Resource: t.Resource,
				Reason: "API not served by this cluster (or not listable)"})
			continue
		}
		found.Target = t // keep our MetadataOnly/Why settings
		resolved = append(resolved, found)
	}
	return resolved, missing, warnings, nil
}

// hasVerb reports whether verb appears in the list.
// (metav1.Verbs is defined as []string, so a plain range loop works.)
func hasVerb(verbs []string, verb string) bool {
	for _, v := range verbs {
		if v == verb {
			return true
		}
	}
	return false
}
