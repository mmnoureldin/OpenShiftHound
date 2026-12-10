package analyzer

import (
	"k8s.io/apimachinery/pkg/apis/meta/v1/unstructured"

	"github.com/mmnoureldin/OpenShiftHound/internal/graph"
)

// exposure models external reachability: a Route is an entry point from outside
// the cluster; it points at a Service; the Service selects Pods; each Pod runs
// as a ServiceAccount (the structural pass already drew RunsAs). So a path
//
//	Route -> Service -> Pod -> ServiceAccount -> (its permissions)
//
// shows what an attacker reaches by hitting an exposed URL and compromising the
// workload behind it. That is the entry side of the graph OpenShiftGrapher
// flags as "risky Routes", made into real edges here.
func (b *Builder) exposure() {
	podsByNS := b.podsWithLabels()
	b.services(podsByNS)
	b.routes()
}

type podLabels struct {
	name   string
	labels map[string]string
}

// podsWithLabels indexes pod names and labels per namespace, for selector
// matching.
func (b *Builder) podsWithLabels() map[string][]podLabels {
	out := map[string][]podLabels{}
	for _, o := range b.col.Get("", "pods") {
		ns := namespace(o)
		lbls, _, _ := unstructured.NestedStringMap(o, "metadata", "labels")
		out[ns] = append(out[ns], podLabels{name: name(o), labels: lbls})
	}
	return out
}

// services creates Service nodes and connects each to the pods its selector
// matches (same namespace, label superset).
func (b *Builder) services(podsByNS map[string][]podLabels) {
	for _, o := range b.col.Get("", "services") {
		ns, nm := namespace(o), name(o)
		id := graph.ServiceID(ns, nm)
		b.g.AddNode(id, graph.KindService, nm, map[string]any{"namespace": ns})
		b.contains(ns, id)

		selector, _, _ := unstructured.NestedStringMap(o, "spec", "selector")
		if len(selector) == 0 {
			continue // headless/externalName or manual endpoints: no selector match
		}
		for _, p := range podsByNS[ns] {
			if labelsMatch(selector, p.labels) {
				b.g.AddEdge(id, graph.PodID(ns, p.name), graph.EdgeTargets, nil)
			}
		}
	}
}

// routes creates Route nodes (external entry points) and connects them to the
// service each points at.
func (b *Builder) routes() {
	for _, o := range b.col.Get("route.openshift.io", "routes") {
		ns, nm := namespace(o), name(o)
		id := graph.RouteID(ns, nm)
		_, tlsSet, _ := unstructured.NestedMap(o, "spec", "tls")
		b.g.AddNode(id, graph.KindRoute, nm, map[string]any{
			"namespace":  ns,
			"host":       str(o, "spec", "host"),
			"tls":        tlsSet,
			"insecure":   !tlsSet, // no TLS block: served over cleartext HTTP
			"entrypoint": true,
		})
		b.contains(ns, id)

		// Primary backend and any alternates are Services in the same namespace.
		if svc := str(o, "spec", "to", "name"); svc != "" {
			b.g.AddEdge(id, graph.ServiceID(ns, svc), graph.EdgeRoutesTo, nil)
		}
		for _, alt := range slice(o, "spec", "alternateBackends") {
			if svc := str(alt, "name"); svc != "" {
				b.g.AddEdge(id, graph.ServiceID(ns, svc), graph.EdgeRoutesTo, nil)
			}
		}
	}
}

// labelsMatch reports whether every selector key/value is present in labels.
func labelsMatch(selector, labels map[string]string) bool {
	for k, v := range selector {
		if labels[k] != v {
			return false
		}
	}
	return true
}
