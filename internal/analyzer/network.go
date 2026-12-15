package analyzer

import (
	"k8s.io/apimachinery/pkg/apis/meta/v1/unstructured"

	"github.com/mmnoureldin/OpenShiftHound/internal/graph"
)

// network records each namespace's and pod's network-isolation posture from
// NetworkPolicies. A full pod-to-pod reachability model would mean evaluating
// every ingress/egress rule, selector and ipBlock; instead we capture the
// signal that matters for an attack path: is traffic restricted here at all, or
// is the namespace a flat network where an exposed or compromised pod can reach
// everything else?
//
// We set on each Namespace: has_networkpolicies, networkpolicy_count,
// default_deny_ingress (an empty-podSelector Ingress policy with no allow
// rules). On each Pod: network_isolated (a NetworkPolicy selects it, or its
// namespace default-denies ingress). This is posture, not a reachability graph
// — documented as such.
func (b *Builder) network() {
	npByNS := map[string][]Object{}
	for _, o := range b.col.Get("networking.k8s.io", "networkpolicies") {
		npByNS[namespace(o)] = append(npByNS[namespace(o)], o)
	}

	defaultDeny := map[string]bool{}
	for _, ns := range b.inv.namespaces {
		nps := npByNS[ns]
		dd := false
		for _, np := range nps {
			if isDefaultDenyIngress(np) {
				dd = true
			}
		}
		defaultDeny[ns] = dd
		b.g.AddNode(graph.NamespaceID(ns), graph.KindNamespace, ns, map[string]any{
			"has_networkpolicies":  len(nps) > 0,
			"networkpolicy_count":  len(nps),
			"default_deny_ingress": dd,
		})
	}

	// Per-pod isolation: selected by a policy, or namespace default-denies.
	for ns, ps := range b.podsWithLabels() {
		nps := npByNS[ns]
		for _, p := range ps {
			isolated := defaultDeny[ns]
			for _, np := range nps {
				if npTypesIngress(np) && npSelectorMatches(np, p.labels) {
					isolated = true
				}
			}
			b.g.AddNode(graph.PodID(ns, p.name), graph.KindPod, p.name, map[string]any{
				"network_isolated": isolated,
			})
		}
	}
}

// isDefaultDenyIngress reports whether a NetworkPolicy selects all pods
// (empty podSelector), applies to Ingress, and allows nothing.
func isDefaultDenyIngress(np Object) bool {
	ml, _, _ := unstructured.NestedStringMap(np, "spec", "podSelector", "matchLabels")
	me := slice(np, "spec", "podSelector", "matchExpressions")
	if len(ml) != 0 || len(me) != 0 {
		return false // selects a subset, not the whole namespace
	}
	if !npTypesIngress(np) {
		return false
	}
	return len(slice(np, "spec", "ingress")) == 0
}

// npTypesIngress reports whether the policy governs ingress (explicitly, or by
// default when policyTypes is omitted).
func npTypesIngress(np Object) bool {
	types := strings_(np, "spec", "policyTypes")
	if len(types) == 0 {
		return true // default is Ingress
	}
	for _, t := range types {
		if t == "Ingress" {
			return true
		}
	}
	return false
}

// npSelectorMatches reports whether the policy's podSelector matches a pod's
// labels (matchLabels only; matchExpressions are treated as "may match").
func npSelectorMatches(np Object, labels map[string]string) bool {
	ml, _, _ := unstructured.NestedStringMap(np, "spec", "podSelector", "matchLabels")
	if len(ml) == 0 {
		return true // empty selector = all pods
	}
	return labelsMatch(ml, labels)
}
