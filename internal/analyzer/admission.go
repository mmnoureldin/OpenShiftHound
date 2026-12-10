package analyzer

import "github.com/mmnoureldin/OpenShiftHound/internal/graph"

// admission models the cluster's admission policies — Kyverno policies and
// built-in ValidatingAdmissionPolicies. These are controls, not attack targets,
// so the useful signal is coverage and enforcement: a policy in Audit/Warn mode
// does not block anything, so the dangerous paths it was meant to stop are
// still open. We record each policy's enforcement state and which namespaces it
// governs, so queries can find both non-enforcing policies and namespaces with
// no enforcing policy at all.
//
// SCOPE NOTE: this is enforcement/coverage visibility, not full policy-rule
// evaluation. We do not parse each policy's match rules to decide exactly which
// resources it would block; doing that faithfully is a project of its own.
// Treat a Governs edge as "this policy applies here", not "this specific pod is
// blocked".
func (b *Builder) admission() {
	b.kyverno()
	b.validatingAdmissionPolicies()
	b.evaluateAdmission() // decide, per namespace, what is actually blocked
}

func (b *Builder) kyverno() {
	// Cluster-wide Kyverno policies.
	for _, o := range b.col.Get("kyverno.io", "clusterpolicies") {
		action := str(o, "spec", "validationFailureAction")
		enforcing := action == "Enforce"
		id := graph.AdmissionPolicyID("", name(o))
		b.g.AddNode(id, graph.KindAdmissionPolicy, name(o), map[string]any{
			"engine": "kyverno", "scope": "cluster",
			"mode": orDefault(action, "Audit"), "enforcing": enforcing,
		})
		if enforcing {
			for _, ns := range b.inv.namespaces {
				b.g.AddEdge(id, graph.NamespaceID(ns), graph.EdgeGoverns, nil)
			}
		}
	}
	// Namespaced Kyverno policies: govern only their own namespace.
	for _, o := range b.col.Get("kyverno.io", "policies") {
		ns := namespace(o)
		action := str(o, "spec", "validationFailureAction")
		enforcing := action == "Enforce"
		id := graph.AdmissionPolicyID(ns, name(o))
		b.g.AddNode(id, graph.KindAdmissionPolicy, name(o), map[string]any{
			"engine": "kyverno", "scope": "namespace", "namespace": ns,
			"mode": orDefault(action, "Audit"), "enforcing": enforcing,
		})
		if enforcing {
			b.g.AddEdge(id, graph.NamespaceID(ns), graph.EdgeGoverns, nil)
		}
	}
}

func (b *Builder) validatingAdmissionPolicies() {
	// Whether a VAP actually denies is decided by its bindings' validationActions.
	denies := map[string]bool{} // policyName -> a binding with "Deny" exists
	for _, o := range b.col.Get("admissionregistration.k8s.io", "validatingadmissionpolicybindings") {
		policy := str(o, "spec", "policyName")
		for _, a := range strings_(o, "spec", "validationActions") {
			if a == "Deny" {
				denies[policy] = true
			}
		}
	}
	for _, o := range b.col.Get("admissionregistration.k8s.io", "validatingadmissionpolicies") {
		nm := name(o)
		enforcing := denies[nm]
		id := graph.AdmissionPolicyID("", nm)
		b.g.AddNode(id, graph.KindAdmissionPolicy, nm, map[string]any{
			"engine": "validatingadmissionpolicy", "scope": "cluster",
			"failurepolicy": orDefault(str(o, "spec", "failurePolicy"), "Fail"),
			"enforcing":     enforcing,
		})
		if enforcing {
			for _, ns := range b.inv.namespaces {
				b.g.AddEdge(id, graph.NamespaceID(ns), graph.EdgeGoverns, nil)
			}
		}
	}
}

func orDefault(v, def string) string {
	if v == "" {
		return def
	}
	return v
}
