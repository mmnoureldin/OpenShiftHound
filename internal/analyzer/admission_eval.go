package analyzer

import (
	"encoding/json"
	"strings"

	"k8s.io/apimachinery/pkg/apis/meta/v1/unstructured"

	"github.com/mmnoureldin/OpenShiftHound/internal/graph"
)

// admission_eval.go is the "does the admission layer actually block this?" pass.
// The earlier admission pass recorded which policies exist and whether they
// enforce. This one evaluates the rules far enough to decide, per namespace,
// which dangerous pod controls are blocked — privileged containers, host
// namespaces (hostPID/IPC/Network) and hostPath mounts — and then:
//
//   - sets blocks_* properties on each Namespace node,
//   - draws Mitigates edges from the policy (or PSA) that blocks each control,
//   - flags running pods that escape to a node in a namespace that now blocks
//     that control (policy drift / an exception — a real finding),
//
// so the node-escape story becomes admission-aware: a "create a privileged pod"
// path only truly reaches a node in a namespace where privileged pods are
// creatable.
//
// SOURCES, in order of reliability:
//  1. Pod Security Admission — the namespace label
//     pod-security.kubernetes.io/enforce = baseline|restricted. Authoritative:
//     the API server itself rejects violating pods. (privileged level = none.)
//  2. Enforcing Kyverno policies and ValidatingAdmissionPolicies — evaluated
//     heuristically (see detectControls). Treated as additive signal, never as
//     a reason to clear a protection PSA did not set.
type controls struct {
	privileged bool
	hostNS     bool
	hostPath   bool
}

func (c *controls) merge(o controls) {
	c.privileged = c.privileged || o.privileged
	c.hostNS = c.hostNS || o.hostNS
	c.hostPath = c.hostPath || o.hostPath
}

func (b *Builder) evaluateAdmission() {
	prot := map[string]*controls{}            // namespace -> blocked controls
	sources := map[string]map[string]string{} // namespace -> control -> source id (for Mitigates edges)
	for _, ns := range b.inv.namespaces {
		prot[ns] = &controls{}
		sources[ns] = map[string]string{}
	}
	get := func(ns string) *controls {
		if prot[ns] == nil {
			prot[ns] = &controls{}
			sources[ns] = map[string]string{}
		}
		return prot[ns]
	}

	// 0. Namespaces exempt from SCC and Pod Security enforcement. The
	//    openshift.io/run-level: 0|1 label turns BOTH off, so privileged pods
	//    are creatable there no matter what any PSA label or policy says. We
	//    record this and, at verdict time, force the namespace to "not blocked".
	exempt := map[string]string{} // ns -> reason it is exempt from SCC/PSA
	// The fixed privileged default projects: SCC admission does not apply in
	// them at all, so a pod created there is unconstrained regardless of labels.
	for ns := range privilegedDefaultNamespaces {
		exempt[ns] = "privileged default namespace"
	}
	for _, group := range [][2]string{{"", "namespaces"}, {"project.openshift.io", "projects"}} {
		for _, o := range b.col.Get(group[0], group[1]) {
			labels := labelsOf(o)
			if rl := labels["openshift.io/run-level"]; rl == "0" || rl == "1" {
				exempt[name(o)] = "run-level=" + rl
			}
			if labels["security.openshift.io/scc.podSecurityLabelSync"] == "false" {
				b.g.AddNode(graph.NamespaceID(name(o)), graph.KindNamespace, name(o), nil).
					Properties["psa_label_sync"] = false
			}
		}
	}

	// 1. Pod Security Admission from namespace/project labels (authoritative).
	for _, group := range [][2]string{{"", "namespaces"}, {"project.openshift.io", "projects"}} {
		for _, o := range b.col.Get(group[0], group[1]) {
			ns := name(o)
			lvl := psaEnforceLevel(o)
			if lvl == "" {
				continue
			}
			node := b.g.AddNode(graph.NamespaceID(ns), graph.KindNamespace, ns, nil)
			node.Properties["psa_enforce"] = lvl
			if (lvl == "baseline" || lvl == "restricted") && exempt[ns] == "" {
				c := get(ns)
				c.privileged, c.hostNS, c.hostPath = true, true, true
				for _, ctl := range []string{"privileged", "hostNamespaces", "hostPath"} {
					sources[ns][ctl] = "psa:" + ns // PSA has no policy object; note the source
				}
			}
		}
	}

	// 2. Enforcing Kyverno / VAP policies (heuristic rule evaluation).
	applyPolicy := func(polID string, namespaces []string, c controls) {
		for _, ns := range namespaces {
			acc := get(ns)
			acc.merge(c)
			for ctl, on := range map[string]bool{"privileged": c.privileged, "hostNamespaces": c.hostNS, "hostPath": c.hostPath} {
				if !on {
					continue
				}
				b.g.AddEdge(polID, graph.NamespaceID(ns), graph.EdgeMitigates, map[string]any{"control": ctl})
				if sources[ns][ctl] == "" {
					sources[ns][ctl] = polID
				}
			}
		}
	}
	for _, o := range b.col.Get("kyverno.io", "clusterpolicies") {
		if str(o, "spec", "validationFailureAction") == "Enforce" {
			applyPolicy(graph.AdmissionPolicyID("", name(o)), b.inv.namespaces, detectControls(o))
		}
	}
	for _, o := range b.col.Get("kyverno.io", "policies") {
		if str(o, "spec", "validationFailureAction") == "Enforce" {
			applyPolicy(graph.AdmissionPolicyID(namespace(o), name(o)), []string{namespace(o)}, detectControls(o))
		}
	}
	denies := vapDenyPolicies(b.col)
	for _, o := range b.col.Get("admissionregistration.k8s.io", "validatingadmissionpolicies") {
		if denies[name(o)] {
			applyPolicy(graph.AdmissionPolicyID("", name(o)), b.inv.namespaces, detectControls(o))
		}
	}

	// 3. Write the verdict onto each namespace node. An exempt namespace
	//    (run-level 0/1) overrides everything to "not blocked".
	for ns, c := range prot {
		n := b.g.AddNode(graph.NamespaceID(ns), graph.KindNamespace, ns, nil)
		if reason, ok := exempt[ns]; ok {
			c = &controls{} // enforcement is off here
			n.Properties["psa_exempt"] = true
			n.Properties["exempt_reason"] = reason
			if strings.HasPrefix(reason, "run-level=") {
				n.Properties["run_level"] = strings.TrimPrefix(reason, "run-level=")
			}
		}
		n.Properties["blocks_privileged"] = c.privileged
		n.Properties["blocks_host_namespaces"] = c.hostNS
		n.Properties["blocks_host_path"] = c.hostPath
		// The headline for the escape story: can a newly created pod here be privileged?
		n.Properties["privileged_pod_creatable"] = !c.privileged
	}

	// 4. Flag running pods whose escape reason the namespace now blocks — they
	//    predate the policy or use an exception (not applicable to exempt namespaces).
	for _, o := range b.col.Get("", "pods") {
		ns, nm := namespace(o), name(o)
		if prot[ns] == nil || exempt[ns] != "" {
			continue
		}
		conflict := false
		for _, reason := range podEscapeReasons(o) {
			switch escapeControl(reason) {
			case "privileged":
				conflict = conflict || prot[ns].privileged
			case "hostNamespaces":
				conflict = conflict || prot[ns].hostNS
			case "hostPath":
				conflict = conflict || prot[ns].hostPath
			}
		}
		if !conflict {
			continue
		}
		podID := graph.PodID(ns, nm)
		if node := str(o, "spec", "nodeName"); node != "" {
			b.g.AddEdge(podID, graph.NodeID(node), graph.EdgeCanEscapeToNode, map[string]any{"admission_conflict": true})
		}
	}
}

// labelsOf returns an object's metadata labels (nil if none).
func labelsOf(o Object) map[string]string {
	m, _, _ := unstructured.NestedStringMap(o, "metadata", "labels")
	return m
}

// psaEnforceLevel returns the namespace's Pod Security Admission enforce level
// (privileged|baseline|restricted) from its label, or "".
func psaEnforceLevel(o Object) string {
	labels, _, _ := unstructured.NestedStringMap(o, "metadata", "labels")
	return labels["pod-security.kubernetes.io/enforce"]
}

// detectControls decides, heuristically, which dangerous pod controls a policy
// blocks. It recognises two shapes:
//
//   - an explicit Pod Security Standards level (Kyverno validate.podSecurity
//     .level, or a VAP that enforces a PSS profile): baseline/restricted block
//     all three controls, and
//   - keyword presence anywhere in the policy body: a policy that mentions
//     "privileged", a host namespace field or "hostPath" is treated as blocking
//     that control.
//
// This is deliberately conservative about what it CLAIMS to block and is
// documented as a heuristic — it does not fully interpret arbitrary Kyverno
// patterns or CEL. PSA (above) is the authoritative source; this only adds to
// it, never removes a protection.
func detectControls(o Object) controls {
	var c controls
	for _, r := range slice(o, "spec", "rules") {
		switch str(r, "validate", "podSecurity", "level") {
		case "baseline", "restricted":
			return controls{true, true, true}
		}
	}
	js, err := json.Marshal(o)
	if err != nil {
		return c
	}
	s := string(js)
	if strings.Contains(s, "privileged") {
		c.privileged = true
	}
	if strings.Contains(s, "hostPID") || strings.Contains(s, "hostNetwork") || strings.Contains(s, "hostIPC") {
		c.hostNS = true
	}
	if strings.Contains(s, "hostPath") {
		c.hostPath = true
	}
	return c
}

// vapDenyPolicies returns the set of ValidatingAdmissionPolicy names that have
// at least one binding with a Deny action (i.e. actually enforce).
func vapDenyPolicies(c *Collection) map[string]bool {
	denies := map[string]bool{}
	for _, o := range c.Get("admissionregistration.k8s.io", "validatingadmissionpolicybindings") {
		for _, a := range strings_(o, "spec", "validationActions") {
			if a == "Deny" {
				denies[str(o, "spec", "policyName")] = true
			}
		}
	}
	return denies
}

// privilegedDefaultNamespaces are the fixed OpenShift projects where SCC
// admission does not apply, so a pod created in them is not constrained by SCC
// (privileged, host namespaces, host mounts). Creating workloads there is a
// documented SCC bypass.
var privilegedDefaultNamespaces = map[string]bool{
	"default":         true,
	"kube-system":     true,
	"kube-public":     true,
	"openshift":       true,
	"openshift-node":  true,
	"openshift-infra": true,
}
