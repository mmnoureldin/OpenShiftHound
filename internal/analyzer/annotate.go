package analyzer

import (
	"strings"

	"github.com/mmnoureldin/OpenShiftHound/internal/graph"
)

// annotate is the final pass: it attaches, to every edge, a short human
// "description" of what the relationship means and an "oc" property with a
// concrete command to find or verify it. BloodHound shows these in the entity
// panel when you click an edge, so an analyst can confirm each finding against
// the live cluster. A few finding nodes (absent SAs, leaky ConfigMaps, insecure
// routes, dangerous SCCs, exempt namespaces) get an "oc" hint too.
//
// Keeping this in one place means the oc-command mapping lives in a single file
// (and docs/EDGES.md mirrors it), instead of being scattered across every
// AddEdge call.
//
// The commands use `oc auth can-i ... --as=<subject>` / `oc adm policy who-can`
// where that confirms a permission, and `oc get ...` where it confirms a fact.
// Impersonation (--as) needs the impersonate right; who-can needs read on RBAC.
func (b *Builder) annotate() {
	nodes := map[string]*graph.Node{}
	for _, n := range b.g.Nodes() {
		nodes[n.ID] = n
	}
	for _, e := range b.g.Edges() {
		desc, oc := edgeHelp(e, nodes[e.Start], nodes[e.End])
		if desc != "" {
			e.Properties["description"] = desc
		}
		if oc != "" {
			e.Properties["oc"] = oc
		}
		if sev := severityOf(e.Kind); sev != "" {
			e.Properties["severity"] = sev
		}
	}
	for _, n := range b.g.Nodes() {
		if oc := nodeHelp(n); oc != "" {
			if _, set := n.Properties["oc"]; !set {
				n.Properties["oc"] = oc
			}
		}
	}
}

// edgeHelp returns a description and an oc command for one edge.
func edgeHelp(e *graph.Edge, s, t *graph.Node) (desc, oc string) {
	subj := disp(s)          // readable subject name
	as := impersonateFlag(s) // "--as=..." for can-i, or "" for a group
	tn := disp(t)            // readable target name
	tns := string(nsOf(t))   // target namespace, if any
	nsFlag := ""
	if tns != "" {
		nsFlag = " -n " + tns
	}

	switch e.Kind {
	case graph.EdgeMemberOf:
		return "Is a member of the group (membership propagates the group's permissions).",
			"oc get group " + tn + " -o jsonpath='{.users}'  # or: oc get user " + subj + " -o jsonpath='{.groups}'"
	case graph.EdgeHasIdentity:
		return "The user authenticates through this identity-provider identity.",
			"oc get user " + subj + " -o jsonpath='{.identities}'"
	case graph.EdgeContains:
		return "The namespace/project contains this object.",
			"oc get -n " + firstNonEmpty(tns, nsOf(s)) + " all,sa,secrets,configmaps"
	case graph.EdgeRunsAs:
		if hasKind(s, graph.KindWorkload) {
			wk, _ := s.Properties["workloadkind"].(string)
			return "The controller's pods run with this service account's token.",
				"oc get " + wk + " " + subj + nsOf(s).flag() + " -o jsonpath='{.spec.template.spec.serviceAccountName}{\"\\n\"}'"
		}
		return "The pod runs with this service account's token.",
			"oc get pod " + subj + nsOf(s).flag() + " -o jsonpath='{.spec.serviceAccountName}{\"\\n\"}'"
	case graph.EdgeMountsSecret:
		return "The pod mounts or references this secret.",
			"oc get pod " + subj + nsOf(s).flag() + " -o jsonpath='{.spec.volumes}'"
	case graph.EdgeHasHardcodedSecret:
		return "A credential is hardcoded in this workload's spec (env or command/args), in clear text.",
			"oc get pods,deploy,ds,sts,job,cronjob,dc " + subj + nsOf(s).flag() + " -o yaml 2>/dev/null | grep -nE 'value:|command:|args:'"
	case graph.EdgeScheduledOn:
		return "The pod is scheduled on this node.",
			"oc get pod " + subj + nsOf(s).flag() + " -o jsonpath='{.spec.nodeName}{\"\\n\"}'"
	case graph.EdgeHostsPod:
		return "This pod runs on the node; compromising the node yields its service-account token.",
			"oc get pods -A --field-selector spec.nodeName=" + subj + " -o wide"
	case graph.EdgeHasRole:
		return "Holds this (cluster)role via a binding.",
			"oc get clusterrolebindings,rolebindings -A -o wide | grep -w " + quote(subj)
	case graph.EdgeCanImpersonate:
		return "Can impersonate this principal (act as it).",
			"oc adm policy who-can impersonate " + impersonateResource(t) + " | grep -w " + quote(subj)
	case graph.EdgeCanEscalate:
		return "Can grant itself arbitrary permissions (escalate/bind on roles) — path to cluster-admin.",
			"oc auth can-i escalate clusterroles.rbac.authorization.k8s.io " + as
	case graph.EdgeCanBind:
		return "Can bind this (cluster)role to a subject.",
			"oc auth can-i bind clusterroles.rbac.authorization.k8s.io " + as
	case graph.EdgeCanReadSecret:
		return "Can read secret values here (service-account tokens, pull secrets).",
			"oc adm policy who-can get secrets" + nsFlag + " | grep -w " + quote(subj)
	case graph.EdgeCanGetToken:
		return "Can mint a token for a service account here.",
			"oc adm policy who-can create serviceaccounts/token" + nsFlag + " | grep -w " + quote(subj)
	case graph.EdgeCanCreatePods:
		return "Can create pods here (run code; mount any SA token).",
			"oc adm policy who-can create pods" + nsFlag + " | grep -w " + quote(subj)
	case graph.EdgeCanExec:
		return "Can exec into pods here.",
			"oc adm policy who-can create pods/exec" + nsFlag + " | grep -w " + quote(subj)
	case graph.EdgeCanManageWorkload:
		return "Can create/modify workload controllers here (run code as their SA).",
			"oc adm policy who-can create deployments.apps" + nsFlag + " | grep -w " + quote(subj)
	case graph.EdgeCanUseSCC:
		return "Can run a pod under this SecurityContextConstraints.",
			"oc adm policy who-can use scc/" + tn + " | grep -w " + quote(subj) + "   # pod check: oc get pod <p> -o jsonpath='{.metadata.annotations.openshift\\.io/scc}'"
	case graph.EdgeCanEscapeToNode:
		return "Reaches a node: a privileged/host pod (or a node-escaping SCC) breaks out to the host.",
			"oc get scc " + disp(s) + " -o yaml 2>/dev/null; oc get pod " + disp(s) + nsOf(s).flag() + " -o yaml 2>/dev/null | grep -E 'privileged|hostPID|hostNetwork|hostPath|SYS_ADMIN'"
	case graph.EdgeCanTriggerBuild:
		return "Can start/modify a Docker/Custom build here (privileged build pod).",
			"oc adm policy who-can create builds.build.openshift.io" + nsFlag + " | grep -w " + quote(subj) + "   # strategy: oc get bc " + tn + nsFlag + " -o jsonpath='{.spec.strategy.type}'"
	case graph.EdgeCanPushImage:
		return "Can push to this image stream (image poisoning).",
			"oc adm policy who-can create imagestreams/layers" + nsFlag + " | grep -w " + quote(subj)
	case graph.EdgePulledBy:
		target := "pod"
		if hasKind(t, graph.KindWorkload) {
			if wk, _ := t.Properties["workloadkind"].(string); wk != "" {
				target = wk
			}
		}
		return "This image stream's image is run by the target (poisoning reaches it).",
			"oc get " + target + " " + tn + nsOf(t).flag() + " -o jsonpath='{..image}{\"\\n\"}'"
	case graph.EdgeCanInstallOperator:
		return "Can install an operator here via OLM (operator SA is often cluster-admin).",
			"oc adm policy who-can create subscriptions.operators.coreos.com" + nsFlag + " | grep -w " + quote(subj)
	case graph.EdgeCanWriteNodeConfig:
		return "Can write MachineConfig: root on every node in the pool.",
			"oc auth can-i update machineconfigs.machineconfiguration.openshift.io " + as
	case graph.EdgeCanMintCloudCred:
		return "This secret holds minted cloud credentials (bridge to the cloud account).",
			"oc get secret " + disp(s) + nsOf(s).flag() + " -o yaml"
	case graph.EdgeRoutesTo:
		return "External Route forwards to this Service.",
			"oc get route " + subj + nsOf(s).flag() + " -o yaml"
	case graph.EdgeTargets:
		return "Service selects these pods.",
			"oc get endpoints " + subj + nsOf(s).flag() + " -o wide"
	case graph.EdgeGoverns:
		return "This admission policy is enforced in the namespace.",
			"oc get ns " + tn + " -o jsonpath='{.metadata.labels}'   # or: oc get clusterpolicy " + disp(s) + " -o yaml"
	case graph.EdgeMitigates:
		return "This policy/PSA blocks a dangerous pod control in the namespace.",
			"oc get ns " + tn + " -o jsonpath='{.metadata.labels.pod-security\\.kubernetes\\.io/enforce}{\"\\n\"}'"
	case graph.EdgeUsesProvider:
		return "The identity comes from this identity provider.",
			"oc get oauth cluster -o jsonpath='{.spec.identityProviders}'"
	case graph.EdgeCanCreateServiceAccount:
		return "Can create this absent service account to inherit its dangling grant.",
			"oc get sa " + tn + nsOf(t).flag() + "  # expect NotFound, then: oc adm policy who-can create serviceaccounts" + nsFlag + " | grep -w " + quote(subj)
	case graph.EdgeCanCreateProject:
		return "Can create this absent project (then create the SA that holds the grant).",
			"oc adm policy who-can create projectrequests.project.openshift.io | grep -w " + quote(subj)
	}
	return "", ""
}

// nodeHelp returns an oc hint for a finding node, or "".
func nodeHelp(n *graph.Node) string {
	nm, ns := disp(n), nsOf(n)
	switch {
	case hasKind(n, graph.KindAbsentServiceAccount):
		return "oc get sa " + nm + ns.flag() + "   # expect NotFound: dangling reference"
	case hasKind(n, graph.KindConfigMap) && n.Properties["embedded_secret"] == true:
		return "oc get configmap " + nm + ns.flag() + " -o yaml   # inspect the flagged keys for a credential"
	case hasKind(n, graph.KindSCC) && n.Properties["nodeescape"] == true:
		return "oc get scc " + nm + " -o yaml   # allowPrivilegedContainer / allowHostPID / allowedCapabilities"
	case hasKind(n, graph.KindRoute) && n.Properties["insecure"] == true:
		return "oc get route " + nm + ns.flag() + " -o jsonpath='{.spec.tls}{\"\\n\"}'   # empty = cleartext"
	case hasKind(n, graph.KindNamespace) && n.Properties["psa_exempt"] == true:
		return "oc get ns " + nm + " -o jsonpath='{.metadata.labels}{\"\\n\"}'   # run-level / privileged default namespace"
	case hasKind(n, graph.KindAdmissionPolicy):
		return "oc get clusterpolicy,policy -A 2>/dev/null | grep -w " + quote(nm) + "; oc get validatingadmissionpolicy " + nm + " -o yaml 2>/dev/null"
	}
	return ""
}

// ---- small helpers -------------------------------------------------------

// nsString is a namespace string with a .flag() helper for " -n <ns>".
type nsString string

func (s nsString) flag() string {
	if s == "" {
		return ""
	}
	return " -n " + string(s)
}

// disp returns a node's readable name: its displayname, else the last segment
// of its id.
func disp(n *graph.Node) string {
	if n == nil {
		return ""
	}
	if dn, ok := n.Properties["displayname"].(string); ok && dn != "" {
		return dn
	}
	id := n.ID
	if i := strings.LastIndex(id, ":"); i >= 0 {
		return id[i+1:]
	}
	return id
}

// nsOf returns a node's namespace: the namespace itself for a Namespace node,
// otherwise its "namespace" property.
func nsOf(n *graph.Node) nsString {
	if n == nil {
		return ""
	}
	if hasKind(n, graph.KindNamespace) {
		return nsString(disp(n))
	}
	if v, ok := n.Properties["namespace"].(string); ok {
		return nsString(v)
	}
	return ""
}

// impersonateFlag builds the `oc auth can-i` --as flag for a subject node.
func impersonateFlag(s *graph.Node) string {
	if s == nil {
		return ""
	}
	switch {
	case hasKind(s, graph.KindServiceAccount):
		ns, _ := s.Properties["namespace"].(string)
		sa, _ := s.Properties["saname"].(string)
		if ns != "" && sa != "" {
			return "--as=" + graph.SAUsername(ns, sa)
		}
	case hasKind(s, graph.KindUser):
		return "--as=" + disp(s)
	case hasKind(s, graph.KindGroup):
		return "--as-group=" + disp(s)
	}
	return ""
}

// impersonateResource picks the impersonation resource (users/groups/serviceaccounts).
func impersonateResource(t *graph.Node) string {
	switch {
	case hasKind(t, graph.KindGroup):
		return "groups"
	case hasKind(t, graph.KindServiceAccount):
		return "serviceaccounts"
	default:
		return "users"
	}
}

func firstNonEmpty(a string, b nsString) string {
	if a != "" {
		return a
	}
	return string(b)
}

func quote(s string) string { return "'" + s + "'" }

// severityOf ranks an edge by how directly it leads to compromise, so analysts
// can triage. critical = direct takeover / node or cluster-admin; high = strong
// privesc or credential theft; medium = meaningful but conditional; info =
// structure/context.
func severityOf(kind string) string {
	switch kind {
	case graph.EdgeCanEscalate, graph.EdgeCanBind, graph.EdgeCanEscapeToNode,
		graph.EdgeCanWriteNodeConfig, graph.EdgeCanInstallOperator, graph.EdgeCanImpersonate,
		graph.EdgeCanMintCloudCred:
		return "critical"
	case graph.EdgeCanReadSecret, graph.EdgeCanGetToken, graph.EdgeCanCreatePods,
		graph.EdgeCanExec, graph.EdgeCanManageWorkload, graph.EdgeCanUseSCC,
		graph.EdgeCanTriggerBuild, graph.EdgeCanPushImage, graph.EdgeCanCreateServiceAccount,
		graph.EdgeCanCreateProject, graph.EdgeHasHardcodedSecret:
		return "high"
	case graph.EdgeHasRole, graph.EdgeMountsSecret, graph.EdgeRunsAs, graph.EdgeHostsPod,
		graph.EdgePulledBy, graph.EdgeRoutesTo, graph.EdgeTargets, graph.EdgeAllowsIngress:
		return "medium"
	case graph.EdgeMemberOf, graph.EdgeHasIdentity, graph.EdgeUsesProvider,
		graph.EdgeContains, graph.EdgeScheduledOn, graph.EdgeGoverns, graph.EdgeMitigates:
		return "info"
	}
	return ""
}
