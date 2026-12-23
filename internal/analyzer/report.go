package analyzer

// report.go answers: "if THIS pod is compromised, what can the attacker do?"
// It walks the analyzed graph from the pod and its service account and reports
// the enabled actions grouped by MITRE ATT&CK tactic, plus concrete lateral-
// movement targets (pods reachable over the network, and pods co-located on a
// node the pod can escape to) and whether the pod can reach Tier Zero.

import (
	"sort"

	"github.com/mmnoureldin/OpenShiftHound/internal/graph"
)

// AttackItem is one enabled post-compromise action.
type AttackItem struct {
	Tactic    string // ATT&CK tactic, e.g. "Privilege Escalation"
	Technique string // ATT&CK technique id + name
	Action    string // what the attacker can concretely do
}

// PodAssessment is the full per-pod picture.
type PodAssessment struct {
	Pod, Namespace, ServiceAccount string
	RunsAsRoot, Privileged         bool
	AutomountsToken                bool // SA token is mounted (RCE = instant token theft)
	ReachesTierZero                bool
	Items                          []AttackItem
	ReachablePods                  []string // network lateral targets (this pod as source)
	CoLocatedPods                  []string // other pods on a node this pod can escape to
	NetworkIsolated                bool     // a NetworkPolicy restricts ingress to this pod
	PodCaps                        []string // raw edge kinds present on the pod node
	SACaps                         []string // raw edge kinds present on the SA node
}

// capMeta maps a capability to its ATT&CK tactic/technique and a one-line action.
type capMeta struct{ tactic, technique, action string }

// podCap = capability on the pod node; saCap = capability on its SA node.
var podCapMeta = map[string]capMeta{
	graph.EdgeCanEscapeToNode:    {"Privilege Escalation", "T1611 Escape to Host", "Break out of the container onto the host node, then read every pod's service-account token on that node."},
	graph.EdgeMountsSecret:       {"Credential Access", "T1552 Unsecured Credentials", "Read the secret(s) mounted into this pod."},
	graph.EdgeHasHardcodedSecret: {"Credential Access", "T1552 Unsecured Credentials", "Extract the credential hardcoded in this workload's spec."},
}
var saCapMeta = map[string]capMeta{
	graph.EdgeCanEscalate:             {"Privilege Escalation", "T1098 Account Manipulation", "Use RBAC escalate to grant itself higher privileges."},
	graph.EdgeCanBind:                 {"Privilege Escalation", "T1098 Account Manipulation", "Create or modify RoleBindings to bind itself to cluster-admin."},
	graph.EdgeCanImpersonate:          {"Privilege Escalation", "T1134 Access Token Manipulation", "Impersonate a more privileged user, group or service account."},
	graph.EdgeCanUseSCC:               {"Privilege Escalation", "T1610 Deploy Container", "Run a privileged pod (allowed SCC) and escape to the node."},
	graph.EdgeCanInstallOperator:      {"Persistence", "T1543 Create or Modify System Process", "Install an operator that runs with cluster-admin."},
	graph.EdgeCanWriteNodeConfig:      {"Persistence", "T1611 Escape to Host", "Write a MachineConfig to execute code on every node."},
	graph.EdgeCanCreateServiceAccount: {"Privilege Escalation", "T1098 Account Manipulation", "Create service accounts to abuse dangling bindings."},
	graph.EdgeCanCreateProject:        {"Privilege Escalation", "T1098 Account Manipulation", "Create projects/namespaces to abuse name-based bindings."},
	graph.EdgeCanReadSecret:           {"Credential Access", "T1552 Unsecured Credentials", "Read secrets across its authorized scope."},
	graph.EdgeCanGetToken:             {"Credential Access", "T1528 Steal Application Access Token", "Mint service-account tokens."},
	graph.EdgeCanMintCloudCred:        {"Credential Access", "T1552.005 Cloud Instance Metadata API", "Mint cloud credentials and pivot into the cloud account."},
	graph.EdgeCanCreatePods:           {"Execution", "T1610 Deploy Container", "Create pods (e.g. privileged) to run code or escape."},
	graph.EdgeCanExec:                 {"Execution", "T1609 Container Administration Command", "Exec into running pods."},
	graph.EdgeCanManageWorkload:       {"Execution", "T1610 Deploy Container", "Modify a workload to run attacker code as its service account."},
	graph.EdgeCanPushImage:            {"Persistence", "T1525 Implant Internal Image", "Push a poisoned image to an ImageStream that workloads pull."},
	graph.EdgeCanTriggerBuild:         {"Persistence", "T1525 Implant Internal Image", "Trigger a Docker/Custom build, which runs a privileged build pod."},
}

// AssessPod builds the assessment for one pod ("namespace/name"); ok=false if
// the pod isn't in the collection.
func AssessPod(col *Collection, g *graph.Graph, podKey string) (PodAssessment, bool) {
	var target Object
	for _, o := range col.Get("", "pods") {
		if namespace(o)+"/"+name(o) == podKey {
			target = o
			break
		}
	}
	if target == nil {
		return PodAssessment{}, false
	}
	return assess(col, g, target), true
}

// AssessAllPods assesses every pod, sorted by key.
func AssessAllPods(col *Collection, g *graph.Graph) []PodAssessment {
	var out []PodAssessment
	for _, o := range col.Get("", "pods") {
		out = append(out, assess(col, g, o))
	}
	sort.Slice(out, func(i, j int) bool {
		return out[i].Namespace+"/"+out[i].Pod < out[j].Namespace+"/"+out[j].Pod
	})
	return out
}

func assess(col *Collection, g *graph.Graph, o Object) PodAssessment {
	ns, nm := namespace(o), name(o)
	sa := str(o, "spec", "serviceAccountName")
	if sa == "" {
		sa = "default"
	}
	podID := graph.PodID(ns, nm)
	saID := graph.ServiceAccountID(ns, sa)

	// Edge index + forward adjacency.
	out := map[string][]graph.Edge{} // start -> edges
	for _, e := range g.Edges() {
		out[e.Start] = append(out[e.Start], *e)
	}
	tierZero := map[string]bool{}
	for _, n := range g.Nodes() {
		if n.Properties[graph.TierZeroProperty] == graph.TierZeroValue {
			tierZero[n.ID] = true
		}
	}

	a := PodAssessment{Pod: nm, Namespace: ns, ServiceAccount: sa,
		RunsAsRoot:      runsAsRoot(o),
		Privileged:      anyContainer(o, func(c Object) bool { return boolAt(c, "securityContext", "privileged") }),
		AutomountsToken: automounts(o)}

	has := func(start, kind string) bool {
		for _, e := range out[start] {
			if e.Kind == kind {
				return true
			}
		}
		return false
	}
	// Pod-level capabilities.
	for kind, meta := range podCapMeta {
		if has(podID, kind) {
			a.Items = append(a.Items, AttackItem{meta.tactic, meta.technique, meta.action})
			a.PodCaps = append(a.PodCaps, kind)
		}
	}
	// SA-level capabilities.
	for kind, meta := range saCapMeta {
		if has(saID, kind) {
			a.Items = append(a.Items, AttackItem{meta.tactic, meta.technique, meta.action})
			a.SACaps = append(a.SACaps, kind)
		}
	}
	sort.Slice(a.Items, func(i, j int) bool {
		if a.Items[i].Tactic != a.Items[j].Tactic {
			return a.Items[i].Tactic < a.Items[j].Tactic
		}
		return a.Items[i].Technique < a.Items[j].Technique
	})

	// Lateral movement: pods this one can reach over the network (pod as source).
	for _, e := range out[podID] {
		if e.Kind == graph.EdgeAllowsIngress {
			a.ReachablePods = append(a.ReachablePods, nodeName(g, e.End))
		}
	}
	sort.Strings(a.ReachablePods)
	// Is ingress to this pod restricted by any NetworkPolicy?
	for _, e := range g.Edges() {
		if e.Kind == graph.EdgeAllowsIngress && e.End == podID {
			a.NetworkIsolated = true
			break
		}
	}
	// Co-located pods, if it can escape to a node.
	for _, e := range out[podID] {
		if e.Kind == graph.EdgeCanEscapeToNode {
			for _, h := range out[e.End] {
				if h.Kind == graph.EdgeHostsPod && h.End != podID {
					a.CoLocatedPods = append(a.CoLocatedPods, nodeName(g, h.End))
				}
			}
		}
	}
	sort.Strings(a.CoLocatedPods)

	// Tier Zero reachability (BFS, stop at Tier Zero).
	seen := map[string]bool{}
	queue := []string{podID, saID}
	for len(queue) > 0 {
		id := queue[0]
		queue = queue[1:]
		if seen[id] {
			continue
		}
		seen[id] = true
		if tierZero[id] && id != podID && id != saID {
			a.ReachesTierZero = true
			break
		}
		for _, e := range out[id] {
			queue = append(queue, e.End)
		}
	}
	return a
}

// nodeName returns a node's display name, or its ID.
func nodeName(g *graph.Graph, id string) string {
	for _, n := range g.Nodes() {
		if n.ID == id {
			if s, ok := n.Properties["name"].(string); ok && s != "" {
				return s
			}
			return id
		}
	}
	return id
}
