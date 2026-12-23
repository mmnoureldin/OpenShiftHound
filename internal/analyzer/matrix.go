package analyzer

// matrix.go builds a pod-capability matrix: one column per pod, one row per
// security-relevant capability (runs as root, can escape to node, SA can read
// secrets, reaches Tier Zero, ...), so differences between pods are obvious at
// a glance. It is derived entirely from a collection folder — spec flags come
// from the pod objects, capability flags come from the analyzed graph (the same
// edges BloodHound shows).

import (
	"sort"

	"github.com/mmnoureldin/OpenShiftHound/internal/graph"
)

// PodMatrix is a capability matrix ready to render as CSV or a table.
type PodMatrix struct {
	Pods []string    // column headers, "namespace/name", sorted
	Rows []MatrixRow // one per capability
}

// MatrixRow is one capability across all pods.
type MatrixRow struct {
	Group      string   // section, e.g. "Workload security", "RBAC"
	Capability string   // human label
	Values     []string // aligned with PodMatrix.Pods ("yes"/"no"/a name)
	Differs    bool     // true if not all pods share the same value
}

// BuildPodMatrix computes the matrix from the collection and its analyzed graph.
func BuildPodMatrix(col *Collection, g *graph.Graph) PodMatrix {
	// Index graph edges: hasEdge[startID|kind] and forward adjacency for reach.
	hasEdge := map[string]bool{}
	fwd := map[string][]string{}
	for _, e := range g.Edges() {
		hasEdge[e.Start+"|"+e.Kind] = true
		fwd[e.Start] = append(fwd[e.Start], e.End)
	}
	tierZero := map[string]bool{}
	for _, n := range g.Nodes() {
		if n.Properties[graph.TierZeroProperty] == graph.TierZeroValue {
			tierZero[n.ID] = true
		}
	}
	reaches := func(start string) bool {
		seen := map[string]bool{}
		queue := []string{start}
		for len(queue) > 0 {
			id := queue[0]
			queue = queue[1:]
			if seen[id] {
				continue
			}
			seen[id] = true
			if tierZero[id] && id != start {
				return true // reached a crown jewel; don't expand past it
			}
			queue = append(queue, fwd[id]...)
		}
		return false
	}

	// Collect pods (sorted for stable columns).
	type podInfo struct {
		key, id, saID string
		o             Object
	}
	var pods []podInfo
	for _, o := range col.Get("", "pods") {
		ns, nm := namespace(o), name(o)
		sa := str(o, "spec", "serviceAccountName")
		if sa == "" {
			sa = "default"
		}
		pods = append(pods, podInfo{
			key: ns + "/" + nm, id: graph.PodID(ns, nm),
			saID: graph.ServiceAccountID(ns, sa), o: o,
		})
	}
	sort.Slice(pods, func(i, j int) bool { return pods[i].key < pods[j].key })

	m := PodMatrix{}
	for _, p := range pods {
		m.Pods = append(m.Pods, p.key)
	}

	// row adds a computed row; fn returns the cell value for a pod.
	row := func(group, cap string, fn func(p podInfo) string) {
		r := MatrixRow{Group: group, Capability: cap}
		for _, p := range pods {
			r.Values = append(r.Values, fn(p))
		}
		r.Differs = varies(r.Values)
		m.Rows = append(m.Rows, r)
	}
	yesno := func(b bool) string {
		if b {
			return "yes"
		}
		return "no"
	}
	saEdge := func(p podInfo, kind string) bool { return hasEdge[p.saID+"|"+kind] }
	podEdge := func(p podInfo, kind string) bool { return hasEdge[p.id+"|"+kind] }

	// Identity
	row("Identity", "Namespace", func(p podInfo) string { return namespace(p.o) })
	row("Identity", "Service account", func(p podInfo) string {
		sa := str(p.o, "spec", "serviceAccountName")
		if sa == "" {
			return "default"
		}
		return sa
	})

	// Workload security (from the pod spec)
	row("Workload security", "Runs as root", func(p podInfo) string { return yesno(runsAsRoot(p.o)) })
	row("Workload security", "Privileged container", func(p podInfo) string {
		return yesno(anyContainer(p.o, func(c Object) bool { return boolAt(c, "securityContext", "privileged") }))
	})
	row("Workload security", "hostNetwork", func(p podInfo) string { return yesno(boolAt(p.o, "spec", "hostNetwork")) })
	row("Workload security", "hostPID", func(p podInfo) string { return yesno(boolAt(p.o, "spec", "hostPID")) })
	row("Workload security", "hostIPC", func(p podInfo) string { return yesno(boolAt(p.o, "spec", "hostIPC")) })
	row("Workload security", "hostPath / socket mount", func(p podInfo) string { return yesno(hasHostPath(p.o)) })
	row("Workload security", "Automounts SA token", func(p podInfo) string { return yesno(automounts(p.o)) })
	row("Workload security", "Can escape to node", func(p podInfo) string { return yesno(podEdge(p, graph.EdgeCanEscapeToNode)) })

	// Secrets
	row("Secrets", "Mounts/refs secrets", func(p podInfo) string { return yesno(podEdge(p, graph.EdgeMountsSecret)) })
	row("Secrets", "Hardcoded secret in spec", func(p podInfo) string { return yesno(podEdge(p, graph.EdgeHasHardcodedSecret)) })
	row("Secrets", "SA can read secrets", func(p podInfo) string { return yesno(saEdge(p, graph.EdgeCanReadSecret)) })
	row("Secrets", "SA can mint tokens", func(p podInfo) string { return yesno(saEdge(p, graph.EdgeCanGetToken)) })

	// RBAC / privilege escalation (via the pod's service account)
	row("RBAC", "SA can exec into pods", func(p podInfo) string { return yesno(saEdge(p, graph.EdgeCanExec)) })
	row("RBAC", "SA can create pods", func(p podInfo) string { return yesno(saEdge(p, graph.EdgeCanCreatePods)) })
	row("RBAC", "SA can manage workloads", func(p podInfo) string { return yesno(saEdge(p, graph.EdgeCanManageWorkload)) })
	row("RBAC", "SA can impersonate", func(p podInfo) string { return yesno(saEdge(p, graph.EdgeCanImpersonate)) })
	row("RBAC", "SA can escalate privileges", func(p podInfo) string { return yesno(saEdge(p, graph.EdgeCanEscalate)) })
	row("RBAC", "SA can modify RBAC bindings", func(p podInfo) string { return yesno(saEdge(p, graph.EdgeCanBind)) })
	row("RBAC", "SA can use privileged SCC", func(p podInfo) string { return yesno(saEdge(p, graph.EdgeCanUseSCC)) })
	row("RBAC", "SA can create service accounts", func(p podInfo) string { return yesno(saEdge(p, graph.EdgeCanCreateServiceAccount)) })
	row("RBAC", "SA can create projects", func(p podInfo) string { return yesno(saEdge(p, graph.EdgeCanCreateProject)) })
	row("RBAC", "SA can install operators", func(p podInfo) string { return yesno(saEdge(p, graph.EdgeCanInstallOperator)) })
	row("RBAC", "SA can write node config", func(p podInfo) string { return yesno(saEdge(p, graph.EdgeCanWriteNodeConfig)) })
	row("RBAC", "SA can mint cloud creds", func(p podInfo) string { return yesno(saEdge(p, graph.EdgeCanMintCloudCred)) })

	// Network
	row("Network", "Ingress allowed by NetworkPolicy", func(p podInfo) string { return yesno(podIsIngressTarget(g, p.id)) })

	// Reach
	row("Reach", "Reaches Tier Zero (cluster-admin)", func(p podInfo) string { return yesno(reaches(p.id) || reaches(p.saID)) })

	return m
}

// podIsIngressTarget reports whether any AllowsIngress edge points at the pod.
func podIsIngressTarget(g *graph.Graph, podID string) bool {
	for _, e := range g.Edges() {
		if e.Kind == graph.EdgeAllowsIngress && e.End == podID {
			return true
		}
	}
	return false
}

// --- spec helpers ---

func runsAsRoot(o Object) bool {
	// Provably root: runAsUser == 0 (pod or any container), or runAsNonRoot
	// explicitly false, or a privileged container.
	if numEquals(o, 0, "spec", "securityContext", "runAsUser") {
		return true
	}
	if boolIsFalse(o, "spec", "securityContext", "runAsNonRoot") {
		return true
	}
	return anyContainer(o, func(c Object) bool {
		return numEquals(c, 0, "securityContext", "runAsUser") ||
			boolIsFalse(c, "securityContext", "runAsNonRoot") ||
			boolAt(c, "securityContext", "privileged")
	})
}

func hasHostPath(o Object) bool {
	for _, v := range slice(o, "spec", "volumes") {
		if _, ok := v["hostPath"]; ok {
			return true
		}
	}
	return false
}

func automounts(o Object) bool {
	// Default is true unless explicitly set false at pod level.
	if boolIsFalse(o, "spec", "automountServiceAccountToken") {
		return false
	}
	return true
}

func anyContainer(o Object, pred func(Object) bool) bool {
	for _, c := range containersOf(o) {
		if pred(c) {
			return true
		}
	}
	return false
}

// boolAt returns a bool at a path, or false if missing/not a bool.
func boolAt(o Object, path ...string) bool {
	cur := any(o)
	for _, p := range path {
		m, ok := cur.(map[string]any)
		if !ok {
			return false
		}
		cur = m[p]
	}
	b, _ := cur.(bool)
	return b
}

// boolIsFalse reports that a bool at the path exists and is explicitly false.
func boolIsFalse(o Object, path ...string) bool {
	cur := any(o)
	for _, p := range path {
		m, ok := cur.(map[string]any)
		if !ok {
			return false
		}
		cur = m[p]
	}
	b, ok := cur.(bool)
	return ok && !b
}

// numEquals reports that a numeric value at the path equals want.
func numEquals(o Object, want float64, path ...string) bool {
	cur := any(o)
	for _, p := range path {
		m, ok := cur.(map[string]any)
		if !ok {
			return false
		}
		cur = m[p]
	}
	switch v := cur.(type) {
	case float64:
		return v == want
	case int64:
		return float64(v) == want
	case int:
		return float64(v) == want
	}
	return false
}

func varies(vals []string) bool {
	if len(vals) < 2 {
		return false
	}
	for _, v := range vals[1:] {
		if v != vals[0] {
			return true
		}
	}
	return false
}
