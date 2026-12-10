package analyzer

import (
	"strings"

	"github.com/mmnoureldin/OpenShiftHound/internal/graph"
)

// scc is Phase 3: who can run a pod under which SecurityContextConstraints, and
// which of those lead to node compromise.
//
// A principal can use an SCC in three ways:
//  1. the SCC's `.users` list names it (a user, or an SA as
//     system:serviceaccount:ns:name),
//  2. the SCC's `.groups` list names a group it belongs to (including virtual
//     groups like system:authenticated),
//  3. RBAC grants the `use` verb on that SCC
//     (security.openshift.io/securitycontextconstraints, usually via a
//     system:openshift:scc:<name> ClusterRole).
//
// An SCC that allows privileged containers, host PID/IPC/network or host-path
// mounts lets a pod break out to its node. So: CanUseSCC -> (dangerous) SCC ->
// CanEscapeToNode -> Node is a path to node compromise, realised by creating a
// pod under that SCC.
func (b *Builder) scc() {
	dangerous := b.sccNodesAndEscape() // SCC name -> allows node escape
	b.sccUsageFromLists()
	b.sccUsageFromRBAC(dangerous)
	b.podsUnderSCC(dangerous)
}

// sccNodesAndEscape (re)reads each SCC's privilege settings, marks the
// dangerous ones, and draws SCC -> Node escape edges for them. Returns the
// danger map.
func (b *Builder) sccNodesAndEscape() map[string]bool {
	dangerous := map[string]bool{}
	nodeNames := b.nodeNames()
	for _, o := range b.col.Get("security.openshift.io", "securitycontextconstraints") {
		scc := name(o)
		reasons := sccEscapeReasons(o)
		dangerous[scc] = len(reasons) > 0
		if len(reasons) == 0 {
			continue
		}
		sccID := graph.SCCID(scc)
		b.g.AddNode(sccID, graph.KindSCC, scc, map[string]any{
			"nodeescape": true, "escapereasons": strings.Join(reasons, ","),
		})
		// A pod under this SCC can land on any schedulable node; connect to all.
		for _, n := range nodeNames {
			b.g.AddEdge(sccID, graph.NodeID(n), graph.EdgeCanEscapeToNode,
				map[string]any{"via": strings.Join(reasons, ",")})
		}
	}
	return dangerous
}

// sccUsageFromLists draws CanUseSCC from the principals named directly on each
// SCC's users/groups lists.
func (b *Builder) sccUsageFromLists() {
	for _, o := range b.col.Get("security.openshift.io", "securitycontextconstraints") {
		sccID := graph.SCCID(name(o))
		for _, u := range strings_(o, "users") {
			if saID, ok := graph.ParseSAUsername(u); ok {
				b.g.AddEdge(saID, sccID, graph.EdgeCanUseSCC, nil)
			} else {
				b.g.AddNode(graph.UserID(u), graph.KindUser, u, nil)
				b.g.AddEdge(graph.UserID(u), sccID, graph.EdgeCanUseSCC, nil)
			}
		}
		for _, grp := range strings_(o, "groups") {
			b.g.AddNode(graph.GroupID(grp), graph.KindGroup, grp, nil)
			b.g.AddEdge(graph.GroupID(grp), sccID, graph.EdgeCanUseSCC, nil)
		}
	}
}

// sccUsageFromRBAC draws CanUseSCC from `use` grants on the SCC resource.
func (b *Builder) sccUsageFromRBAC(dangerous map[string]bool) {
	if b.ix == nil {
		return
	}
	allSCCs := make([]string, 0, len(dangerous))
	for scc := range dangerous {
		allSCCs = append(allSCCs, scc)
	}
	for _, gr := range b.ix.Grants() {
		if !(gr.Rule.AllowsVerb("use") && gr.Rule.AllowsResource("security.openshift.io", "securitycontextconstraints")) {
			continue
		}
		subID, ok := b.subjectNode(gr.Subject, gr.ScopeNamespace)
		if !ok {
			continue
		}
		names, all := gr.Rule.TargetNames()
		if all {
			names = allSCCs
		}
		for _, scc := range names {
			b.g.AddNode(graph.SCCID(scc), graph.KindSCC, scc, nil)
			b.g.AddEdge(subID, graph.SCCID(scc), graph.EdgeCanUseSCC, nil)
		}
	}
}

// podsUnderSCC links each pod to the SCC that admitted it, and draws an escape
// edge for pods that are actually privileged or ran under a dangerous SCC.
func (b *Builder) podsUnderSCC(dangerous map[string]bool) {
	nodeNames := b.nodeNames()
	for _, o := range b.col.Get("", "pods") {
		ns, nm := namespace(o), name(o)
		podID := graph.PodID(ns, nm)
		scc := annotation(o, "openshift.io/scc")
		if scc != "" {
			b.g.AddNode(graph.SCCID(scc), graph.KindSCC, scc, nil)
			b.g.AddEdge(podID, graph.SCCID(scc), graph.EdgeCanUseSCC, map[string]any{"admitted": true})
		}
		reasons := podEscapeReasons(o)
		if len(reasons) == 0 && !dangerous[scc] {
			continue
		}
		via := strings.Join(reasons, ",")
		if via == "" {
			via = "dangerous SCC"
		}
		props := map[string]any{"via": via}
		if node := str(o, "spec", "nodeName"); node != "" {
			b.g.AddEdge(podID, graph.NodeID(node), graph.EdgeCanEscapeToNode, props)
		} else {
			for _, n := range nodeNames {
				b.g.AddEdge(podID, graph.NodeID(n), graph.EdgeCanEscapeToNode, props)
			}
		}
	}
}

// nodeNames returns every collected node name.
func (b *Builder) nodeNames() []string {
	var out []string
	for _, o := range b.col.Get("", "nodes") {
		out = append(out, name(o))
	}
	return out
}
