package analyzer

import "github.com/mmnoureldin/OpenShiftHound/internal/graph"

// dangling finds dangling-reference privilege escalations: an RBAC binding or
// SCC grant that points at a ServiceAccount (or a project) that does not exist
// yet. Preconfigured templates and stale objects often leave such references;
// whoever can CREATE the missing account — or first create the missing project
// — gains the identity that already holds the grant.
//
// Rather than build separate "absent" nodes for the grants, we reuse the
// ServiceAccount nodes the RBAC/SCC passes already created for bound subjects
// (they already carry the inherited HasRole / CanUseSCC / ... edges). This pass
// tags the ones that do not correspond to a collected ServiceAccount as absent
// and adds "who can create it" edges, so a full path reads:
//
//	creator -CanCreateServiceAccount-> (absent SA) -HasRole-> cluster-admin
//
// SAFETY AGAINST FALSE POSITIVES: we only run when ServiceAccounts were
// actually collected (otherwise every referenced SA would look absent), and we
// only flag an SA that both is missing AND carries at least one privilege edge.
func (b *Builder) dangling() {
	existingSA := map[string]bool{}
	for _, s := range b.inv.sas {
		existingSA[s.ns+"/"+s.name] = true
	}
	if len(existingSA) == 0 {
		return // SAs were not collected; cannot tell "absent" from "unseen"
	}
	existingNS := map[string]bool{}
	for _, ns := range b.inv.namespaces {
		existingNS[ns] = true
	}

	// Which SA nodes actually hold a privilege (an outgoing grant edge)?
	grantKinds := map[string]bool{
		graph.EdgeHasRole: true, graph.EdgeCanUseSCC: true, graph.EdgeCanImpersonate: true,
		graph.EdgeCanEscalate: true, graph.EdgeCanBind: true, graph.EdgeCanReadSecret: true,
		graph.EdgeCanGetToken: true, graph.EdgeCanCreatePods: true, graph.EdgeCanExec: true,
		graph.EdgeCanManageWorkload: true, graph.EdgeCanTriggerBuild: true, graph.EdgeCanPushImage: true,
		graph.EdgeCanInstallOperator: true, graph.EdgeCanWriteNodeConfig: true,
	}
	privileged := map[string]bool{}
	for _, e := range b.g.Edges() {
		if grantKinds[e.Kind] {
			privileged[e.Start] = true
		}
	}

	type absent struct{ id, ns, name string }
	var absentSAs []absent
	absentProjects := map[string]bool{}
	for _, n := range b.g.Nodes() {
		if !hasKind(n, graph.KindServiceAccount) {
			continue
		}
		if n.Properties["tekton"] == true {
			continue // synthesized pipeline SA, not a dangling reference
		}
		ns, _ := n.Properties["namespace"].(string)
		nm, _ := n.Properties["saname"].(string)
		if ns == "" || nm == "" || existingSA[ns+"/"+nm] || !privileged[n.ID] {
			continue
		}
		// Missing and privileged: a dangling reference.
		b.g.AddNode(n.ID, graph.KindAbsentServiceAccount, "", map[string]any{"absent": true})
		absentSAs = append(absentSAs, absent{n.ID, ns, nm})
		if !existingNS[ns] {
			pid := graph.AbsentProjectID(ns)
			b.g.AddNode(pid, graph.KindAbsentProject, ns, map[string]any{"absent": true})
			b.g.AddEdge(pid, n.ID, graph.EdgeContains, nil)
			n.Properties["absent_project"] = ns
			absentProjects[ns] = true
		}
	}
	if len(absentSAs) == 0 {
		return
	}

	// Who can create the missing accounts (and projects)?
	for _, gr := range b.ix.Grants() {
		r := gr.Rule
		canMakeSA := r.AllowsVerb("create") && r.AllowsResource("", "serviceaccounts")
		canMakeProject := r.AllowsVerb("create") &&
			(r.AllowsResource("project.openshift.io", "projectrequests") ||
				r.AllowsResource("project.openshift.io", "projects") ||
				r.AllowsResource("", "namespaces"))
		if !canMakeSA && !canMakeProject {
			continue
		}
		subID, ok := b.subjectNode(gr.Subject, gr.ScopeNamespace)
		if !ok {
			continue
		}
		if canMakeSA {
			for _, sa := range absentSAs {
				// Cluster-wide create, or create in the SA's (future) namespace.
				if gr.ScopeNamespace == "" || gr.ScopeNamespace == sa.ns {
					b.g.AddEdge(subID, sa.id, graph.EdgeCanCreateServiceAccount, nil)
				}
			}
		}
		if canMakeProject {
			for ns := range absentProjects {
				b.g.AddEdge(subID, graph.AbsentProjectID(ns), graph.EdgeCanCreateProject, nil)
			}
		}
	}
}

// hasKind reports whether a node carries the given kind.
func hasKind(n *graph.Node, kind string) bool {
	if n == nil {
		return false
	}
	for _, k := range n.Kinds {
		if k == kind {
			return true
		}
	}
	return false
}
