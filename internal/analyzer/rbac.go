package analyzer

import (
	"github.com/mmnoureldin/OpenShiftHound/internal/graph"
	"github.com/mmnoureldin/OpenShiftHound/internal/rbac"
)

// rbac is Phase 2: build an RBAC index from the collected roles and bindings,
// make the virtual groups and their membership, then turn every granted rule
// into attack edges.
//
// FAN-OUT POLICY
// A wildcard or cluster-wide permission can apply to thousands of objects.
// Rather than draw an edge to every one (which would bloat the graph), we draw:
//   - edges to specific objects when the rule lists resourceNames, and
//   - edges to the Namespace node(s) in scope otherwise.
//
// An edge to a Namespace node means "this power over all such objects in that
// namespace"; the namespace's Contains edges reach the individual objects. For
// cluster-wide grants the scope is every namespace. This keeps the graph
// bounded by (subjects x namespaces) instead of (subjects x objects).
func (b *Builder) rbac() {
	b.virtualGroups()

	b.ix = b.buildRBACIndex()
	for _, gr := range b.ix.Grants() {
		b.emitGrant(gr)
	}
}

// buildRBACIndex parses the collected roles and bindings into the rbac package.
func (b *Builder) buildRBACIndex() *rbac.Index {
	ix := rbac.NewIndex()
	for _, o := range b.col.Get("rbac.authorization.k8s.io", "clusterroles") {
		ix.AddRole(rbac.Role{Name: name(o), Cluster: true, Rules: parseRules(o)})
	}
	for _, o := range b.col.Get("rbac.authorization.k8s.io", "roles") {
		ix.AddRole(rbac.Role{Name: name(o), Namespace: namespace(o), Rules: parseRules(o)})
	}
	for _, o := range b.col.Get("rbac.authorization.k8s.io", "clusterrolebindings") {
		ix.AddBinding(rbac.Binding{
			RoleKind: str(o, "roleRef", "kind"), RoleName: str(o, "roleRef", "name"),
			Subjects: parseSubjects(o),
		})
	}
	for _, o := range b.col.Get("rbac.authorization.k8s.io", "rolebindings") {
		ix.AddBinding(rbac.Binding{
			Namespace: namespace(o),
			RoleKind:  str(o, "roleRef", "kind"), RoleName: str(o, "roleRef", "name"),
			Subjects: parseSubjects(o),
		})
	}
	return ix
}

func parseRules(o Object) []rbac.Rule {
	var rules []rbac.Rule
	for _, r := range slice(o, "rules") {
		rules = append(rules, rbac.Rule{
			APIGroups:     strings_(r, "apiGroups"),
			Resources:     strings_(r, "resources"),
			ResourceNames: strings_(r, "resourceNames"),
			Verbs:         strings_(r, "verbs"),
		})
	}
	return rules
}

func parseSubjects(o Object) []rbac.Subject {
	var subs []rbac.Subject
	for _, s := range slice(o, "subjects") {
		subs = append(subs, rbac.Subject{
			Kind: str(s, "kind"), Namespace: str(s, "namespace"), Name: str(s, "name"),
		})
	}
	return subs
}

// emitGrant turns one granted rule into edges from the subject.
func (b *Builder) emitGrant(gr rbac.Grant) {
	subID, ok := b.subjectNode(gr.Subject, gr.ScopeNamespace)
	if !ok {
		return
	}
	// Context edge: subject -> the role that granted this.
	switch gr.RoleKind {
	case "ClusterRole":
		b.g.AddEdge(subID, graph.ClusterRoleID(gr.RoleName), graph.EdgeHasRole, nil)
	case "Role":
		b.g.AddEdge(subID, graph.RoleID(gr.ScopeNamespace, gr.RoleName), graph.EdgeHasRole, nil)
	}

	r, scope := gr.Rule, gr.ScopeNamespace

	// --- Impersonation: become another principal --------------------------
	if r.AllowsVerb("impersonate") {
		b.impersonate(subID, r, "users", graph.UserID, b.inv.users)
		b.impersonate(subID, r, "groups", graph.GroupID, b.inv.groups)
		if r.AllowsResource("", "serviceaccounts") {
			names, all := r.TargetNames()
			switch {
			case all:
				for _, s := range b.inv.sas {
					b.g.AddEdge(subID, graph.ServiceAccountID(s.ns, s.name), graph.EdgeCanImpersonate, nil)
				}
			case scope != "":
				// Named SAs: a resourceName is the SA name, scoped to the
				// grant's namespace.
				for _, n := range names {
					saID := graph.ServiceAccountID(scope, n)
					b.g.AddNode(saID, graph.KindServiceAccount, graph.SAUsername(scope, n),
						map[string]any{"namespace": scope, "saname": n})
					b.g.AddEdge(subID, saID, graph.EdgeCanImpersonate, nil)
				}
			default:
				// Cluster-wide + named: the name is namespace-ambiguous; connect
				// to every collected SA with that name.
				want := map[string]bool{}
				for _, n := range names {
					want[n] = true
				}
				for _, s := range b.inv.sas {
					if want[s.name] {
						b.g.AddEdge(subID, graph.ServiceAccountID(s.ns, s.name), graph.EdgeCanImpersonate, nil)
					}
				}
			}
		}
	}

	// --- Escalate / bind: self-grant more power (=> cluster-admin) ---------
	if r.AllowsVerb("escalate") && (r.AllowsResource("rbac.authorization.k8s.io", "clusterroles") || r.AllowsResource("rbac.authorization.k8s.io", "roles")) {
		b.g.AddEdge(subID, graph.ClusterRoleID("cluster-admin"), graph.EdgeCanEscalate,
			map[string]any{"reason": "escalate verb on (cluster)roles"})
	}
	if r.AllowsVerb("bind") {
		b.bindRoles(subID, r)
	}

	// --- Secrets: read a secret's value (token theft) ----------------------
	if (r.AllowsVerb("get") || r.AllowsVerb("list")) && r.AllowsResource("", "secrets") {
		names, all := r.TargetNames()
		if all {
			for _, ns := range b.scopeNamespaces(scope) {
				b.g.AddEdge(subID, graph.NamespaceID(ns), graph.EdgeCanReadSecret, nil)
			}
		} else if scope != "" {
			for _, n := range names {
				b.g.AddEdge(subID, graph.SecretID(scope, n), graph.EdgeCanReadSecret, nil)
			}
		}
	}

	// --- Service-account tokens: mint a token for an SA --------------------
	if r.AllowsVerb("create") && r.AllowsResource("", "serviceaccounts/token") {
		names, all := r.TargetNames()
		if all {
			for _, ns := range b.scopeNamespaces(scope) {
				b.g.AddEdge(subID, graph.NamespaceID(ns), graph.EdgeCanGetToken, nil)
			}
		} else if scope != "" {
			for _, n := range names {
				b.g.AddEdge(subID, graph.ServiceAccountID(scope, n), graph.EdgeCanGetToken, nil)
			}
		}
	}

	// --- Pods: create a pod (run code, mount any SA token) -----------------
	if r.AllowsVerb("create") && r.AllowsResource("", "pods") {
		for _, ns := range b.scopeNamespaces(scope) {
			b.g.AddEdge(subID, graph.NamespaceID(ns), graph.EdgeCanCreatePods, nil)
		}
	}

	// --- Exec into a pod ---------------------------------------------------
	if r.AllowsVerb("create") && r.AllowsResource("", "pods/exec") {
		b.execTargets(subID, r, scope)
	}

	// --- Workload controllers: modify => run code as their SA --------------
	if b.ruleManagesWorkloads(r) {
		for _, ns := range b.scopeNamespaces(scope) {
			b.g.AddEdge(subID, graph.NamespaceID(ns), graph.EdgeCanManageWorkload, nil)
		}
	}
}

// impersonate draws CanImpersonate edges to users or groups.
func (b *Builder) impersonate(subID string, r rbac.Rule, resource string, idFn func(string) string, all []string) {
	if !r.AllowsResource("", resource) {
		return
	}
	names, allNames := r.TargetNames()
	if allNames {
		for _, n := range all {
			b.g.AddEdge(subID, idFn(n), graph.EdgeCanImpersonate, nil)
		}
		// system:masters is cluster-admin; ensure it's reachable for the path.
		if resource == "groups" {
			b.g.AddNode(graph.GroupID("system:masters"), graph.KindGroup, "system:masters", nil)
			b.g.AddEdge(subID, graph.GroupID("system:masters"), graph.EdgeCanImpersonate, nil)
		}
		return
	}
	for _, n := range names {
		b.g.AddNode(idFn(n), map[bool]string{true: graph.KindUser, false: graph.KindGroup}[resource == "users"], n, nil)
		b.g.AddEdge(subID, idFn(n), graph.EdgeCanImpersonate, nil)
	}
}

// bindRoles draws CanBind edges to the roles a subject may bind to others.
func (b *Builder) bindRoles(subID string, r rbac.Rule) {
	names, all := r.TargetNames()
	if r.AllowsResource("rbac.authorization.k8s.io", "clusterroles") {
		if all {
			b.g.AddEdge(subID, graph.ClusterRoleID("cluster-admin"), graph.EdgeCanBind,
				map[string]any{"reason": "bind verb on clusterroles (wildcard)"})
		}
		for _, n := range names {
			b.g.AddNode(graph.ClusterRoleID(n), graph.KindClusterRole, n, nil)
			b.g.AddEdge(subID, graph.ClusterRoleID(n), graph.EdgeCanBind, nil)
		}
	}
}

// execTargets draws CanExec edges to specific pods or to namespace scope.
func (b *Builder) execTargets(subID string, r rbac.Rule, scope string) {
	names, all := r.TargetNames()
	if all {
		for _, ns := range b.scopeNamespaces(scope) {
			b.g.AddEdge(subID, graph.NamespaceID(ns), graph.EdgeCanExec, nil)
		}
		return
	}
	if scope != "" {
		for _, n := range names {
			b.g.AddEdge(subID, graph.PodID(scope, n), graph.EdgeCanExec, nil)
		}
	}
}

// ruleManagesWorkloads reports whether the rule lets the subject create or
// change a workload controller, which means running code as that workload's SA.
func (b *Builder) ruleManagesWorkloads(r rbac.Rule) bool {
	if !(r.AllowsVerb("create") || r.AllowsVerb("update") || r.AllowsVerb("patch")) {
		return false
	}
	for _, rs := range []struct{ group, resource string }{
		{"apps", "deployments"}, {"apps", "daemonsets"}, {"apps", "statefulsets"}, {"apps", "replicasets"},
		{"batch", "jobs"}, {"batch", "cronjobs"},
		{"apps.openshift.io", "deploymentconfigs"},
		{"", "replicationcontrollers"},
	} {
		if r.AllowsResource(rs.group, rs.resource) {
			return true
		}
	}
	return false
}

// scopeNamespaces returns the namespaces a grant applies to: just the scope
// namespace for a RoleBinding, or every namespace for a cluster-wide grant.
func (b *Builder) scopeNamespaces(scope string) []string {
	if scope != "" {
		return []string{scope}
	}
	return b.inv.namespaces
}

// subjectNode ensures the subject's node exists and returns its ID.
func (b *Builder) subjectNode(s rbac.Subject, defaultNS string) (string, bool) {
	id, ok := graph.SubjectID(s.Kind, s.Namespace, s.Name, defaultNS)
	if !ok {
		return "", false
	}
	switch s.Kind {
	case "User":
		b.g.AddNode(id, graph.KindUser, s.Name, nil)
	case "Group":
		b.g.AddNode(id, graph.KindGroup, s.Name, nil)
	case "ServiceAccount":
		ns := s.Namespace
		if ns == "" {
			ns = defaultNS
		}
		b.g.AddNode(id, graph.KindServiceAccount, graph.SAUsername(ns, s.Name),
			map[string]any{"namespace": ns, "saname": s.Name})
	}
	return id, true
}

// virtualGroups creates the built-in groups and connects every principal to
// the ones it implicitly belongs to, so a binding to "system:authenticated"
// (i.e. everyone) shows up as a path from each user and service account.
func (b *Builder) virtualGroups() {
	auth := graph.GroupID("system:authenticated")
	allSA := graph.GroupID("system:serviceaccounts")
	b.g.AddNode(auth, graph.KindGroup, "system:authenticated", nil)
	b.g.AddNode(allSA, graph.KindGroup, "system:serviceaccounts", nil)

	// system:authenticated:oauth is every user who logged in via OAuth; the
	// default self-provisioner binding targets it, so a binding to it reaches
	// all such users.
	oauth := graph.GroupID("system:authenticated:oauth")
	b.g.AddNode(oauth, graph.KindGroup, "system:authenticated:oauth", nil)
	for _, u := range b.inv.users {
		b.g.AddEdge(graph.UserID(u), auth, graph.EdgeMemberOf, nil)
		b.g.AddEdge(graph.UserID(u), oauth, graph.EdgeMemberOf, nil)
	}
	for _, s := range b.inv.sas {
		sid := graph.ServiceAccountID(s.ns, s.name)
		b.g.AddEdge(sid, auth, graph.EdgeMemberOf, nil)
		b.g.AddEdge(sid, allSA, graph.EdgeMemberOf, nil)
		// Per-namespace SA group: system:serviceaccounts:<ns>
		nsGroup := graph.GroupID("system:serviceaccounts:" + s.ns)
		b.g.AddNode(nsGroup, graph.KindGroup, "system:serviceaccounts:"+s.ns, nil)
		b.g.AddEdge(sid, nsGroup, graph.EdgeMemberOf, nil)
	}
}
