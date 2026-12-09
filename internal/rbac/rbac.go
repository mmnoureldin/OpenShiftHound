// Package rbac models Kubernetes/OpenShift RBAC and answers the question the
// attack graph is built on: which subjects end up with which permissions.
//
// It is deliberately free of any Kubernetes client types and of the graph
// package, so it can be unit-tested with plain literals. The analyzer parses
// the collected objects into these types and turns the results into edges.
//
// WHAT RBAC LOOKS LIKE
//   - A Role (namespaced) or ClusterRole (cluster-wide) is a list of rules.
//   - A rule says: these verbs, on these resources, in these API groups,
//     optionally limited to these resourceNames.
//   - A RoleBinding or ClusterRoleBinding ties subjects (users, groups,
//     service accounts) to one role.
//   - A ClusterRoleBinding grants cluster-wide. A RoleBinding grants only
//     inside its own namespace, even when it points at a ClusterRole.
//
// Aggregated ClusterRoles (admin, edit...) have their `.rules` filled in by the
// cluster, so the collected object already contains the combined rules; we use
// them as-is and don't re-run aggregation here.
package rbac

// Rule is one RBAC policy rule.
type Rule struct {
	APIGroups     []string
	Resources     []string
	ResourceNames []string
	Verbs         []string
}

// Role is a Role or ClusterRole.
type Role struct {
	Name      string
	Namespace string // "" for a ClusterRole
	Cluster   bool
	Rules     []Rule
}

// Subject is the thing a binding grants to: Kind is User, Group or
// ServiceAccount.
type Subject struct {
	Kind      string
	Namespace string // for ServiceAccount
	Name      string
}

// Binding is a RoleBinding or ClusterRoleBinding.
type Binding struct {
	Namespace string // "" for a ClusterRoleBinding
	RoleKind  string // "Role" or "ClusterRole"
	RoleName  string
	Subjects  []Subject
}

// Index holds all roles and bindings and resolves them.
type Index struct {
	clusterRoles map[string]Role // name -> role
	roles        map[string]Role // "namespace/name" -> role
	bindings     []Binding
}

// NewIndex returns an empty index.
func NewIndex() *Index {
	return &Index{clusterRoles: map[string]Role{}, roles: map[string]Role{}}
}

// AddRole registers a Role or ClusterRole.
func (ix *Index) AddRole(r Role) {
	if r.Cluster {
		ix.clusterRoles[r.Name] = r
	} else {
		ix.roles[r.Namespace+"/"+r.Name] = r
	}
}

// AddBinding registers a binding.
func (ix *Index) AddBinding(b Binding) { ix.bindings = append(ix.bindings, b) }

// Grant is "this subject holds this rule, in this scope".
// ScopeNamespace is "" for a cluster-wide grant, or the namespace a
// RoleBinding limits the grant to.
type Grant struct {
	Subject        Subject
	ScopeNamespace string
	RoleKind       string // the role that granted it, for HasRole edges
	RoleName       string
	Rule           Rule
}

// Grants flattens every binding into one Grant per (subject, rule).
//
// This is the heart of the engine: instead of a "can subject X do Y" solver,
// we enumerate everything every subject is granted. The graph then uses
// membership edges (user -> group) to propagate a group's grants to its
// members, exactly as BloodHound expects.
func (ix *Index) Grants() []Grant {
	var out []Grant
	for _, b := range ix.bindings {
		role, scope, ok := ix.resolveBinding(b)
		if !ok {
			continue // binding points at a role we didn't collect
		}
		for _, s := range b.Subjects {
			for _, rule := range role.Rules {
				out = append(out, Grant{
					Subject: s, ScopeNamespace: scope,
					RoleKind: b.RoleKind, RoleName: b.RoleName, Rule: rule,
				})
			}
		}
	}
	return out
}

// resolveBinding finds the role a binding points at and the namespace scope of
// the grant.
func (ix *Index) resolveBinding(b Binding) (role Role, scope string, ok bool) {
	switch {
	case b.Namespace == "":
		// ClusterRoleBinding: always a ClusterRole, granted cluster-wide.
		role, ok = ix.clusterRoles[b.RoleName]
		return role, "", ok
	case b.RoleKind == "ClusterRole":
		// RoleBinding to a ClusterRole: the ClusterRole's rules, but the grant
		// is limited to the binding's namespace.
		role, ok = ix.clusterRoles[b.RoleName]
		return role, b.Namespace, ok
	default:
		// RoleBinding to a Role in the same namespace.
		role, ok = ix.roles[b.Namespace+"/"+b.RoleName]
		return role, b.Namespace, ok
	}
}

// ---------------------------------------------------------------------------
// Rule matching
// ---------------------------------------------------------------------------

// has reports whether list contains want or the wildcard "*".
func has(list []string, want string) bool {
	for _, v := range list {
		if v == "*" || v == want {
			return true
		}
	}
	return false
}

// AllowsVerb reports whether the rule grants the verb.
func (r Rule) AllowsVerb(verb string) bool { return has(r.Verbs, verb) }

// AllowsResource reports whether the rule covers group/resource. The core API
// group is the empty string "", so a rule must list "" or "*" to match it.
func (r Rule) AllowsResource(group, resource string) bool {
	return has(r.APIGroups, group) && has(r.Resources, resource)
}

// Allows reports whether the rule grants verb on group/resource.
func (r Rule) Allows(verb, group, resource string) bool {
	return r.AllowsVerb(verb) && r.AllowsResource(group, resource)
}

// TargetNames returns the resourceNames the rule is limited to, or all=true
// when it applies to every object of the resource (no resourceNames set, or a
// "*" among them).
func (r Rule) TargetNames() (names []string, all bool) {
	if len(r.ResourceNames) == 0 {
		return nil, true
	}
	for _, n := range r.ResourceNames {
		if n == "*" {
			return nil, true
		}
	}
	return r.ResourceNames, false
}
