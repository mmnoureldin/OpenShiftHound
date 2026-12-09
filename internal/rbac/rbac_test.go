package rbac

import "testing"

func TestRuleMatching(t *testing.T) {
	r := Rule{APIGroups: []string{""}, Resources: []string{"secrets"}, Verbs: []string{"get", "list"}}
	if !r.Allows("get", "", "secrets") {
		t.Error("should allow get secrets in core group")
	}
	if r.Allows("get", "apps", "secrets") {
		t.Error("should not match a different api group")
	}
	if r.Allows("delete", "", "secrets") {
		t.Error("should not allow a verb it lacks")
	}

	wild := Rule{APIGroups: []string{"*"}, Resources: []string{"*"}, Verbs: []string{"*"}}
	if !wild.Allows("delete", "anything", "whatever") {
		t.Error("wildcard rule should allow anything")
	}
}

func TestTargetNames(t *testing.T) {
	if _, all := (Rule{}).TargetNames(); !all {
		t.Error("no resourceNames should mean all")
	}
	if names, all := (Rule{ResourceNames: []string{"a", "b"}}).TargetNames(); all || len(names) != 2 {
		t.Errorf("got names=%v all=%v", names, all)
	}
	if _, all := (Rule{ResourceNames: []string{"*"}}).TargetNames(); !all {
		t.Error("a * among resourceNames should mean all")
	}
}

func TestGrantsResolution(t *testing.T) {
	ix := NewIndex()
	ix.AddRole(Role{Name: "reader", Cluster: true, Rules: []Rule{
		{APIGroups: []string{""}, Resources: []string{"secrets"}, Verbs: []string{"get"}},
	}})
	ix.AddRole(Role{Name: "local", Namespace: "ci", Rules: []Rule{
		{APIGroups: []string{""}, Resources: []string{"pods"}, Verbs: []string{"create"}},
	}})
	// Cluster-wide: group devs -> reader
	ix.AddBinding(Binding{RoleKind: "ClusterRole", RoleName: "reader",
		Subjects: []Subject{{Kind: "Group", Name: "devs"}}})
	// Namespaced: user alice -> reader (ClusterRole), scoped to ci
	ix.AddBinding(Binding{Namespace: "ci", RoleKind: "ClusterRole", RoleName: "reader",
		Subjects: []Subject{{Kind: "User", Name: "alice"}}})
	// Namespaced: SA builder -> local Role
	ix.AddBinding(Binding{Namespace: "ci", RoleKind: "Role", RoleName: "local",
		Subjects: []Subject{{Kind: "ServiceAccount", Name: "builder"}}})
	// Dangling: points at a role we don't have -> skipped
	ix.AddBinding(Binding{RoleKind: "ClusterRole", RoleName: "ghost",
		Subjects: []Subject{{Kind: "User", Name: "nobody"}}})

	grants := ix.Grants()
	if len(grants) != 3 {
		t.Fatalf("expected 3 grants, got %d", len(grants))
	}

	// Find alice's grant and check it is scoped to ci.
	var found bool
	for _, g := range grants {
		if g.Subject.Name == "alice" {
			found = true
			if g.ScopeNamespace != "ci" {
				t.Errorf("alice grant scope = %q, want ci", g.ScopeNamespace)
			}
			if !g.Rule.Allows("get", "", "secrets") {
				t.Error("alice should have the reader rule")
			}
		}
		if g.Subject.Name == "devs" && g.ScopeNamespace != "" {
			t.Errorf("devs (ClusterRoleBinding) scope = %q, want cluster-wide", g.ScopeNamespace)
		}
	}
	if !found {
		t.Error("alice grant missing")
	}
}
