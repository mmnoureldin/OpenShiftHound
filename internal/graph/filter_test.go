package graph

import "testing"

// buildScopeGraph makes a small graph:
//
//	user --CanImpersonate--> sa(ci) --CanEscalate--> clusteradmin [TierZero]
//	outsider --CanReach(info)--> sa(ci)
//	sa(dev) --CanReadSecret(high)--> secret(dev)
//
// It exercises focus (project ci), tier-zero reachability, and severity.
func buildScopeGraph() *Graph {
	g := New()
	g.AddNode("user:alice", KindUser, "alice", nil)
	g.AddNode("sa:ci", KindServiceAccount, "ci-sa", map[string]any{"namespace": "ci"})
	g.AddNode("cadmin", KindClusterRole, "cluster-admin", nil)
	g.AddNode("outsider", KindUser, "outsider", map[string]any{"namespace": "other"})
	g.AddNode("sa:dev", KindServiceAccount, "dev-sa", map[string]any{"namespace": "dev"})
	g.AddNode("secret:dev", KindSecret, "dev-secret", map[string]any{"namespace": "dev"})
	g.MarkTierZero("cadmin")

	g.AddEdge("user:alice", "sa:ci", "OSHCanImpersonate", map[string]any{"severity": "high"})
	g.AddEdge("sa:ci", "cadmin", "OSHCanEscalate", map[string]any{"severity": "critical"})
	g.AddEdge("outsider", "sa:ci", "OSHCanReach", map[string]any{"severity": "info"})
	g.AddEdge("sa:dev", "secret:dev", "OSHCanReadSecret", map[string]any{"severity": "high"})
	return g
}

func ids(g *Graph) map[string]bool {
	out := map[string]bool{}
	for _, n := range g.Nodes() {
		out[n.ID] = true
	}
	return out
}

func TestFocusNamespaces(t *testing.T) {
	g := buildScopeGraph()
	g.FocusNamespaces([]string{"ci"})
	got := ids(g)

	// Kept: sa:ci (seed), cadmin (reachable TierZero), user:alice + outsider
	// (direct predecessors). Dropped: the unrelated dev project.
	for _, want := range []string{"sa:ci", "cadmin", "user:alice", "outsider"} {
		if !got[want] {
			t.Errorf("focus dropped %s", want)
		}
	}
	if got["sa:dev"] || got["secret:dev"] {
		t.Errorf("focus kept unrelated dev nodes: %v", got)
	}
}

func TestTierZeroOnly(t *testing.T) {
	g := buildScopeGraph()
	g.TierZeroOnly()
	got := ids(g)

	// Nodes on a path to cluster-admin stay; the dev branch (no TierZero) goes.
	for _, want := range []string{"cadmin", "sa:ci", "user:alice", "outsider"} {
		if !got[want] {
			t.Errorf("tier-zero-only dropped %s", want)
		}
	}
	if got["sa:dev"] || got["secret:dev"] {
		t.Errorf("tier-zero-only kept non-reaching nodes: %v", got)
	}
}

func TestMinSeverity(t *testing.T) {
	g := buildScopeGraph()
	removed := g.MinSeverity("high")
	if removed != 1 { // only the info edge (outsider->sa:ci) is below high
		t.Fatalf("removed = %d, want 1", removed)
	}
	for _, e := range g.Edges() {
		if e.Kind == "OSHCanReach" {
			t.Errorf("info edge survived min-severity high")
		}
	}
	// cluster-admin is Tier Zero and must stay even if it were orphaned.
	if !ids(g)["cadmin"] {
		t.Errorf("min-severity dropped a Tier Zero node")
	}
}
