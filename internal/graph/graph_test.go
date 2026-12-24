package graph

import (
	"encoding/json"
	"os"
	"path/filepath"
	"testing"
)

func TestAddNodeMergesKindsAndProps(t *testing.T) {
	g := New()
	// First pass: basic kind.
	g.AddNode("osh:sa:ci/builder", KindServiceAccount, "system:serviceaccount:ci:builder", map[string]any{"namespace": "ci"})
	// Second pass: enrich the same node (not a duplicate).
	g.AddNode("osh:sa:ci/builder", "", "", map[string]any{"tier": "zero"})

	if len(g.Nodes()) != 1 {
		t.Fatalf("expected 1 node after re-add, got %d", len(g.Nodes()))
	}
	n := g.Nodes()[0]
	if n.Properties["namespace"] != "ci" || n.Properties["tier"] != "zero" {
		t.Errorf("properties not merged: %+v", n.Properties)
	}
	// OSHBase plus the service account kind.
	if len(n.Kinds) != 2 || n.Kinds[0] != KindBase {
		t.Errorf("unexpected kinds: %v", n.Kinds)
	}
}

func TestAddEdgeDedupAndSelfEdge(t *testing.T) {
	g := New()
	g.AddEdge("a", "b", EdgeMemberOf, nil)
	g.AddEdge("a", "b", EdgeMemberOf, nil) // duplicate
	g.AddEdge("a", "a", EdgeMemberOf, nil) // self-edge, dropped
	g.AddEdge("", "b", EdgeMemberOf, nil)  // missing endpoint, dropped
	if len(g.Edges()) != 1 {
		t.Fatalf("expected 1 edge, got %d: %+v", len(g.Edges()), g.Edges())
	}
}

func TestWriteOpenGraph(t *testing.T) {
	g := New()
	g.AddNode("osh:user:alice", KindUser, "alice", nil)
	g.AddNode("osh:group:admins", KindGroup, "admins", nil)
	g.AddEdge("osh:user:alice", "osh:group:admins", EdgeMemberOf, nil)
	g.MarkTierZero("osh:group:admins")

	path := filepath.Join(t.TempDir(), "graph.json")
	if err := g.WriteOpenGraph(path); err != nil {
		t.Fatal(err)
	}

	var doc struct {
		Metadata struct {
			SourceKind string `json:"source_kind"`
		} `json:"metadata"`
		Graph struct {
			Nodes []struct {
				ID         string         `json:"id"`
				Kinds      []string       `json:"kinds"`
				Properties map[string]any `json:"properties"`
			} `json:"nodes"`
			Edges []struct {
				Start struct {
					Value   string `json:"value"`
					MatchBy string `json:"match_by"`
				} `json:"start"`
				End  struct{ Value string } `json:"end"`
				Kind string                 `json:"kind"`
			} `json:"edges"`
		} `json:"graph"`
	}
	b, _ := os.ReadFile(path)
	if err := json.Unmarshal(b, &doc); err != nil {
		t.Fatalf("output is not valid JSON: %v\n%s", err, b)
	}
	if doc.Metadata.SourceKind != KindBase {
		t.Errorf("source_kind = %q", doc.Metadata.SourceKind)
	}
	if len(doc.Graph.Nodes) != 2 || len(doc.Graph.Edges) != 1 {
		t.Fatalf("nodes=%d edges=%d, want 2/1", len(doc.Graph.Nodes), len(doc.Graph.Edges))
	}
	if doc.Graph.Edges[0].Kind != EdgeMemberOf || doc.Graph.Edges[0].Start.MatchBy != "id" {
		t.Errorf("unexpected edge: %+v", doc.Graph.Edges[0])
	}
	// admins is nodes[0] after sorting ("osh:group:" < "osh:user:"); check its tag.
	if doc.Graph.Nodes[0].Properties[TierZeroProperty] != TierZeroValue {
		t.Errorf("tier zero tag missing: %+v", doc.Graph.Nodes[0].Properties)
	}
}

func TestParseSAUsername(t *testing.T) {
	id, ok := ParseSAUsername("system:serviceaccount:ci:builder")
	if !ok || id != ServiceAccountID("ci", "builder") {
		t.Errorf("got %q ok=%v", id, ok)
	}
	if _, ok := ParseSAUsername("alice"); ok {
		t.Error("plain username should not parse as SA")
	}
}

func TestDisplayKindsBaseLast(t *testing.T) {
	got := displayKinds([]string{"OSHBase", "OSHPod"})
	if len(got) != 2 || got[0] != "OSHPod" || got[1] != "OSHBase" {
		t.Errorf("displayKinds = %v, want [OSHPod OSHBase]", got)
	}
}
