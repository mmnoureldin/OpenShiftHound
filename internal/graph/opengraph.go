package graph

import (
	"encoding/json"
	"os"
)

// opengraph.go writes the graph as BloodHound OpenGraph JSON.
//
// FORMAT (BloodHound CE v8+ "generic" / OpenGraph ingest)
//
//	{
//	  "metadata": { "source_kind": "OSHBase" },
//	  "graph": {
//	    "nodes": [ { "id": "...", "kinds": ["OSHBase","OSHUser"], "properties": {...} } ],
//	    "edges": [ { "start": {"value":"...","match_by":"id"},
//	                 "end":   {"value":"...","match_by":"id"},
//	                 "kind": "OSHMemberOf", "properties": {} } ]
//	  }
//	}
//
// You upload the file in BloodHound under Administration -> File Ingest.
//
// NOTE ON THE SCHEMA: OpenGraph is young and the exact field names have shifted
// between BloodHound releases. This writer targets the v8 generic ingest shape.
// If a future BloodHound rejects it, the only thing to adjust is the small set
// of structs below; the graph model and the analyzer stay the same. Always
// check the current OpenGraph docs for your BloodHound version.

type ogDoc struct {
	Metadata ogMeta `json:"metadata"`
	Graph    ogBody `json:"graph"`
}

type ogMeta struct {
	// SourceKind labels the whole dataset so BloodHound can manage (and later
	// delete/re-ingest) everything this collector produced as a unit.
	SourceKind string `json:"source_kind"`
}

type ogBody struct {
	Nodes []ogNode `json:"nodes"`
	Edges []ogEdge `json:"edges"`
}

type ogNode struct {
	ID         string         `json:"id"`
	Kinds      []string       `json:"kinds"`
	Properties map[string]any `json:"properties"`
}

type ogRef struct {
	Value   string `json:"value"`
	MatchBy string `json:"match_by"` // "id": match the node whose id field equals Value
}

type ogEdge struct {
	Start      ogRef          `json:"start"`
	End        ogRef          `json:"end"`
	Kind       string         `json:"kind"`
	Properties map[string]any `json:"properties,omitempty"`
}

// WriteOpenGraph serialises the graph to path as OpenGraph JSON.
func (g *Graph) WriteOpenGraph(path string) error {
	doc := ogDoc{Metadata: ogMeta{SourceKind: KindBase}}

	for _, n := range g.Nodes() {
		doc.Graph.Nodes = append(doc.Graph.Nodes, ogNode{
			ID: n.ID, Kinds: displayKinds(n.Kinds), Properties: n.Properties,
		})
	}
	for _, e := range g.Edges() {
		doc.Graph.Edges = append(doc.Graph.Edges, ogEdge{
			Start:      ogRef{Value: e.Start, MatchBy: "id"},
			End:        ogRef{Value: e.End, MatchBy: "id"},
			Kind:       e.Kind,
			Properties: e.Properties,
		})
	}

	b, err := json.MarshalIndent(doc, "", "  ")
	if err != nil {
		return err
	}
	// 0600: the graph reveals the cluster's weaknesses; keep it owner-only.
	return os.WriteFile(path, append(b, '\n'), 0o600)
}

// displayKinds orders a node's kinds for OpenGraph output so the SPECIFIC kind
// comes first and KindBase (OSHBase) comes last. BloodHound draws a node's icon
// from its first kind; with OSHBase first, every node rendered in the Cypher
// canvas fell back to the icon-less OSHBase. OSHBase stays present (last) so
// "MATCH (n:OSHBase)" still selects the whole dataset.
func displayKinds(kinds []string) []string {
	out := make([]string, 0, len(kinds))
	hasBase := false
	for _, k := range kinds {
		if k == KindBase {
			hasBase = true
			continue
		}
		out = append(out, k)
	}
	if hasBase {
		out = append(out, KindBase)
	}
	return out
}
