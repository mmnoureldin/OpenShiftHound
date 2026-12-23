package graph

import "sort"

// Node is one vertex of the attack graph.
type Node struct {
	ID         string
	Kinds      []string       // e.g. ["OSHBase", "OSHServiceAccount"]
	Properties map[string]any // displayname, namespace, flags the UI/queries use
}

// Edge is a directed relationship from one node to another.
type Edge struct {
	Start      string
	End        string
	Kind       string
	Properties map[string]any
}

// Graph collects nodes and edges while the analyzer runs.
//
// Nodes are kept in a map keyed by ID so repeated AddNode calls for the same
// object merge instead of duplicating. Edges are kept in a set keyed by
// (start,kind,end) so the same relationship found twice appears once.
type Graph struct {
	nodes map[string]*Node
	edges map[string]*Edge
}

// New returns an empty graph.
func New() *Graph {
	return &Graph{nodes: map[string]*Node{}, edges: map[string]*Edge{}}
}

// AddNode creates the node if new, or enriches it if it already exists.
//
// "Enriches" matters: Phase 1 might add a ServiceAccount with just its name,
// and a later pass might learn it is Tier Zero. Calling AddNode again with the
// extra kind/properties merges them rather than overwriting. This lets each
// analysis pass stay independent and still build one coherent node.
//
// GO NOTE: map values that are pointers (*Node) can be mutated in place; if we
// stored Node (not *Node) we'd have to read, modify and write back.
func (g *Graph) AddNode(id, kind, displayName string, props map[string]any) *Node {
	n, ok := g.nodes[id]
	if !ok {
		n = &Node{ID: id, Properties: map[string]any{}}
		g.nodes[id] = n
		g.addKind(n, KindBase) // every node is also OSHBase
	}
	if kind != "" {
		g.addKind(n, kind)
	}
	if displayName != "" {
		// Don't clobber an existing, more specific display name. BloodHound's
		// OpenGraph uses the "name" property for the node label and for search,
		// so set that; keep "displayname" too for tools that read it.
		if _, set := n.Properties["name"]; !set {
			n.Properties["name"] = displayName
			n.Properties["displayname"] = displayName
		}
	}
	for k, v := range props {
		n.Properties[k] = v
	}
	return n
}

// Has reports whether a node with this ID already exists. Useful when an edge
// should only be drawn to objects we actually collected.
func (g *Graph) Has(id string) bool {
	_, ok := g.nodes[id]
	return ok
}

// MarkTierZero tags a node as a crown-jewel target.
func (g *Graph) MarkTierZero(id string) {
	if n, ok := g.nodes[id]; ok {
		n.Properties[TierZeroProperty] = TierZeroValue
	}
}

// AddEdge records a relationship. start and end are node IDs; the nodes need
// not exist yet (the analyzer may add them later), but see EnsureEndpoints.
func (g *Graph) AddEdge(start, end, kind string, props map[string]any) {
	if start == "" || end == "" || start == end {
		return // a self-edge or a missing endpoint is never useful here
	}
	key := start + "\x00" + kind + "\x00" + end
	e, ok := g.edges[key]
	if !ok {
		e = &Edge{Start: start, End: end, Kind: kind, Properties: map[string]any{}}
		g.edges[key] = e
	}
	for k, v := range props {
		e.Properties[k] = v
	}
}

// addKind appends a kind if not already present (kinds are a small set, so a
// linear check is fine and keeps order stable).
func (g *Graph) addKind(n *Node, kind string) {
	for _, k := range n.Kinds {
		if k == kind {
			return
		}
	}
	n.Kinds = append(n.Kinds, kind)
}

// Nodes returns all nodes, sorted by ID for deterministic output (so two runs
// over the same data produce byte-identical files, which makes diffs and tests
// meaningful).
func (g *Graph) Nodes() []*Node {
	out := make([]*Node, 0, len(g.nodes))
	for _, n := range g.nodes {
		out = append(out, n)
	}
	sort.Slice(out, func(i, j int) bool { return out[i].ID < out[j].ID })
	return out
}

// Edges returns all edges, sorted for deterministic output.
func (g *Graph) Edges() []*Edge {
	out := make([]*Edge, 0, len(g.edges))
	for _, e := range g.edges {
		out = append(out, e)
	}
	sort.Slice(out, func(i, j int) bool {
		if out[i].Start != out[j].Start {
			return out[i].Start < out[j].Start
		}
		if out[i].Kind != out[j].Kind {
			return out[i].Kind < out[j].Kind
		}
		return out[i].End < out[j].End
	})
	return out
}

// Stats counts nodes and edges per kind, for the run summary.
func (g *Graph) Stats() (nodesByKind, edgesByKind map[string]int) {
	nodesByKind, edgesByKind = map[string]int{}, map[string]int{}
	for _, n := range g.nodes {
		for _, k := range n.Kinds {
			if k != KindBase {
				nodesByKind[k]++
			}
		}
	}
	for _, e := range g.edges {
		edgesByKind[e.Kind]++
	}
	return nodesByKind, edgesByKind
}
