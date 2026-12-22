package graph

// This file holds analysis-time scoping: ways to prune a fully-built graph down
// to the part that matters for a question, without re-collecting. They mutate
// the graph in place and are meant to run just before WriteOpenGraph.
//
// All three share two ideas:
//   - adjacency: we build forward (start->ends) and reverse (end->starts) maps
//     once, then walk them with breadth-first search (BFS).
//   - retain: given the set of node IDs to keep, drop every other node and any
//     edge with an endpoint that's gone.

// severityRank orders the severities the annotate pass writes onto edges.
// Higher means more dangerous. An edge with no/unknown severity ranks as info.
var severityRank = map[string]int{
	"info":     0,
	"medium":   1,
	"high":     2,
	"critical": 3,
}

// SeverityKnown reports whether s is a severity threshold we understand, so the
// CLI can reject a typo before doing any work.
func SeverityKnown(s string) bool {
	_, ok := severityRank[s]
	return ok
}

func (n *Node) isTierZero() bool {
	return n.Properties[TierZeroProperty] == TierZeroValue
}

func edgeSeverity(e *Edge) string {
	if s, ok := e.Properties["severity"].(string); ok && s != "" {
		return s
	}
	return "info"
}

func (g *Graph) forwardAdj() map[string][]string {
	adj := make(map[string][]string, len(g.nodes))
	for _, e := range g.edges {
		adj[e.Start] = append(adj[e.Start], e.End)
	}
	return adj
}

func (g *Graph) reverseAdj() map[string][]string {
	adj := make(map[string][]string, len(g.nodes))
	for _, e := range g.edges {
		adj[e.End] = append(adj[e.End], e.Start)
	}
	return adj
}

// retain keeps only the nodes whose IDs are in keep, and only edges whose two
// endpoints both survive.
func (g *Graph) retain(keep map[string]bool) {
	for id := range g.nodes {
		if !keep[id] {
			delete(g.nodes, id)
		}
	}
	for key, e := range g.edges {
		if !keep[e.Start] || !keep[e.End] {
			delete(g.edges, key)
		}
	}
}

// FocusNamespaces narrows the graph to one or more projects: it keeps every
// node in those namespaces, everything those nodes can reach by following edges
// up to and including the first Tier Zero node on each path (so "project X can
// reach cluster-admin" survives, but the whole post-admin world does not), plus
// the direct predecessors of the focus nodes (who can act on the project).
//
// It returns the number of focus (seed) nodes found, for logging.
func (g *Graph) FocusNamespaces(namespaces []string) int {
	focus := make(map[string]bool, len(namespaces))
	for _, ns := range namespaces {
		focus[ns] = true
	}

	seed := map[string]bool{}
	for id, n := range g.nodes {
		if ns, ok := n.Properties["namespace"].(string); ok && focus[ns] {
			seed[id] = true
		}
	}

	fwd := g.forwardAdj()
	keep := map[string]bool{}

	// Forward BFS from the seeds. We stop expanding when we reach a Tier Zero
	// node that isn't itself a seed: reaching it is the finding, and expanding
	// past cluster-admin would pull in essentially everything.
	queue := make([]string, 0, len(seed))
	for id := range seed {
		queue = append(queue, id)
	}
	for len(queue) > 0 {
		id := queue[0]
		queue = queue[1:]
		if keep[id] {
			continue
		}
		keep[id] = true
		if n, ok := g.nodes[id]; ok && n.isTierZero() && !seed[id] {
			continue // keep it, but don't expand beyond it
		}
		queue = append(queue, fwd[id]...)
	}

	// Backward one hop: whoever points straight at a focus node.
	rev := g.reverseAdj()
	for id := range seed {
		for _, p := range rev[id] {
			keep[p] = true
		}
	}

	g.retain(keep)
	return len(seed)
}

// TierZeroOnly keeps only the Tier Zero nodes and every node from which a Tier
// Zero node is reachable — i.e. the nodes that sit on an attack path to the
// crown jewels. It returns the number of Tier Zero nodes found.
func (g *Graph) TierZeroOnly() int {
	rev := g.reverseAdj()
	keep := map[string]bool{}

	var queue []string
	tz := 0
	for id, n := range g.nodes {
		if n.isTierZero() {
			queue = append(queue, id)
			tz++
		}
	}
	// Reverse BFS: start at the targets, walk edges backwards to their sources.
	for len(queue) > 0 {
		id := queue[0]
		queue = queue[1:]
		if keep[id] {
			continue
		}
		keep[id] = true
		queue = append(queue, rev[id]...)
	}

	g.retain(keep)
	return tz
}

// MinSeverity drops every edge below the given threshold severity, then drops
// nodes left with no edges at all (orphans) — except Tier Zero nodes, which stay
// visible even when isolated. threshold must be one SeverityKnown accepts.
// Returns how many edges were removed.
func (g *Graph) MinSeverity(threshold string) int {
	min := severityRank[threshold]
	removed := 0
	for key, e := range g.edges {
		if severityRank[edgeSeverity(e)] < min {
			delete(g.edges, key)
			removed++
		}
	}
	// Remove now-orphaned nodes, keeping crown jewels.
	incident := map[string]bool{}
	for _, e := range g.edges {
		incident[e.Start] = true
		incident[e.End] = true
	}
	for id, n := range g.nodes {
		if !incident[id] && !n.isTierZero() {
			delete(g.nodes, id)
		}
	}
	return removed
}
