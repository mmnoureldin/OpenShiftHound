package analyzer

// relsummary.go annotates every node with a human-readable summary of its
// inbound and outbound relationships, stored as node properties. BloodHound's
// Entity Panel shows these under Object Information for any node — our closest
// equivalent to the AD "Inbound/Outbound Object Control" sections, since those
// built-in panes are not available to custom OpenGraph kinds.
//
// For navigation (clickable related nodes) use right-click -> Expand or the
// per-edge saved queries; this pass just makes the counts visible in the panel.

import (
	"sort"
	"strings"
)

// relationshipSummaries sets outbound_access / inbound_access (readable strings)
// and outbound_count / inbound_count on every node.
func (b *Builder) relationshipSummaries() {
	type counts map[string]int
	out := map[string]counts{}
	in := map[string]counts{}

	for _, e := range b.g.Edges() {
		kind := strings.TrimPrefix(e.Kind, "OSH")
		if out[e.Start] == nil {
			out[e.Start] = counts{}
		}
		out[e.Start][kind]++
		if in[e.End] == nil {
			in[e.End] = counts{}
		}
		in[e.End][kind]++
	}

	summarize := func(c counts) (string, int) {
		if len(c) == 0 {
			return "", 0
		}
		kinds := make([]string, 0, len(c))
		for k := range c {
			kinds = append(kinds, k)
		}
		sort.Strings(kinds)
		var parts []string
		total := 0
		for _, k := range kinds {
			n := c[k]
			total += n
			if n == 1 {
				parts = append(parts, k)
			} else {
				parts = append(parts, k+" x"+itoaLocal(n))
			}
		}
		return strings.Join(parts, "; "), total
	}

	for _, n := range b.g.Nodes() {
		if n.Properties == nil {
			continue
		}
		if s, total := summarize(out[n.ID]); total > 0 {
			n.Properties["outbound_access"] = s
			n.Properties["outbound_count"] = total
		}
		if s, total := summarize(in[n.ID]); total > 0 {
			n.Properties["inbound_access"] = s
			n.Properties["inbound_count"] = total
		}
	}
}
