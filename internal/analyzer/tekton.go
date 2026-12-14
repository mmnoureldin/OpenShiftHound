package analyzer

import "github.com/mmnoureldin/OpenShiftHound/internal/graph"

// tekton models the OpenShift Pipelines (Tekton) SCC path. The Tekton operator
// runs pipeline workloads under a per-namespace "pipeline" ServiceAccount and
// attaches an SCC to it — pipelines-scc by default. A namespace annotation,
// operator.tekton.dev/scc, can request a MORE permissive SCC (e.g. privileged)
// for that namespace's Tekton workloads, subject to the operator's maxAllowed
// ceiling. So whoever can create/modify a namespace and run a Tekton PipelineRun
// can obtain a privileged workload.
//
// We plug this into the existing SCC machinery: the pipeline SA gets a
// CanUseSCC edge to whichever SCC applies (default, or the namespace override),
// and if that SCC is node-escaping the existing SCC -> Node edge completes the
// path. We only touch namespaces that actually use Tekton (a run exists, or the
// override annotation is set) to avoid inventing a pipeline SA everywhere.
func (b *Builder) tekton() {
	defaultSCC := b.tektonDefaultSCC()

	// Namespaces that use Tekton.
	nsUsed := map[string]bool{}
	for _, res := range []string{"pipelineruns", "taskruns"} {
		for _, o := range b.col.Get("tekton.dev", res) {
			if ns := namespace(o); ns != "" {
				nsUsed[ns] = true
			}
		}
	}
	// Namespace-level SCC overrides via annotation.
	override := map[string]string{}
	for _, group := range [][2]string{{"", "namespaces"}, {"project.openshift.io", "projects"}} {
		for _, o := range b.col.Get(group[0], group[1]) {
			if scc := annotation(o, "operator.tekton.dev/scc"); scc != "" {
				override[name(o)] = scc
				nsUsed[name(o)] = true
			}
		}
	}

	for ns := range nsUsed {
		scc := defaultSCC
		if o, ok := override[ns]; ok {
			scc = o
			// Record the override on the namespace node for visibility.
			b.g.AddNode(graph.NamespaceID(ns), graph.KindNamespace, ns, map[string]any{
				"tekton_scc_override": o,
			})
		}
		if scc == "" {
			continue
		}
		// The per-namespace pipeline service account.
		saID := graph.ServiceAccountID(ns, "pipeline")
		b.g.AddNode(saID, graph.KindServiceAccount, graph.SAUsername(ns, "pipeline"),
			map[string]any{"namespace": ns, "saname": "pipeline", "tekton": true})
		b.contains(ns, saID)
		b.g.AddNode(graph.SCCID(scc), graph.KindSCC, scc, nil)
		b.g.AddEdge(saID, graph.SCCID(scc), graph.EdgeCanUseSCC,
			map[string]any{"via": "tekton pipeline SA"})
	}
}

// tektonDefaultSCC returns the default SCC the Tekton operator attaches to
// workload SAs, from TektonConfig, defaulting to pipelines-scc.
func (b *Builder) tektonDefaultSCC() string {
	for _, o := range b.col.Get("operator.tekton.dev", "tektonconfigs") {
		if scc := str(o, "spec", "platforms", "openshift", "scc", "default"); scc != "" {
			return scc
		}
	}
	// Only assume the Tekton default when Tekton is actually present.
	if len(b.col.Get("operator.tekton.dev", "tektonconfigs")) > 0 ||
		len(b.col.Get("tekton.dev", "pipelineruns")) > 0 {
		return "pipelines-scc"
	}
	return ""
}
