package analyzer

import (
	"log/slog"

	"github.com/mmnoureldin/OpenShiftHound/internal/graph"
	"github.com/mmnoureldin/OpenShiftHound/internal/rbac"
)

// Builder carries the loaded collection and the graph being built across the
// analysis passes. Each pass is a method in its own file:
//
//	structural.go  Phase 1  nodes and structure (who/what exists, runs-as, membership)
//	rbac.go        Phase 2  RBAC: effective permissions and abuse edges
//	scc.go         Phase 3  SCC usage and node-escape
//	openshift.go   Phase 4  builds, images, operators, node config, cloud creds
//	tierzero.go    Phase 4  mark the crown jewels
//
// Passes run in order and only add to the graph, so a later pass can rely on
// nodes an earlier one created (e.g. SCC edges point at ServiceAccount nodes
// the structural pass already made).
type Builder struct {
	col *Collection
	g   *graph.Graph
	log *slog.Logger
	inv *inventory  // shared lookups (namespaces, SAs, secrets...) built once
	ix  *rbac.Index // the RBAC index, built in the rbac pass and reused by scc/openshift
}

// Analyze builds the full attack graph from a loaded collection.
func Analyze(col *Collection, log *slog.Logger) *graph.Graph {
	if log == nil {
		log = slog.Default()
	}
	b := &Builder{col: col, g: graph.New(), log: log, inv: buildInventory(col)}

	b.structural()            // Phase 1
	b.rbac()                  // Phase 2
	b.scc()                   // Phase 3
	b.openshift()             // Phase 4
	b.exposure()              // Routes -> Services -> Pods (external reachability)
	b.admission()             // Kyverno / ValidatingAdmissionPolicy coverage
	b.extras()                // ConfigMap findings, webhook and identity-provider inventory
	b.tekton()                // OpenShift Pipelines SCC path
	b.workloads()             // workload controllers -> their service accounts
	b.imagePull()             // ImageStream -> workloads/pods that run it (poisoning blast radius)
	b.network()               // NetworkPolicy isolation posture
	b.hardcodedSecrets()      // credentials embedded in workload env/args
	b.historicalSecrets()     // same, in retained revisions (ReplicaSets, etc.)
	b.dangling()              // dangling RBAC/SCC references to absent SAs/projects
	b.tierZero()              // Phase 4
	b.annotate()              // attach oc verification commands to every edge/finding
	b.relationshipSummaries() // inbound/outbound summaries on every node (Entity Panel)

	return b.g
}
