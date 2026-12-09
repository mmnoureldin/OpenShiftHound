package analyzer

import "github.com/mmnoureldin/OpenShiftHound/internal/graph"

// tierZero marks the crown jewels — the nodes whose compromise means the whole
// cluster (and often the cloud account) is lost. BloodHound highlights these
// and measures how exposed they are, so "which paths reach Tier Zero" becomes
// the headline question. This pass runs last, after every node exists.
func (b *Builder) tierZero() {
	// cluster-admin and any ClusterRole that is cluster-admin-equivalent
	// (full * / * / * rule). Ensure the node exists first: escalate/bind edges
	// point at it even on clusters where we didn't collect the role itself.
	b.g.AddNode(graph.ClusterRoleID("cluster-admin"), graph.KindClusterRole, "cluster-admin", nil)
	b.g.MarkTierZero(graph.ClusterRoleID("cluster-admin"))
	for _, o := range b.col.Get("rbac.authorization.k8s.io", "clusterroles") {
		if clusterRoleIsAdmin(o) {
			b.g.MarkTierZero(graph.ClusterRoleID(name(o)))
		}
	}

	// system:masters is bound to cluster-admin by a client certificate and
	// cannot be revoked by RBAC; membership is total control.
	b.g.AddNode(graph.GroupID("system:masters"), graph.KindGroup, "system:masters", nil)
	b.g.MarkTierZero(graph.GroupID("system:masters"))

	// Every node: root on a node means kubelet credentials and every pod and
	// secret that lands there — treat node compromise as Tier Zero.
	for _, n := range b.nodeNames() {
		b.g.MarkTierZero(graph.NodeID(n))
	}

	// Cloud identities minted for the cluster: crossing into the cloud account.
	for _, o := range b.col.Get("cloudcredential.openshift.io", "credentialsrequests") {
		b.g.MarkTierZero(graph.CloudIdentityID(name(o)))
	}
}

// clusterRoleIsAdmin reports whether a ClusterRole has a rule granting every
// verb on every resource in every API group (i.e. it is as powerful as
// cluster-admin).
func clusterRoleIsAdmin(o Object) bool {
	for _, r := range slice(o, "rules") {
		if hasStar(strings_(r, "verbs")) && hasStar(strings_(r, "apiGroups")) && hasStar(strings_(r, "resources")) {
			return true
		}
	}
	return false
}

func hasStar(list []string) bool {
	for _, v := range list {
		if v == "*" {
			return true
		}
	}
	return false
}
