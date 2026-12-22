package analyzer

import (
	"k8s.io/apimachinery/pkg/apis/meta/v1/unstructured"

	"github.com/mmnoureldin/OpenShiftHound/internal/graph"
)

// structural builds the Phase 1 graph: one node per real object, plus the
// relationships that don't depend on RBAC — namespace membership, which
// identity a pod runs as, where it runs, which secrets it mounts, and explicit
// group membership. Everything here is read straight off the objects.
func (b *Builder) structural() {
	b.namespaces()
	b.serviceAccounts()
	b.usersGroupsIdentities()
	b.nodes()
	b.sccNodes()
	b.secretNodes()
	b.roleNodes()
	b.pods()
}

func (b *Builder) namespaces() {
	// Namespaces and OpenShift Projects both describe the same boundary; add
	// a node for each name seen from either source.
	for _, o := range b.col.Get("", "namespaces") {
		b.g.AddNode(graph.NamespaceID(name(o)), graph.KindNamespace, name(o), nil)
	}
	for _, o := range b.col.Get("project.openshift.io", "projects") {
		n := b.g.AddNode(graph.NamespaceID(name(o)), graph.KindNamespace, name(o), nil)
		if req := annotation(o, "openshift.io/requester"); req != "" {
			n.Properties["requester"] = req // who created the project
		}
	}
}

func (b *Builder) serviceAccounts() {
	for _, o := range b.col.Get("", "serviceaccounts") {
		ns, nm := namespace(o), name(o)
		id := graph.ServiceAccountID(ns, nm)
		b.g.AddNode(id, graph.KindServiceAccount, graph.SAUsername(ns, nm), map[string]any{
			"namespace": ns,
			"saname":    nm,
		})
		b.contains(ns, id)
	}
}

func (b *Builder) usersGroupsIdentities() {
	for _, o := range b.col.Get("user.openshift.io", "users") {
		uid := graph.UserID(name(o))
		b.g.AddNode(uid, graph.KindUser, name(o), nil)
		// A User lists the identities (IdP accounts) that map to it...
		for _, idn := range strings_(o, "identities") {
			b.g.AddNode(graph.IdentityID(idn), graph.KindIdentity, idn, nil)
			b.g.AddEdge(uid, graph.IdentityID(idn), graph.EdgeHasIdentity, nil)
		}
		// ...and may list the groups it belongs to.
		for _, grp := range strings_(o, "groups") {
			b.g.AddNode(graph.GroupID(grp), graph.KindGroup, grp, nil)
			b.g.AddEdge(uid, graph.GroupID(grp), graph.EdgeMemberOf, nil)
		}
	}

	for _, o := range b.col.Get("user.openshift.io", "groups") {
		gid := graph.GroupID(name(o))
		b.g.AddNode(gid, graph.KindGroup, name(o), nil)
		// A Group lists its member usernames.
		for _, member := range strings_(o, "users") {
			uid := graph.UserID(member)
			b.g.AddNode(uid, graph.KindUser, member, nil)
			b.g.AddEdge(uid, gid, graph.EdgeMemberOf, nil)
		}
	}

	for _, o := range b.col.Get("user.openshift.io", "identities") {
		iid := graph.IdentityID(name(o))
		b.g.AddNode(iid, graph.KindIdentity, name(o), map[string]any{
			"provider":     str(o, "providerName"),
			"provideruser": str(o, "providerUserName"),
		})
		// The identity names the user it maps to; link it (edge dedups with
		// the User->Identity edge above).
		if u := str(o, "user", "name"); u != "" {
			b.g.AddNode(graph.UserID(u), graph.KindUser, u, nil)
			b.g.AddEdge(graph.UserID(u), iid, graph.EdgeHasIdentity, nil)
		}
	}
}

func (b *Builder) nodes() {
	for _, o := range b.col.Get("", "nodes") {
		b.g.AddNode(graph.NodeID(name(o)), graph.KindNode, name(o), nil)
	}
}

func (b *Builder) sccNodes() {
	for _, o := range b.col.Get("security.openshift.io", "securitycontextconstraints") {
		// Capture the privilege-granting flags now; the SCC pass (Phase 3)
		// reads them to decide which usages mean node escape.
		priority, _, _ := unstructured.NestedInt64(o, "priority")
		b.g.AddNode(graph.SCCID(name(o)), graph.KindSCC, name(o), map[string]any{
			"priority":          priority, // higher wins at admission among usable SCCs
			"allowprivileged":   boolField(o, "allowPrivilegedContainer"),
			"allowhostnetwork":  boolField(o, "allowHostNetwork"),
			"allowhostpid":      boolField(o, "allowHostPID"),
			"allowhostipc":      boolField(o, "allowHostIPC"),
			"allowhostdirmount": boolField(o, "allowHostDirVolumePlugin"),
			"runasuser":         str(o, "runAsUser", "type"),
		})
	}
}

func (b *Builder) secretNodes() {
	for _, o := range b.col.Get("", "secrets") {
		ns, nm := namespace(o), name(o)
		id := graph.SecretID(ns, nm)
		b.g.AddNode(id, graph.KindSecret, nm, map[string]any{
			"namespace":  ns,
			"secrettype": str(o, "type"),
		})
		b.contains(ns, id)
		// A service-account token secret belongs to an SA: whoever reads it
		// steals that identity. Link it so the RBAC pass can reason about it.
		if saName := annotation(o, "kubernetes.io/service-account.name"); saName != "" {
			b.g.AddEdge(id, graph.ServiceAccountID(ns, saName), graph.EdgeContains, map[string]any{"tokenfor": saName})
		}
	}
}

func (b *Builder) roleNodes() {
	for _, o := range b.col.Get("rbac.authorization.k8s.io", "clusterroles") {
		b.g.AddNode(graph.ClusterRoleID(name(o)), graph.KindClusterRole, name(o), nil)
	}
	for _, o := range b.col.Get("rbac.authorization.k8s.io", "roles") {
		ns, nm := namespace(o), name(o)
		b.g.AddNode(graph.RoleID(ns, nm), graph.KindRole, nm, map[string]any{"namespace": ns})
	}
}

func (b *Builder) pods() {
	for _, o := range b.col.Get("", "pods") {
		ns, nm := namespace(o), name(o)
		id := graph.PodID(ns, nm)

		sa := str(o, "spec", "serviceAccountName")
		if sa == "" {
			sa = str(o, "spec", "serviceAccount") // legacy field
		}
		if sa == "" {
			sa = "default"
		}
		props := map[string]any{
			"namespace":   ns,
			"hostpid":     boolField(o, "spec", "hostPID"),
			"hostnetwork": boolField(o, "spec", "hostNetwork"),
			"hostipc":     boolField(o, "spec", "hostIPC"),
			"scc":         annotation(o, "openshift.io/scc"), // the SCC that admitted this pod
			"privileged":  podHasPrivilegedContainer(o),
		}
		// Record the SA-token automount choice only when the pod sets it
		// explicitly; unset means it inherits the SA/default (usually on).
		if v, set := boolSet(o, "spec", "automountServiceAccountToken"); set {
			props["automounttoken"] = v
		}
		b.g.AddNode(id, graph.KindPod, nm, props)
		b.contains(ns, id)

		// Runs as a service account: the pod can use that SA's token.
		b.g.AddEdge(id, graph.ServiceAccountID(ns, sa), graph.EdgeRunsAs, nil)

		// Scheduled on a node.
		if nodeName := str(o, "spec", "nodeName"); nodeName != "" {
			b.g.AddNode(graph.NodeID(nodeName), graph.KindNode, nodeName, nil)
			b.g.AddEdge(id, graph.NodeID(nodeName), graph.EdgeScheduledOn, nil)
			// Blast radius: compromising the node yields this pod's SA token.
			b.g.AddEdge(graph.NodeID(nodeName), id, graph.EdgeHostsPod, nil)
		}

		b.podSecrets(o, ns, id)
	}
}

// podSecrets links a pod to the secrets it mounts or references — as a volume,
// a projected-volume source, an imagePullSecret, or an environment variable
// (env.valueFrom.secretKeyRef / envFrom.secretRef). Each edge records how the
// secret reaches the pod in its "via" property.
func (b *Builder) podSecrets(o Object, ns, podID string) {
	secret := func(name, via string) {
		if name != "" {
			b.g.AddEdge(podID, graph.SecretID(ns, name), graph.EdgeMountsSecret, map[string]any{"via": via})
		}
	}
	for _, v := range slice(o, "spec", "volumes") {
		secret(str(v, "secret", "secretName"), "volume")
		for _, src := range slice(v, "projected", "sources") {
			secret(str(src, "secret", "name"), "projected")
		}
	}
	for _, ips := range slice(o, "spec", "imagePullSecrets") {
		if s := str(ips, "name"); s != "" {
			b.g.AddEdge(podID, graph.SecretID(ns, s), graph.EdgeMountsSecret,
				map[string]any{"via": "imagePullSecret", "pullsecret": true})
		}
	}
	for _, c := range containersOf(o) {
		for _, e := range slice(c, "env") {
			secret(str(e, "valueFrom", "secretKeyRef", "name"), "env")
		}
		for _, ef := range slice(c, "envFrom") {
			secret(str(ef, "secretRef", "name"), "envFrom")
		}
	}
}

// configMapRefs returns the names of ConfigMaps a pod/template references, via a
// volume, a projected-volume source, or an environment variable.
func configMapRefs(o Object) []string {
	var out []string
	for _, v := range slice(o, "spec", "volumes") {
		if n := str(v, "configMap", "name"); n != "" {
			out = append(out, n)
		}
		for _, src := range slice(v, "projected", "sources") {
			if n := str(src, "configMap", "name"); n != "" {
				out = append(out, n)
			}
		}
	}
	for _, c := range containersOf(o) {
		for _, e := range slice(c, "env") {
			if n := str(e, "valueFrom", "configMapKeyRef", "name"); n != "" {
				out = append(out, n)
			}
		}
		for _, ef := range slice(c, "envFrom") {
			if n := str(ef, "configMapRef", "name"); n != "" {
				out = append(out, n)
			}
		}
	}
	return dedup(out)
}

// contains draws Namespace -> object, creating the namespace node if the
// namespace list wasn't collected (low-privilege runs).
func (b *Builder) contains(ns, childID string) {
	if ns == "" {
		return
	}
	b.g.AddNode(graph.NamespaceID(ns), graph.KindNamespace, ns, nil)
	b.g.AddEdge(graph.NamespaceID(ns), childID, graph.EdgeContains, nil)
}

// podHasPrivilegedContainer reports whether any container requests
// securityContext.privileged: true.
func podHasPrivilegedContainer(o Object) bool {
	for _, field := range [][]string{{"spec", "containers"}, {"spec", "initContainers"}} {
		for _, c := range slice(o, field...) {
			if boolField(c, "securityContext", "privileged") {
				return true
			}
		}
	}
	return false
}
