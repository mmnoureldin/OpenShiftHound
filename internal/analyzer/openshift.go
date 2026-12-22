package analyzer

import "github.com/mmnoureldin/OpenShiftHound/internal/graph"

// openshift is Phase 4: the attack paths that are specific to OpenShift's extra
// APIs — builds, the internal registry, operators (OLM), node configuration,
// admission webhooks and the bridge to cloud credentials.
func (b *Builder) openshift() {
	b.builds()
	b.imageStreams()
	b.operators()
	b.machineConfigs()
	b.webhooks()
	b.cloudCredentials()
}

// builds: Docker- and Custom-strategy builds run as privileged build pods, so
// the right to start such a build is a path to node compromise. We create a
// BuildConfig node (marking the dangerous strategies), connect it to the nodes
// it could escape to, and draw CanTriggerBuild from subjects who may start
// builds in its namespace.
func (b *Builder) builds() {
	dangerousBCByNS := map[string][]string{}
	nodeNames := b.nodeNames()
	for _, o := range b.col.Get("build.openshift.io", "buildconfigs") {
		ns, nm := namespace(o), name(o)
		strategy := str(o, "spec", "strategy", "type")
		dangerous := strategy == "Docker" || strategy == "Custom"
		id := graph.BuildConfigID(ns, nm)
		b.g.AddNode(id, graph.KindBuildConfig, nm, map[string]any{
			"namespace": ns, "strategy": strategy, "privilegedbuild": dangerous,
		})
		b.contains(ns, id)
		if dangerous {
			dangerousBCByNS[ns] = append(dangerousBCByNS[ns], nm)
			for _, n := range nodeNames {
				b.g.AddEdge(id, graph.NodeID(n), graph.EdgeCanEscapeToNode,
					map[string]any{"via": strategy + " build"})
			}
		}
	}

	// Who can start a build? create on build.openshift.io builds, or on the
	// buildconfigs/instantiate subresource.
	b.forGrants(func(subID, scope string, r rbacRule) {
		// Starting a build (create builds / buildconfigs/instantiate) OR editing
		// a BuildConfig (create/update/patch buildconfigs — which lets you change
		// its source or base image) both lead to running the build pod.
		start := r.AllowsVerb("create") &&
			(r.AllowsResource("build.openshift.io", "builds") ||
				r.AllowsResource("build.openshift.io", "buildconfigs/instantiate"))
		edit := (r.AllowsVerb("create") || r.AllowsVerb("update") || r.AllowsVerb("patch")) &&
			r.AllowsResource("build.openshift.io", "buildconfigs")
		if !start && !edit {
			return
		}
		for _, ns := range b.scopeNamespaces(scope) {
			for _, bc := range dangerousBCByNS[ns] {
				b.g.AddEdge(subID, graph.BuildConfigID(ns, bc), graph.EdgeCanTriggerBuild, nil)
			}
		}
	})
}

// imageStreams: pushing to an image stream lets an attacker poison an image
// that privileged workloads later run. We create ImageStream nodes and draw
// CanPushImage from subjects who may write image resources in the namespace.
func (b *Builder) imageStreams() {
	isByNS := map[string][]string{}
	for _, o := range b.col.Get("image.openshift.io", "imagestreams") {
		ns, nm := namespace(o), name(o)
		id := graph.ImageStreamID(ns, nm)
		b.g.AddNode(id, graph.KindImageStream, nm, map[string]any{"namespace": ns})
		b.contains(ns, id)
		isByNS[ns] = append(isByNS[ns], nm)
	}
	b.forGrants(func(subID, scope string, r rbacRule) {
		push := (r.AllowsVerb("create") || r.AllowsVerb("update")) &&
			(r.AllowsResource("image.openshift.io", "imagestreams") ||
				r.AllowsResource("image.openshift.io", "imagestreams/layers") ||
				r.AllowsResource("image.openshift.io", "imagestreamtags") ||
				r.AllowsResource("image.openshift.io", "imagestreammappings"))
		if !push {
			return
		}
		for _, ns := range b.scopeNamespaces(scope) {
			for _, is := range isByNS[ns] {
				b.g.AddEdge(subID, graph.ImageStreamID(ns, is), graph.EdgeCanPushImage, nil)
			}
		}
	})
}

// operators: creating a Subscription (or approving an InstallPlan) installs an
// operator whose service account is often cluster-admin-equivalent. We treat
// the ability to do so in a namespace as a step toward cluster-admin.
func (b *Builder) operators() {
	for _, o := range b.col.Get("operators.coreos.com", "subscriptions") {
		ns, nm := namespace(o), name(o)
		id := graph.OperatorID(ns, nm)
		b.g.AddNode(id, graph.KindOperator, nm, map[string]any{
			"namespace": ns, "package": str(o, "spec", "name"), "channel": str(o, "spec", "channel"),
		})
		b.contains(ns, id)
	}
	b.forGrants(func(subID, scope string, r rbacRule) {
		if !(r.AllowsVerb("create") &&
			(r.AllowsResource("operators.coreos.com", "subscriptions") ||
				r.AllowsResource("operators.coreos.com", "operatorgroups"))) {
			return
		}
		for _, ns := range b.scopeNamespaces(scope) {
			b.g.AddEdge(subID, graph.NamespaceID(ns), graph.EdgeCanInstallOperator,
				map[string]any{"reason": "can create OLM Subscription/OperatorGroup"})
		}
		// Installing an arbitrary operator runs its InstallPlan with the OLM
		// operator's privileges and typically yields a cluster-admin-equivalent
		// operator service account, so treat it as a path to cluster-admin.
		b.g.AddEdge(subID, graph.ClusterRoleID("cluster-admin"), graph.EdgeCanEscalate,
			map[string]any{"reason": "can install an OLM operator (operator SA is typically cluster-admin)"})
	})

	b.csvOperators()
}

// csvOperators reads installed ClusterServiceVersions and flags operators whose
// clusterPermissions request cluster-admin-equivalent rights (*/*/*): the
// operator and its service account are Tier Zero, and the SA effectively holds
// cluster-admin.
func (b *Builder) csvOperators() {
	for _, o := range b.col.Get("operators.coreos.com", "clusterserviceversions") {
		ns, nm := namespace(o), name(o)
		id := graph.OperatorID(ns, nm)
		b.g.AddNode(id, graph.KindOperator, nm, map[string]any{"namespace": ns, "csv": true})
		b.contains(ns, id)
		for _, cp := range slice(o, "spec", "install", "spec", "clusterPermissions") {
			sa := str(cp, "serviceAccountName")
			for _, rule := range slice(cp, "rules") {
				if hasStar(strings_(rule, "verbs")) && hasStar(strings_(rule, "apiGroups")) && hasStar(strings_(rule, "resources")) {
					b.g.MarkTierZero(id)
					if sa != "" {
						saID := graph.ServiceAccountID(ns, sa)
						b.g.AddNode(saID, graph.KindServiceAccount, graph.SAUsername(ns, sa),
							map[string]any{"namespace": ns, "saname": sa, "operator": true})
						b.g.AddEdge(id, saID, graph.EdgeRunsAs, nil)
						b.g.AddEdge(saID, graph.ClusterRoleID("cluster-admin"), graph.EdgeHasRole,
							map[string]any{"reason": "operator clusterPermissions include */*/*"})
						b.g.MarkTierZero(saID)
					}
				}
			}
		}
	}
}

// machineConfigs: writing a MachineConfig makes the Machine Config Operator
// apply it as root on every node in the pool. That is root on the nodes.
func (b *Builder) machineConfigs() {
	for _, o := range b.col.Get("machineconfiguration.openshift.io", "machineconfigs") {
		b.g.AddNode(graph.MachineConfigID(name(o)), graph.KindMachineConfig, name(o), nil)
	}
	nodeNames := b.nodeNames()
	b.forGrants(func(subID, scope string, r rbacRule) {
		if !((r.AllowsVerb("create") || r.AllowsVerb("update") || r.AllowsVerb("patch")) &&
			r.AllowsResource("machineconfiguration.openshift.io", "machineconfigs")) {
			return
		}
		for _, n := range nodeNames {
			b.g.AddEdge(subID, graph.NodeID(n), graph.EdgeCanWriteNodeConfig,
				map[string]any{"reason": "can write MachineConfig"})
		}
	})
}

// webhooks: a mutating admission webhook can rewrite any object as it is
// created, so writing one is a route to full control. We model it as a path to
// cluster-admin.
func (b *Builder) webhooks() {
	b.forGrants(func(subID, scope string, r rbacRule) {
		if (r.AllowsVerb("create") || r.AllowsVerb("update")) &&
			r.AllowsResource("admissionregistration.k8s.io", "mutatingwebhookconfigurations") {
			b.g.AddEdge(subID, graph.ClusterRoleID("cluster-admin"), graph.EdgeCanEscalate,
				map[string]any{"reason": "can write a mutating admission webhook"})
		}
	})
}

// cloudCredentials: the Cloud Credential Operator mints a cloud (AWS/Azure/GCP)
// credential into the Secret named by each CredentialsRequest. Reading that
// secret yields the cloud identity, so we link the secret to a CloudIdentity
// node — the bridge an attacker crosses from the cluster into the cloud account
// (where AzureHound / AWSHound data continues the graph).
func (b *Builder) cloudCredentials() {
	for _, o := range b.col.Get("cloudcredential.openshift.io", "credentialsrequests") {
		crName := name(o)
		secNS := str(o, "spec", "secretRef", "namespace")
		secName := str(o, "spec", "secretRef", "name")
		if secNS == "" || secName == "" {
			continue
		}
		cloudID := graph.CloudIdentityID(crName)
		b.g.AddNode(cloudID, graph.KindCloudIdentity, crName, map[string]any{
			"requestns": namespace(o),
		})
		secID := graph.SecretID(secNS, secName)
		b.g.AddNode(secID, graph.KindSecret, secName, map[string]any{"namespace": secNS})
		b.contains(secNS, secID)
		b.g.AddEdge(secID, cloudID, graph.EdgeCanMintCloudCred,
			map[string]any{"reason": "secret holds minted cloud credentials"})
	}
}

// ---------------------------------------------------------------------------
// forGrants is a small helper: it iterates every RBAC grant, resolves the
// subject node and calls fn with the subject ID, the grant's namespace scope,
// and the rule. It hides the repeated subject-resolution boilerplate.
// ---------------------------------------------------------------------------

// rbacRule is the subset of rbac.Rule used by the phase-4 predicates, aliased
// so these files don't each import the rbac package.
type rbacRule interface {
	AllowsVerb(string) bool
	AllowsResource(string, string) bool
}

func (b *Builder) forGrants(fn func(subID, scope string, r rbacRule)) {
	if b.ix == nil {
		return
	}
	for _, gr := range b.ix.Grants() {
		subID, ok := b.subjectNode(gr.Subject, gr.ScopeNamespace)
		if !ok {
			continue
		}
		fn(subID, gr.ScopeNamespace, gr.Rule)
	}
}
