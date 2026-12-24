package analyzer

import (
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/mmnoureldin/OpenShiftHound/internal/collector"
	"github.com/mmnoureldin/OpenShiftHound/internal/graph"
)

// writeCollection builds a minimal collection folder on disk: one resources
// file per (group,resource) and a manifest listing them. It returns the dir.
//
// GO NOTE: items is map[grKey][]Object; grKey is "group|resource" so the core
// group (empty string) is unambiguous.
func writeCollection(t *testing.T, items map[string][]Object) string {
	t.Helper()
	dir := t.TempDir()
	if err := os.MkdirAll(filepath.Join(dir, "resources"), 0o750); err != nil {
		t.Fatal(err)
	}
	var m collector.Manifest
	m.ManifestVersion = collector.ManifestVersion
	for key, objs := range items {
		var group, resource string
		for i := 0; i < len(key); i++ {
			if key[i] == '|' {
				group, resource = key[:i], key[i+1:]
				break
			}
		}
		file := "resources/" + resource + ".json"
		body := map[string]any{"group": group, "resource": resource, "items": objs}
		b, _ := json.Marshal(body)
		if err := os.WriteFile(filepath.Join(dir, file), b, 0o600); err != nil {
			t.Fatal(err)
		}
		m.Results = append(m.Results, collector.Result{
			Group: group, Resource: resource, File: file, Complete: true, Count: len(objs),
		})
	}
	mb, _ := json.MarshalIndent(m, "", "  ")
	if err := os.WriteFile(filepath.Join(dir, "manifest.json"), mb, 0o600); err != nil {
		t.Fatal(err)
	}
	return dir
}

// obj is a tiny helper to build an unstructured object with name/namespace.
func obj(namespace, name string, extra Object) Object {
	meta := map[string]any{"name": name}
	if namespace != "" {
		meta["namespace"] = namespace
	}
	o := Object{"metadata": meta}
	for k, v := range extra {
		o[k] = v
	}
	return o
}

func TestStructural(t *testing.T) {
	dir := writeCollection(t, map[string][]Object{
		"|namespaces":      {obj("", "ci", nil)},
		"|serviceaccounts": {obj("ci", "builder", nil)},
		"|pods": {obj("ci", "build-1", Object{"spec": map[string]any{
			"serviceAccountName": "builder",
			"nodeName":           "node-a",
			"hostPID":            true,
			"volumes":            []any{map[string]any{"secret": map[string]any{"secretName": "s1"}}},
		}})},
		"user.openshift.io|users":  {obj("", "alice", Object{"identities": []any{"htpasswd:alice"}, "groups": []any{"devs"}})},
		"user.openshift.io|groups": {obj("", "devs", Object{"users": []any{"alice", "bob"}})},
	})

	col, err := Load(dir)
	if err != nil {
		t.Fatal(err)
	}
	g := Analyze(col, nil)

	// Expected nodes exist.
	for _, id := range []string{
		graph.NamespaceID("ci"),
		graph.ServiceAccountID("ci", "builder"),
		graph.PodID("ci", "build-1"),
		graph.NodeID("node-a"),
		graph.UserID("alice"),
		graph.UserID("bob"),
		graph.GroupID("devs"),
		graph.IdentityID("htpasswd:alice"),
	} {
		if !g.Has(id) {
			t.Errorf("missing node %s", id)
		}
	}

	// Pod carries the hostPID flag.
	for _, n := range g.Nodes() {
		if n.ID == graph.PodID("ci", "build-1") {
			if n.Properties["hostpid"] != true {
				t.Errorf("pod hostpid not recorded: %+v", n.Properties)
			}
		}
	}

	// Expected edges exist.
	want := map[string]bool{
		edgeKey(graph.PodID("ci", "build-1"), graph.ServiceAccountID("ci", "builder"), graph.EdgeRunsAs): true,
		edgeKey(graph.PodID("ci", "build-1"), graph.NodeID("node-a"), graph.EdgeScheduledOn):             true,
		edgeKey(graph.PodID("ci", "build-1"), graph.SecretID("ci", "s1"), graph.EdgeMountsSecret):        true,
		edgeKey(graph.UserID("alice"), graph.GroupID("devs"), graph.EdgeMemberOf):                        true,
		edgeKey(graph.UserID("bob"), graph.GroupID("devs"), graph.EdgeMemberOf):                          true,
		edgeKey(graph.UserID("alice"), graph.IdentityID("htpasswd:alice"), graph.EdgeHasIdentity):        true,
		edgeKey(graph.NamespaceID("ci"), graph.ServiceAccountID("ci", "builder"), graph.EdgeContains):    true,
	}
	have := map[string]bool{}
	for _, e := range g.Edges() {
		have[edgeKey(e.Start, e.End, e.Kind)] = true
	}
	for k := range want {
		if !have[k] {
			t.Errorf("missing edge %s", k)
		}
	}
}

func edgeKey(start, end, kind string) string { return start + " -" + kind + "-> " + end }

func TestRBACEdges(t *testing.T) {
	dir := writeCollection(t, map[string][]Object{
		"|namespaces":              {obj("", "ci", nil)},
		"|serviceaccounts":         {obj("ci", "builder", nil)},
		"user.openshift.io|users":  {obj("", "alice", nil), obj("", "bob", nil)},
		"user.openshift.io|groups": {obj("", "devs", Object{"users": []any{"alice"}})},
		"rbac.authorization.k8s.io|clusterroles": {
			obj("", "secret-reader", Object{"rules": []any{
				map[string]any{"apiGroups": []any{""}, "resources": []any{"secrets"}, "verbs": []any{"get"}},
			}}),
			obj("", "impersonator", Object{"rules": []any{
				map[string]any{"apiGroups": []any{""}, "resources": []any{"users"}, "verbs": []any{"impersonate"}},
			}}),
		},
		"rbac.authorization.k8s.io|clusterrolebindings": {
			// group devs can read secrets cluster-wide
			obj("", "b1", Object{
				"roleRef":  map[string]any{"kind": "ClusterRole", "name": "secret-reader"},
				"subjects": []any{map[string]any{"kind": "Group", "name": "devs"}},
			}),
			// alice can impersonate any user
			obj("", "b2", Object{
				"roleRef":  map[string]any{"kind": "ClusterRole", "name": "impersonator"},
				"subjects": []any{map[string]any{"kind": "User", "name": "alice"}},
			}),
		},
	})

	col, err := Load(dir)
	if err != nil {
		t.Fatal(err)
	}
	g := Analyze(col, nil)

	have := map[string]bool{}
	for _, e := range g.Edges() {
		have[edgeKey(e.Start, e.End, e.Kind)] = true
	}

	must := []string{
		// devs can read secrets in namespace ci (cluster-wide grant -> each ns)
		edgeKey(graph.GroupID("devs"), graph.NamespaceID("ci"), graph.EdgeCanReadSecret),
		// devs holds the role
		edgeKey(graph.GroupID("devs"), graph.ClusterRoleID("secret-reader"), graph.EdgeHasRole),
		// alice is a member of devs (so she inherits the secret read)
		edgeKey(graph.UserID("alice"), graph.GroupID("devs"), graph.EdgeMemberOf),
		// alice can impersonate bob (wildcard impersonate users)
		edgeKey(graph.UserID("alice"), graph.UserID("bob"), graph.EdgeCanImpersonate),
		// virtual group membership
		edgeKey(graph.UserID("alice"), graph.GroupID("system:authenticated"), graph.EdgeMemberOf),
		edgeKey(graph.ServiceAccountID("ci", "builder"), graph.GroupID("system:serviceaccounts"), graph.EdgeMemberOf),
	}
	for _, k := range must {
		if !have[k] {
			t.Errorf("missing edge %s", k)
		}
	}
}

func TestSCCEdges(t *testing.T) {
	dir := writeCollection(t, map[string][]Object{
		"|namespaces":             {obj("", "ci", nil)},
		"|serviceaccounts":        {obj("ci", "builder", nil)},
		"|nodes":                  {obj("", "node-a", nil)},
		"user.openshift.io|users": {obj("", "carol", nil)},
		"security.openshift.io|securitycontextconstraints": {
			obj("", "privileged", Object{
				"allowPrivilegedContainer": true,
				"users":                    []any{"system:serviceaccount:ci:builder"},
				"groups":                   []any{"system:cluster-admins"},
			}),
			obj("", "restricted-v2", Object{"allowPrivilegedContainer": false}),
		},
		"|pods": {obj("ci", "priv-pod", Object{
			"metadata": map[string]any{"name": "priv-pod", "namespace": "ci",
				"annotations": map[string]any{"openshift.io/scc": "privileged"}},
			"spec": map[string]any{"nodeName": "node-a", "serviceAccountName": "builder"},
		})},
		"rbac.authorization.k8s.io|clusterroles": {
			obj("", "use-priv", Object{"rules": []any{
				map[string]any{"apiGroups": []any{"security.openshift.io"}, "resources": []any{"securitycontextconstraints"},
					"resourceNames": []any{"privileged"}, "verbs": []any{"use"}},
			}}),
		},
		"rbac.authorization.k8s.io|clusterrolebindings": {
			obj("", "b", Object{
				"roleRef":  map[string]any{"kind": "ClusterRole", "name": "use-priv"},
				"subjects": []any{map[string]any{"kind": "User", "name": "carol"}},
			}),
		},
	})

	col, err := Load(dir)
	if err != nil {
		t.Fatal(err)
	}
	g := Analyze(col, nil)
	have := map[string]bool{}
	for _, e := range g.Edges() {
		have[edgeKey(e.Start, e.End, e.Kind)] = true
	}

	must := []string{
		edgeKey(graph.ServiceAccountID("ci", "builder"), graph.SCCID("privileged"), graph.EdgeCanUseSCC),
		edgeKey(graph.GroupID("system:cluster-admins"), graph.SCCID("privileged"), graph.EdgeCanUseSCC),
		edgeKey(graph.UserID("carol"), graph.SCCID("privileged"), graph.EdgeCanUseSCC),
		edgeKey(graph.SCCID("privileged"), graph.NodeID("node-a"), graph.EdgeCanEscapeToNode),
		edgeKey(graph.PodID("ci", "priv-pod"), graph.NodeID("node-a"), graph.EdgeCanEscapeToNode),
	}
	for _, k := range must {
		if !have[k] {
			t.Errorf("missing edge %s", k)
		}
	}
	// restricted-v2 is not dangerous: no escape edge from it.
	if have[edgeKey(graph.SCCID("restricted-v2"), graph.NodeID("node-a"), graph.EdgeCanEscapeToNode)] {
		t.Error("non-privileged SCC should not have a node-escape edge")
	}
}

func TestOpenShiftAndTierZero(t *testing.T) {
	dir := writeCollection(t, map[string][]Object{
		"|namespaces":             {obj("", "ci", nil), obj("", "openshift-x", nil)},
		"|serviceaccounts":        {obj("ci", "builder", nil)},
		"|nodes":                  {obj("", "node-a", nil)},
		"user.openshift.io|users": {obj("", "dave", nil)},
		"build.openshift.io|buildconfigs": {
			obj("ci", "app", Object{"spec": map[string]any{"strategy": map[string]any{"type": "Docker"}}}),
		},
		"machineconfiguration.openshift.io|machineconfigs": {obj("", "99-custom", nil)},
		"cloudcredential.openshift.io|credentialsrequests": {
			obj("openshift-cloud", "aws-ebs", Object{"spec": map[string]any{
				"secretRef": map[string]any{"namespace": "openshift-x", "name": "aws-creds"}}}),
		},
		"rbac.authorization.k8s.io|clusterroles": {
			obj("", "superpowers", Object{"rules": []any{
				map[string]any{"apiGroups": []any{"*"}, "resources": []any{"*"}, "verbs": []any{"*"}},
			}}),
			obj("", "build-starter", Object{"rules": []any{
				map[string]any{"apiGroups": []any{"build.openshift.io"}, "resources": []any{"builds"}, "verbs": []any{"create"}},
			}}),
			obj("", "mc-writer", Object{"rules": []any{
				map[string]any{"apiGroups": []any{"machineconfiguration.openshift.io"}, "resources": []any{"machineconfigs"}, "verbs": []any{"update"}},
			}}),
		},
		"rbac.authorization.k8s.io|rolebindings": {
			obj("ci", "rb", Object{
				"metadata": map[string]any{"name": "rb", "namespace": "ci"},
				"roleRef":  map[string]any{"kind": "ClusterRole", "name": "build-starter"},
				"subjects": []any{map[string]any{"kind": "ServiceAccount", "name": "builder"}},
			}),
		},
		"rbac.authorization.k8s.io|clusterrolebindings": {
			obj("", "crb", Object{
				"roleRef":  map[string]any{"kind": "ClusterRole", "name": "mc-writer"},
				"subjects": []any{map[string]any{"kind": "User", "name": "dave"}},
			}),
		},
	})

	col, err := Load(dir)
	if err != nil {
		t.Fatal(err)
	}
	g := Analyze(col, nil)
	have := map[string]bool{}
	for _, e := range g.Edges() {
		have[edgeKey(e.Start, e.End, e.Kind)] = true
	}
	must := []string{
		edgeKey(graph.ServiceAccountID("ci", "builder"), graph.BuildConfigID("ci", "app"), graph.EdgeCanTriggerBuild),
		edgeKey(graph.BuildConfigID("ci", "app"), graph.NodeID("node-a"), graph.EdgeCanEscapeToNode),
		edgeKey(graph.UserID("dave"), graph.NodeID("node-a"), graph.EdgeCanWriteNodeConfig),
		edgeKey(graph.SecretID("openshift-x", "aws-creds"), graph.CloudIdentityID("aws-ebs"), graph.EdgeCanMintCloudCred),
	}
	for _, k := range must {
		if !have[k] {
			t.Errorf("missing edge %s", k)
		}
	}

	// Tier zero tags.
	tz := map[string]bool{}
	for _, n := range g.Nodes() {
		if n.Properties[graph.TierZeroProperty] == graph.TierZeroValue {
			tz[n.ID] = true
		}
	}
	for _, id := range []string{
		graph.ClusterRoleID("cluster-admin"),
		graph.ClusterRoleID("superpowers"),
		graph.GroupID("system:masters"),
		graph.NodeID("node-a"),
		graph.CloudIdentityID("aws-ebs"),
	} {
		if !tz[id] {
			t.Errorf("%s should be Tier Zero", id)
		}
	}
}

// TestSampleCollection analyzes the bundled example dataset end to end and
// checks the two deliberate attack paths it contains. It also doubles as a
// guard that the committed sample stays loadable.
func TestSampleCollection(t *testing.T) {
	dir := "../../examples/sample-collection"
	if _, err := os.Stat(filepath.Join(dir, "manifest.json")); err != nil {
		t.Skip("sample collection not found; run from the repo tree")
	}
	col, err := Load(dir)
	if err != nil {
		t.Fatal(err)
	}
	g := Analyze(col, nil)

	if len(g.Nodes()) == 0 || len(g.Edges()) == 0 {
		t.Fatal("sample produced an empty graph")
	}

	have := map[string]bool{}
	for _, e := range g.Edges() {
		have[edgeKey(e.Start, e.End, e.Kind)] = true
	}
	// Path 1: alice -> dev-leads -> cluster-admin (Tier Zero).
	for _, k := range []string{
		edgeKey(graph.UserID("alice"), graph.GroupID("dev-leads"), graph.EdgeMemberOf),
		edgeKey(graph.GroupID("dev-leads"), graph.ClusterRoleID("cluster-admin"), graph.EdgeHasRole),
	} {
		if !have[k] {
			t.Errorf("sample missing edge %s", k)
		}
	}
	// Path 2: ci/builder -> privileged SCC -> worker node.
	if !have[edgeKey(graph.ServiceAccountID("ci", "builder"), graph.SCCID("privileged"), graph.EdgeCanUseSCC)] {
		t.Error("sample: builder should be able to use the privileged SCC")
	}
	if !have[edgeKey(graph.SCCID("privileged"), graph.NodeID("worker-0"), graph.EdgeCanEscapeToNode)] {
		t.Error("sample: privileged SCC should reach a node")
	}

	// Path 3: external exposure — Route -> Service -> Pod (-> deployer SA).
	for _, k := range []string{
		edgeKey(graph.RouteID("prod", "web"), graph.ServiceID("prod", "web"), graph.EdgeRoutesTo),
		edgeKey(graph.ServiceID("prod", "web"), graph.PodID("prod", "web"), graph.EdgeTargets),
	} {
		if !have[k] {
			t.Errorf("sample missing exposure edge %s", k)
		}
	}

	props := map[string]map[string]any{}
	for _, n := range g.Nodes() {
		props[n.ID] = n.Properties
	}
	// cluster-admin must be Tier Zero.
	if props[graph.ClusterRoleID("cluster-admin")][graph.TierZeroProperty] != graph.TierZeroValue {
		t.Error("sample: cluster-admin should be Tier Zero")
	}
	// Admission: prod is PSA-restricted (privileged blocked); ci is open.
	if props[graph.NamespaceID("prod")]["blocks_privileged"] != true {
		t.Error("sample: prod should block privileged pods (PSA restricted)")
	}
	if props[graph.NamespaceID("ci")]["privileged_pod_creatable"] != true {
		t.Error("sample: ci should allow privileged pods (no PSA)")
	}
	// The audit-only Kyverno policy is a non-enforcing finding.
	if props[graph.AdmissionPolicyID("", "require-team-label")]["enforcing"] != false {
		t.Error("sample: require-team-label should be non-enforcing")
	}
	// legacy is run-level exempt; openshift-etcd secret is Tier Zero; legacy-web route is insecure.
	if props[graph.NamespaceID("legacy")]["psa_exempt"] != true {
		t.Error("sample: legacy should be run-level exempt")
	}
	if props[graph.SecretID("openshift-etcd", "encryption-config")][graph.TierZeroProperty] != graph.TierZeroValue {
		t.Error("sample: openshift-etcd secret should be Tier Zero")
	}
	if props[graph.RouteID("prod", "legacy-web")]["insecure"] != true {
		t.Error("sample: legacy-web route should be insecure")
	}
	// ConfigMap finding (Tier Zero) and weak identity provider linked.
	if props[graph.ConfigMapID("ci", "ci-env")][graph.TierZeroProperty] != graph.TierZeroValue {
		t.Error("sample: ci-env configmap should be a Tier Zero finding")
	}
	if props[graph.IdentityProviderID("htpasswd")]["weak"] != true {
		t.Error("sample: htpasswd provider should be flagged weak")
	}
	if !have[edgeKey(graph.IdentityID("htpasswd:alice"), graph.IdentityProviderID("htpasswd"), graph.EdgeUsesProvider)] {
		t.Error("sample: alice's identity should link to the htpasswd provider")
	}
}

func TestExposureAndAdmission(t *testing.T) {
	dir := writeCollection(t, map[string][]Object{
		"|namespaces": {obj("", "ci", nil)},
		"|pods": {
			{"metadata": map[string]any{"name": "web-1", "namespace": "ci",
				"labels": map[string]any{"app": "web"}},
				"spec": map[string]any{"serviceAccountName": "web-sa", "nodeName": "node-a"}},
		},
		"|services": {
			{"metadata": map[string]any{"name": "web", "namespace": "ci"},
				"spec": map[string]any{"selector": map[string]any{"app": "web"}}},
		},
		"route.openshift.io|routes": {
			{"metadata": map[string]any{"name": "web", "namespace": "ci"},
				"spec": map[string]any{"host": "web.apps.example.com",
					"tls": map[string]any{"termination": "edge"},
					"to":  map[string]any{"kind": "Service", "name": "web"}}},
		},
		"kyverno.io|clusterpolicies": {
			obj("", "require-non-root", Object{"spec": map[string]any{"validationFailureAction": "Enforce"}}),
			obj("", "audit-only", Object{"spec": map[string]any{"validationFailureAction": "Audit"}}),
		},
		"admissionregistration.k8s.io|validatingadmissionpolicies": {
			obj("", "deny-privileged", Object{"spec": map[string]any{"failurePolicy": "Fail"}}),
		},
		"admissionregistration.k8s.io|validatingadmissionpolicybindings": {
			obj("", "deny-privileged-binding", Object{"spec": map[string]any{
				"policyName": "deny-privileged", "validationActions": []any{"Deny"}}}),
		},
	})

	col, err := Load(dir)
	if err != nil {
		t.Fatal(err)
	}
	g := Analyze(col, nil)
	have := map[string]bool{}
	for _, e := range g.Edges() {
		have[edgeKey(e.Start, e.End, e.Kind)] = true
	}

	// Exposure chain: Route -> Service -> Pod (and Pod -RunsAs-> SA from structural).
	must := []string{
		edgeKey(graph.RouteID("ci", "web"), graph.ServiceID("ci", "web"), graph.EdgeRoutesTo),
		edgeKey(graph.ServiceID("ci", "web"), graph.PodID("ci", "web-1"), graph.EdgeTargets),
		edgeKey(graph.PodID("ci", "web-1"), graph.ServiceAccountID("ci", "web-sa"), graph.EdgeRunsAs),
		// enforcing policies govern the namespace
		edgeKey(graph.AdmissionPolicyID("", "require-non-root"), graph.NamespaceID("ci"), graph.EdgeGoverns),
		edgeKey(graph.AdmissionPolicyID("", "deny-privileged"), graph.NamespaceID("ci"), graph.EdgeGoverns),
	}
	for _, k := range must {
		if !have[k] {
			t.Errorf("missing edge %s", k)
		}
	}
	// Audit-only policy does NOT govern (not enforcing).
	if have[edgeKey(graph.AdmissionPolicyID("", "audit-only"), graph.NamespaceID("ci"), graph.EdgeGoverns)] {
		t.Error("audit-only policy should not have a Governs edge")
	}

	// Node property checks.
	props := map[string]map[string]any{}
	for _, n := range g.Nodes() {
		props[n.ID] = n.Properties
	}
	if props[graph.AdmissionPolicyID("", "audit-only")]["enforcing"] != false {
		t.Error("audit-only should be enforcing=false")
	}
	if props[graph.AdmissionPolicyID("", "require-non-root")]["enforcing"] != true {
		t.Error("require-non-root should be enforcing=true")
	}
	if props[graph.RouteID("ci", "web")]["tls"] != true {
		t.Error("route should record tls=true")
	}
}

func TestAdmissionEvaluation(t *testing.T) {
	dir := writeCollection(t, map[string][]Object{
		"|namespaces": {
			{"metadata": map[string]any{"name": "locked",
				"labels": map[string]any{"pod-security.kubernetes.io/enforce": "restricted"}}},
			{"metadata": map[string]any{"name": "open"}},
		},
		// a privileged pod running in the now-locked namespace (policy drift)
		"|pods": {
			{"metadata": map[string]any{"name": "legacy", "namespace": "locked"},
				"spec": map[string]any{"nodeName": "node-a",
					"containers": []any{map[string]any{"name": "c",
						"securityContext": map[string]any{"privileged": true}}}}},
		},
		"|nodes": {obj("", "node-a", nil)},
		// Namespaced Kyverno policy in "locked" only (so "open" stays unprotected).
		"kyverno.io|policies": {
			obj("locked", "disallow-privileged", Object{"spec": map[string]any{
				"validationFailureAction": "Enforce",
				"rules": []any{map[string]any{"name": "no-priv",
					"validate": map[string]any{"pattern": map[string]any{
						"spec": map[string]any{"containers": []any{
							map[string]any{"securityContext": map[string]any{"privileged": false}}}}}}}}}}),
		},
	})

	col, err := Load(dir)
	if err != nil {
		t.Fatal(err)
	}
	g := Analyze(col, nil)

	props := map[string]map[string]any{}
	for _, n := range g.Nodes() {
		props[n.ID] = n.Properties
	}
	locked := props[graph.NamespaceID("locked")]
	open := props[graph.NamespaceID("open")]
	if locked["blocks_privileged"] != true || locked["privileged_pod_creatable"] != false {
		t.Errorf("locked ns should block privileged: %+v", locked)
	}
	if locked["psa_enforce"] != "restricted" {
		t.Errorf("locked ns psa_enforce = %v", locked["psa_enforce"])
	}
	if open["blocks_privileged"] != false || open["privileged_pod_creatable"] != true {
		t.Errorf("open ns should allow privileged pods: %+v", open)
	}

	have := map[string]bool{}
	conflict := false
	for _, e := range g.Edges() {
		have[edgeKey(e.Start, e.End, e.Kind)] = true
		if e.Kind == graph.EdgeCanEscapeToNode && e.Start == graph.PodID("locked", "legacy") && e.Properties["admission_conflict"] == true {
			conflict = true
		}
	}
	// Kyverno policy mitigates privileged in the namespaces.
	if !have[edgeKey(graph.AdmissionPolicyID("locked", "disallow-privileged"), graph.NamespaceID("locked"), graph.EdgeMitigates)] {
		t.Error("expected a Mitigates edge from the Kyverno policy to locked")
	}
	// The running privileged pod in a restricted namespace is flagged.
	if !conflict {
		t.Error("expected admission_conflict on the legacy pod's escape edge")
	}
}

func TestEscapeVariantsAndExemptions(t *testing.T) {
	dir := writeCollection(t, map[string][]Object{
		"|namespaces": {
			{"metadata": map[string]any{"name": "exempt",
				"labels": map[string]any{"openshift.io/run-level": "0",
					"pod-security.kubernetes.io/enforce": "restricted"}}}, // exempt overrides PSA
			{"metadata": map[string]any{"name": "locked",
				"labels": map[string]any{"pod-security.kubernetes.io/enforce": "restricted"}}},
		},
		"|nodes": {obj("", "node-a", nil)},
		"|pods": {
			// escape via CRI-O socket + SYS_ADMIN, not privileged/hostPID
			{"metadata": map[string]any{"name": "sock", "namespace": "exempt"},
				"spec": map[string]any{"nodeName": "node-a",
					"volumes": []any{map[string]any{"name": "s",
						"hostPath": map[string]any{"path": "/var/run/crio/crio.sock"}}},
					"containers": []any{map[string]any{"name": "c",
						"securityContext": map[string]any{"capabilities": map[string]any{"add": []any{"SYS_ADMIN"}}}}}}},
		},
		"security.openshift.io|securitycontextconstraints": {
			obj("", "caps-scc", Object{"allowedCapabilities": []any{"SYS_ADMIN"}}),
		},
		"route.openshift.io|routes": {
			{"metadata": map[string]any{"name": "plain", "namespace": "locked"},
				"spec": map[string]any{"host": "x", "to": map[string]any{"name": "svc"}}},
		},
		"|secrets": {obj("openshift-etcd", "encryption-config", Object{"type": "Opaque"})},
	})
	col, err := Load(dir)
	if err != nil {
		t.Fatal(err)
	}
	g := Analyze(col, nil)
	props := map[string]map[string]any{}
	have := map[string]bool{}
	for _, n := range g.Nodes() {
		props[n.ID] = n.Properties
	}
	for _, e := range g.Edges() {
		have[edgeKey(e.Start, e.End, e.Kind)] = true
	}

	// run-level exemption overrides the PSA restricted label.
	if props[graph.NamespaceID("exempt")]["psa_exempt"] != true ||
		props[graph.NamespaceID("exempt")]["privileged_pod_creatable"] != true {
		t.Errorf("exempt ns should be creatable despite PSA label: %+v", props[graph.NamespaceID("exempt")])
	}
	// socket+cap pod escapes to its node.
	if !have[edgeKey(graph.PodID("exempt", "sock"), graph.NodeID("node-a"), graph.EdgeCanEscapeToNode)] {
		t.Error("socket/cap pod should reach its node")
	}
	// SCC dangerous purely from a capability.
	if props[graph.SCCID("caps-scc")]["nodeescape"] != true {
		t.Error("SCC with allowedCapabilities SYS_ADMIN should be node-escaping")
	}
	// cleartext route flagged.
	if props[graph.RouteID("locked", "plain")]["insecure"] != true {
		t.Error("route without TLS should be insecure=true")
	}
	// control-plane secret is Tier Zero.
	if props[graph.SecretID("openshift-etcd", "encryption-config")][graph.TierZeroProperty] != graph.TierZeroValue {
		t.Error("openshift-etcd secret should be Tier Zero")
	}
}

func TestExtras(t *testing.T) {
	dir := writeCollection(t, map[string][]Object{
		"|namespaces": {obj("", "ci", nil)},
		"|configmaps": {
			obj("ci", "leaky", Object{"oshFindings": []any{
				map[string]any{"key": "aws_key", "detector": "aws-access-key-id", "preview": "AK… (20 chars)"}}}),
			obj("ci", "clean", nil), // no findings -> no node
		},
		"user.openshift.io|identities": {
			obj("", "htpasswd:alice", Object{"providerName": "htpasswd"}),
		},
		"config.openshift.io|oauths": {
			obj("", "cluster", Object{"spec": map[string]any{"identityProviders": []any{
				map[string]any{"name": "htpasswd", "htpasswd": map[string]any{"fileData": map[string]any{"name": "x"}}}}}}),
		},
		"admissionregistration.k8s.io|mutatingwebhookconfigurations": {
			obj("", "sidecar-injector", Object{"webhooks": []any{
				map[string]any{"name": "inject", "failurePolicy": "Ignore"}}}),
		},
	})
	col, err := Load(dir)
	if err != nil {
		t.Fatal(err)
	}
	g := Analyze(col, nil)

	props := map[string]map[string]any{}
	for _, n := range g.Nodes() {
		props[n.ID] = n.Properties
	}
	have := map[string]bool{}
	for _, e := range g.Edges() {
		have[edgeKey(e.Start, e.End, e.Kind)] = true
	}

	// ConfigMap with a finding becomes a (Tier Zero) node; the clean one does not.
	leaky := props[graph.ConfigMapID("ci", "leaky")]
	if leaky == nil || leaky["embedded_secret"] != true {
		t.Errorf("leaky configmap node missing or unflagged: %+v", leaky)
	}
	if leaky[graph.TierZeroProperty] != graph.TierZeroValue {
		t.Error("configmap with an AWS key should be Tier Zero")
	}
	if g.Has(graph.ConfigMapID("ci", "clean")) {
		t.Error("configmap without findings should not be a node")
	}
	// Identity provider node + link, flagged weak.
	if props[graph.IdentityProviderID("htpasswd")]["weak"] != true {
		t.Error("htpasswd provider should be flagged weak")
	}
	if !have[edgeKey(graph.IdentityID("htpasswd:alice"), graph.IdentityProviderID("htpasswd"), graph.EdgeUsesProvider)] {
		t.Error("identity should link to its provider")
	}
	// Webhook node, fail-open flagged.
	if props[graph.WebhookID("sidecar-injector")]["fail_open"] != true {
		t.Error("mutating webhook with failurePolicy Ignore should be fail_open")
	}
}

func TestPrivilegedDefaultNamespace(t *testing.T) {
	dir := writeCollection(t, map[string][]Object{
		// kube-system is SCC-exempt even if it carries a restricted PSA label.
		"|namespaces": {
			{"metadata": map[string]any{"name": "kube-system",
				"labels": map[string]any{"pod-security.kubernetes.io/enforce": "restricted"}}},
			{"metadata": map[string]any{"name": "app"}},
		},
	})
	col, err := Load(dir)
	if err != nil {
		t.Fatal(err)
	}
	g := Analyze(col, nil)
	props := map[string]map[string]any{}
	for _, n := range g.Nodes() {
		props[n.ID] = n.Properties
	}
	ks := props[graph.NamespaceID("kube-system")]
	if ks["psa_exempt"] != true || ks["privileged_pod_creatable"] != true {
		t.Errorf("kube-system should be SCC-exempt: %+v", ks)
	}
}

func TestDanglingReferences(t *testing.T) {
	dir := writeCollection(t, map[string][]Object{
		"|namespaces":             {obj("", "ci", nil)},     // newproj is NOT collected
		"|serviceaccounts":        {obj("ci", "real", nil)}, // so the guard passes
		"user.openshift.io|users": {obj("", "mallory", nil)},
		"rbac.authorization.k8s.io|clusterroles": {
			obj("", "cluster-admin", Object{"rules": []any{
				map[string]any{"apiGroups": []any{"*"}, "resources": []any{"*"}, "verbs": []any{"*"}}}}),
			obj("", "maker", Object{"rules": []any{
				map[string]any{"apiGroups": []any{""}, "resources": []any{"serviceaccounts"}, "verbs": []any{"create"}},
				map[string]any{"apiGroups": []any{"project.openshift.io"}, "resources": []any{"projectrequests"}, "verbs": []any{"create"}},
			}}),
		},
		"rbac.authorization.k8s.io|clusterrolebindings": {
			// grants to service accounts that don't exist (dangling)
			obj("", "ghost-admin", Object{
				"roleRef":  map[string]any{"kind": "ClusterRole", "name": "cluster-admin"},
				"subjects": []any{map[string]any{"kind": "ServiceAccount", "name": "ghost", "namespace": "ci"}}}),
			obj("", "ghost2-admin", Object{
				"roleRef":  map[string]any{"kind": "ClusterRole", "name": "cluster-admin"},
				"subjects": []any{map[string]any{"kind": "ServiceAccount", "name": "ghost2", "namespace": "newproj"}}}),
			obj("", "mallory-maker", Object{
				"roleRef":  map[string]any{"kind": "ClusterRole", "name": "maker"},
				"subjects": []any{map[string]any{"kind": "User", "name": "mallory"}}}),
		},
	})
	col, err := Load(dir)
	if err != nil {
		t.Fatal(err)
	}
	g := Analyze(col, nil)

	props := map[string]map[string]any{}
	for _, n := range g.Nodes() {
		props[n.ID] = n.Properties
	}
	have := map[string]bool{}
	for _, e := range g.Edges() {
		have[edgeKey(e.Start, e.End, e.Kind)] = true
	}
	// ci/ghost is flagged absent and carries the cluster-admin grant.
	if props[graph.ServiceAccountID("ci", "ghost")]["absent"] != true {
		t.Error("ci/ghost should be flagged absent")
	}
	if !have[edgeKey(graph.ServiceAccountID("ci", "ghost"), graph.ClusterRoleID("cluster-admin"), graph.EdgeHasRole)] {
		t.Error("absent SA should still carry its cluster-admin grant")
	}
	// mallory can create it.
	if !have[edgeKey(graph.UserID("mallory"), graph.ServiceAccountID("ci", "ghost"), graph.EdgeCanCreateServiceAccount)] {
		t.Error("mallory should be able to create the absent SA")
	}
	// newproj is an absent project mallory can create.
	if !g.Has(graph.AbsentProjectID("newproj")) {
		t.Error("newproj should be an absent project node")
	}
	if !have[edgeKey(graph.UserID("mallory"), graph.AbsentProjectID("newproj"), graph.EdgeCanCreateProject)] {
		t.Error("mallory should be able to create the absent project")
	}
	// A real, existing SA is never flagged absent.
	if hasKindName(g, graph.ServiceAccountID("ci", "real"), graph.KindAbsentServiceAccount) {
		t.Error("existing SA must not be flagged absent")
	}
}

func TestTekton(t *testing.T) {
	dir := writeCollection(t, map[string][]Object{
		"|namespaces": {
			obj("", "build", nil),
			{"metadata": map[string]any{"name": "evil",
				"annotations": map[string]any{"operator.tekton.dev/scc": "privileged"}}},
		},
		"|nodes": {obj("", "node-a", nil)},
		"security.openshift.io|securitycontextconstraints": {
			obj("", "privileged", Object{"allowPrivilegedContainer": true}),
			obj("", "pipelines-scc", Object{"allowPrivilegedContainer": false}),
		},
		"operator.tekton.dev|tektonconfigs": {
			obj("", "config", Object{"spec": map[string]any{"platforms": map[string]any{
				"openshift": map[string]any{"scc": map[string]any{"default": "pipelines-scc"}}}}}),
		},
		"tekton.dev|pipelineruns": {obj("build", "run-1", nil)},
	})
	col, err := Load(dir)
	if err != nil {
		t.Fatal(err)
	}
	g := Analyze(col, nil)
	have := map[string]bool{}
	for _, e := range g.Edges() {
		have[edgeKey(e.Start, e.End, e.Kind)] = true
	}
	// Normal namespace: pipeline SA uses the default SCC.
	if !have[edgeKey(graph.ServiceAccountID("build", "pipeline"), graph.SCCID("pipelines-scc"), graph.EdgeCanUseSCC)] {
		t.Error("build pipeline SA should use pipelines-scc")
	}
	// Overridden namespace: pipeline SA uses the privileged SCC (-> node escape).
	if !have[edgeKey(graph.ServiceAccountID("evil", "pipeline"), graph.SCCID("privileged"), graph.EdgeCanUseSCC)] {
		t.Error("evil pipeline SA should use the overridden privileged SCC")
	}
	if !have[edgeKey(graph.SCCID("privileged"), graph.NodeID("node-a"), graph.EdgeCanEscapeToNode)] {
		t.Error("privileged SCC should reach the node")
	}
}

func hasKindName(g *graph.Graph, id, kind string) bool {
	for _, n := range g.Nodes() {
		if n.ID == id {
			for _, k := range n.Kinds {
				if k == kind {
					return true
				}
			}
		}
	}
	return false
}

func TestAnnotations(t *testing.T) {
	dir := writeCollection(t, map[string][]Object{
		"|namespaces":      {obj("", "ci", nil)},
		"|serviceaccounts": {obj("ci", "builder", nil)},
		"security.openshift.io|securitycontextconstraints": {
			obj("", "privileged", Object{"allowPrivilegedContainer": true,
				"users": []any{"system:serviceaccount:ci:builder"}}),
		},
		"user.openshift.io|groups": {obj("", "devs", Object{"users": []any{"alice"}})},
		"user.openshift.io|users":  {obj("", "alice", nil)},
		"rbac.authorization.k8s.io|clusterroles": {
			obj("", "cluster-admin", Object{"rules": []any{
				map[string]any{"apiGroups": []any{"*"}, "resources": []any{"*"}, "verbs": []any{"*"}}}}),
		},
		"rbac.authorization.k8s.io|clusterrolebindings": {
			obj("", "b", Object{"roleRef": map[string]any{"kind": "ClusterRole", "name": "cluster-admin"},
				"subjects": []any{map[string]any{"kind": "Group", "name": "devs"}}}),
		},
	})
	col, err := Load(dir)
	if err != nil {
		t.Fatal(err)
	}
	g := Analyze(col, nil)

	checked := map[string]bool{}
	for _, e := range g.Edges() {
		if e.Properties["oc"] == nil || e.Properties["oc"] == "" {
			t.Errorf("edge %s has no oc command", e.Kind)
		}
		if e.Properties["description"] == nil || e.Properties["description"] == "" {
			t.Errorf("edge %s has no description", e.Kind)
		}
		checked[e.Kind] = true
	}
	// Spot-check the SCC usage command mentions who-can use scc.
	for _, e := range g.Edges() {
		if e.Kind == graph.EdgeCanUseSCC {
			if oc, _ := e.Properties["oc"].(string); !contains(oc, "who-can use scc/privileged") {
				t.Errorf("CanUseSCC oc = %q", oc)
			}
		}
	}
	if !checked[graph.EdgeHasRole] || !checked[graph.EdgeCanUseSCC] {
		t.Error("expected HasRole and CanUseSCC edges to be present and annotated")
	}
}

func contains(s, sub string) bool { return strings.Contains(s, sub) }

func TestWorkloadsNetworkBlastRadius(t *testing.T) {
	dir := writeCollection(t, map[string][]Object{
		"|namespaces":      {obj("", "open", nil), obj("", "isolated", nil)},
		"|nodes":           {obj("", "node-a", nil)},
		"|serviceaccounts": {obj("open", "runner", nil)},
		"|pods": {
			{"metadata": map[string]any{"name": "web-x", "namespace": "open", "labels": map[string]any{"app": "web"}},
				"spec": map[string]any{"serviceAccountName": "runner", "nodeName": "node-a"}},
			{"metadata": map[string]any{"name": "db-y", "namespace": "isolated", "labels": map[string]any{"app": "db"}},
				"spec": map[string]any{"nodeName": "node-a"}},
		},
		"apps|deployments": {
			{"metadata": map[string]any{"name": "web", "namespace": "open"},
				"spec": map[string]any{"template": map[string]any{
					"spec": map[string]any{"serviceAccountName": "runner",
						"containers": []any{map[string]any{"name": "c",
							"securityContext": map[string]any{"privileged": true}}}}}}},
		},
		"networking.k8s.io|networkpolicies": {
			// default-deny-ingress in "isolated"
			{"metadata": map[string]any{"name": "deny-all", "namespace": "isolated"},
				"spec": map[string]any{"podSelector": map[string]any{}, "policyTypes": []any{"Ingress"}}},
		},
	})
	col, err := Load(dir)
	if err != nil {
		t.Fatal(err)
	}
	g := Analyze(col, nil)
	props := map[string]map[string]any{}
	for _, n := range g.Nodes() {
		props[n.ID] = n.Properties
	}
	have := map[string]bool{}
	for _, e := range g.Edges() {
		have[edgeKey(e.Start, e.End, e.Kind)] = true
	}

	// Workload node + RunsAs + privileged_template property. Escape-to-node is
	// drawn per-pod (scc.go), not duplicated onto the workload; the property
	// flags the latent risk for workloads with no running pods.
	wid := graph.WorkloadID("open", "Deployment", "web")
	if props[wid]["privileged_template"] != true || props[wid]["serviceaccount"] != "runner" {
		t.Errorf("workload node wrong: %+v", props[wid])
	}
	if !have[edgeKey(wid, graph.ServiceAccountID("open", "runner"), graph.EdgeRunsAs)] {
		t.Error("workload should RunsAs its service account")
	}
	if have[edgeKey(wid, graph.NodeID("node-a"), graph.EdgeCanEscapeToNode)] {
		t.Error("workload should NOT carry a duplicate escape-to-node edge")
	}
	// Network posture.
	if props[graph.NamespaceID("isolated")]["default_deny_ingress"] != true {
		t.Error("isolated ns should be default-deny-ingress")
	}
	if props[graph.NamespaceID("open")]["has_networkpolicies"] != false {
		t.Error("open ns should have no network policies")
	}
	if props[graph.PodID("isolated", "db-y")]["network_isolated"] != true {
		t.Error("pod in default-deny ns should be network_isolated")
	}
	if props[graph.PodID("open", "web-x")]["network_isolated"] != false {
		t.Error("pod in open ns should not be network_isolated")
	}
	// Node blast radius.
	if !have[edgeKey(graph.NodeID("node-a"), graph.PodID("open", "web-x"), graph.EdgeHostsPod)] {
		t.Error("node should host the pod (blast radius)")
	}
}

func TestOperatorInstallEscalation(t *testing.T) {
	dir := writeCollection(t, map[string][]Object{
		"|namespaces":             {obj("", "ops", nil)},
		"user.openshift.io|users": {obj("", "op", nil)},
		"rbac.authorization.k8s.io|clusterroles": {
			obj("", "sub-creator", Object{"rules": []any{
				map[string]any{"apiGroups": []any{"operators.coreos.com"}, "resources": []any{"subscriptions"}, "verbs": []any{"create"}}}}),
		},
		"rbac.authorization.k8s.io|rolebindings": {
			obj("ops", "rb", Object{"metadata": map[string]any{"name": "rb", "namespace": "ops"},
				"roleRef":  map[string]any{"kind": "ClusterRole", "name": "sub-creator"},
				"subjects": []any{map[string]any{"kind": "User", "name": "op"}}}),
		},
	})
	col, err := Load(dir)
	if err != nil {
		t.Fatal(err)
	}
	g := Analyze(col, nil)
	have := map[string]bool{}
	for _, e := range g.Edges() {
		have[edgeKey(e.Start, e.End, e.Kind)] = true
	}
	if !have[edgeKey(graph.UserID("op"), graph.NamespaceID("ops"), graph.EdgeCanInstallOperator)] {
		t.Error("op should be able to install operators in ops")
	}
	if !have[edgeKey(graph.UserID("op"), graph.ClusterRoleID("cluster-admin"), graph.EdgeCanEscalate)] {
		t.Error("operator install should be a path to cluster-admin")
	}
}

func TestImagePullBlastRadius(t *testing.T) {
	dir := writeCollection(t, map[string][]Object{
		"|namespaces":             {obj("", "ci", nil)},
		"|serviceaccounts":        {obj("ci", "runner", nil)},
		"user.openshift.io|users": {obj("", "pusher", nil)},
		"image.openshift.io|imagestreams": {
			obj("ci", "app", Object{"status": map[string]any{
				"dockerImageRepository": "image-registry.openshift-image-registry.svc:5000/ci/app"}}),
		},
		"|pods": {
			{"metadata": map[string]any{"name": "web", "namespace": "ci"},
				"spec": map[string]any{"serviceAccountName": "runner",
					"containers": []any{map[string]any{"name": "c",
						"image": "image-registry.openshift-image-registry.svc:5000/ci/app:latest"}}}},
			// external image: must NOT match the stream
			{"metadata": map[string]any{"name": "ext", "namespace": "ci"},
				"spec": map[string]any{"containers": []any{map[string]any{"name": "c", "image": "quay.io/other/app:1"}}}},
		},
		"apps|deployments": {
			{"metadata": map[string]any{"name": "web-dc", "namespace": "ci"},
				"spec": map[string]any{"template": map[string]any{"spec": map[string]any{
					"containers": []any{map[string]any{"name": "c",
						"image": "image-registry.openshift-image-registry.svc:5000/ci/app@sha256:abc"}}}}}},
		},
		"rbac.authorization.k8s.io|clusterroles": {
			obj("", "pusher-role", Object{"rules": []any{
				map[string]any{"apiGroups": []any{"image.openshift.io"}, "resources": []any{"imagestreams/layers"}, "verbs": []any{"create"}}}}),
		},
		"rbac.authorization.k8s.io|rolebindings": {
			obj("ci", "rb", Object{"metadata": map[string]any{"name": "rb", "namespace": "ci"},
				"roleRef":  map[string]any{"kind": "ClusterRole", "name": "pusher-role"},
				"subjects": []any{map[string]any{"kind": "User", "name": "pusher"}}}),
		},
	})
	col, err := Load(dir)
	if err != nil {
		t.Fatal(err)
	}
	g := Analyze(col, nil)
	have := map[string]bool{}
	for _, e := range g.Edges() {
		have[edgeKey(e.Start, e.End, e.Kind)] = true
	}
	is := graph.ImageStreamID("ci", "app")
	if !have[edgeKey(is, graph.PodID("ci", "web"), graph.EdgePulledBy)] {
		t.Error("imagestream should be PulledBy the pod running it")
	}
	if !have[edgeKey(is, graph.WorkloadID("ci", "Deployment", "web-dc"), graph.EdgePulledBy)] {
		t.Error("imagestream should be PulledBy the deployment running it (by digest)")
	}
	if have[edgeKey(is, graph.PodID("ci", "ext"), graph.EdgePulledBy)] {
		t.Error("external image must not match the stream")
	}
	// Full poisoning path exists: pusher -> CanPushImage -> IS -> PulledBy -> pod.
	if !have[edgeKey(graph.UserID("pusher"), is, graph.EdgeCanPushImage)] {
		t.Error("pusher should be able to push to the stream")
	}
}

func TestSecretAndConfigMapRefs(t *testing.T) {
	dir := writeCollection(t, map[string][]Object{
		"|namespaces": {obj("", "ci", nil)},
		"|configmaps": {obj("ci", "leaky", Object{"oshFindings": []any{
			map[string]any{"key": "AWS_SECRET_ACCESS_KEY", "detector": "aws-access-key-id", "preview": "AK… (20 chars)"}}})},
		"|pods": {
			{"metadata": map[string]any{"name": "app", "namespace": "ci"},
				"spec": map[string]any{
					"volumes": []any{
						map[string]any{"name": "cm", "configMap": map[string]any{"name": "leaky"}},
						map[string]any{"name": "proj", "projected": map[string]any{"sources": []any{
							map[string]any{"secret": map[string]any{"name": "proj-secret"}}}}},
					},
					"containers": []any{map[string]any{"name": "c",
						"env": []any{map[string]any{"name": "TOKEN",
							"valueFrom": map[string]any{"secretKeyRef": map[string]any{"name": "env-secret"}}}},
						"envFrom": []any{map[string]any{"secretRef": map[string]any{"name": "envfrom-secret"}}}}},
				}},
		},
	})
	col, err := Load(dir)
	if err != nil {
		t.Fatal(err)
	}
	g := Analyze(col, nil)
	have := map[string]bool{}
	for _, e := range g.Edges() {
		have[edgeKey(e.Start, e.End, e.Kind)] = true
	}
	pod := graph.PodID("ci", "app")
	for _, sec := range []string{"proj-secret", "env-secret", "envfrom-secret"} {
		if !have[edgeKey(pod, graph.SecretID("ci", sec), graph.EdgeMountsSecret)] {
			t.Errorf("pod should mount secret %s", sec)
		}
	}
	// ConfigMap with an embedded secret, consumed as a volume, is linked.
	if !have[edgeKey(pod, graph.ConfigMapID("ci", "leaky"), graph.EdgeMountsSecret)] {
		t.Error("pod should link to the flagged ConfigMap it mounts")
	}
}

func TestNamedSAImpersonation(t *testing.T) {
	dir := writeCollection(t, map[string][]Object{
		"|namespaces":             {obj("", "ci", nil)},
		"user.openshift.io|users": {obj("", "mallory", nil)},
		"rbac.authorization.k8s.io|clusterroles": {
			obj("", "imp-sa", Object{"rules": []any{
				map[string]any{"apiGroups": []any{""}, "resources": []any{"serviceaccounts"},
					"resourceNames": []any{"builder"}, "verbs": []any{"impersonate"}}}}),
		},
		"rbac.authorization.k8s.io|rolebindings": {
			obj("ci", "rb", Object{"metadata": map[string]any{"name": "rb", "namespace": "ci"},
				"roleRef":  map[string]any{"kind": "ClusterRole", "name": "imp-sa"},
				"subjects": []any{map[string]any{"kind": "User", "name": "mallory"}}}),
		},
	})
	col, err := Load(dir)
	if err != nil {
		t.Fatal(err)
	}
	g := Analyze(col, nil)
	have := map[string]bool{}
	for _, e := range g.Edges() {
		have[edgeKey(e.Start, e.End, e.Kind)] = true
	}
	if !have[edgeKey(graph.UserID("mallory"), graph.ServiceAccountID("ci", "builder"), graph.EdgeCanImpersonate)] {
		t.Error("mallory should be able to impersonate the named SA ci/builder")
	}
}

func TestImageTriggerAnnotation(t *testing.T) {
	dir := writeCollection(t, map[string][]Object{
		"|namespaces":                     {obj("", "ci", nil)},
		"image.openshift.io|imagestreams": {obj("ci", "app", nil)},
		"apps|deployments": {
			{"metadata": map[string]any{"name": "web", "namespace": "ci",
				"annotations": map[string]any{"image.openshift.io/triggers": `[{"from":{"kind":"ImageStreamTag","name":"app:latest"}}]`}},
				"spec": map[string]any{"template": map[string]any{"spec": map[string]any{
					"containers": []any{map[string]any{"name": "c", "image": "placeholder"}}}}}},
		},
	})
	col, err := Load(dir)
	if err != nil {
		t.Fatal(err)
	}
	g := Analyze(col, nil)
	have := map[string]bool{}
	for _, e := range g.Edges() {
		have[edgeKey(e.Start, e.End, e.Kind)] = true
	}
	if !have[edgeKey(graph.ImageStreamID("ci", "app"), graph.WorkloadID("ci", "Deployment", "web"), graph.EdgePulledBy)] {
		t.Error("deployment tracking the imagestream via trigger annotation should be PulledBy")
	}
}

func TestNetworkReachability(t *testing.T) {
	dir := writeCollection(t, map[string][]Object{
		"|namespaces": {
			obj("", "web", nil),
			{"metadata": map[string]any{"name": "client", "labels": map[string]any{"team": "blue"}}},
		},
		"|pods": {
			{"metadata": map[string]any{"name": "frontend", "namespace": "web", "labels": map[string]any{"app": "frontend"}}, "spec": map[string]any{}},
			{"metadata": map[string]any{"name": "backend", "namespace": "web", "labels": map[string]any{"app": "backend"}}, "spec": map[string]any{}},
		},
		"networking.k8s.io|networkpolicies": {
			{"metadata": map[string]any{"name": "allow-fe", "namespace": "web"},
				"spec": map[string]any{
					"podSelector": map[string]any{"matchLabels": map[string]any{"app": "backend"}},
					"policyTypes": []any{"Ingress"},
					"ingress": []any{map[string]any{"from": []any{
						map[string]any{"podSelector": map[string]any{"matchLabels": map[string]any{"app": "frontend"}}},
						map[string]any{"namespaceSelector": map[string]any{"matchLabels": map[string]any{"team": "blue"}}},
					}}},
				}},
		},
	})
	col, err := Load(dir)
	if err != nil {
		t.Fatal(err)
	}
	g := Analyze(col, nil)
	have := map[string]bool{}
	for _, e := range g.Edges() {
		have[edgeKey(e.Start, e.End, e.Kind)] = true
	}
	backend := graph.PodID("web", "backend")
	if !have[edgeKey(graph.PodID("web", "frontend"), backend, graph.EdgeAllowsIngress)] {
		t.Error("frontend should be allowed ingress to backend")
	}
	if !have[edgeKey(graph.NamespaceID("client"), backend, graph.EdgeAllowsIngress)] {
		t.Error("client namespace (team=blue) should be allowed ingress to backend")
	}
}

func TestOperatorCSVTierZero(t *testing.T) {
	dir := writeCollection(t, map[string][]Object{
		"|namespaces": {obj("", "op", nil)},
		"operators.coreos.com|clusterserviceversions": {
			obj("op", "super.v1", Object{"spec": map[string]any{"install": map[string]any{"spec": map[string]any{
				"clusterPermissions": []any{map[string]any{"serviceAccountName": "op-sa",
					"rules": []any{map[string]any{"apiGroups": []any{"*"}, "resources": []any{"*"}, "verbs": []any{"*"}}}}}}}}}),
		},
	})
	col, err := Load(dir)
	if err != nil {
		t.Fatal(err)
	}
	g := Analyze(col, nil)
	props := map[string]map[string]any{}
	have := map[string]bool{}
	for _, n := range g.Nodes() {
		props[n.ID] = n.Properties
	}
	for _, e := range g.Edges() {
		have[edgeKey(e.Start, e.End, e.Kind)] = true
	}
	if props[graph.OperatorID("op", "super.v1")][graph.TierZeroProperty] != graph.TierZeroValue {
		t.Error("wildcard operator CSV should be Tier Zero")
	}
	saID := graph.ServiceAccountID("op", "op-sa")
	if props[saID][graph.TierZeroProperty] != graph.TierZeroValue {
		t.Error("operator SA should be Tier Zero")
	}
	if !have[edgeKey(saID, graph.ClusterRoleID("cluster-admin"), graph.EdgeHasRole)] {
		t.Error("operator SA should effectively hold cluster-admin")
	}
}

func TestSeverityAnnotation(t *testing.T) {
	dir := writeCollection(t, map[string][]Object{
		"|namespaces":             {obj("", "ci", nil)},
		"user.openshift.io|users": {obj("", "u", nil)},
		"rbac.authorization.k8s.io|clusterroles": {
			obj("", "ca", Object{"rules": []any{map[string]any{"apiGroups": []any{"*"}, "resources": []any{"*"}, "verbs": []any{"*"}}}}),
		},
		"rbac.authorization.k8s.io|clusterrolebindings": {
			obj("", "b", Object{"roleRef": map[string]any{"kind": "ClusterRole", "name": "ca"},
				"subjects": []any{map[string]any{"kind": "User", "name": "u"}}}),
		},
	})
	col, err := Load(dir)
	if err != nil {
		t.Fatal(err)
	}
	g := Analyze(col, nil)
	for _, e := range g.Edges() {
		if e.Kind == graph.EdgeHasRole && e.Properties["severity"] != "medium" {
			t.Errorf("HasRole severity = %v, want medium", e.Properties["severity"])
		}
	}
}

// TestHardcodedSecrets checks that a credential written straight into a pod's
// env value (and container args) becomes a finding node linked to the pod, and
// that a cloud/private key finding is Tier Zero.
func TestHardcodedSecrets(t *testing.T) {
	dir := writeCollection(t, map[string][]Object{
		"|namespaces": {obj("", "ci", nil)},
		"|pods": {
			{"metadata": map[string]any{"name": "app", "namespace": "ci"},
				"spec": map[string]any{
					"containers": []any{map[string]any{"name": "c",
						"env": []any{
							map[string]any{"name": "AWS_ACCESS_KEY_ID", "value": "AKIAIOSFODNN7EXAMPLE"},
							map[string]any{"name": "HARMLESS", "value": "info"},
						},
						"args": []any{"--token=ghp_0123456789abcdef0123456789abcdef0123"},
					}},
				}},
		},
	})
	col, err := Load(dir)
	if err != nil {
		t.Fatal(err)
	}
	g := Analyze(col, nil)

	pod := graph.PodID("ci", "app")
	edges := map[string]bool{}
	for _, e := range g.Edges() {
		if e.Kind == graph.EdgeHasHardcodedSecret && e.Start == pod {
			edges[e.End] = true
		}
	}
	if len(edges) < 2 {
		t.Fatalf("expected >=2 hardcoded-secret edges from the pod, got %d", len(edges))
	}

	var sawAWSTierZero, sawGitHub bool
	for _, n := range g.Nodes() {
		if !hasKind(n, graph.KindHardcodedSecret) {
			continue
		}
		det, _ := n.Properties["detector"].(string)
		switch det {
		case "aws-access-key-id":
			if n.Properties[graph.TierZeroProperty] == graph.TierZeroValue {
				sawAWSTierZero = true
			}
			// The preview must never be the raw value.
			if p, _ := n.Properties["preview"].(string); strings.Contains(p, "AKIAIOSFODNN7EXAMPLE") {
				t.Error("preview leaked the raw value")
			}
		case "github-token":
			sawGitHub = true
		}
	}
	if !sawAWSTierZero {
		t.Error("AWS key hardcoded in env should be a Tier Zero finding")
	}
	if !sawGitHub {
		t.Error("github token in args should be detected")
	}
	// The harmless value must not have produced a finding.
	for _, n := range g.Nodes() {
		if hasKind(n, graph.KindHardcodedSecret) {
			if f, _ := n.Properties["field"].(string); strings.Contains(f, "HARMLESS") {
				t.Error("harmless env value should not be flagged")
			}
		}
	}
}

// TestHistoricalSecrets checks that a credential present in an old ReplicaSet
// (a past Deployment revision) is reported as a historical finding attributed
// to the owning Deployment.
func TestHistoricalSecrets(t *testing.T) {
	rs := Object{
		"metadata": map[string]any{
			"name": "web-5f7", "namespace": "ci",
			"annotations":     map[string]any{"deployment.kubernetes.io/revision": "3"},
			"ownerReferences": []any{map[string]any{"kind": "Deployment", "name": "web"}},
		},
		"spec": map[string]any{"template": map[string]any{"spec": map[string]any{
			"containers": []any{map[string]any{"name": "c",
				"env": []any{map[string]any{"name": "AWS_ACCESS_KEY_ID", "value": "AKIAIOSFODNN7EXAMPLE"}}}},
		}}},
	}
	dir := writeCollection(t, map[string][]Object{
		"|namespaces":      {obj("", "ci", nil)},
		"apps|replicasets": {rs},
	})
	col, err := Load(dir)
	if err != nil {
		t.Fatal(err)
	}
	g := Analyze(col, nil)

	dep := graph.WorkloadID("ci", "Deployment", "web")
	var found bool
	for _, e := range g.Edges() {
		if e.Kind != graph.EdgeHasHardcodedSecret || e.Start != dep {
			continue
		}
		n := nodeByID(g, e.End)
		if n == nil {
			continue
		}
		if n.Properties["historical"] == true && n.Properties["detector"] == "aws-access-key-id" {
			found = true
			if n.Properties["revision"] != "3" {
				t.Errorf("revision = %v, want 3", n.Properties["revision"])
			}
			if n.Properties[graph.TierZeroProperty] != graph.TierZeroValue {
				t.Error("historical AWS key should be Tier Zero")
			}
		}
	}
	if !found {
		t.Error("expected a historical hardcoded-secret finding on the owning Deployment")
	}
}

// nodeByID returns the node with the given ID, or nil.
func nodeByID(g *graph.Graph, id string) *graph.Node {
	for _, n := range g.Nodes() {
		if n.ID == id {
			return n
		}
	}
	return nil
}

// TestImageFindingsIngest checks that a Trivy secret finding is linked onto the
// workload that runs the scanned image, and a CRITICAL one is Tier Zero.
func TestImageFindingsIngest(t *testing.T) {
	img := "registry.example.com/ci/app:1.0"
	dep := Object{
		"metadata": map[string]any{"name": "app", "namespace": "ci"},
		"spec": map[string]any{"template": map[string]any{"spec": map[string]any{
			"containers": []any{map[string]any{"name": "c", "image": img}},
		}}},
	}
	dir := writeCollection(t, map[string][]Object{
		"|namespaces":      {obj("", "ci", nil)},
		"apps|deployments": {dep},
	})
	col, err := Load(dir)
	if err != nil {
		t.Fatal(err)
	}
	g := Analyze(col, nil)

	trivy := []byte(`{"ArtifactName":"registry.example.com/ci/app:1.0","Results":[{"Class":"secret","Secrets":[{"RuleID":"aws-access-key-id","Title":"AWS Access Key","Severity":"CRITICAL"}]}]}`)
	reports, err := ParseTrivyReports(trivy)
	if err != nil {
		t.Fatal(err)
	}
	linked, unmatched := AttachImageFindings(col, g, reports)
	if linked != 1 || unmatched != 0 {
		t.Fatalf("linked=%d unmatched=%d, want 1/0", linked, unmatched)
	}

	wid := graph.WorkloadID("ci", "Deployment", "app")
	var ok bool
	for _, e := range g.Edges() {
		if e.Kind != graph.EdgeHasHardcodedSecret || e.Start != wid {
			continue
		}
		n := nodeByID(g, e.End)
		if n != nil && n.Properties["from_image"] == true && n.Properties[graph.TierZeroProperty] == graph.TierZeroValue {
			ok = true
		}
	}
	if !ok {
		t.Error("expected a Tier Zero image-secret finding linked to the Deployment")
	}
}

// TestPodMatrix checks the capability matrix flags differences between a
// privileged, secret-reading pod and a plain one.
func TestPodMatrix(t *testing.T) {
	privPod := Object{
		"metadata": map[string]any{"name": "danger", "namespace": "ci"},
		"spec": map[string]any{
			"serviceAccountName": "builder",
			"hostNetwork":        true,
			"containers": []any{map[string]any{"name": "c",
				"securityContext": map[string]any{"privileged": true, "runAsUser": int64(0)}}},
		},
	}
	plainPod := Object{
		"metadata": map[string]any{"name": "safe", "namespace": "ci"},
		"spec": map[string]any{
			"serviceAccountName": "default",
			"containers": []any{map[string]any{"name": "c",
				"securityContext": map[string]any{"runAsNonRoot": true}}},
		},
	}
	dir := writeCollection(t, map[string][]Object{
		"|namespaces":      {obj("", "ci", nil)},
		"|pods":            {privPod, plainPod},
		"|serviceaccounts": {obj("ci", "builder", nil), obj("ci", "default", nil)},
	})
	col, err := Load(dir)
	if err != nil {
		t.Fatal(err)
	}
	g := Analyze(col, nil)
	m := BuildPodMatrix(col, g)

	if len(m.Pods) != 2 {
		t.Fatalf("expected 2 pod columns, got %d", len(m.Pods))
	}
	find := func(cap string) MatrixRow {
		for _, r := range m.Rows {
			if r.Capability == cap {
				return r
			}
		}
		t.Fatalf("row %q not found", cap)
		return MatrixRow{}
	}
	// danger sorts before safe ("ci/danger" < "ci/safe").
	root := find("Runs as root")
	if root.Values[0] != "yes" || root.Values[1] != "no" || !root.Differs {
		t.Errorf("Runs as root = %v (differs=%v), want [yes no] differs", root.Values, root.Differs)
	}
	hn := find("hostNetwork")
	if hn.Values[0] != "yes" || hn.Values[1] != "no" {
		t.Errorf("hostNetwork = %v, want [yes no]", hn.Values)
	}
}

// TestAssessPod checks the per-pod ATT&CK assessment flags host escape for a
// privileged pod.
func TestAssessPod(t *testing.T) {
	priv := Object{
		"metadata": map[string]any{"name": "danger", "namespace": "ci"},
		"spec": map[string]any{
			"serviceAccountName": "default",
			"containers": []any{map[string]any{"name": "c",
				"securityContext": map[string]any{"privileged": true}}},
		},
	}
	dir := writeCollection(t, map[string][]Object{
		"|namespaces":      {obj("", "ci", nil)},
		"|nodes":           {obj("", "node1", nil)},
		"|pods":            {priv},
		"|serviceaccounts": {obj("ci", "default", nil)},
	})
	col, err := Load(dir)
	if err != nil {
		t.Fatal(err)
	}
	g := Analyze(col, nil)
	a, ok := AssessPod(col, g, "ci/danger")
	if !ok {
		t.Fatal("pod not found")
	}
	if !a.Privileged {
		t.Error("expected Privileged=true")
	}
	var sawEscape bool
	for _, it := range a.Items {
		if it.Tactic == "Privilege Escalation" && contains(it.Technique, "T1611") {
			sawEscape = true
		}
	}
	if !sawEscape {
		t.Errorf("expected a T1611 host-escape item, got %+v", a.Items)
	}
}

// TestRelationshipSummaries checks that inbound/outbound summaries land on nodes.
func TestRelationshipSummaries(t *testing.T) {
	g := graph.New()
	g.AddNode("sa:ci", graph.KindServiceAccount, "ci-sa", map[string]any{})
	g.AddNode("secret:db", graph.KindSecret, "db", map[string]any{})
	g.AddEdge("sa:ci", "secret:db", "OSHCanReadSecret", nil)
	g.AddEdge("sa:ci", "secret:db", "OSHMountsSecret", nil)
	b := &Builder{g: g}
	b.relationshipSummaries()

	var sa, sec *graph.Node
	for _, n := range g.Nodes() {
		switch n.ID {
		case "sa:ci":
			sa = n
		case "secret:db":
			sec = n
		}
	}
	if sa == nil || sec == nil {
		t.Fatal("nodes missing")
	}
	if sa.Properties["outbound_count"] != 2 {
		t.Errorf("sa outbound_count = %v, want 2", sa.Properties["outbound_count"])
	}
	if sec.Properties["inbound_count"] != 2 {
		t.Errorf("secret inbound_count = %v, want 2", sec.Properties["inbound_count"])
	}
	if s, _ := sa.Properties["outbound_access"].(string); !contains(s, "CanReadSecret") {
		t.Errorf("sa outbound_access = %q, want CanReadSecret", s)
	}
}

// TestHardcodedDedupeOwnedPod checks a controller-managed pod is not re-scanned
// (its finding comes from the owning workload, not each replica).
func TestHardcodedDedupeOwnedPod(t *testing.T) {
	ownedPod := Object{
		"metadata": map[string]any{"name": "web-abc", "namespace": "ci",
			"ownerReferences": []any{map[string]any{"kind": "ReplicaSet", "name": "web-5f7"}}},
		"spec": map[string]any{"containers": []any{map[string]any{"name": "c",
			"env": []any{map[string]any{"name": "AWS_ACCESS_KEY_ID", "value": "AKIAIOSFODNN7EXAMPLE"}}}}},
	}
	dir := writeCollection(t, map[string][]Object{
		"|namespaces": {obj("", "ci", nil)},
		"|pods":       {ownedPod},
	})
	col, err := Load(dir)
	if err != nil {
		t.Fatal(err)
	}
	g := Analyze(col, nil)
	for _, e := range g.Edges() {
		if e.Kind == graph.EdgeHasHardcodedSecret && e.Start == graph.PodID("ci", "web-abc") {
			t.Error("controller-managed pod should not get its own hardcoded-secret finding")
		}
	}
}

// TestLoadWindowsSeparator checks that a manifest written on Windows (file paths
// with a backslash) still loads on Linux/macOS.
func TestLoadWindowsSeparator(t *testing.T) {
	dir := t.TempDir()
	if err := os.MkdirAll(filepath.Join(dir, "resources"), 0o750); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(dir, "resources", "core_pods.json"),
		[]byte(`{"group":"","resource":"pods","items":[{"metadata":{"name":"p","namespace":"ci"}}]}`), 0o600); err != nil {
		t.Fatal(err)
	}
	// Note the backslash in "file", as a Windows collect would write.
	manifest := `{"results":[{"group":"","resource":"pods","file":"resources\\core_pods.json"}]}`
	if err := os.WriteFile(filepath.Join(dir, "manifest.json"), []byte(manifest), 0o600); err != nil {
		t.Fatal(err)
	}
	col, err := Load(dir)
	if err != nil {
		t.Fatalf("Load with backslash path failed: %v", err)
	}
	if len(col.Get("", "pods")) != 1 {
		t.Errorf("expected 1 pod from the backslash-path manifest, got %d", len(col.Get("", "pods")))
	}
}
