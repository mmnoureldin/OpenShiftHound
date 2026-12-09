package collector

// These tests run the real collector code against FAKE clients that client-go
// provides (k8s.io/client-go/.../fake). No cluster is needed, so they run in
// CI and on any laptop with `go test ./...`.

import (
	"context"
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"

	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/apis/meta/v1/unstructured"
	"k8s.io/apimachinery/pkg/runtime"
	"k8s.io/apimachinery/pkg/runtime/schema"
	fakediscovery "k8s.io/client-go/discovery/fake"
	dynamicfake "k8s.io/client-go/dynamic/fake"
	metadatafake "k8s.io/client-go/metadata/fake"
	clienttesting "k8s.io/client-go/testing"
)

var sccGVR = schema.GroupVersionResource{Group: "security.openshift.io", Version: "v1", Resource: "securitycontextconstraints"}

func TestSanitize(t *testing.T) {
	obj := map[string]interface{}{
		"metadata": map[string]interface{}{
			"name":          "x",
			"managedFields": []interface{}{map[string]interface{}{"manager": "oc"}},
			"annotations": map[string]interface{}{
				lastApplied: `{"data":{"password":"c2VjcmV0"}}`,
				"keep":      "me",
			},
		},
	}
	sanitize(obj)

	b, _ := json.Marshal(obj)
	s := string(b)
	if strings.Contains(s, "managedFields") || strings.Contains(s, "password") {
		t.Errorf("sanitize left sensitive/noisy fields: %s", s)
	}
	if !strings.Contains(s, `"keep":"me"`) {
		t.Errorf("sanitize removed an unrelated annotation: %s", s)
	}
}

func TestListWriterProducesValidJSON(t *testing.T) {
	path := filepath.Join(t.TempDir(), "out.json")
	w, err := newListWriter(path, map[string]any{"resource": "pods"})
	if err != nil {
		t.Fatal(err)
	}
	for i := 0; i < 3; i++ {
		if err := w.Write(map[string]any{"n": i}); err != nil {
			t.Fatal(err)
		}
	}
	if err := w.Close(); err != nil {
		t.Fatal(err)
	}

	var doc struct {
		Resource string           `json:"resource"`
		Items    []map[string]int `json:"items"`
	}
	b, _ := os.ReadFile(path)
	if err := json.Unmarshal(b, &doc); err != nil {
		t.Fatalf("output is not valid JSON: %v\n%s", err, b)
	}
	if doc.Resource != "pods" || len(doc.Items) != 3 || doc.Items[2]["n"] != 2 {
		t.Errorf("unexpected document: %+v", doc)
	}
}

func TestResolve(t *testing.T) {
	// A fake discovery catalogue with one OpenShift API and the core secrets API.
	dc := &fakediscovery.FakeDiscovery{Fake: &clienttesting.Fake{}}
	dc.Resources = []*metav1.APIResourceList{
		{GroupVersion: "security.openshift.io/v1", APIResources: []metav1.APIResource{
			{Name: "securitycontextconstraints", Kind: "SecurityContextConstraints", Namespaced: false, Verbs: []string{"get", "list"}},
		}},
		{GroupVersion: "v1", APIResources: []metav1.APIResource{
			{Name: "secrets", Kind: "Secret", Namespaced: true, Verbs: []string{"get", "list"}},
			{Name: "pods/log", Kind: "Pod", Namespaced: true, Verbs: []string{"get"}}, // subresource: ignored
		}},
	}

	targets := []Target{
		{Group: "security.openshift.io", Resource: "securitycontextconstraints"},
		{Group: "", Resource: "secrets", MetadataOnly: true},
		{Group: "apps.openshift.io", Resource: "deploymentconfigs"}, // not served => missing
	}
	resolved, missing, _, err := Resolve(dc, targets)
	if err != nil {
		t.Fatal(err)
	}
	if len(resolved) != 2 || len(missing) != 1 {
		t.Fatalf("resolved=%d missing=%d, want 2 and 1", len(resolved), len(missing))
	}
	if resolved[0].Version != "v1" || resolved[0].Kind != "SecurityContextConstraints" || resolved[0].Namespaced {
		t.Errorf("bad SCC resolution: %+v", resolved[0])
	}
	if !resolved[1].MetadataOnly {
		t.Error("MetadataOnly flag from the target was lost")
	}
	if missing[0].Resource != "deploymentconfigs" {
		t.Errorf("wrong missing entry: %+v", missing[0])
	}
}

func TestRunEndToEnd(t *testing.T) {
	// --- fake dynamic client holding one SCC --------------------------------
	scc := &unstructured.Unstructured{Object: map[string]interface{}{
		"apiVersion":               "security.openshift.io/v1",
		"kind":                     "SecurityContextConstraints",
		"metadata":                 map[string]interface{}{"name": "privileged"},
		"allowPrivilegedContainer": true,
	}}
	dyn := dynamicfake.NewSimpleDynamicClientWithCustomListKinds(runtime.NewScheme(),
		map[schema.GroupVersionResource]string{sccGVR: "SecurityContextConstraintsList"})
	// We Create through the client instead of passing scc to the constructor:
	// the constructor GUESSES the resource name from the Kind and would file
	// it under "securitycontextconstraintses" (naive English plural), so our
	// List on "securitycontextconstraints" would find nothing.
	if _, err := dyn.Resource(sccGVR).Create(context.Background(), scc, metav1.CreateOptions{}); err != nil {
		t.Fatal(err)
	}

	// --- fake metadata client holding one Secret (metadata only) -----------
	scheme := metadatafake.NewTestScheme()
	if err := metav1.AddMetaToScheme(scheme); err != nil {
		t.Fatal(err)
	}
	secret := &metav1.PartialObjectMetadata{
		TypeMeta: metav1.TypeMeta{APIVersion: "v1", Kind: "Secret"},
		ObjectMeta: metav1.ObjectMeta{
			Name: "builder-token", Namespace: "ci", UID: "uid-1",
			Annotations: map[string]string{
				"kubernetes.io/service-account.name": "builder",
				lastApplied:                          `{"data":{"token":"c2VjcmV0"}}`,
			},
		},
	}
	meta := metadatafake.NewSimpleMetadataClient(scheme, secret)

	// --- run ----------------------------------------------------------------
	dir := t.TempDir()
	c := New(dyn, meta, Options{OutputDir: dir, Workers: 2, PageSize: 10}, nil)
	results := c.Run(context.Background(), []ResolvedTarget{
		{Target: Target{Group: "security.openshift.io", Resource: "securitycontextconstraints"}, Version: "v1", Kind: "SecurityContextConstraints"},
		{Target: Target{Group: "", Resource: "secrets", MetadataOnly: true}, Version: "v1", Kind: "Secret", Namespaced: true},
	})

	for _, r := range results {
		if !r.Complete || r.Count != 1 {
			t.Errorf("%s: complete=%v count=%d error=%q", r.Resource, r.Complete, r.Count, r.Error)
		}
	}

	// The SCC file must contain the SCC.
	b, err := os.ReadFile(filepath.Join(dir, "resources", "security.openshift.io_securitycontextconstraints.json"))
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(string(b), `"allowPrivilegedContainer":true`) {
		t.Errorf("SCC not written: %s", b)
	}

	// The secrets file must have the name but never the value in the
	// last-applied annotation.
	b, err = os.ReadFile(filepath.Join(dir, "resources", "core_secrets.json"))
	if err != nil {
		t.Fatal(err)
	}
	s := string(b)
	if !strings.Contains(s, "builder-token") {
		t.Errorf("secret metadata not written: %s", s)
	}
	if strings.Contains(s, "c2VjcmV0") || strings.Contains(s, lastApplied) {
		t.Errorf("secret value leaked into output: %s", s)
	}
}
