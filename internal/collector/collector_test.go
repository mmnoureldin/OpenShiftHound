package collector

// These tests run the real collector code against FAKE clients that client-go
// provides (k8s.io/client-go/.../fake). No cluster is needed, so they run in
// CI and on any laptop with `go test ./...`.

import (
	"archive/zip"
	"context"
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"

	apierrors "k8s.io/apimachinery/pkg/api/errors"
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
	configMap := &metav1.PartialObjectMetadata{
		TypeMeta:   metav1.TypeMeta{APIVersion: "v1", Kind: "ConfigMap"},
		ObjectMeta: metav1.ObjectMeta{Name: "app-config", Namespace: "ci", UID: "uid-2"},
	}
	meta := metadatafake.NewSimpleMetadataClient(scheme, secret, configMap)

	// --- run ----------------------------------------------------------------
	dir := t.TempDir()
	c := New(dyn, meta, Options{OutputDir: dir, Workers: 2, PageSize: 10}, nil)
	results := c.Run(context.Background(), []ResolvedTarget{
		{Target: Target{Group: "security.openshift.io", Resource: "securitycontextconstraints"}, Version: "v1", Kind: "SecurityContextConstraints"},
		{Target: Target{Group: "", Resource: "secrets", MetadataOnly: true}, Version: "v1", Kind: "Secret", Namespaced: true},
		{Target: Target{Group: "", Resource: "configmaps", MetadataOnly: true}, Version: "v1", Kind: "ConfigMap", Namespaced: true},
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

func TestFilterTargets(t *testing.T) {
	all := []Target{
		{Group: "", Resource: "pods"},
		{Group: "", Resource: "secrets"},
		{Group: "security.openshift.io", Resource: "securitycontextconstraints"},
	}
	cases := []struct {
		name          string
		only, exclude []string
		wantKept      int
		wantErr       bool
	}{
		{"no filters keeps all", nil, nil, 3, false},
		{"only one", []string{"securitycontextconstraints.security.openshift.io"}, nil, 1, false},
		{"exclude one", nil, []string{"secrets"}, 2, false},
		{"only and exclude", []string{"pods", "secrets"}, []string{"secrets"}, 1, false},
		{"typo is an error", []string{"pod"}, nil, 0, true},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			kept, dropped, err := FilterTargets(all, tc.only, tc.exclude)
			if (err != nil) != tc.wantErr {
				t.Fatalf("err = %v, wantErr %v", err, tc.wantErr)
			}
			if err == nil && (len(kept) != tc.wantKept || len(kept)+len(dropped) != len(all)) {
				t.Errorf("kept=%d dropped=%d, want kept=%d", len(kept), len(dropped), tc.wantKept)
			}
		})
	}
}

func TestListWriterReset(t *testing.T) {
	path := filepath.Join(t.TempDir(), "out.json")
	w, err := newListWriter(path, map[string]any{"resource": "pods"})
	if err != nil {
		t.Fatal(err)
	}
	w.Write(map[string]any{"n": 1})
	w.Write(map[string]any{"n": 2})
	if err := w.reset(); err != nil { // simulate a restarted listing
		t.Fatal(err)
	}
	w.Write(map[string]any{"n": 3})
	if err := w.Close(); err != nil {
		t.Fatal(err)
	}
	var doc struct {
		Items []map[string]int `json:"items"`
	}
	b, _ := os.ReadFile(path)
	if err := json.Unmarshal(b, &doc); err != nil {
		t.Fatalf("invalid JSON after reset: %v\n%s", err, b)
	}
	if len(doc.Items) != 1 || doc.Items[0]["n"] != 3 {
		t.Errorf("reset did not discard earlier items: %s", b)
	}
}

func TestZipDir(t *testing.T) {
	root := t.TempDir()
	dir := filepath.Join(root, "openshifthound-test")
	os.MkdirAll(filepath.Join(dir, "resources"), 0o750)
	os.WriteFile(filepath.Join(dir, "manifest.json"), []byte(`{}`), 0o600)
	os.WriteFile(filepath.Join(dir, "resources", "core_pods.json"), []byte(`{"items":[]}`), 0o600)

	dest := dir + ".zip"
	if err := ZipDir(dir, dest); err != nil {
		t.Fatal(err)
	}
	zr, err := zip.OpenReader(dest)
	if err != nil {
		t.Fatal(err)
	}
	defer zr.Close()
	names := map[string]bool{}
	for _, f := range zr.File {
		names[f.Name] = true
	}
	for _, want := range []string{"openshifthound-test/manifest.json", "openshifthound-test/resources/core_pods.json"} {
		if !names[want] {
			t.Errorf("archive missing %s (has %v)", want, names)
		}
	}
}

// TestNamespaceFallback runs the low-privilege mode: pods are listed one
// namespace at a time, and a 403 in one namespace is recorded, not fatal.
func TestNamespaceFallback(t *testing.T) {
	podGVR := schema.GroupVersionResource{Version: "v1", Resource: "pods"}
	dyn := dynamicfake.NewSimpleDynamicClientWithCustomListKinds(runtime.NewScheme(),
		map[schema.GroupVersionResource]string{podGVR: "PodList"})
	for _, ns := range []string{"team-a", "team-b"} {
		pod := &unstructured.Unstructured{Object: map[string]interface{}{
			"apiVersion": "v1", "kind": "Pod",
			"metadata": map[string]interface{}{"name": "web", "namespace": ns},
		}}
		if _, err := dyn.Resource(podGVR).Namespace(ns).Create(context.Background(), pod, metav1.CreateOptions{}); err != nil {
			t.Fatal(err)
		}
	}
	// A "reactor" intercepts fake API calls: make team-b answer 403.
	dyn.PrependReactor("list", "pods", func(action clienttesting.Action) (bool, runtime.Object, error) {
		if action.GetNamespace() == "team-b" {
			return true, nil, apierrors.NewForbidden(schema.GroupResource{Resource: "pods"}, "", errors.New("no access"))
		}
		return false, nil, nil // false = not handled, fall through to the normal fake
	})

	c := New(dyn, nil, Options{OutputDir: t.TempDir()}, nil)
	res := c.Run(context.Background(), []ResolvedTarget{{
		Target: Target{Resource: "pods"}, Version: "v1", Kind: "Pod", Namespaced: true,
		Namespaces: []string{"team-a", "team-b"},
	}})[0]

	if res.Scope != "namespaces" || res.Count != 1 {
		t.Errorf("scope=%q count=%d, want namespaces/1", res.Scope, res.Count)
	}
	if res.Complete || len(res.ForbiddenNamespaces) != 1 || res.ForbiddenNamespaces[0] != "team-b" {
		t.Errorf("complete=%v forbidden=%v, want incomplete with [team-b]", res.Complete, res.ForbiddenNamespaces)
	}
}

func TestScanConfigMapData(t *testing.T) {
	findings := scanConfigMapData(map[string]string{
		"aws_key":  "AKIAIOSFODNN7EXAMPLE",
		"greeting": "hello world",
		"PASSWORD": "S3cr3tP@ssw0rd-with-enough-entropy-xyz",
		"url":      "https://example.com/info",
	}, nil)
	got := map[string]string{}
	for _, f := range findings {
		got[f.Key] = f.Detector
	}
	if got["aws_key"] != "aws-access-key-id" {
		t.Errorf("aws_key detector = %q", got["aws_key"])
	}
	if got["PASSWORD"] == "" {
		t.Error("PASSWORD should be flagged by key-name heuristic")
	}
	if _, ok := got["greeting"]; ok {
		t.Error("benign value should not be flagged")
	}
	if _, ok := got["url"]; ok {
		t.Error("a plain URL should not be flagged")
	}
	// Preview must not contain the raw value.
	for _, f := range findings {
		if strings.Contains(f.Preview, "AKIAIOSFODNN7EXAMPLE") || strings.Contains(f.Preview, "S3cr3tP@ssw0rd") {
			t.Errorf("preview leaked the value: %q", f.Preview)
		}
	}
}

func TestConfigMapScanEndToEndRedacts(t *testing.T) {
	cmGVR := schema.GroupVersionResource{Version: "v1", Resource: "configmaps"}
	dyn := dynamicfake.NewSimpleDynamicClientWithCustomListKinds(runtime.NewScheme(),
		map[schema.GroupVersionResource]string{cmGVR: "ConfigMapList"})
	cm := &unstructured.Unstructured{Object: map[string]interface{}{
		"apiVersion": "v1", "kind": "ConfigMap",
		"metadata": map[string]interface{}{"name": "app", "namespace": "ci"},
		"data":     map[string]interface{}{"token": "AKIAIOSFODNN7EXAMPLE", "mode": "prod"},
	}}
	if _, err := dyn.Resource(cmGVR).Namespace("ci").Create(context.Background(), cm, metav1.CreateOptions{}); err != nil {
		t.Fatal(err)
	}

	dir := t.TempDir()
	c := New(dyn, nil, Options{OutputDir: dir, ScanConfigMaps: true}, nil)
	res := c.Run(context.Background(), []ResolvedTarget{{
		Target: Target{Group: "", Resource: "configmaps", MetadataOnly: true}, Version: "v1", Kind: "ConfigMap", Namespaced: true,
	}})[0]
	if !res.Complete || res.Count != 1 {
		t.Fatalf("scan run: complete=%v count=%d err=%q", res.Complete, res.Count, res.Error)
	}

	b, err := os.ReadFile(filepath.Join(dir, "resources", "core_configmaps.json"))
	if err != nil {
		t.Fatal(err)
	}
	s := string(b)
	if strings.Contains(s, "AKIAIOSFODNN7EXAMPLE") {
		t.Errorf("raw ConfigMap value leaked into output: %s", s)
	}
	if !strings.Contains(s, "aws-access-key-id") || !strings.Contains(s, "oshFindings") {
		t.Errorf("expected a redacted finding in output: %s", s)
	}
}
