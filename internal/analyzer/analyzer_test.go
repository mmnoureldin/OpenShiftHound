package analyzer

import (
	"encoding/json"
	"os"
	"path/filepath"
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
