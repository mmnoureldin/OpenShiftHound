// Package analyzer turns a collection folder (produced by `openshifthound
// collect`) into an attack graph. It does all its work from the saved JSON, so
// it never touches the cluster and can be re-run and debugged offline.
//
// load.go is the input side: read the manifest and every resources/*.json file
// into memory as generic objects the analysis passes can query.
package analyzer

import (
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"strings"

	"k8s.io/apimachinery/pkg/apis/meta/v1/unstructured"

	"github.com/mmnoureldin/OpenShiftHound/internal/collector"
)

// Object is one collected API object as generic JSON (the same shape the
// collector wrote). We read fields from it with the unstructured.Nested*
// helpers instead of defining a Go struct per resource type.
type Object = map[string]any

// resourceFile mirrors the on-disk format written by collector.listWriter.
type resourceFile struct {
	Group      string   `json:"group"`
	Version    string   `json:"version"`
	Resource   string   `json:"resource"`
	Kind       string   `json:"kind"`
	Namespaced bool     `json:"namespaced"`
	Items      []Object `json:"items"`
}

// Collection is a loaded collection folder.
type Collection struct {
	Dir      string
	Manifest collector.Manifest
	byGR     map[string][]Object // key "group/resource" -> objects
}

// Load reads dir (the folder, or an already-unzipped folder) into memory.
func Load(dir string) (*Collection, error) {
	mb, err := os.ReadFile(filepath.Join(dir, "manifest.json"))
	if err != nil {
		return nil, fmt.Errorf("reading manifest.json (is %q an openshifthound output folder?): %w", dir, err)
	}
	c := &Collection{Dir: dir, byGR: map[string][]Object{}}
	if err := json.Unmarshal(mb, &c.Manifest); err != nil {
		return nil, fmt.Errorf("parsing manifest.json: %w", err)
	}

	// Each manifest result points at a resources/*.json file. Reading from the
	// manifest (rather than globbing) means we honour exactly what the run
	// recorded, and skip entries that were never written.
	for _, r := range c.Manifest.Results {
		if r.File == "" {
			continue
		}
		// Normalise the separator: a manifest written on Windows may use '\',
		// which is a literal character on Linux/macOS. Convert to '/' and let
		// filepath.Join produce the right path for this OS.
		rel := strings.ReplaceAll(r.File, "\\", "/")
		rf, err := readResourceFile(filepath.Join(dir, rel))
		if err != nil {
			return nil, fmt.Errorf("reading %s: %w", r.File, err)
		}
		c.byGR[r.Group+"/"+r.Resource] = rf.Items
	}
	return c, nil
}

func readResourceFile(path string) (*resourceFile, error) {
	b, err := os.ReadFile(path)
	if err != nil {
		return nil, err
	}
	var rf resourceFile
	if err := json.Unmarshal(b, &rf); err != nil {
		return nil, err
	}
	return &rf, nil
}

// Get returns the collected objects for a group/resource, or nil if that
// resource was not collected. Callers range over the result; ranging over nil
// is safe in Go, so callers need no special case for "not collected".
func (c *Collection) Get(group, resource string) []Object {
	return c.byGR[group+"/"+resource]
}

// ---------------------------------------------------------------------------
// Small readers over the generic objects. These wrap the unstructured helpers
// so the analysis passes read like plain field access.
// ---------------------------------------------------------------------------

func name(o Object) string { s, _, _ := unstructured.NestedString(o, "metadata", "name"); return s }
func namespace(o Object) string {
	s, _, _ := unstructured.NestedString(o, "metadata", "namespace")
	return s
}

// str reads a nested string field, "" if absent.
func str(o Object, fields ...string) string {
	s, _, _ := unstructured.NestedString(o, fields...)
	return s
}

// boolField reads a nested bool, false if absent.
func boolField(o Object, fields ...string) bool {
	b, _, _ := unstructured.NestedBool(o, fields...)
	return b
}

// boolSet reads a nested bool and reports whether it was actually present, so
// callers can tell "false" apart from "unset" (which often means a default).
func boolSet(o Object, fields ...string) (val, found bool) {
	val, found, _ = unstructured.NestedBool(o, fields...)
	return val, found
}

// strings reads a nested []string, nil if absent or not a string list.
func strings_(o Object, fields ...string) []string {
	s, _, _ := unstructured.NestedStringSlice(o, fields...)
	return s
}

// slice reads a nested list of objects ([]interface{} of maps), nil if absent.
func slice(o Object, fields ...string) []Object {
	raw, found, err := unstructured.NestedSlice(o, fields...)
	if !found || err != nil {
		return nil
	}
	out := make([]Object, 0, len(raw))
	for _, item := range raw {
		if m, ok := item.(map[string]any); ok {
			out = append(out, m)
		}
	}
	return out
}

// annotation returns a single metadata annotation, "" if absent.
func annotation(o Object, key string) string {
	m, _, _ := unstructured.NestedStringMap(o, "metadata", "annotations")
	return m[key]
}
