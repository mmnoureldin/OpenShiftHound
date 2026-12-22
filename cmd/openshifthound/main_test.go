package main

import (
	"os"
	"testing"
)

// TestMultiFlag checks that --namespace accepts both repetition and
// comma-separated lists, and that values() de-duplicates while keeping order.
func TestMultiFlag(t *testing.T) {
	var m multiFlag
	for _, v := range []string{"ci,prod", "prod", " dev , ci "} {
		if err := m.Set(v); err != nil {
			t.Fatalf("Set(%q): %v", v, err)
		}
	}
	got := m.values()
	want := []string{"ci", "prod", "dev"}
	if len(got) != len(want) {
		t.Fatalf("values() = %v, want %v", got, want)
	}
	for i := range want {
		if got[i] != want[i] {
			t.Errorf("values()[%d] = %q, want %q", i, got[i], want[i])
		}
	}
}

func TestScanManifestFile(t *testing.T) {
	dir := t.TempDir()
	path := dir + "/deploy.yaml"
	manifest := `apiVersion: apps/v1
kind: Deployment
metadata:
  name: web
  namespace: ci
spec:
  template:
    spec:
      containers:
        - name: app
          env:
            - name: AWS_ACCESS_KEY_ID
              value: AKIAIOSFODNN7EXAMPLE
            - name: LOG_LEVEL
              value: info
`
	if err := os.WriteFile(path, []byte(manifest), 0o600); err != nil {
		t.Fatal(err)
	}
	hits, err := scanManifestFile(path)
	if err != nil {
		t.Fatal(err)
	}
	if len(hits) != 1 {
		t.Fatalf("expected 1 hit, got %d: %+v", len(hits), hits)
	}
	if hits[0].Detector != "aws-access-key-id" || hits[0].Kind != "Deployment" {
		t.Errorf("unexpected hit: %+v", hits[0])
	}
	if hits[0].Preview == "AKIAIOSFODNN7EXAMPLE" {
		t.Error("preview must be redacted")
	}
}
