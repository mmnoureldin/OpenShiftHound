package collector

// manifest.go describes a whole collection run in one file: who collected,
// from where, when, what was allowed, what was missing, and the per-resource
// results. The analyzer reads this first to know how complete the data is.

import (
	"encoding/json"
	"os"
	"path/filepath"
	"time"

	"github.com/mmnoureldin/OpenShiftHound/internal/identity"
)

// ManifestVersion lets the analyzer detect output from an older collector
// if the format ever changes. Bump it on breaking changes.
const ManifestVersion = 1

// Manifest is written to <output>/manifest.json.
type Manifest struct {
	ManifestVersion int               `json:"manifestVersion"`
	Tool            string            `json:"tool"`
	ToolVersion     string            `json:"toolVersion"`
	StartedAt       time.Time         `json:"startedAt"` // time.Time marshals as RFC 3339, e.g. 2026-12-09T10:52:00Z
	FinishedAt      time.Time         `json:"finishedAt"`
	Server          string            `json:"server"`
	ServerVersion   string            `json:"serverVersion,omitempty"` // Kubernetes version, e.g. v1.31.6
	AuthSource      string            `json:"authSource"`
	Identity        identity.Identity `json:"identity"`
	Access          []identity.Access `json:"access"`
	Missing         []Missing         `json:"missing,omitempty"`  // targets not collected, with reasons
	Warnings        []string          `json:"warnings,omitempty"` // e.g. partial API discovery
	Results         []Result          `json:"results"`
}

// WriteManifest saves the manifest as indented (human-readable) JSON.
func WriteManifest(dir string, m Manifest) error {
	// MarshalIndent = Marshal with newlines and the given indent per level.
	b, err := json.MarshalIndent(m, "", "  ")
	if err != nil {
		return err
	}
	return os.WriteFile(filepath.Join(dir, "manifest.json"), append(b, '\n'), 0o600)
}
