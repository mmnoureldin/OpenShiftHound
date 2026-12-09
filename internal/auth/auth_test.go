package auth

// GO TESTING NOTES
//   - Test files end in _test.go and are only compiled by `go test`.
//   - A test is any func TestXxx(t *testing.T) in such a file.
//   - "Table-driven tests" (below) are the Go idiom: a slice of cases, one
//     loop, and t.Run to give each case its own name in the output.
//   - Run with: go test ./...        (add -v to see every case)

import (
	"os"
	"path/filepath"
	"testing"
)

func TestValidate(t *testing.T) {
	// A CA file that exists, for the cases that need one.
	// t.TempDir() is deleted automatically when the test ends.
	ca := filepath.Join(t.TempDir(), "ca.crt")
	if err := os.WriteFile(ca, []byte("not really a cert"), 0o600); err != nil {
		t.Fatal(err)
	}

	cases := []struct {
		name    string
		opts    Options
		wantErr bool
	}{
		{"no flags is fine (kubeconfig/in-cluster)", Options{}, false},
		{"server and token", Options{Server: "https://api.x:6443", Token: "sha256~abc"}, false},
		{"token without server", Options{Token: "sha256~abc"}, true},
		{"server without token", Options{Server: "https://api.x:6443"}, true},
		{"insecure and CA together", Options{Insecure: true, CAFile: ca}, true},
		{"CA file exists", Options{CAFile: ca}, false},
		{"CA file missing", Options{CAFile: "/does/not/exist.crt"}, true},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			err := tc.opts.Validate()
			if (err != nil) != tc.wantErr {
				t.Fatalf("Validate() error = %v, wantErr %v", err, tc.wantErr)
			}
		})
	}
}

func TestBuildConfigFromFlags(t *testing.T) {
	cfg, src, err := BuildConfig(Options{
		Server: "https://api.example:6443", Token: "sha256~tok",
		QPS: 50, Burst: 100, UserAgent: "openshifthound/test",
	})
	if err != nil {
		t.Fatal(err)
	}
	if src != SourceFlags {
		t.Errorf("source = %q, want %q", src, SourceFlags)
	}
	if cfg.Host != "https://api.example:6443" || cfg.BearerToken != "sha256~tok" {
		t.Errorf("unexpected host/token: %q %q", cfg.Host, cfg.BearerToken)
	}
	if cfg.QPS != 50 || cfg.Burst != 100 || cfg.UserAgent != "openshifthound/test" {
		t.Errorf("rate limits / user agent not applied: %v %v %q", cfg.QPS, cfg.Burst, cfg.UserAgent)
	}
}

func TestBuildConfigFromKubeconfig(t *testing.T) {
	// A minimal kubeconfig, like the one `oc login` writes.
	kc := filepath.Join(t.TempDir(), "config")
	content := `apiVersion: v1
kind: Config
clusters:
- name: lab
  cluster:
    server: https://api.lab.example:6443
    insecure-skip-tls-verify: true
users:
- name: me
  user:
    token: sha256~fromkubeconfig
contexts:
- name: lab-ctx
  context: {cluster: lab, user: me}
current-context: lab-ctx
`
	if err := os.WriteFile(kc, []byte(content), 0o600); err != nil {
		t.Fatal(err)
	}

	cfg, src, err := BuildConfig(Options{Kubeconfig: kc})
	if err != nil {
		t.Fatal(err)
	}
	if src != SourceKubeconfig {
		t.Errorf("source = %q, want %q", src, SourceKubeconfig)
	}
	if cfg.Host != "https://api.lab.example:6443" || cfg.BearerToken != "sha256~fromkubeconfig" {
		t.Errorf("unexpected host/token: %q %q", cfg.Host, cfg.BearerToken)
	}
	if !cfg.Insecure {
		t.Error("insecure-skip-tls-verify from kubeconfig was not honoured")
	}
}
