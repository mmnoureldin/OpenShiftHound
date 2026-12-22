package credscan

import "testing"

func TestDetect(t *testing.T) {
	cases := []struct{ in, want string }{
		{"AKIAIOSFODNN7EXAMPLE", "aws-access-key-id"},
		{"-----BEGIN RSA PRIVATE KEY-----", "private-key-block"},
		{"ghp_0123456789abcdef0123456789abcdef0123", "github-token"},
		{"just a sentence", ""},
	}
	for _, c := range cases {
		if got := Detect(c.in); got != c.want {
			t.Errorf("Detect(%q) = %q, want %q", c.in, got, c.want)
		}
	}
}

func TestDetectKeyValue(t *testing.T) {
	// High-entropy value under a hinting key name is flagged...
	if DetectKeyValue("DB_PASSWORD", "x7Qf9zL2mN4pR8vT") == "" {
		t.Error("expected suspicious-key-name for a high-entropy password value")
	}
	// ...but a short/plain value under the same key is not.
	if DetectKeyValue("DB_PASSWORD", "changeme") != "" {
		t.Error("short plain value should not be flagged by the key-name heuristic")
	}
	// A non-hinting key with a plain value is never flagged.
	if DetectKeyValue("replicas", "3") != "" {
		t.Error("plain config value should not be flagged")
	}
}

func TestMaskAndHighRisk(t *testing.T) {
	if m := Mask("AKIAIOSFODNN7EXAMPLE"); m != "AK… (20 chars)" {
		t.Errorf("Mask = %q", m)
	}
	if !HighRisk("private-key-block") || HighRisk("jwt") {
		t.Error("HighRisk classification wrong")
	}
}
