// Package credscan detects credential-shaped strings and reports them in a
// REDACTED form — the matching detector and a short masked preview, never the
// value itself. It is shared by the collector (ConfigMap data scan), the
// analyzer (hardcoded values in workload specs) and the offline `scan` command
// (manifest files), so all three agree on what counts as a secret and how it is
// masked.
package credscan

import (
	"math"
	"regexp"
	"strconv"
	"strings"
)

// Finding is one redacted hit. It carries no secret value. The JSON tags match
// what the collector writes into a ConfigMap's oshFindings array and what the
// analyzer reads back, so they must not change.
type Finding struct {
	Key      string `json:"key"`      // the data key / env var / field that matched
	Detector string `json:"detector"` // which rule fired, e.g. "aws-access-key-id"
	Preview  string `json:"preview"`  // masked, e.g. "AK… (40 chars)"
}

// keyNameHint matches a key whose NAME alone suggests a credential.
var keyNameHint = regexp.MustCompile(`(?i)(pass(word|wd)?|secret|token|api[-_]?key|access[-_]?key|private[-_]?key|credential|\bkey\b)`)

// valueDetectors recognise credential-shaped VALUES. Order matters: the first
// match wins, so specific patterns come before the generic entropy check.
var valueDetectors = []struct {
	name string
	re   *regexp.Regexp
}{
	{"aws-access-key-id", regexp.MustCompile(`\b(AKIA|ASIA)[0-9A-Z]{16}\b`)},
	{"private-key-block", regexp.MustCompile(`-----BEGIN [A-Z ]*PRIVATE KEY-----`)},
	{"jwt", regexp.MustCompile(`\beyJ[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}`)},
	{"github-token", regexp.MustCompile(`\bgh[pousr]_[A-Za-z0-9]{36}\b`)},
	{"slack-token", regexp.MustCompile(`\bxox[baprs]-[A-Za-z0-9-]{10,}`)},
	{"bearer-secret", regexp.MustCompile(`(?i)bearer\s+[A-Za-z0-9._-]{20,}`)},
}

// Detect returns the name of the first value-detector that matches v, or "".
func Detect(v string) string {
	for _, d := range valueDetectors {
		if d.re.MatchString(v) {
			return d.name
		}
	}
	return ""
}

// DetectKeyValue classifies a (key, value) pair: a value-detector match wins;
// otherwise, if the key name hints at a credential and the value is long and
// high-entropy, it is reported as "suspicious-key-name". Returns "" for no hit.
func DetectKeyValue(key, value string) string {
	if det := Detect(value); det != "" {
		return det
	}
	if keyNameHint.MatchString(key) && LooksSecretish(value) {
		return "suspicious-key-name"
	}
	return ""
}

// HighRisk reports whether a detector denotes a credential whose exposure is
// effectively total (cloud root key or private key) — used to mark Tier Zero.
func HighRisk(detector string) bool {
	return detector == "private-key-block" || detector == "aws-access-key-id"
}

// LooksSecretish is a conservative gate for the key-name heuristic: a single
// long, high-entropy token (so "true", "info", a URL or a short word does not
// trigger a finding under a key merely called "key").
func LooksSecretish(v string) bool {
	v = strings.TrimSpace(v)
	if len(v) < 16 || strings.ContainsAny(v, " \n\t") {
		return false
	}
	return shannonEntropy(v) >= 3.5
}

func shannonEntropy(s string) float64 {
	if s == "" {
		return 0
	}
	freq := map[rune]float64{}
	for _, r := range s {
		freq[r]++
	}
	n := float64(len(s))
	var h float64
	for _, c := range freq {
		p := c / n
		h -= p * math.Log2(p)
	}
	return h
}

// Mask hides a value: at most its first two characters, then its length.
func Mask(v string) string {
	v = strings.TrimSpace(v)
	head := ""
	for i, r := range v {
		if i >= 2 {
			break
		}
		head += string(r)
	}
	return head + "… (" + strconv.Itoa(len(v)) + " chars)"
}
