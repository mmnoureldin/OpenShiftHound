package collector

// scan.go detects hardcoded credentials in ConfigMap data. ConfigMaps are not
// meant to hold secrets, but tokens, cloud keys and private keys often end up
// there, and that is a real finding. Collecting ConfigMap data is opt-in
// (--scan-configmaps); even then we write only a REDACTED finding — the key
// name, which detector matched, and a short masked preview — never the value.

import (
	"context"
	"encoding/base64"
	"math"
	"regexp"
	"strings"

	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/runtime/schema"
)

// Finding is one redacted hit inside a ConfigMap. It carries no secret value.
type Finding struct {
	Key      string `json:"key"`      // the ConfigMap data key that matched
	Detector string `json:"detector"` // which rule fired (e.g. "aws-access-key", "private-key")
	Preview  string `json:"preview"`  // masked: first 2 chars + length, e.g. "AK… (40 chars)"
}

// keyNameHint matches data keys whose NAME suggests a credential.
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

// scanConfigMapData inspects a ConfigMap's data and binaryData maps and returns
// redacted findings. valueOf is called per (key, decoded-value).
func scanConfigMapData(data map[string]string, binaryData map[string]string) []Finding {
	var out []Finding
	seen := map[string]bool{}
	add := func(key, detector, value string) {
		if seen[key+"/"+detector] {
			return
		}
		seen[key+"/"+detector] = true
		out = append(out, Finding{Key: key, Detector: detector, Preview: mask(value)})
	}

	for key, val := range data {
		if det := detectValue(val); det != "" {
			add(key, det, val)
		} else if keyNameHint.MatchString(key) && looksSecretish(val) {
			add(key, "suspicious-key-name", val)
		}
	}
	// binaryData values are base64 in the API; decode before scanning.
	for key, b64 := range binaryData {
		val := b64
		if dec, err := base64.StdEncoding.DecodeString(b64); err == nil {
			val = string(dec)
		}
		if det := detectValue(val); det != "" {
			add(key, det, val)
		}
	}
	return out
}

// detectValue returns the name of the first value-detector that matches, or "".
func detectValue(v string) string {
	for _, d := range valueDetectors {
		if d.re.MatchString(v) {
			return d.name
		}
	}
	return ""
}

// looksSecretish is a conservative gate for the key-name heuristic: a single
// token that is long and high-entropy (so "true", "info", a URL or a short
// word under a key called "key" does not trigger a finding).
func looksSecretish(v string) bool {
	v = strings.TrimSpace(v)
	if len(v) < 16 || strings.ContainsAny(v, " \n\t") {
		return false
	}
	return shannonEntropy(v) >= 3.5
}

// shannonEntropy returns the per-character Shannon entropy (bits) of s.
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

// mask hides the value: at most the first two characters, then its length.
func mask(v string) string {
	v = strings.TrimSpace(v)
	head := ""
	for i, r := range v {
		if i >= 2 {
			break
		}
		head += string(r)
	}
	return head + "… (" + itoa(len(v)) + " chars)"
}

func itoa(n int) string {
	if n == 0 {
		return "0"
	}
	var b []byte
	for n > 0 {
		b = append([]byte{byte('0' + n%10)}, b...)
		n /= 10
	}
	return string(b)
}

// listConfigMapsScanned pages through ConfigMaps with the dynamic client (which
// returns their data), scans each, and writes a redacted object: metadata plus
// an oshFindings array. The data/binaryData maps are dropped entirely, so no
// value reaches disk.
func (c *Collector) listConfigMapsScanned(ctx context.Context, gvr schema.GroupVersionResource, ns string, w *listWriter, res *Result) error {
	opts := metav1.ListOptions{Limit: c.opts.PageSize}
	for {
		list, err := c.dyn.Resource(gvr).Namespace(ns).List(ctx, opts)
		if err != nil {
			return explainListError(err)
		}
		res.Pages++
		for i := range list.Items {
			obj := list.Items[i].Object
			data := stringMap(obj, "data")
			binaryData := stringMap(obj, "binaryData")
			findings := scanConfigMapData(data, binaryData)

			meta, _ := obj["metadata"].(map[string]any)
			sanitizeMeta(meta)
			out := map[string]any{"apiVersion": "v1", "kind": "ConfigMap", "metadata": meta}
			if len(findings) > 0 {
				out["oshFindings"] = findings
			}
			if err := w.Write(out); err != nil {
				return err
			}
			res.Count++
		}
		opts.Continue = list.GetContinue()
		if opts.Continue == "" {
			return nil
		}
	}
}

// stringMap reads obj[field] as a map[string]string (ConfigMap data is string->string).
func stringMap(obj map[string]any, field string) map[string]string {
	raw, ok := obj[field].(map[string]any)
	if !ok {
		return nil
	}
	out := make(map[string]string, len(raw))
	for k, v := range raw {
		if s, ok := v.(string); ok {
			out[k] = s
		}
	}
	return out
}

// sanitizeMeta drops managedFields and the last-applied annotation (which for a
// ConfigMap would contain the full data, values included) from a metadata map.
func sanitizeMeta(meta map[string]any) {
	if meta == nil {
		return
	}
	delete(meta, "managedFields")
	if ann, ok := meta["annotations"].(map[string]any); ok {
		delete(ann, lastApplied)
	}
}
