package collector

// scan.go detects hardcoded credentials in ConfigMap data. ConfigMaps are not
// meant to hold secrets, but tokens, cloud keys and private keys often end up
// there, and that is a real finding. Collecting ConfigMap data is opt-in
// (--scan-configmaps); even then we write only a REDACTED finding — the key
// name, which detector matched, and a short masked preview — never the value.

import (
	"context"
	"encoding/base64"

	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/runtime/schema"

	"github.com/mmnoureldin/OpenShiftHound/internal/credscan"
)

// Finding is one redacted hit inside a ConfigMap. It carries no secret value.
// The detector logic is shared with the analyzer and the offline scanner.
type Finding = credscan.Finding

// scanConfigMapData inspects a ConfigMap's data and binaryData maps and returns
// redacted findings. No value ever appears in a finding.
func scanConfigMapData(data map[string]string, binaryData map[string]string) []Finding {
	var out []Finding
	seen := map[string]bool{}
	add := func(key, detector, value string) {
		if seen[key+"/"+detector] {
			return
		}
		seen[key+"/"+detector] = true
		out = append(out, Finding{Key: key, Detector: detector, Preview: credscan.Mask(value)})
	}

	for key, val := range data {
		if det := credscan.DetectKeyValue(key, val); det != "" {
			add(key, det, val)
		}
	}
	// binaryData values are base64 in the API; decode before scanning.
	for key, b64 := range binaryData {
		val := b64
		if dec, err := base64.StdEncoding.DecodeString(b64); err == nil {
			val = string(dec)
		}
		if det := credscan.Detect(val); det != "" {
			add(key, det, val)
		}
	}
	return out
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
