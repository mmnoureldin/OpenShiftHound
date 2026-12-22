package analyzer

// hardcoded.go finds credentials written directly into a workload's spec — a
// literal env var value, or a token baked into container command/args — rather
// than pulled from a Secret. These are a common and serious mistake: the value
// sits in the object (and in anyone's `oc get deploy -o yaml`) in clear text.
//
// Like the ConfigMap scan, only a REDACTED finding is recorded (the field, the
// detector that fired, and a masked preview) — never the value. The detectors
// are shared with the collector via internal/credscan.

import (
	"github.com/mmnoureldin/OpenShiftHound/internal/credscan"
	"github.com/mmnoureldin/OpenShiftHound/internal/graph"
)

// hardcodedSecrets scans pods and workload controllers for credentials embedded
// in container env values and command/args, drawing a finding node per hit.
func (b *Builder) hardcodedSecrets() {
	scanHolder := func(ns, holderID, display string, tmpl Object) {
		for ci, c := range containersOf(tmpl) {
			cname := str(c, "name")
			if cname == "" {
				cname = itoaLocal(ci)
			}
			// Literal env values (skip valueFrom: those are references, handled
			// by podSecrets as MountsSecret edges).
			for _, e := range slice(c, "env") {
				val := str(e, "value")
				if val == "" {
					continue
				}
				key := str(e, "name")
				if det := credscan.DetectKeyValue(key, val); det != "" {
					b.addHardcoded(ns, holderID, display, "env:"+cname+"/"+key, det, val)
				}
			}
			// command and args: positional, no key name, so value-detectors only.
			for _, field := range []string{"command", "args"} {
				for i, s := range strSlice(c, field) {
					if det := credscan.Detect(s); det != "" {
						b.addHardcoded(ns, holderID, display, field+":"+cname+"["+itoaLocal(i)+"]", det, s)
					}
				}
			}
		}
	}

	for _, o := range b.col.Get("", "pods") {
		ns, nm := namespace(o), name(o)
		scanHolder(ns, graph.PodID(ns, nm), nm, o)
	}
	for _, spec := range []struct{ group, resource, kind string }{
		{"apps", "deployments", "Deployment"}, {"apps", "daemonsets", "DaemonSet"},
		{"apps", "statefulsets", "StatefulSet"}, {"batch", "jobs", "Job"},
		{"batch", "cronjobs", "CronJob"}, {"apps.openshift.io", "deploymentconfigs", "DeploymentConfig"},
	} {
		for _, o := range b.col.Get(spec.group, spec.resource) {
			ns, nm := namespace(o), name(o)
			scanHolder(ns, graph.WorkloadID(ns, spec.kind, nm), nm, podTemplateOf(o, spec.kind))
		}
	}
}

// addHardcoded creates the finding node and links the holder to it. A cloud or
// private key is marked Tier Zero (its exposure is effectively total).
func (b *Builder) addHardcoded(ns, holderID, holder, field, detector, value string) {
	id := graph.HardcodedSecretID(holderID, field)
	b.g.AddNode(id, graph.KindHardcodedSecret, holder+" "+field, map[string]any{
		"namespace":       ns,
		"holder":          holder,
		"field":           field,
		"detector":        detector,
		"preview":         credscan.Mask(value),
		"embedded_secret": true,
	})
	b.g.AddEdge(holderID, id, graph.EdgeHasHardcodedSecret, map[string]any{"detector": detector})
	b.contains(ns, id)
	if credscan.HighRisk(detector) {
		b.g.MarkTierZero(id)
	}
}

// strSlice reads a container field (command/args) as a []string.
func strSlice(c Object, field string) []string {
	raw, ok := c[field].([]any)
	if !ok {
		return nil
	}
	out := make([]string, 0, len(raw))
	for _, v := range raw {
		if s, ok := v.(string); ok {
			out = append(out, s)
		}
	}
	return out
}

// itoaLocal is a tiny int->string without importing strconv at call sites.
func itoaLocal(n int) string {
	if n == 0 {
		return "0"
	}
	neg := n < 0
	if neg {
		n = -n
	}
	var b []byte
	for n > 0 {
		b = append([]byte{byte('0' + n%10)}, b...)
		n /= 10
	}
	if neg {
		b = append([]byte{'-'}, b...)
	}
	return string(b)
}
