package analyzer

// hardcoded.go finds credentials written directly into a workload's spec — a
// literal env var value, or a token baked into container command/args — rather
// than pulled from a Secret. These are a common and serious mistake: the value
// sits in the object (and in anyone's `oc get deploy -o yaml`) in clear text.
//
// It covers two scopes:
//   - current workloads (pods + controllers), always.
//   - historical revisions (old ReplicaSets, ReplicationControllers and
//     ControllerRevisions), when those were collected (collect --include-history
//     or the oc-dump scripts). A secret removed from the live spec but still
//     present in an old revision can be reintroduced by `oc rollout undo`, so it
//     is a real finding; such findings carry historical=true and the revision.
//
// Like the ConfigMap scan, only a REDACTED finding is recorded (the field, the
// detector that fired, and a masked preview) — never the value. The detectors
// are shared with the collector via internal/credscan.

import (
	"github.com/mmnoureldin/OpenShiftHound/internal/credscan"
	"github.com/mmnoureldin/OpenShiftHound/internal/graph"
)

// hardcodedSecrets scans current pods and workload controllers for credentials
// embedded in container env values and command/args.
func (b *Builder) hardcodedSecrets() {
	for _, o := range b.col.Get("", "pods") {
		// Skip controller-managed pods: their env/args come from the owning
		// workload's template, which we scan below, so scanning the pods too
		// would report the same secret once per replica. Standalone pods (no
		// ownerReference) are still scanned here.
		if k, _ := ownerRef(o); k != "" {
			continue
		}
		ns, nm := namespace(o), name(o)
		holderID := graph.PodID(ns, nm)
		b.scanContainersForSecrets(o, func(field, detector, value string) {
			b.addHardcoded(ns, holderID, nm, field, detector, value)
		})
	}
	for _, spec := range workloadKinds {
		for _, o := range b.col.Get(spec.group, spec.resource) {
			ns, nm := namespace(o), name(o)
			holderID := graph.WorkloadID(ns, spec.kind, nm)
			b.scanContainersForSecrets(podTemplateOf(o, spec.kind), func(field, detector, value string) {
				b.addHardcoded(ns, holderID, nm, field, detector, value)
			})
		}
	}
}

// historicalSecrets scans retained revisions for credentials that may have been
// removed from the live spec but are still recoverable via a rollback. It is a
// no-op unless the history objects were collected.
func (b *Builder) historicalSecrets() {
	// ReplicaSets (Deployment history) and ReplicationControllers (DeploymentConfig
	// history) both carry a pod template at spec.template.
	for _, src := range []struct{ group, resource, kind string }{
		{"apps", "replicasets", "ReplicaSet"},
		{"", "replicationcontrollers", "ReplicationController"},
	} {
		for _, o := range b.col.Get(src.group, src.resource) {
			b.scanRevision(o, src.kind, podTemplateOf(o, src.kind))
		}
	}
	// ControllerRevisions (StatefulSet/DaemonSet history) store the snapshot
	// under .data; the pod template, when present, sits at data.spec.template.
	for _, o := range b.col.Get("apps", "controllerrevisions") {
		tmpl := mapAt(o, "data", "spec", "template")
		if len(tmpl) == 0 {
			continue
		}
		b.scanRevision(o, "ControllerRevision", tmpl)
	}
}

// scanRevision scans one history object's template, attributing findings to the
// owning live workload when an ownerReference names one (so "this Deployment has
// a dormant secret in revision N" is a path), otherwise to the revision itself.
func (b *Builder) scanRevision(o Object, sourceKind string, tmpl Object) {
	if len(tmpl) == 0 {
		return
	}
	ns := namespace(o)
	ownerKind, ownerName := ownerRef(o)
	holderID, holder := "", ""
	if ownerName != "" {
		holder = ownerName
		holderID = graph.WorkloadID(ns, ownerKind, ownerName)
	} else {
		holder = name(o)
		holderID = graph.WorkloadID(ns, sourceKind, holder)
	}
	// Make sure the holder node exists (the live workload may be gone).
	b.g.AddNode(holderID, graph.KindWorkload, holder, map[string]any{"namespace": ns})

	rev := revisionOf(o)
	b.scanContainersForSecrets(tmpl, func(field, detector, value string) {
		b.addHistoricalHardcoded(ns, holderID, holder, sourceKind, rev, field, detector, value)
	})
}

// scanContainersForSecrets runs the credential detectors over every container's
// literal env values and command/args in a pod spec or template, calling emit
// for each hit. valueFrom env entries are skipped (those are references, drawn
// as MountsSecret edges by podSecrets).
func (b *Builder) scanContainersForSecrets(tmpl Object, emit func(field, detector, value string)) {
	for ci, c := range containersOf(tmpl) {
		cname := str(c, "name")
		if cname == "" {
			cname = itoaLocal(ci)
		}
		for _, e := range slice(c, "env") {
			val := str(e, "value")
			if val == "" {
				continue
			}
			if det := credscan.DetectKeyValue(str(e, "name"), val); det != "" {
				emit("env:"+cname+"/"+str(e, "name"), det, val)
			}
		}
		for _, field := range []string{"command", "args"} {
			for i, s := range strSlice(c, field) {
				if det := credscan.Detect(s); det != "" {
					emit(field+":"+cname+"["+itoaLocal(i)+"]", det, s)
				}
			}
		}
	}
}

// addHardcoded creates a current-spec finding node and links the holder to it.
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

// addHistoricalHardcoded creates a finding for a credential found in a retained
// revision. The source kind and revision are folded into the node ID so a
// historical hit never merges with a live one for the same field.
func (b *Builder) addHistoricalHardcoded(ns, holderID, holder, source, rev, field, detector, value string) {
	tag := "history:" + source
	if rev != "" {
		tag += "/" + rev
	}
	id := graph.HardcodedSecretID(holderID, tag+"/"+field)
	props := map[string]any{
		"namespace":       ns,
		"holder":          holder,
		"field":           field,
		"detector":        detector,
		"preview":         credscan.Mask(value),
		"embedded_secret": true,
		"historical":      true,
		"source":          source,
	}
	if rev != "" {
		props["revision"] = rev
	}
	b.g.AddNode(id, graph.KindHardcodedSecret, holder+" ("+source+" rev "+rev+") "+field, props)
	b.g.AddEdge(holderID, id, graph.EdgeHasHardcodedSecret, map[string]any{"detector": detector, "historical": true})
	b.contains(ns, id)
	if credscan.HighRisk(detector) {
		b.g.MarkTierZero(id)
	}
}

// workloadKinds are the current controllers whose pod templates are scanned.
var workloadKinds = []struct{ group, resource, kind string }{
	{"apps", "deployments", "Deployment"}, {"apps", "daemonsets", "DaemonSet"},
	{"apps", "statefulsets", "StatefulSet"}, {"batch", "jobs", "Job"},
	{"batch", "cronjobs", "CronJob"}, {"apps.openshift.io", "deploymentconfigs", "DeploymentConfig"},
}

// ownerRef returns the kind and name of the first ownerReference, or "","".
func ownerRef(o Object) (string, string) {
	for _, r := range slice(o, "metadata", "ownerReferences") {
		return str(r, "kind"), str(r, "name")
	}
	return "", ""
}

// revisionOf reads a revision number from the common annotations/fields used by
// ReplicaSets, ReplicationControllers and ControllerRevisions. Best effort.
func revisionOf(o Object) string {
	if v := str(o, "metadata", "annotations", "deployment.kubernetes.io/revision"); v != "" {
		return v
	}
	if v := str(o, "metadata", "annotations", "openshift.io/deployment-config.latest-version"); v != "" {
		return v
	}
	if r, ok := o["revision"].(float64); ok {
		return itoaLocal(int(r))
	}
	return ""
}

// mapAt is a nil-safe nested-map accessor: it walks path and returns the map
// there, or an empty Object if any step is missing or not a map.
func mapAt(o Object, path ...string) Object {
	cur := o
	for _, p := range path {
		next, ok := cur[p].(map[string]any)
		if !ok {
			return Object{}
		}
		cur = next
	}
	return cur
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
