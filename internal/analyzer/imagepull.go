package analyzer

import (
	"encoding/json"
	"strings"

	"github.com/mmnoureldin/OpenShiftHound/internal/graph"
)

// imagePull draws the image-poisoning blast radius: ImageStream -PulledBy->
// each Pod and Workload that runs one of its images. Combined with CanPushImage
// (subject -> ImageStream) and RunsAs, this shows exactly what an attacker who
// can push to a stream reaches:
//
//	pusher -CanPushImage-> ImageStream -PulledBy-> Workload/Pod -RunsAs-> SA
//
// Matching is best-effort by image reference: an exact match against the
// stream's status repository, or the internal-registry path .../<ns>/<name>.
// External images (docker.io/..., quay.io/... not backed by a stream) do not
// match, which is correct — you can't poison them by pushing to a stream.
func (b *Builder) imagePull() {
	repoToIS := map[string]string{}   // full repo path (no tag/digest) -> ImageStream node id
	nsNameToIS := map[string]string{} // "<ns>/<name>" -> ImageStream node id
	for _, o := range b.col.Get("image.openshift.io", "imagestreams") {
		ns, nm := namespace(o), name(o)
		id := graph.ImageStreamID(ns, nm)
		nsNameToIS[ns+"/"+nm] = id
		for _, f := range [][]string{{"status", "dockerImageRepository"}, {"status", "publicDockerImageRepository"}} {
			if repo := str(o, f...); repo != "" {
				repoToIS[stripTagDigest(repo)] = id
			}
		}
	}
	if len(nsNameToIS) == 0 {
		return
	}

	match := func(image string) string {
		r := stripTagDigest(image)
		if id, ok := repoToIS[r]; ok {
			return id
		}
		// Internal registry path: .../<ns>/<name>.
		if strings.Contains(r, "image-registry.openshift-image-registry") || !hasRegistryHost(r) {
			if key := lastTwoSegments(r); key != "" {
				if id, ok := nsNameToIS[key]; ok {
					return id
				}
			}
		}
		return ""
	}

	seen := map[string]bool{} // dedup (isID -> target) handled by graph, but skip repeats cheaply
	link := func(targetID string, images []string) {
		for _, img := range images {
			if img == "" {
				continue
			}
			if isID := match(img); isID != "" {
				key := isID + "\x00" + targetID
				if seen[key] {
					continue
				}
				seen[key] = true
				b.g.AddEdge(isID, targetID, graph.EdgePulledBy, nil)
			}
		}
	}

	for _, o := range b.col.Get("", "pods") {
		// Skip controller-managed pods; their images come from the workload
		// template scanned below, so including them would draw PulledBy once per
		// replica. Standalone pods are still linked.
		if k, _ := ownerRef(o); k != "" {
			continue
		}
		link(graph.PodID(namespace(o), name(o)), containerImages(o))
	}
	for _, spec := range []struct{ group, resource, kind string }{
		{"apps", "deployments", "Deployment"}, {"apps", "daemonsets", "DaemonSet"},
		{"apps", "statefulsets", "StatefulSet"}, {"batch", "jobs", "Job"},
		{"batch", "cronjobs", "CronJob"}, {"apps.openshift.io", "deploymentconfigs", "DeploymentConfig"},
	} {
		for _, o := range b.col.Get(spec.group, spec.resource) {
			wid := graph.WorkloadID(namespace(o), spec.kind, name(o))
			tmpl := podTemplateOf(o, spec.kind)
			link(wid, containerImages(tmpl))
			// Deployments/DeploymentConfigs can track an ImageStreamTag via the
			// image.openshift.io/triggers annotation (or DC spec.triggers), even
			// when the template image is a placeholder. Resolve those too.
			for _, tr := range triggerImageStreams(o, namespace(o)) {
				if isID, ok := nsNameToIS[tr.key]; ok {
					b.g.AddEdge(isID, wid, graph.EdgePulledBy, nil)
				}
			}
		}
	}
}

// triggerImageStreams returns the "<ns>/<name>" keys of image streams a
// workload tracks via the image.openshift.io/triggers annotation or a
// DeploymentConfig's ImageChange triggers. defaultNS is the workload's namespace.
func triggerImageStreams(o Object, defaultNS string) []triggerRef {
	var out []triggerRef
	add := func(ns, isTag string) {
		if isTag == "" {
			return
		}
		is := isTag
		if i := strings.LastIndex(is, ":"); i >= 0 { // strip the :tag
			is = is[:i]
		}
		if ns == "" {
			ns = defaultNS
		}
		out = append(out, triggerRef{ns, ns + "/" + is})
	}
	// Annotation form (Deployments/DaemonSets/...): a JSON array of triggers.
	if raw := annotation(o, "image.openshift.io/triggers"); raw != "" {
		var triggers []struct {
			From struct {
				Kind, Name, Namespace string
			} `json:"from"`
		}
		if json.Unmarshal([]byte(raw), &triggers) == nil {
			for _, t := range triggers {
				if t.From.Kind == "ImageStreamTag" {
					add(t.From.Namespace, t.From.Name)
				}
			}
		}
	}
	// DeploymentConfig form: spec.triggers[].imageChangeParams.from.
	for _, t := range slice(o, "spec", "triggers") {
		if str(t, "type") == "ImageChange" {
			add(str(t, "imageChangeParams", "from", "namespace"), str(t, "imageChangeParams", "from", "name"))
		}
	}
	return out
}

type triggerRef struct{ ns, key string }

// containerImages returns the image of every container in a pod/template.
func containerImages(o Object) []string {
	var out []string
	for _, c := range containersOf(o) {
		if img := str(c, "image"); img != "" {
			out = append(out, img)
		}
	}
	return out
}

// stripTagDigest removes a :tag and/or @sha256:... from an image reference,
// leaving the repository path.
func stripTagDigest(ref string) string {
	if i := strings.Index(ref, "@"); i >= 0 {
		ref = ref[:i]
	}
	slash := strings.LastIndex(ref, "/")
	seg := ref[slash+1:]
	if c := strings.LastIndex(seg, ":"); c >= 0 {
		ref = ref[:slash+1] + seg[:c]
	}
	return ref
}

// hasRegistryHost reports whether the first path segment looks like a registry
// host (contains a dot or a colon, e.g. quay.io or host:5000).
func hasRegistryHost(ref string) bool {
	first := ref
	if i := strings.Index(ref, "/"); i >= 0 {
		first = ref[:i]
	}
	return strings.ContainsAny(first, ".:")
}

// lastTwoSegments returns "<ns>/<name>" from a repo path, or "".
func lastTwoSegments(ref string) string {
	parts := strings.Split(ref, "/")
	if len(parts) < 2 {
		return ""
	}
	return parts[len(parts)-2] + "/" + parts[len(parts)-1]
}
