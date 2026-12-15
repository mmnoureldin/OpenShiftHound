package analyzer

import (
	"k8s.io/apimachinery/pkg/apis/meta/v1/unstructured"

	"github.com/mmnoureldin/OpenShiftHound/internal/graph"
)

// workloads turns workload controllers (Deployment, DaemonSet, StatefulSet,
// Job, CronJob, DeploymentConfig) into nodes and links each to the service
// account its pods run as. Modifying a controller means running code as that
// SA, so CanManageWorkload -> namespace -> (Contains) workload -> RunsAs -> SA
// is a real path to the SA's permissions. A controller whose pod template is
// privileged (or uses host namespaces / dangerous caps) also reaches its nodes,
// independent of whether a pod is currently running.
func (b *Builder) workloads() {
	nodeNames := b.nodeNames()
	for _, spec := range []struct{ group, resource, kind string }{
		{"apps", "deployments", "Deployment"},
		{"apps", "daemonsets", "DaemonSet"},
		{"apps", "statefulsets", "StatefulSet"},
		{"batch", "jobs", "Job"},
		{"batch", "cronjobs", "CronJob"},
		{"apps.openshift.io", "deploymentconfigs", "DeploymentConfig"},
	} {
		for _, o := range b.col.Get(spec.group, spec.resource) {
			ns, nm := namespace(o), name(o)
			tmpl := podTemplateOf(o, spec.kind)
			sa := str(tmpl, "spec", "serviceAccountName")
			if sa == "" {
				sa = str(tmpl, "spec", "serviceAccount")
			}
			if sa == "" {
				sa = "default"
			}
			reasons := podEscapeReasons(tmpl)
			id := graph.WorkloadID(ns, spec.kind, nm)
			b.g.AddNode(id, graph.KindWorkload, nm, map[string]any{
				"namespace": ns, "workloadkind": spec.kind,
				"serviceaccount": sa, "privileged_template": len(reasons) > 0,
			})
			b.contains(ns, id)
			// The controller's pods run as this SA.
			b.g.AddEdge(id, graph.ServiceAccountID(ns, sa), graph.EdgeRunsAs, nil)
			// A privileged template reaches the nodes its pods land on.
			if len(reasons) > 0 {
				via := "privileged workload template"
				for _, n := range nodeNames {
					b.g.AddEdge(id, graph.NodeID(n), graph.EdgeCanEscapeToNode, map[string]any{"via": via})
				}
			}
		}
	}
}

// podTemplateOf returns the pod-template object (the piece carrying a "spec"
// with containers) for a workload. A CronJob nests it under
// spec.jobTemplate.spec.template; everything else uses spec.template.
func podTemplateOf(o Object, kind string) Object {
	path := []string{"spec", "template"}
	if kind == "CronJob" {
		path = []string{"spec", "jobTemplate", "spec", "template"}
	}
	m, found, err := unstructured.NestedMap(o, path...)
	if !found || err != nil {
		return Object{}
	}
	return m
}
