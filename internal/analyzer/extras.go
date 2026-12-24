package analyzer

import (
	"strings"

	"github.com/mmnoureldin/OpenShiftHound/internal/graph"
)

// extras.go adds inventory/finding nodes that round out parity with other
// OpenShift tools: ConfigMaps flagged for a hardcoded credential, admission
// webhook configurations, and configured identity providers.

// configMaps turns the collector's redacted ConfigMap findings (from
// --scan-configmaps) into nodes. Only flagged ConfigMaps become nodes, so the
// graph stays focused on findings rather than every ConfigMap in the cluster.
func (b *Builder) configMaps() {
	// Flagged ConfigMap names per namespace, so we can link the pods/workloads
	// that consume one.
	flagged := map[string]bool{} // "ns/name"
	for _, o := range b.col.Get("", "configmaps") {
		findings := slice(o, "oshFindings")
		if len(findings) == 0 {
			continue
		}
		ns, nm := namespace(o), name(o)
		var keys, detectors []string
		for _, f := range findings {
			keys = append(keys, str(f, "key"))
			detectors = append(detectors, str(f, "detector"))
		}
		id := graph.ConfigMapID(ns, nm)
		b.g.AddNode(id, graph.KindConfigMap, nm, map[string]any{
			"namespace":       ns,
			"embedded_secret": true,
			"keys":            strings.Join(dedup(keys), ","),
			"detectors":       strings.Join(dedup(detectors), ","),
		})
		b.contains(ns, id)
		flagged[ns+"/"+nm] = true
		// A private key or cloud key in a ConfigMap is as good as a Tier Zero
		// secret: flag the worst detectors.
		for _, d := range detectors {
			if d == "private-key-block" || d == "aws-access-key-id" {
				b.g.MarkTierZero(id)
			}
		}
	}
	if len(flagged) == 0 {
		return
	}
	// Link pods and workloads that mount a flagged ConfigMap (volume, projected,
	// or env) to it, so "consumes a ConfigMap holding a credential" is a path.
	linkRefs := func(ns, holderID string, o Object) {
		for _, cm := range configMapRefs(o) {
			if flagged[ns+"/"+cm] {
				b.g.AddEdge(holderID, graph.ConfigMapID(ns, cm), graph.EdgeMountsSecret,
					map[string]any{"via": "configmap"})
			}
		}
	}
	for _, o := range b.col.Get("", "pods") {
		// Skip controller-managed pods; their ConfigMap refs come from the
		// workload template scanned below (avoids one edge per replica).
		if k, _ := ownerRef(o); k != "" {
			continue
		}
		linkRefs(namespace(o), graph.PodID(namespace(o), name(o)), o)
	}
	for _, spec := range []struct{ group, resource, kind string }{
		{"apps", "deployments", "Deployment"}, {"apps", "daemonsets", "DaemonSet"},
		{"apps", "statefulsets", "StatefulSet"}, {"batch", "jobs", "Job"},
		{"batch", "cronjobs", "CronJob"}, {"apps.openshift.io", "deploymentconfigs", "DeploymentConfig"},
	} {
		for _, o := range b.col.Get(spec.group, spec.resource) {
			linkRefs(namespace(o), graph.WorkloadID(namespace(o), spec.kind, name(o)), podTemplateOf(o, spec.kind))
		}
	}
}

// webhookNodes creates a node per admission webhook configuration. A mutating
// webhook can rewrite any object on admission (the write path is already an
// edge to cluster-admin); the node adds inventory and flags a fail-open
// (failurePolicy: Ignore) webhook, which can be bypassed by taking it down.
func (b *Builder) webhookNodes() {
	for _, res := range []struct {
		resource string
		mutating bool
	}{
		{"mutatingwebhookconfigurations", true},
		{"validatingwebhookconfigurations", false},
	} {
		for _, o := range b.col.Get("admissionregistration.k8s.io", res.resource) {
			hooks := slice(o, "webhooks")
			failOpen := false
			for _, h := range hooks {
				if str(h, "failurePolicy") == "Ignore" {
					failOpen = true
				}
			}
			b.g.AddNode(graph.WebhookID(name(o)), graph.KindWebhook, name(o), map[string]any{
				"mutating":  res.mutating,
				"webhooks":  len(hooks),
				"fail_open": failOpen,
			})
		}
	}
}

// identityProviders reads the OAuth config and creates a node per configured
// identity provider, linking each collected Identity to the provider it came
// through. Weak provider types (e.g. HTPasswd) are flagged.
func (b *Builder) identityProviders() {
	for _, o := range b.col.Get("config.openshift.io", "oauths") {
		for _, idp := range slice(o, "spec", "identityProviders") {
			pname := str(idp, "name")
			if pname == "" {
				continue
			}
			ptype := identityProviderType(idp)
			b.g.AddNode(graph.IdentityProviderID(pname), graph.KindIdentityProvider, pname, map[string]any{
				"type": ptype,
				"weak": ptype == "HTPasswd",
			})
		}
	}
	// Link identities to their provider. An Identity's name is "<provider>:<user>"
	// and it carries providerName; connect on whichever we have.
	for _, o := range b.col.Get("user.openshift.io", "identities") {
		provider := str(o, "providerName")
		if provider == "" {
			if i := strings.IndexByte(name(o), ':'); i > 0 {
				provider = name(o)[:i]
			}
		}
		if provider == "" {
			continue
		}
		// Only link to a provider node we actually created from the OAuth config.
		if b.g.Has(graph.IdentityProviderID(provider)) {
			b.g.AddEdge(graph.IdentityID(name(o)), graph.IdentityProviderID(provider), graph.EdgeUsesProvider, nil)
		}
	}
}

// identityProviderType returns the provider's type. OpenShift encodes it as the
// single non-name key under the provider (e.g. "htpasswd", "ldap"), or as a
// "type" field; fall back to the presence of a known block.
func identityProviderType(idp Object) string {
	if t := str(idp, "type"); t != "" {
		return t
	}
	for _, t := range []struct{ key, label string }{
		{"htpasswd", "HTPasswd"}, {"ldap", "LDAP"}, {"oidc", "OpenID"},
		{"openID", "OpenID"}, {"github", "GitHub"}, {"google", "Google"},
		{"requestHeader", "RequestHeader"}, {"keystone", "Keystone"},
		{"gitlab", "GitLab"}, {"basicAuth", "BasicAuth"},
	} {
		if _, ok := idp[t.key]; ok {
			return t.label
		}
	}
	return "unknown"
}

// extras runs the inventory/finding passes.
func (b *Builder) extras() {
	b.configMaps()
	b.webhookNodes()
	b.identityProviders()
}
