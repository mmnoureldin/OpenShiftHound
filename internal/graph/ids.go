package graph

import (
	"fmt"
	"strings"
)

// Node IDs must be stable and unique: two passes that mention the same
// service account must produce the same ID, so the graph merges them into one
// node instead of creating duplicates. We build IDs from the kind plus the
// object's natural key (namespace/name for namespaced things, name otherwise).
//
// GO NOTE: these are plain functions returning strings. Keeping ID
// construction in one place means the whole codebase agrees on the format, and
// a change here (say, adding a cluster name prefix for multi-cluster) touches
// nothing else.

// nsName joins a namespace and name as "namespace/name".
func nsName(namespace, name string) string {
	return namespace + "/" + name
}

func UserID(name string) string          { return "osh:user:" + name }
func GroupID(name string) string         { return "osh:group:" + name }
func IdentityID(name string) string      { return "osh:identity:" + name }
func NamespaceID(name string) string     { return "osh:ns:" + name }
func NodeID(name string) string          { return "osh:node:" + name }
func SCCID(name string) string           { return "osh:scc:" + name }
func ClusterRoleID(name string) string   { return "osh:clusterrole:" + name }
func CloudIdentityID(name string) string { return "osh:cloud:" + name }

func ServiceAccountID(namespace, name string) string { return "osh:sa:" + nsName(namespace, name) }
func PodID(namespace, name string) string            { return "osh:pod:" + nsName(namespace, name) }
func RoleID(namespace, name string) string           { return "osh:role:" + nsName(namespace, name) }
func SecretID(namespace, name string) string         { return "osh:secret:" + nsName(namespace, name) }
func BuildConfigID(namespace, name string) string {
	return "osh:buildconfig:" + nsName(namespace, name)
}
func ImageStreamID(namespace, name string) string {
	return "osh:imagestream:" + nsName(namespace, name)
}
func RouteID(namespace, name string) string     { return "osh:route:" + nsName(namespace, name) }
func OperatorID(namespace, name string) string  { return "osh:operator:" + nsName(namespace, name) }
func MachineConfigID(name string) string        { return "osh:machineconfig:" + name }
func ServiceID(namespace, name string) string   { return "osh:service:" + nsName(namespace, name) }
func WebhookID(name string) string              { return "osh:webhook:" + name }
func IdentityProviderID(name string) string     { return "osh:idp:" + name }
func ConfigMapID(namespace, name string) string { return "osh:configmap:" + nsName(namespace, name) }

// HardcodedSecretID identifies a credential found hardcoded in a workload spec,
// keyed by the holder's ID and the field (env var / arg index) it was found in.
func HardcodedSecretID(holderID, field string) string {
	return "osh:hardcoded:" + holderID + "#" + field
}
func AbsentProjectID(name string) string { return "osh:absentproject:" + name }

// WorkloadID identifies a workload controller; kind is included because a
// Deployment and a StatefulSet can share a name in the same namespace.
func WorkloadID(namespace, kind, name string) string {
	return "osh:workload:" + namespace + "/" + kind + "/" + name
}

// AdmissionPolicyID identifies a Kyverno policy or a ValidatingAdmissionPolicy.
// Namespaced Kyverno Policies pass their namespace; cluster-scoped ones pass "".
func AdmissionPolicyID(namespace, name string) string {
	if namespace == "" {
		return "osh:admissionpolicy:" + name
	}
	return "osh:admissionpolicy:" + nsName(namespace, name)
}

// SubjectID maps an RBAC subject (the thing a RoleBinding points at) to a node
// ID. OpenShift/Kubernetes subjects have a Kind of User, Group or
// ServiceAccount. A ServiceAccount subject may carry its own namespace, or
// inherit the binding's namespace, which the caller passes as defaultNS.
func SubjectID(kind, namespace, name, defaultNS string) (string, bool) {
	switch kind {
	case "User":
		return UserID(name), true
	case "Group":
		return GroupID(name), true
	case "ServiceAccount":
		ns := namespace
		if ns == "" {
			ns = defaultNS
		}
		return ServiceAccountID(ns, name), true
	default:
		return "", false
	}
}

// ParseSAUsername turns the username form "system:serviceaccount:<ns>:<name>"
// (how a ServiceAccount appears in RBAC as a User, and in tokens) back into a
// ServiceAccount node ID. It reports ok=false for anything that isn't that
// form.
func ParseSAUsername(username string) (id string, ok bool) {
	const prefix = "system:serviceaccount:"
	if !strings.HasPrefix(username, prefix) {
		return "", false
	}
	rest := strings.TrimPrefix(username, prefix)
	parts := strings.SplitN(rest, ":", 2)
	if len(parts) != 2 || parts[0] == "" || parts[1] == "" {
		return "", false
	}
	return ServiceAccountID(parts[0], parts[1]), true
}

// SAUsername builds "system:serviceaccount:<ns>:<name>" from the parts.
func SAUsername(namespace, name string) string {
	return fmt.Sprintf("system:serviceaccount:%s:%s", namespace, name)
}
