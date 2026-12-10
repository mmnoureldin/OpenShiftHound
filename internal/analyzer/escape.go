package analyzer

import "strings"

// escape.go centralises "what makes a pod or an SCC able to break out to its
// node". It is shared by the SCC pass (which flags dangerous SCCs and running
// pods) and the admission pass (which decides whether a namespace blocks these).
//
// The escape primitives follow the OpenShift pen-test methodology:
//   - privileged containers / allowPrivilegedContainer
//   - host namespaces: hostPID, hostIPC, hostNetwork
//   - hostPath volumes (host file read/write); a mounted container-runtime
//     socket (crio/containerd/docker .sock) is called out specially, since it
//     controls every container on the node
//   - dangerous Linux capabilities (CAP_SYS_ADMIN and friends; the class behind
//     CVE-2022-0492)

// dangerousCaps are capabilities whose presence enables (or greatly eases) a
// container escape. Names are compared without the optional CAP_ prefix.
var dangerousCaps = map[string]bool{
	"ALL": true, "SYS_ADMIN": true, "SYS_MODULE": true, "SYS_PTRACE": true,
	"SYS_RAWIO": true, "SYS_BOOT": true, "NET_ADMIN": true, "DAC_READ_SEARCH": true,
	"DAC_OVERRIDE": true, "BPF": true, "PERFMON": true, "CHECKPOINT_RESTORE": true,
}

func normalizeCap(c string) string {
	return strings.TrimPrefix(strings.ToUpper(strings.TrimSpace(c)), "CAP_")
}

// isRuntimeSocket reports whether a hostPath points at a container-runtime
// socket (controlling it is equivalent to controlling the node's containers).
func isRuntimeSocket(path string) bool {
	p := strings.ToLower(path)
	for _, s := range []string{"crio.sock", "containerd.sock", "dockershim.sock", "docker.sock"} {
		if strings.Contains(p, s) {
			return true
		}
	}
	return strings.HasSuffix(p, ".sock")
}

// containersOf returns every container spec in a pod (regular, init, ephemeral).
func containersOf(o Object) []Object {
	var out []Object
	for _, f := range [][]string{{"spec", "containers"}, {"spec", "initContainers"}, {"spec", "ephemeralContainers"}} {
		out = append(out, slice(o, f...)...)
	}
	return out
}

// podEscapeReasons returns the reasons a pod could break out to its node, or an
// empty slice if it cannot. The reasons double as human-readable edge labels.
func podEscapeReasons(o Object) []string {
	var r []string
	if podHasPrivilegedContainer(o) {
		r = append(r, "privileged")
	}
	if boolField(o, "spec", "hostPID") {
		r = append(r, "hostPID")
	}
	if boolField(o, "spec", "hostIPC") {
		r = append(r, "hostIPC")
	}
	if boolField(o, "spec", "hostNetwork") {
		r = append(r, "hostNetwork")
	}
	for _, v := range slice(o, "spec", "volumes") {
		if p := str(v, "hostPath", "path"); p != "" {
			if isRuntimeSocket(p) {
				r = append(r, "runtime-socket")
			} else {
				r = append(r, "hostPath")
			}
		}
	}
	for _, c := range containersOf(o) {
		for _, cap := range strings_(c, "securityContext", "capabilities", "add") {
			if dangerousCaps[normalizeCap(cap)] {
				r = append(r, "cap:"+normalizeCap(cap))
			}
		}
	}
	return dedup(r)
}

// sccEscapeReasons returns the reasons an SCC permits a node escape.
func sccEscapeReasons(o Object) []string {
	var r []string
	if boolField(o, "allowPrivilegedContainer") {
		r = append(r, "privileged")
	}
	if boolField(o, "allowHostPID") {
		r = append(r, "hostPID")
	}
	if boolField(o, "allowHostIPC") {
		r = append(r, "hostIPC")
	}
	if boolField(o, "allowHostNetwork") {
		r = append(r, "hostNetwork")
	}
	if boolField(o, "allowHostDirVolumePlugin") {
		r = append(r, "hostPath")
	}
	for _, cap := range strings_(o, "allowedCapabilities") {
		n := normalizeCap(cap)
		if n == "*" || dangerousCaps[n] {
			r = append(r, "cap:"+n)
		}
	}
	for _, cap := range strings_(o, "defaultAddCapabilities") {
		if dangerousCaps[normalizeCap(cap)] {
			r = append(r, "cap:"+normalizeCap(cap))
		}
	}
	return dedup(r)
}

// escapeControl maps an escape reason to the admission control that would block
// it (privileged | hostNamespaces | hostPath), for the admission-conflict check.
func escapeControl(reason string) string {
	switch {
	case reason == "privileged" || strings.HasPrefix(reason, "cap:"):
		return "privileged"
	case reason == "hostPID" || reason == "hostIPC" || reason == "hostNetwork":
		return "hostNamespaces"
	case reason == "hostPath" || reason == "runtime-socket":
		return "hostPath"
	}
	return ""
}

func dedup(in []string) []string {
	seen := map[string]bool{}
	var out []string
	for _, s := range in {
		if !seen[s] {
			seen[s] = true
			out = append(out, s)
		}
	}
	return out
}
