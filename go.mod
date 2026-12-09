// go.mod declares this folder as a Go "module": a versioned unit of Go code.
//
// - "module" is the import path other code would use to import our packages.
//   Our own packages are imported as github.com/mmnoureldin/OpenShiftHound/internal/...
// - "go" is the minimum Go language version needed to build the module.
// - "require" lists the third-party modules we depend on, pinned to exact versions.
//   Running `go mod tidy` adds any indirect (transitive) dependencies and writes
//   go.sum, a lock file of checksums that guarantees everyone builds the same code.
//
// The three k8s.io modules always move together: client-go v0.34.x matches
// Kubernetes 1.34, which is the Kubernetes base of recent OpenShift 4.x releases.
// client-go is backwards compatible with older API servers for everything we use.
module github.com/mmnoureldin/OpenShiftHound

go 1.24.0

require (
	k8s.io/api v0.34.2
	k8s.io/apimachinery v0.34.2
	k8s.io/client-go v0.34.2
)
