// Package graph is OpenShiftHound's in-memory attack graph plus the writer
// that turns it into BloodHound OpenGraph JSON.
//
// WHY A SEPARATE PACKAGE
// The analyzer (internal/analyzer) decides WHAT nodes and edges exist by
// reading the collected data. This package only knows HOW to store them and
// write them out. Keeping the two apart means the graph model can be tested on
// its own and reused if we ever target a second output format.
//
// NODE AND EDGE KINDS
// Every node and edge carries a "kind" string. BloodHound groups and colours
// nodes by kind and lets you query edges by kind. We prefix everything with
// "OSH" (OpenShiftHound) so our kinds never collide with BloodHound's built-in
// Active Directory kinds or another OpenGraph collector's kinds.
package graph

// Node kinds. These are the types of thing in an OpenShift cluster we model.
const (
	KindBase             = "OSHBase"             // every node also gets this, so "MATCH (n:OSHBase)" selects the whole dataset
	KindUser             = "OSHUser"             // a human/user.openshift.io User
	KindGroup            = "OSHGroup"            // a group (incl. virtual groups like system:authenticated)
	KindServiceAccount   = "OSHServiceAccount"   // a workload identity
	KindIdentity         = "OSHIdentity"         // an identity-provider account mapped to a User
	KindNamespace        = "OSHNamespace"        // a namespace / OpenShift project
	KindPod              = "OSHPod"              // a running pod
	KindNode             = "OSHNode"             // a cluster node (escape target)
	KindSCC              = "OSHSCC"              // a SecurityContextConstraints policy
	KindClusterRole      = "OSHClusterRole"      // a cluster-wide permission set
	KindRole             = "OSHRole"             // a namespaced permission set
	KindSecret           = "OSHSecret"           // a secret (metadata only)
	KindBuildConfig      = "OSHBuildConfig"      // a build definition (docker/custom builds run privileged)
	KindImageStream      = "OSHImageStream"      // an internal-registry image
	KindRoute            = "OSHRoute"            // an externally exposed endpoint
	KindOperator         = "OSHOperator"         // an installed operator (OLM subscription/CSV)
	KindMachineConfig    = "OSHMachineConfig"    // node configuration (write => root on nodes)
	KindCloudIdentity    = "OSHCloudIdentity"    // an AWS/Azure/GCP identity minted for a cluster component
	KindService          = "OSHService"          // a Service fronting pods (what a Route points at)
	KindAdmissionPolicy  = "OSHAdmissionPolicy"  // a Kyverno policy or ValidatingAdmissionPolicy (a control, not a target)
	KindConfigMap        = "OSHConfigMap"        // a ConfigMap flagged for a hardcoded credential
	KindHardcodedSecret  = "OSHHardcodedSecret"  // a credential found hardcoded in a workload spec (env/args)
	KindWebhook          = "OSHWebhook"          // a validating/mutating admission webhook configuration
	KindIdentityProvider = "OSHIdentityProvider" // a configured OAuth identity provider
	KindWorkload         = "OSHWorkload"         // a workload controller (Deployment/DaemonSet/StatefulSet/Job/CronJob/DeploymentConfig)
	KindAbsentProject    = "OSHAbsentProject"    // a project referenced by a grant but not yet created
	// KindAbsentServiceAccount tags a ServiceAccount node that is referenced by
	// an RBAC binding or SCC grant but was not found in the cluster: creating it
	// (dangling reference) activates the pre-existing grant.
	KindAbsentServiceAccount = "OSHAbsentServiceAccount"
)

// Edge kinds. Each describes a relationship an attacker could use, or plain
// structure. Where an edge means "the source can abuse this to gain the
// target's power", the name starts with "Can".
const (
	// Structural / membership
	EdgeMemberOf           = "OSHMemberOf"           // User/SA -> Group, or Group -> Group
	EdgeHasIdentity        = "OSHHasIdentity"        // User -> Identity
	EdgeContains           = "OSHContains"           // Namespace -> Pod/SA/Secret/... (ownership/scope)
	EdgeRunsAs             = "OSHRunsAs"             // Pod -> ServiceAccount (the identity it runs with)
	EdgeMountsSecret       = "OSHMountsSecret"       // Pod -> Secret (mounted or referenced)
	EdgeHasHardcodedSecret = "OSHHasHardcodedSecret" // Pod/Workload -> a credential hardcoded in its spec
	EdgeScheduledOn        = "OSHScheduledOn"        // Pod -> Node (where it runs)
	EdgeHostsPod           = "OSHHostsPod"           // Node -> Pod (node compromise yields the pod's SA token)

	// RBAC abuse (Phase 2)
	EdgeHasRole           = "OSHHasRole"           // subject -> Role/ClusterRole it is bound to
	EdgeGrants            = "OSHGrants"            // Role/ClusterRole -> capability (modelled as edges to targets)
	EdgeCanImpersonate    = "OSHCanImpersonate"    // subject -> User/Group/SA it may impersonate
	EdgeCanEscalate       = "OSHCanEscalate"       // subject -> ClusterRole (escalate/bind lets it grant itself more)
	EdgeCanBind           = "OSHCanBind"           // subject -> Role/ClusterRole it may bind to others
	EdgeCanCreatePods     = "OSHCanCreatePods"     // subject -> Namespace where it can create pods/controllers
	EdgeCanExec           = "OSHCanExec"           // subject -> Pod it can exec into
	EdgeCanReadSecret     = "OSHCanReadSecret"     // subject -> Secret it can read the value of
	EdgeCanGetToken       = "OSHCanGetToken"       // subject -> ServiceAccount whose token it can mint
	EdgeCanManageWorkload = "OSHCanManageWorkload" // subject -> workload controller it can modify (=> code exec)

	// SCC (Phase 3)
	EdgeCanUseSCC       = "OSHCanUseSCC"       // subject -> SCC it may run pods under
	EdgeAllowsPrivilege = "OSHAllowsPrivilege" // SCC -> capability flags (privileged, hostPID...)
	EdgeCanEscapeToNode = "OSHCanEscapeToNode" // subject/SCC -> Node reachable via a privileged pod

	// OpenShift-specific (Phase 4)
	EdgeCanTriggerBuild    = "OSHCanTriggerBuild"    // subject -> BuildConfig (docker/custom => privileged build pod)
	EdgeCanPushImage       = "OSHCanPushImage"       // subject -> ImageStream (image poisoning)
	EdgePulledBy           = "OSHPulledBy"           // ImageStream -> workload that runs the image
	EdgeCanInstallOperator = "OSHCanInstallOperator" // subject -> Namespace/Operator via OLM
	EdgeCanWriteNodeConfig = "OSHCanWriteNodeConfig" // subject -> MachineConfig/Node (root on nodes)
	EdgeCanMintCloudCred   = "OSHCanMintCloudCred"   // subject/component -> CloudIdentity

	// Exposure (Routes -> Services -> Pods): external reachability
	EdgeRoutesTo = "OSHRoutesTo" // Route -> Service (external entry point)
	EdgeTargets  = "OSHTargets"  // Service -> Pod (selector match)

	// Network reachability
	EdgeAllowsIngress = "OSHAllowsIngress" // source pod/namespace -> target pod it may reach (NetworkPolicy ingress)

	// Admission controls
	EdgeGoverns   = "OSHGoverns"   // AdmissionPolicy -> Namespace it applies to
	EdgeMitigates = "OSHMitigates" // AdmissionPolicy/PSA -> Namespace, blocking a specific control (e.g. privileged)

	// Identity
	EdgeUsesProvider = "OSHUsesProvider" // Identity -> IdentityProvider it authenticates through

	// Dangling references (create the missing object -> inherit its grants)
	EdgeCanCreateServiceAccount = "OSHCanCreateServiceAccount" // subject -> absent ServiceAccount it can create
	EdgeCanCreateProject        = "OSHCanCreateProject"        // subject -> absent Project it can create
)

// TierZeroProperty marks the crown jewels: nodes whose compromise is total
// (cluster-admin, nodes, etcd/kube-system secrets). BloodHound highlights
// these and measures exposure to them.
const TierZeroProperty = "system_tags"
const TierZeroValue = "admin_tier_0"
