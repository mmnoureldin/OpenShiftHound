# Edges, findings, and how to verify them with `oc`

Every edge in the graph carries two properties you can read in BloodHound's
entity panel (click an edge): `description` (what the relationship means) and
`oc` (a command to find or verify it against the live cluster). This page is
the full reference.

Every edge also carries a `severity` property (critical/high/medium/info) for triage — see docs/ATTACK-MAPPING.md.

Conventions in the commands:
- `--as=<subject>` impersonates the subject (needs the impersonate right). For a
  service account the subject is `system:serviceaccount:<ns>:<name>`.
- `oc adm policy who-can <verb> <resource> [-n ns]` lists the subjects that hold
  a permission (needs read on RBAC) — grep for the subject to confirm.
- `-n <ns>` is included where the grant is namespace-scoped.

## Identity and structure

| Edge | Meaning | Verify |
|---|---|---|
| `OSHMemberOf` | subject is in a group (inherits its permissions) | `oc get group <g> -o jsonpath='{.users}'` |
| `OSHHasIdentity` | user authenticates via this IdP identity | `oc get user <u> -o jsonpath='{.identities}'` |
| `OSHUsesProvider` | identity comes from this identity provider | `oc get oauth cluster -o jsonpath='{.spec.identityProviders}'` |
| `OSHContains` | namespace contains the object | `oc get -n <ns> all,sa,secrets,configmaps` |
| `OSHRunsAs` | pod/workload runs as this service account | `oc get pod <p> -n <ns> -o jsonpath='{.spec.serviceAccountName}'` (workload: `oc get <kind> <w> -n <ns> -o jsonpath='{.spec.template.spec.serviceAccountName}'`) |
| `OSHMountsSecret` | pod/workload mounts or references the secret (volume, projected, imagePullSecret, env/envFrom; `via` says how) | `oc get pod <p> -n <ns> -o jsonpath='{.spec.volumes}'` |
| `OSHHasHardcodedSecret` | workload -> a credential hardcoded in its spec (env value or command/args) | `oc get <kind> <name> -n <ns> -o yaml | grep -nE 'value:|command:|args:'` |
| `OSHScheduledOn` | pod runs on this node | `oc get pod <p> -n <ns> -o jsonpath='{.spec.nodeName}'` |
| `OSHHostsPod` | node → pod it runs (node compromise = the pod's token) | `oc get pods -A --field-selector spec.nodeName=<node> -o wide` |

## RBAC abuse

| Edge | Meaning | Verify |
|---|---|---|
| `OSHHasRole` | holds a (cluster)role via a binding | `oc get clusterrolebindings,rolebindings -A -o wide \| grep -w <subject>` |
| `OSHCanImpersonate` | can act as another principal | `oc adm policy who-can impersonate users \| grep -w <subject>` |
| `OSHCanEscalate` | can self-grant permissions (→ cluster-admin) | `oc auth can-i escalate clusterroles.rbac.authorization.k8s.io --as=<subject>` |
| `OSHCanBind` | can bind a (cluster)role to a subject | `oc auth can-i bind clusterroles.rbac.authorization.k8s.io --as=<subject>` |
| `OSHCanReadSecret` | can read secret values (token theft) | `oc adm policy who-can get secrets -n <ns> \| grep -w <subject>` |
| `OSHCanGetToken` | can mint a service-account token | `oc adm policy who-can create serviceaccounts/token -n <ns>` |
| `OSHCanCreatePods` | can create pods (run code, mount SA tokens) | `oc adm policy who-can create pods -n <ns>` |
| `OSHCanExec` | can exec into pods | `oc adm policy who-can create pods/exec -n <ns>` |
| `OSHCanManageWorkload` | can create/modify workload controllers | `oc adm policy who-can create deployments.apps -n <ns>` |

## SCC and node escape

| Edge | Meaning | Verify |
|---|---|---|
| `OSHCanUseSCC` | can run a pod under this SCC | `oc adm policy who-can use scc/<scc>` ; admitted pod: `oc get pod <p> -o jsonpath='{.metadata.annotations.openshift\.io/scc}'` |
| `OSHCanEscapeToNode` | privileged/host pod or dangerous SCC breaks out to the node | `oc get scc <scc> -o yaml` ; `oc get pod <p> -n <ns> -o yaml \| grep -E 'privileged\|hostPID\|hostNetwork\|hostPath\|SYS_ADMIN'` |

## OpenShift-specific

| Edge | Meaning | Verify |
|---|---|---|
| `OSHCanTriggerBuild` | start/modify a Docker/Custom build (privileged build pod) | `oc adm policy who-can create builds.build.openshift.io -n <ns>` ; `oc get bc <bc> -n <ns> -o jsonpath='{.spec.strategy.type}'` |
| `OSHCanPushImage` | push to an image stream (image poisoning) | `oc adm policy who-can create imagestreams/layers -n <ns>` |
| `OSHPulledBy` | image stream → workload/pod that runs its image | `oc get pod <p> -n <ns> -o jsonpath='{..image}'` |
| `OSHCanInstallOperator` | install an operator via OLM | `oc adm policy who-can create subscriptions.operators.coreos.com -n <ns>` |
| `OSHCanWriteNodeConfig` | write MachineConfig = root on nodes | `oc auth can-i update machineconfigs.machineconfiguration.openshift.io --as=<subject>` |
| `OSHCanMintCloudCred` | secret holds minted cloud credentials | `oc get secret <s> -n <ns> -o yaml` |

## Exposure and admission

| Edge | Meaning | Verify |
|---|---|---|
| `OSHRoutesTo` | Route → Service (external entry point) | `oc get route <r> -n <ns> -o yaml` |
| `OSHTargets` | Service → pods it selects | `oc get endpoints <svc> -n <ns> -o wide` |
| `OSHAllowsIngress` | source pod/namespace → pod a NetworkPolicy lets it reach | `oc get networkpolicy -n <ns> -o yaml` |
| `OSHGoverns` | enforcing admission policy covers the namespace | `oc get ns <ns> -o jsonpath='{.metadata.labels}'` |
| `OSHMitigates` | policy/PSA blocks a dangerous pod control | `oc get ns <ns> -o jsonpath='{.metadata.labels.pod-security\.kubernetes\.io/enforce}'` |

## Dangling references

| Edge | Meaning | Verify |
|---|---|---|
| `OSHCanCreateServiceAccount` | create the absent SA to inherit its grant | `oc get sa <sa> -n <ns>` (expect NotFound) ; `oc adm policy who-can create serviceaccounts -n <ns>` |
| `OSHCanCreateProject` | create the absent project, then the SA | `oc adm policy who-can create projectrequests.project.openshift.io` |

## Finding nodes

| Node property | Meaning | Verify |
|---|---|---|
| `OSHAbsentServiceAccount` / `absent=true` | referenced SA doesn't exist (dangling) | `oc get sa <sa> -n <ns>` → NotFound |
| `OSHConfigMap` / `embedded_secret=true` | hardcoded credential detected in a ConfigMap | `oc get configmap <c> -n <ns> -o yaml` |
| `OSHSCC` / `nodeescape=true` | SCC permits a node escape | `oc get scc <scc> -o yaml` |
| `OSHRoute` / `insecure=true` | Route served over cleartext (no TLS) | `oc get route <r> -n <ns> -o jsonpath='{.spec.tls}'` |
| `OSHNamespace` / `psa_exempt=true` | SCC/PSA not enforced (run-level or default project) | `oc get ns <ns> -o jsonpath='{.metadata.labels}'` |
| `OSHNamespace` / `privileged_pod_creatable=true` | a privileged pod can be created here | — (see `psa_enforce` / exemptions) |
| `OSHNamespace` / `has_networkpolicies=false` | flat network: no NetworkPolicy isolation | `oc get networkpolicies -n <ns>` |
| `OSHWorkload` / `privileged_template=true` | controller's pod template is privileged/host | `oc get <kind> <w> -n <ns> -o yaml` |
