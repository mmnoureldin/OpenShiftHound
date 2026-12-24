# Roadmap

Status as of December 2026: the **collector** (Phase 0 included) is complete and CI passes. It has not yet been run against a real cluster (see "Needs your environment"). The **analyzer** produces BloodHound OpenGraph JSON; the structural graph and RBAC/SCC/OpenShift edges are being filled in phase by phase.

## Done: collector v0

- `whoami` and `collect` commands
- Authentication: `--server` + token (or `OPENSHIFTHOUND_TOKEN`), then in-cluster service account, then kubeconfig
- Identity check (SelfSubjectReview) and per-resource access check (SelfSubjectAccessReview)
- API discovery; missing APIs recorded instead of failing
- 47 resource types, paged and streamed to disk, collected in parallel
- Secrets collected as metadata only; `managedFields` and last-applied annotation stripped
- `manifest.json` describing identity, access, gaps and per-resource completeness
- Read-only RBAC manifest, Makefile, CI, install and usage guides

## Phase 0: Harden the collector (done)

- [x] Commit `go.mod` / `go.sum`; CI fails if they drift
- [x] `--only` / `--exclude` / `--list-targets` resource filters
- [x] Zipped output (`--zip`)
- [x] Restart a resource automatically when its continue token expires
- [x] Per-namespace fallback for identities that can't list cluster-wide
- [x] Add Services, NetworkPolicies and ConfigMap metadata
- [x] Container image (`Dockerfile`) and in-cluster Job (`deploy/job.yaml`)

## Phase 1: Analyzer foundation (done)

- [x] `analyze <folder>` command reading raw data and the manifest
- [x] In-memory graph model
- [x] OpenGraph JSON writer, checked against the OpenGraph schema in tests
- [x] Structural nodes and edges: users, groups, service accounts, namespaces, pods, nodes, SCCs, roles, secrets; membership, "runs as", "in namespace"

## Phase 2: RBAC engine (done)

- [x] Rule matching identical to the API server (verbs, resources, subresources, `resourceNames`, wildcards)
- [x] Binding resolution, including built-in groups such as `system:authenticated`
- [x] Effective permissions per subject, turned into permission edges
- [x] Tests built from real cluster RBAC

## Phase 3: SCC engine (done)

- [x] Who may use which SCC (SCC user/group lists and RBAC `use`)
- [x] SCC selection order (priority, then most restrictive)
- [x] Cross-check with `oc adm policy scc-subject-review` and pods' `openshift.io/scc` annotation

## Phase 4: OpenShift-specific relationships (done)

- [x] Build strategies and image stream permissions
- [x] Operator installation through OLM
- [x] MachineConfigs and admission webhooks
- [x] Identity provider to Identity to User mapping; project self-provisioning
- [x] CredentialsRequests to cloud identities (links to AzureHound / AWSHound data)
- [x] Tier Zero marking

## Phase 5: BloodHound integration (done)

- [x] Custom node icons and colours
- [x] Saved Cypher queries
- [x] Sample dataset

## Phase 6: Validation and release (done, bar on-cluster run)

- [x] Test lab manifests covering each relationship type (deploy/lab)
- [x] End-to-end analyzer test over a sample dataset (CI); on-cluster run under "Needs your environment"
- [x] Release automation: goreleaser binaries + ghcr.io image on tag (push a v0.1.0 tag to cut the first release)

## Parity work (vs OpenShiftGrapher)

- [x] Route exposure edges: Route -> Service -> Pod -> ServiceAccount (external entry points)
- [x] Admission-policy awareness: Kyverno ClusterPolicy/Policy and ValidatingAdmissionPolicy nodes with enforcement state and namespace coverage (Governs); queries for non-enforcing policies and uncovered namespaces
- [x] Admission-rule evaluation: per-namespace block verdict from PSA labels (authoritative) plus enforcing Kyverno/VAP (heuristic); Mitigates edges, blocks_* namespace properties, and admission-aware "create a privileged pod -> escape" reasoning; running pods that violate an enforced policy are flagged

## Parity completeness (vs OpenShiftGrapher)

- [x] ConfigMap embedded-secret scan: opt-in `collect --scan-configmaps`; detector in the collector writes only redacted findings (never values); flagged ConfigMaps become nodes (Tier Zero for cloud/private keys)
- [x] Admission webhook inventory nodes (validating + mutating), fail-open (failurePolicy: Ignore) flagged
- [x] Identity provider nodes from the OAuth config, identities linked, weak types (HTPasswd) flagged
- [ ] Kyverno pod-log collection: intentionally not done (runtime/detection data; we evaluate policies instead — PolicyReports would be the structured alternative if ever wanted)

## Pen-test guide coverage (asfaleia OpenShift guide)

- [x] Broadened container-escape primitives: hostPath, CRI-O/containerd socket mounts, host namespaces, CAP_SYS_ADMIN-class capabilities (pod and SCC)
- [x] run-level 0/1 namespace exemption and PSA label-sync-disabled signal
- [x] Control-plane secrets (etcd/apiserver/config/ingress, kubeadmin) as Tier Zero
- [x] Insecure (no-TLS) route flag; BuildConfig edit (update/patch) as a build path; automount-token signal
- [ ] Posture-only, out of scope for the graph: image signature enforcement, build-log secret leakage, runtime detection (Falco/RHACS), CIS/kube-bench

## Later-phase analysis (done)

- [x] NetworkPolicy ingress reachability (AllowsIngress; matchLabels, pod + namespace selectors; ipBlock/egress/matchExpressions recorded as properties)
- [x] Operator CSV clusterPermissions -> operator SA Tier Zero; SCC priority property; self-provisioner (system:authenticated:oauth) group; per-edge severity
- [x] Offline collection via `scripts/oc-dump.sh` (Linux/macOS, oc + jq) and `scripts/oc-dump.ps1` (Windows, oc; no jq); CONTRIBUTING and ATT&CK-mapping docs

## Scoping and filtering (done)

- [x] Collect: `--namespace`/`-n`, `--exclude-namespace`, `--namespace-selector`, `--namespace-regex`, `--namespaced-only` (cluster-scoped objects always collected; scope recorded in manifest)
- [x] Hardcoded-secret detection in workload specs (env values, command/args) as OSHHasHardcodedSecret findings; shared detectors in internal/credscan
- [x] Historical secret coverage: `collect --include-history` (and dump scripts) collect ReplicaSets/ReplicationControllers/ControllerRevisions; analyze flags hardcoded secrets in past workload revisions (historical findings)
- [x] Image-scanner (Trivy) ingestion: analyze --image-findings links image secret findings onto the workloads running each image (from_image findings, CRITICAL -> Tier Zero)
- [x] Image-scanner (Trivy) ingestion: `analyze --image-findings` links image secret findings onto the workloads running each image (`from_image` findings; CRITICAL -> Tier Zero)
- [x] Offline `scan` command: scan YAML/JSON manifest files/folders for hardcoded secrets without a cluster (redacted findings); supportive oc export commands documented
- [x] Analyze: `--focus` (project subgraph + reach to Tier Zero), `--min-severity`, `--tier-zero-only`

These need a real cluster or a running BloodHound instance, so they can't be completed from a development workspace alone. They are tracked here instead of blocking a phase.

- [ ] First run of `whoami` and `collect` against OpenShift Local (CRC) or a lab cluster; report errors and share `manifest.json`
- [ ] Run the container image as a Job in a cluster (`deploy/job.yaml`)
- [ ] Upload analyzer output to BloodHound CE and confirm it ingests (once Phase 1 lands)
- [ ] Screenshots for the documentation (Phase 5)

## Runtime verification companion (done)

- [x] `runtime/` read-only toolkit that confirms, live, what the static graph predicts: `container-escape-audit.sh` (in-pod caps/kernel-CVE/userns/gid-0-writable/token-RBAC), `openshift-cluster-audit.sh` (live-authorizer SSAR cross-check from the workstation), `audit-runall.sh` (posture fingerprint + exec driver), and `Invoke-PodEscapeAudit.ps1` (the same driver for Windows PowerShell 5.1+). See [RUNTIME-VERIFICATION.md](RUNTIME-VERIFICATION.md). Positioned as an out-of-process companion, not folded into the collector: exec-based runtime inspection is a different trust/permission model (needs `pods/exec`, runs code in workloads).

## Later

- [ ] `analyze --import-runtime-report <dir>`: parse `runtime/` `report-*.txt` and set a `runtime_verified` property on matching `OSHPod` nodes, so Cypher can separate confirmed escapes from modelled ones
- Offline import of `oc get -o json` dumps
- Joined graphs with Azure, AWS and GitHub collectors
- Multi-cluster (ACM)
