# Roadmap

Status as of December 2026: the **collector** is complete and CI passes. It has not yet been run against a real cluster. The **analyzer** (raw data to BloodHound OpenGraph) has not started.

## Done: collector v0

- `whoami` and `collect` commands
- Authentication: `--server` + token (or `OPENSHIFTHOUND_TOKEN`), then in-cluster service account, then kubeconfig
- Identity check (SelfSubjectReview) and per-resource access check (SelfSubjectAccessReview)
- API discovery; missing APIs recorded instead of failing
- 37 resource types, paged and streamed to disk, collected in parallel
- Secrets collected as metadata only; `managedFields` and last-applied annotation stripped
- `manifest.json` describing identity, access, gaps and per-resource completeness
- Read-only RBAC manifest, Makefile, CI, install and usage guides

## Phase 0: Harden the collector

- [ ] Run against OpenShift Local (CRC) and fix issues
- [ ] Commit `go.sum`
- [ ] `--only` / `--exclude` resource filters
- [ ] Zipped output (`--zip`)
- [ ] Restart a resource automatically when its continue token expires
- [ ] Per-namespace fallback for identities that can't list cluster-wide
- [ ] Add Services, NetworkPolicies and ConfigMap metadata

## Phase 1: Analyzer foundation

- [ ] `analyze <folder>` command reading raw data and the manifest
- [ ] In-memory graph model
- [ ] OpenGraph JSON writer, verified by uploading to BloodHound CE
- [ ] Structural nodes and edges: users, groups, service accounts, namespaces, pods, nodes, SCCs, roles, secrets; membership, "runs as", "in namespace"

## Phase 2: RBAC engine

- [ ] Rule matching identical to the API server (verbs, resources, subresources, `resourceNames`, wildcards)
- [ ] Binding resolution, including built-in groups such as `system:authenticated`
- [ ] Effective permissions per subject, turned into permission edges
- [ ] Tests built from real cluster RBAC

## Phase 3: SCC engine

- [ ] Who may use which SCC (SCC user/group lists and RBAC `use`)
- [ ] SCC selection order (priority, then most restrictive)
- [ ] Cross-check with `oc adm policy scc-subject-review` and pods' `openshift.io/scc` annotation

## Phase 4: OpenShift-specific relationships

- [ ] Build strategies and image stream permissions
- [ ] Operator installation through OLM
- [ ] MachineConfigs and admission webhooks
- [ ] Identity provider to Identity to User mapping; project self-provisioning
- [ ] CredentialsRequests to cloud identities (links to AzureHound / AWSHound data)
- [ ] Tier Zero marking

## Phase 5: BloodHound integration

- [ ] Custom node icons and colours
- [ ] Saved Cypher queries
- [ ] Sample dataset and documentation with screenshots

## Phase 6: Validation and release

- [ ] Test lab manifests covering each relationship type
- [ ] Integration tests on OpenShift Local
- [ ] Tagged releases with binaries and a container image; v0.1.0

## Later

- Offline import of `oc get -o json` dumps
- Joined graphs with Azure, AWS and GitHub collectors
- Multi-cluster (ACM)
