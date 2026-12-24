# OpenShiftHound

Attack-path analysis for Red Hat OpenShift, built for [BloodHound](https://github.com/SpecterOps/BloodHound) via OpenGraph.

OpenShiftHound reads an OpenShift cluster's identities, permissions and workloads (RBAC, SecurityContextConstraints, users and groups, builds, operators, MachineConfigs, cloud credentials...) and turns them into a graph that BloodHound can search for paths like *"which service accounts can become root on a node?"* or *"who can reach cluster-admin?"*.

> **Status: functional, pending a real-cluster run.** The **collector** (reads the cluster, saves raw JSON) and the **analyzer** (resolves RBAC/SCC and writes BloodHound OpenGraph JSON) both work and are covered by CI. The remaining step is validation against a live cluster and BloodHound CE — see the [roadmap](docs/ROADMAP.md).

## How it works

```
 ┌──────────────┐   HTTPS (read-only)   ┌───────────────┐   raw JSON   ┌────────────┐   OpenGraph JSON   ┌────────────┐
 │  OpenShift   │ ────────────────────▶ │   collect     │ ───────────▶ │  analyze   │ ─────────────────▶ │ BloodHound │
 │  API server  │                       │               │              │            │                    │     CE     │
 └──────────────┘                       └───────────────┘              └────────────┘                    └────────────┘
```

1. **collect** talks to the OpenShift API over HTTPS (no `oc` needed), pages through each resource type and writes one JSON file per type plus a `manifest.json` describing the run. Secret and ConfigMap bodies are never written — only metadata.
2. **analyze** resolves RBAC and SCC rules offline and writes OpenGraph nodes and edges, each annotated with a severity and an `oc` command to verify it.
3. You upload the result to BloodHound CE and explore it.

## Documentation

| Guide | What's in it |
|---|---|
| [Installation](docs/INSTALL.md) | Prerequisites, building from source, cross-compiling, setting up a read-only service account |
| [Usage](docs/USAGE.md) | Authentication, `check`, `whoami`, `collect`, `analyze`, scoping flags, output format, troubleshooting |
| [Roadmap](docs/ROADMAP.md) | Current status and planned phases |
| [Edges & `oc` verification](docs/EDGES.md) | Every edge/finding, what it means, and the `oc` command to verify it |
| [ATT&CK mapping](docs/ATTACK-MAPPING.md) | Edges mapped to MITRE ATT&CK and severity |
| [Runtime verification](docs/RUNTIME-VERIFICATION.md) | The `runtime/` in-pod companion scripts that confirm live what the graph predicts (incl. a Windows PowerShell driver to run across pods) |
| [Contributing](CONTRIBUTING.md) | Layout, dev loop, how to add an edge |

## Quick start

```bash
git clone https://github.com/mmnoureldin/OpenShiftHound.git
cd OpenShiftHound
make build                   # needs Go 1.24+

oc login https://api.cluster.example.com:6443
./bin/openshifthound check    # preflight: reachable? authenticated? APIs listable?
./bin/openshifthound whoami   # who am I, and what can I read?
./bin/openshifthound collect  # writes ./openshifthound-<host>-<time>/
./bin/openshifthound analyze ./openshifthound-<host>-<time>  # writes openshifthound-graph.json
```

Then upload `openshifthound-graph.json` in BloodHound CE under **Administration -> File Ingest**.

Every command prints its flags with `-h`, e.g. `./bin/openshifthound collect -h` or `./bin/openshifthound analyze -h`.

Scan manifest files for hardcoded secrets without a cluster:

```bash
./bin/openshifthound scan ./k8s-manifests/        # a folder of YAML/JSON (redacted findings only)
```

Correlate image-scanner (Trivy) secret findings onto the workloads that run each image — OpenShiftHound reads only the scanner's JSON, it never pulls images itself (see [USAGE](docs/USAGE.md#image-findings-trivy)):

```bash
./bin/openshifthound analyze ./dump --image-findings ./trivy-out/
```

Compare pods as a capability matrix (who can read secrets, escape to node, run as root, reach Tier Zero) — CSV or Markdown:

```bash
./bin/openshifthound matrix ./dump --only-diff -o pods.csv
```

Assess one pod's blast radius if compromised, mapped to MITRE ATT&CK:

```bash
./bin/openshifthound report --pod <namespace>/<pod> ./dump
```

### Two ways to collect

`analyze` and `scan` are separate jobs: `collect`/`oc-dump` → `analyze` builds the **attack graph**; `scan` only looks for **hardcoded secrets** in manifest files. For the graph you can gather the data two ways — both feed the same `analyze`:

```bash
# A. the binary talks to the API directly (most complete)
oc login https://api.cluster.example.com:6443
./bin/openshifthound collect

# B. offline, using only the oc CLI (no binary on the cluster)
oc login https://api.cluster.example.com:6443
./scripts/oc-dump.sh ./dump          # Linux/macOS (needs oc + jq)
powershell -ExecutionPolicy Bypass -File ./scripts/oc-dump.ps1 -OutDir ./dump   # Windows (PowerShell 5.1 or 7; needs oc, no jq)
./bin/openshifthound analyze ./dump
```

The offline path produces the same graph, minus the opt-in ConfigMap credential scan and the scoping flags — see [docs/USAGE.md](docs/USAGE.md#offline-collection).

## Code layout (start reading here)

The code is heavily commented as a Go learning guide and as a reference for the logic. Suggested reading order:

| File | What it teaches |
|---|---|
| `internal/collector/targets.go` | What is collected and why each resource matters for attack paths |
| `internal/auth/auth.go` | How the tool authenticates (flags → in-cluster → kubeconfig); Go packages, structs, errors |
| `internal/identity/identity.go` | "Who am I" and "can I list X" checks; interfaces, imports, type assertions |
| `internal/collector/discovery.go` | Asking the server which APIs exist; maps, embedding |
| `internal/collector/collector.go` | Paging, streaming JSON to disk, metadata-only Secrets; goroutines, channels, defer |
| `internal/graph/` | the attack-graph model and the BloodHound OpenGraph writer |
| `internal/rbac/` | RBAC rule matching and binding resolution |
| `internal/analyzer/` | turning collected data into nodes and edges, pass by pass |
| `cmd/openshifthound/main.go` | CLI, flags, signal handling, output |
| `*_test.go` | Table-driven tests and fake API clients |

## Safety

- Read-only: the collector only uses `get` and `list`, plus "self" review calls that any user may make.
- Secret **values** are never downloaded; Secrets are read through the metadata API, and the `last-applied-configuration` annotation (which can contain values) is stripped.
- Collected data still reveals the cluster's security posture, and pod specs can contain plaintext environment variables. Output files are created readable by the owner only; treat them as sensitive.
- Every request carries the user agent `openshifthound/<version>`, so the run is visible in the OpenShift audit log.

Only run it against clusters you are authorized to assess.

## License

MIT — see [LICENSE](LICENSE). Run it only against clusters you are authorized to assess.

## Roadmap

- [x] Collector: auth chain, identity/access checks, discovery, paging, metadata-only Secrets
- [x] Collector hardening: filters, --zip, restart on expired page tokens, namespace fallback, container image
- [x] Analyzer foundation: graph model, OpenGraph output, structural nodes/edges
- [x] Analyzer: RBAC resolution (wildcards, escalate/bind/impersonate, virtual groups)
- [x] Analyzer: SCC usage and node-escape edges
- [x] Analyzer: OpenShift paths (builds, images, OLM, MachineConfigs, webhooks, cloud creds) and Tier Zero
- [x] Analyzer: Route exposure (Route -> Service -> Pod -> SA) and admission-policy coverage (Kyverno, ValidatingAdmissionPolicy)
- [x] Analyzer: admission-rule evaluation (Pod Security Admission + Kyverno/VAP) deciding which namespaces actually block privileged pods
- [x] Analyzer: broadened node escape (host namespaces, hostPath, CRI-O socket, CAP_SYS_ADMIN-class caps), run-level/PSA exemptions, control-plane secrets as Tier Zero, insecure-route and build-edit detection
- [x] ConfigMap embedded-secret scan (redacted), webhook and identity-provider inventory
- [x] Dangling RBAC/SCC references (absent SA/project + who can create them), privileged default-namespace SCC exemption, Tekton pipeline SCC path
- [x] Per-edge `oc` verification commands + descriptions (shown in BloodHound's entity panel)
- [x] Workload controllers -> their SAs, NetworkPolicy isolation posture, node blast-radius (node -> pods -> SAs), operator-install -> cluster-admin
- [x] Image-poisoning blast radius (ImageStream -> workloads/pods that run it)
- [x] OpenGraph output + BloodHound custom node icons
- [x] Saved Cypher queries for common questions
- [ ] Offline import of `oc get -o json` dumps
- [x] Container image for in-cluster runs
- [x] Validation lab (`deploy/lab`) and release automation (goreleaser + ghcr.io)
