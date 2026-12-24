# Usage guide

```
openshifthound <command> [flags]

Commands:
  whoami    Show the current identity and which resources it may list
  collect   Collect raw cluster data into an output folder
  version   Print the version
```

Run `openshifthound <command> -h` for a command's flags. Flags accept one or two dashes (`-server` or `--server`).

---

## 1. Authentication

The tool talks directly to the OpenShift API over HTTPS. It never asks for a password: you log in with `oc` (or obtain a token some other way) and the tool reuses the credential. It tries these in order:

| # | Method | When it is used | Example |
|---|---|---|---|
| 1 | **Flags** | `--server` and a token are given | `--server https://api.c:6443 --token sha256~...` |
| 2 | **In-cluster** | Running inside a pod (and no `--kubeconfig`/`--context` given) | nothing to pass |
| 3 | **Kubeconfig** | Otherwise | after `oc login`, nothing to pass |

### Option A: your `oc login` session

```bash
oc login https://api.cluster.example.com:6443     # password, SSO or token login
openshifthound whoami
```

Pick another kubeconfig or context:

```bash
openshifthound whoami --kubeconfig ~/clusters/prod.kubeconfig --context admin
```

### Option B: a token

Keep tokens out of shell history and `ps` output by using the environment variable instead of `--token`:

```bash
export OPENSHIFTHOUND_TOKEN="$(oc create token openshifthound -n openshifthound --duration=8h)"
openshifthound whoami --server https://api.cluster.example.com:6443
```

Any valid bearer token works: an OAuth token (`oc whoami -t`, starts with `sha256~`) or a service account token (a JWT starting with `eyJ`).

### TLS

By default the server certificate is verified using the CA in your kubeconfig, or the one you pass:

```bash
openshifthound whoami --server https://api.c:6443 --certificate-authority ./ca.crt
```

For lab clusters with self-signed certificates you can disable verification. The tool prints a warning, because the connection could be intercepted:

```bash
openshifthound whoami --server https://api.lab:6443 --insecure-skip-tls-verify
```

---

## 2. `check`: preflight (run this first)

`check` is a separate, read-only action that tells you whether a collection can
succeed before you run one. It verifies, in order: the client config builds, the
API server is reachable (and TLS is valid), authentication works, the required
APIs (RBAC, SCC, pods) are served by the cluster, and those resources are
listable with your token.

```bash
openshifthound check
```

```
[PASS]  Connect                auth source: kubeconfig
[PASS]  API server reachable   https://api.cluster.example.com:6443 (v1.31.6)
[PASS]  Authentication         user: system:serviceaccount:openshifthound:openshifthound
[PASS]  Required APIs served   all core RBAC/SCC/pod APIs present
[PASS]  List access            all required resources listable

READY — the cluster is reachable and collection can proceed. Next: openshifthound collect
```

It exits `0` when ready (warnings are allowed) and non-zero when a hard check
fails (unreachable, not authenticated, core APIs missing or nothing listable),
so you can gate collection in a script:

```bash
openshifthound check && openshifthound collect
```

`--json` prints the same result as JSON. All authentication flags from section 1
apply.

## 3. `whoami`: identity and access detail

Always run this before collecting. It is quick and makes no changes.

```bash
openshifthound whoami
```

```
Server:      https://api.cluster.example.com:6443
Auth source: kubeconfig
User:        system:serviceaccount:openshifthound:openshifthound
Groups:      system:authenticated, system:serviceaccounts, system:serviceaccounts:openshifthound

RESOURCE                                               CAN LIST  NOTE
clusterroles.rbac.authorization.k8s.io                 yes       RBAC: allowed by ClusterRoleBinding "openshifthound-reader" ...
securitycontextconstraints.security.openshift.io       yes       ...
machineconfigs.machineconfiguration.openshift.io       no
...
45 of 47 resource types listable cluster-wide.
```

`--json` prints the same information as JSON.

Anything marked `no` will be missing from the graph. A missing edge then means "unknown", not "safe".

---

## 4. `collect`: gather raw data

```bash
openshifthound collect
```

| Flag | Default | Meaning |
|---|---|---|
| `--output DIR` | `./openshifthound-<host>-<UTC time>` | Where to write the files |
| `--workers N` | `4` | Resource types collected in parallel |
| `--page-size N` | `500` | Objects per API request |
| `--skip-secrets` | off | Don't collect Secret metadata at all |
| `--only LIST` | all | Comma-separated resources to collect, e.g. `pods,securitycontextconstraints.security.openshift.io` |
| `--exclude LIST` | none | Comma-separated resources to skip |
| `--list-targets` | | Print the names `--only`/`--exclude` accept (no cluster needed) and exit |
| `--zip` | off | Pack the output into `<folder>.zip` and remove the folder |
| `--scan-configmaps` | off | Read ConfigMap data to detect hardcoded credentials. Only redacted findings (key, detector, masked preview) are written — never the values |
| `--include-history` | off | Also collect retained revisions (ReplicaSets, ReplicationControllers, ControllerRevisions) so `analyze` can find secrets in *past* workload revisions |
| `--namespace LIST` / `-n LIST` | all | Scope **namespaced** resources to these project(s); repeatable or comma-separated. Cluster-scoped objects (ClusterRoles, bindings, SCCs, nodes, users, OAuth, …) are **always** collected, since RBAC/SCC resolution needs them even for one project |
| `--namespace-fallback` | on | If a namespaced resource can't be listed cluster-wide, read it namespace by namespace (see below). `--namespace-fallback=false` turns it off |
| `--verbose` | off | Debug logging |
| plus all authentication flags from section 1 | | |

What happens:

1. Connects and checks who you are (stops on an expired or invalid token).
2. Asks the server which APIs it serves (`oc api-resources`). APIs that don't exist on this cluster (e.g. no OLM) are recorded as missing instead of failing.
3. Checks which of those you may list, and skips the ones you can't.
4. Pages through each resource type and streams objects to disk.
5. Writes `manifest.json`, even if you press Ctrl+C half-way.

Progress is logged to stderr:

```
level=INFO msg=authenticated user=system:serviceaccount:openshifthound:openshifthound auth=kubeconfig ...
level=INFO msg=collecting resourceTypes=45 output=openshifthound-api.cluster.example.com-20261209T105200Z
level=INFO msg=collected resource=securitycontextconstraints.security.openshift.io objects=9 pages=1
level=INFO msg=collected resource=pods objects=812 pages=2
...
level=INFO msg=done complete=45/45 objects=15432 notCollected=2 output=...
```

### Low-privilege accounts (namespace fallback)

An ordinary developer account usually can't list pods or rolebindings across the whole cluster, but can inside its own projects. When a cluster-wide list isn't allowed for a namespaced resource, the collector:

1. lists the projects the account can see (OpenShift filters `projects` per user, so this works for any logged-in user),
2. reads the resource one project at a time,
3. records any project that still answers 403 under `forbiddenNamespaces`.

In `manifest.json` those resources show `"scope": "namespaces"` and `complete: false` if any project was forbidden. Expect this to be slower: one or more requests per project and resource.

### Collecting only part of the cluster

```bash
openshifthound collect --list-targets                      # valid names
openshifthound collect --only clusterroles.rbac.authorization.k8s.io,clusterrolebindings.rbac.authorization.k8s.io
openshifthound collect --exclude secrets,configmaps --zip  # leave out secret/configmap names, produce one zip
```

Filtered-out resources are listed in `manifest.json` under `missing`, so the analyzer knows they weren't collected.

#### Scoping to projects

These restrict which **projects'** namespaced objects are read. Cluster-scoped
objects (ClusterRoles, ClusterRoleBindings, SCCs, nodes, users, OAuth, …) are
**always** collected regardless, because RBAC/SCC resolution needs them even for
a single project. The chosen scope is recorded in `manifest.json` under
`warnings`.

| Flag | Meaning |
|---|---|
| `--namespace LIST` / `-n LIST` | collect only these projects (repeatable or comma-separated; globs like `team-*` allowed) |
| `--exclude-namespace LIST` | collect everything except these (globs allowed, e.g. `openshift-*,kube-*`) |
| `--namespace-selector SEL` | collect only projects whose labels match, e.g. `env=prod,tier!=system` |
| `--namespace-regex RE` | collect only projects whose name matches the regular expression |
| `--namespaced-only` | skip cluster-scoped objects entirely — **weakens RBAC/SCC resolution**, so paths through ClusterRoles/SCCs are missed; use only for a quick tenant-only snapshot |

```bash
openshifthound collect -n ci,prod                          # only ci and prod (plus cluster-scoped objects)
openshifthound collect --exclude-namespace 'openshift-*,kube-*'   # tenant projects only
openshifthound collect --namespace-selector env=prod       # projects labelled env=prod
openshifthound collect --namespace-regex '^team-'          # projects whose name starts with team-
```

Filters combine in order: include → selector → regex → exclude.

### Large clusters

- If paging through one resource type takes longer than the server keeps its snapshot (a few minutes), the collector restarts that resource automatically, up to 3 attempts. If it still fails, raise `--page-size` (e.g. `2000`).
- `--workers` above about 8 rarely helps; the API server's own rate limits become the bottleneck.

### Offline collection

When you can't (or don't want to) run the binary against the cluster — e.g. you only have `oc` on a jump host — collect with the `oc` CLI instead and `analyze` the result. Both scripts write the same folder layout the binary produces.

```bash
# Linux/macOS (needs oc + jq)
oc login https://api.cluster.example.com:6443
./scripts/oc-dump.sh ./openshifthound-dump         # add --history for past revisions
openshifthound analyze ./openshifthound-dump
```

```powershell
# Windows (needs oc on PATH; no jq — JSON handled natively).
# Works on the built-in Windows PowerShell 5.1 and on PowerShell 7+ (pwsh).
oc login https://api.cluster.example.com:6443
powershell -ExecutionPolicy Bypass -File .\scripts\oc-dump.ps1 -OutDir .\openshifthound-dump
# (or:  pwsh -File .\scripts\oc-dump.ps1 -OutDir .\openshifthound-dump)
# add -IncludeHistory for past revisions
.\openshifthound.exe analyze .\openshifthound-dump
```

> On Windows 11 the default is **Windows PowerShell 5.1** (`powershell`), not PowerShell 7 (`pwsh`); the script supports both. Check with `$PSVersionTable.PSVersion`. If you see an execution-policy error, use the `-ExecutionPolicy Bypass` form shown above (it applies to that one run only).

The offline path yields the **same graph** as `collect`, with two exceptions: it does **not** run the opt-in ConfigMap credential scan (`--scan-configmaps`), and it does not support the scoping flags. Secrets and ConfigMaps are written as metadata only — no values leave the cluster — exactly like the binary's default. The hardcoded env/args findings still appear, because workload specs are dumped in full.

#### Supportive `oc` commands

| Need | Command |
|---|---|
| Log in (interactive/browser token) | `oc login https://api.<cluster>:6443` |
| Log in with a token | `oc login --token=sha256~... --server=https://api.<cluster>:6443` |
| Confirm who you are | `oc whoami` / `oc whoami --show-server` |
| Print your current token (to pass as `--token`) | `oc whoami -t` |
| Mint a token for a read-only service account | `oc create token <sa> -n <ns> --duration=8h` |
| Check a specific permission | `oc auth can-i list secrets -A` |
| Export manifests to scan for hardcoded secrets | `oc get deploy,ds,sts,cronjob,job,pods,cm -A -o yaml > manifests.yaml` |

---

## 5. `analyze`: build the graph

```bash
openshifthound analyze ./openshifthound-<host>-<time>   # writes openshifthound-graph.json
```

### Scoping the output graph

One full collection can be sliced into focused views without re-collecting:

| Flag | Meaning |
|---|---|
| `--focus LIST` | keep only the subgraph touching these project(s): their nodes, everything those nodes can reach up to (and including) the first Tier Zero node on each path, and the direct predecessors of the project's nodes. Repeatable or comma-separated |
| `--min-severity LEVEL` | drop edges below `info`\|`medium`\|`high`\|`critical`; orphaned nodes are removed, Tier Zero nodes always kept |
| `--tier-zero-only` | keep only nodes that sit on an attack path reaching a Tier Zero target |

```bash
openshifthound analyze ./dump --focus ci                 # the ci project's attack surface + its reach to Tier Zero
openshifthound analyze ./dump --min-severity high        # only the dangerous edges
openshifthound analyze ./dump --tier-zero-only           # only paths to the crown jewels
openshifthound analyze ./dump --focus ci --min-severity high --output ci-high.json
```

Filters apply in order: focus → tier-zero-only → min-severity.

### Hardcoded secrets in workloads

`analyze` also flags credentials written directly into a workload's spec — a literal `env` value, or a token in a container's `command`/`args` — not just secret *references*. Each hit becomes an `OSHHardcodedSecret` finding node linked to the workload by `OSHHasHardcodedSecret` (cloud/private keys are marked Tier Zero). Only a redacted finding is stored (field, detector, masked preview), never the value. This runs automatically; no flag needed. With `collect --include-history` (or the dump scripts' `--history` / `-IncludeHistory`), the same scan also runs over retained revisions (old ReplicaSets etc.); those findings carry `historical: true` and the revision number, so a secret still recoverable by `oc rollout undo` shows up even after it was removed from the live spec.

### Image findings (Trivy)

OpenShiftHound does **not** open image layers or connect to any registry. What it can do is **ingest an external image scanner's results** (Trivy) and link each secret found *inside an image* onto the workloads that run that image — so a credential baked into an image sits beside "who can push/replace it" and "what runs it".

#### What connects to what

The data path is two tools with a clear split, so it's obvious what touches the network:

| Step | Tool | Touches the registry? | Touches the running container? |
|---|---|---|---|
| Collect cluster objects | `openshifthound collect` / `oc-dump` | no | no |
| Scan image contents | **Trivy** (you run it) | **yes — pulls the image** | no |
| Link findings into the graph | `openshifthound analyze --image-findings` | no | no |

- **OpenShiftHound** only ever reads the local Trivy JSON file(s) you pass it, plus the API objects it already collected. It performs no image pull, no registry call, and no container access.
- **Trivy** connects to the **registry**, downloads the image's layers and config, scans them locally, then discards them. It scans the **image artifact**, not the live container — it never attaches to a pod or execs into it. "Scanning what's running" simply means pointing Trivy at the same image reference your pods use.

#### Step 1 — install Trivy

```bash
# Linux
curl -sfL https://raw.githubusercontent.com/aquasecurity/trivy/main/contrib/install.sh | sh -s -- -b /usr/local/bin
# macOS:  brew install trivy      Windows:  choco install trivy   (or download a release binary)
trivy --version
```

#### Step 2 — authenticate to the registry (private images only)

Trivy reads your Docker credentials. Log in once so the pulls succeed:

```bash
oc registry login                 # OpenShift internal registry
docker login registry.example.com  # or any external registry
```

#### Step 3 — scan the images, writing JSON

```bash
# a) one image, secrets only (fastest)
trivy image --scanners secret -f json -o app.json registry.example.com/ci/app:1.0

# b) secrets + vulnerabilities
trivy image --scanners secret,vuln -f json -o app.json registry.example.com/ci/app:1.0

# c) every image currently running in the cluster, into a folder
mkdir trivy-out
oc get pods -A -o jsonpath='{range .items[*].spec.containers[*]}{.image}{"\n"}{end}' \
  | sort -u | while read img; do
    trivy image --scanners secret -f json \
      -o "trivy-out/$(echo "$img" | tr '/:@' '___').json" "$img"
  done
```

Option (c) is the recommended one: it scans exactly what is deployed, so every finding matches a workload.

**Air-gapped / no registry pull:** export the image to a tarball and scan the file instead — Trivy makes no network call then:

```bash
oc image extract registry.example.com/ci/app:1.0 --path /=/tmp/app-fs   # or: docker save <img> -o app.tar
trivy image --input app.tar --scanners secret -f json -o app.json       # from a saved tar
```

If the image is already pulled on the host, Trivy reads it from the local Docker daemon cache rather than the registry.

#### Step 4 — ingest into the graph

```bash
openshifthound analyze ./dump --image-findings ./trivy-out/   # a file, folder, or glob; repeatable
```

Each secret Trivy reports becomes an `OSHHardcodedSecret` node with `from_image: true`, linked to the matching workload/pod by `OSHHasHardcodedSecret`; a `CRITICAL` finding is marked Tier Zero. Only Trivy's **secret** findings are graphed; vulnerability counts are summarised in the log.

**Matching:** images are matched to workloads by reference, so the Trivy `ArtifactName` should be the image your workloads actually run. If you scan by digest but deploy by tag (or vice-versa), those findings land as *unmatched* — `analyze` logs the count. Scanning the running-image set (option c) avoids this.

### Comparing pods (capability matrix)

To see at a glance which pods differ — who can read secrets, escape to the node, run as root, reach Tier Zero — build a capability matrix from a collection (pods in columns, capabilities in rows):

```bash
openshifthound matrix ./dump                       # CSV to stdout
openshifthound matrix ./dump -o pods.csv           # CSV to a file (open in Excel)
openshifthound matrix ./dump --format md           # Markdown table
openshifthound matrix ./dump --only-diff -o diff.csv  # only rows that differ across pods
```

Rows are grouped: Identity (namespace, service account); Workload security (runs as root, privileged, hostNetwork/PID/IPC, hostPath/socket, automounts token, can escape to node); Secrets (mounts secrets, hardcoded secret, SA can read secrets, SA can mint tokens); RBAC (SA can exec/create pods/manage workloads/impersonate/escalate/bind/use privileged SCC/create SAs/create projects/install operators/write node config/mint cloud creds); Network (ingress allowed by a NetworkPolicy); Reach (reaches Tier Zero / cluster-admin). A final **Differs** column flags every capability where the pods are not all the same — `--only-diff` keeps just those rows. Spec flags (root, hostNetwork, ...) come from the pod objects; capability flags come from the analyzed graph, so it is exactly what BloodHound would show, in table form.

Scope it to one project by collecting with `-n <namespace>` first; the matrix then compares just that project's pods.

### Per-pod compromise assessment (`report`)

To answer "if this pod is compromised, what can the attacker do?", mapped to MITRE ATT&CK:

```bash
openshifthound report --pod <namespace>/<pod> ./dump
openshifthound report --pod ci/builder ./dump -o builder.md
openshifthound report --all ./dump -o all-pods.md       # every pod
```

The report groups enabled actions by ATT&CK tactic — Privilege Escalation (host escape T1611, RBAC escalate/bind T1098, impersonation T1134, privileged SCC T1610), Credential Access (secret read / token mint / hardcoded creds T1552/T1528, cloud creds T1552.005), Execution (deploy container T1610, exec T1609), Persistence (implant image T1525, operator/MachineConfig T1543/T1611) — and lists concrete **Lateral Movement** targets: pods reachable over the network (NetworkPolicy ingress) and pods co-located on a node this pod can escape to (token theft after host escape). It also states whether the pod's ingress is restricted by a NetworkPolicy and whether the pod **reaches Tier Zero (cluster-admin)**.

**Validate the prediction inside the pod.** The report is static (it never execs into the pod). To confirm what an RCE attacker would really get, using the pod's own mounted token:

```bash
# emit a read-only checklist you run yourself (recommended):
openshifthound report --pod ci/api ./dump --validate -o check.sh
oc exec -n ci api -- sh -c "$(cat check.sh)"

# or let the tool exec it for you (LIVE; needs oc on PATH + exec access):
openshifthound report --pod ci/api ./dump --run
```

The checklist confirms the foothold (is the SA token mounted, secret-looking env vars, mounted secret volumes, cloud-metadata reachability), each predicted RBAC capability via `kubectl auth can-i`/SelfSubjectAccessReview with that pod's token, and node-escape indicators (effective capabilities, runtime sockets, host mounts). `--run` only runs read-only checks, but it does exec into the pod, so it is opt-in.

---

## 6. `scan`: offline manifest secret scan (no cluster)

Scan YAML or JSON manifest files — exported dumps, Helm output, `oc get -o yaml`, a repo of manifests — for hardcoded secrets, without connecting to a cluster:

```bash
openshifthound scan ./k8s-manifests/           # walk a folder (*.yaml, *.yml, *.json)
openshifthound scan deploy.yaml configmap.yaml  # specific files
openshifthound scan ./manifests --json          # machine-readable findings
```

It uses the same detectors as `--scan-configmaps` and the analyzer (AWS keys, PEM private keys, JWTs, GitHub/Slack tokens, bearer secrets, plus a key-name + high-entropy heuristic) and prints only **redacted** findings — file, object, field path, detector, and a masked preview — never the value. Multi-document YAML (`---` separated) is supported.

This is a cluster-shaped scanner (it understands Kubernetes/OpenShift objects), not a general Git-repo secrets scanner; for scanning source history use a dedicated tool such as gitleaks or trufflehog.

---

> **Entity Panel inbound/outbound.** The AD-style clickable "Inbound/Outbound Object Control" panes are BloodHound built-ins for AD/Entra kinds and are not available to custom OpenGraph kinds. Instead, `analyze` writes each node's relationships into its properties — `outbound_access` / `outbound_count` (what this object can do) and `inbound_access` / `inbound_count` (what points at it) — visible under **Object Information** when you click any node. To navigate to the related nodes, right-click the node and choose **Expand**, or run the per-edge saved queries.

## 7. Output format

```
openshifthound-api.cluster.example.com-20261209T105200Z/
├── manifest.json
└── resources/
    ├── core_pods.json
    ├── core_secrets.json                                  (metadata only)
    ├── rbac.authorization.k8s.io_clusterrolebindings.json
    ├── security.openshift.io_securitycontextconstraints.json
    └── ...
```

Each `resources/*.json` file:

```json
{"group":"security.openshift.io","kind":"SecurityContextConstraints","namespaced":false,"resource":"securitycontextconstraints","version":"v1","items":[
{"apiVersion":"security.openshift.io/v1","kind":"SecurityContextConstraints","metadata":{"name":"privileged", ...}, ...},
...
]}
```

Objects are exactly what the API returned, minus `metadata.managedFields` and the `kubectl.kubernetes.io/last-applied-configuration` annotation.

Secrets are reduced to `apiVersion`, `kind`, `type` and `metadata`, so the values are never present.

`manifest.json` records the tool version, server, Kubernetes version, the identity used, the access check per resource, anything **missing** with a reason, warnings, and per-resource results (`count`, `pages`, `complete`, `error`). Check `complete` and `missing` before trusting conclusions drawn from the data.

Quick looks with `jq`:

```bash
D=openshifthound-api.cluster.example.com-20261209T105200Z
jq '.results[] | select(.complete|not)' $D/manifest.json         # anything incomplete?
jq -r '.items[].metadata.name' $D/resources/security.openshift.io_securitycontextconstraints.json
jq -r '.items[] | select(.metadata.annotations["openshift.io/scc"]=="privileged")
       | "\(.metadata.namespace)/\(.metadata.name)"' $D/resources/core_pods.json   # pods admitted as privileged
```

**The output is sensitive.** It maps the cluster's weaknesses, and pod or build specs can contain plaintext environment variables. Files are created owner-readable only (`0600`). Store and share them accordingly; `.gitignore` already excludes output folders.

---

## 8. Troubleshooting

| Message | Cause and fix |
|---|---|
| `no credentials found: run 'oc login' first...` | No kubeconfig and no token. Log in or pass `--server` + token. |
| `the server rejected the credentials (401)` | Token expired or wrong cluster. `oc login` again or create a new token. |
| `x509: certificate signed by unknown authority` | Pass `--certificate-authority`, or `--insecure-skip-tls-verify` in a lab. |
| `--token requires --server` | Give both, or neither (to use kubeconfig). |
| `not collected ... reason="not allowed to list cluster-wide"` | Your identity lacks `list` on that resource. Use `deploy/rbac.yaml` or a more privileged account. |
| `not collected ... reason="API not served by this cluster"` | That feature isn't installed (e.g. no OLM). Expected; nothing to do. |
| `some API groups could not be discovered` | An aggregated API (often metrics) is unhealthy. Other data is still collected. |
| `continue token expired` (after 3 attempts) | Increase `--page-size`. |

---

## 9. Running inside the cluster

The collector can run as a Job using the read-only service account from `deploy/rbac.yaml`. It then authenticates with the pod's own token, so you pass no credentials.

```bash
oc apply -f deploy/rbac.yaml

# Build the image inside the cluster from this source folder
oc new-build --name openshifthound --binary --strategy docker -n openshifthound
oc start-build openshifthound --from-dir . --follow -n openshifthound

# Run it, then copy the zip out
oc apply -f deploy/job.yaml
oc logs -f job/openshifthound -n openshifthound      # wait for msg=zipped
POD=$(oc get pods -n openshifthound -l job-name=openshifthound -o name | head -1)
oc cp openshifthound/${POD#pod/}:/data/result.zip ./result.zip
oc delete job openshifthound -n openshifthound
```

The pod keeps running for one hour after collecting so you have time to copy the file. The data exists only inside the pod and is removed with it. Building with `--from-dir .` uploads your source folder, so don't run it from a folder that contains earlier collection output (`.dockerignore` excludes `openshifthound-*` folders and zips, but stay careful).

---

## 10. Validating detections (test lab)

`deploy/lab/` contains deliberately insecure manifests, one per relationship
OpenShiftHound detects (privileged pods, an over-broad secret reader, a
cluster-admin binding, SCC `use`, impersonation, privileged builds, MachineConfig
writers, and so on). Apply them to a **throwaway** cluster, collect, analyze,
and confirm each expected edge appears. See `deploy/lab/README.md` for the
file-to-edge map. Never apply them to a real cluster.


---

## 11. Collecting with `oc` (manual reference)

The binary and the `oc-dump` scripts do this for you, but if you prefer to drive `oc` yourself — for review, air-gapped transfer, or to feed only part of a cluster — here are the exact commands, and which tool consumes them.

**Two consumers, two input shapes:**

- **`analyze` (the graph)** needs the structured collection folder (`manifest.json` + `resources/<group>_<resource>.json`). You can't hand it loose `oc get` YAML. The supported `oc`-only way to produce that folder is the dump scripts — [`scripts/oc-dump.sh`](../scripts/oc-dump.sh) / [`scripts/oc-dump.ps1`](../scripts/oc-dump.ps1) — which run exactly the `oc get` commands listed below and assemble the folder. Use them when you want the graph without running the binary against the API.
- **`scan` (hardcoded secrets)** reads any YAML/JSON manifest files, so you can feed it the raw output of any `oc get ... -o yaml` command below.

### What the collector reads (per resource)

Each line is `oc get <resource>.<group> -A -o yaml` (append `> file.yaml` to save). `-A` is harmless on cluster-scoped resources.

```bash
# RBAC — who can do what (most edges derive from these)
oc get clusterroles.rbac.authorization.k8s.io -A -o yaml
oc get clusterrolebindings.rbac.authorization.k8s.io -A -o yaml
oc get roles.rbac.authorization.k8s.io -A -o yaml
oc get rolebindings.rbac.authorization.k8s.io -A -o yaml

# SCCs, Pod Security & admission policy
oc get securitycontextconstraints.security.openshift.io -A -o yaml
oc get validatingadmissionpolicies.admissionregistration.k8s.io -A -o yaml
oc get validatingadmissionpolicybindings.admissionregistration.k8s.io -A -o yaml
oc get mutatingwebhookconfigurations.admissionregistration.k8s.io -A -o yaml
oc get validatingwebhookconfigurations.admissionregistration.k8s.io -A -o yaml
oc get clusterpolicies.kyverno.io -A -o yaml      # if Kyverno installed
oc get policies.kyverno.io -A -o yaml             # if Kyverno installed

# Identities & OAuth
oc get users.user.openshift.io -A -o yaml
oc get groups.user.openshift.io -A -o yaml
oc get identities.user.openshift.io -A -o yaml
oc get oauths.config.openshift.io -A -o yaml
oc get oauthclients.oauth.openshift.io -A -o yaml

# Projects & nodes
oc get namespaces -A -o yaml
oc get projects.project.openshift.io -A -o yaml
oc get nodes -A -o yaml

# Workloads (also the source of hardcoded env/args secrets)
oc get pods -A -o yaml
oc get deployments.apps -A -o yaml
oc get daemonsets.apps -A -o yaml
oc get statefulsets.apps -A -o yaml
oc get jobs.batch -A -o yaml
oc get cronjobs.batch -A -o yaml
oc get deploymentconfigs.apps.openshift.io -A -o yaml

# Service accounts, networking
oc get serviceaccounts -A -o yaml
oc get services -A -o yaml
oc get routes.route.openshift.io -A -o yaml
oc get networkpolicies.networking.k8s.io -A -o yaml

# Builds & images (image-poisoning paths)
oc get buildconfigs.build.openshift.io -A -o yaml
oc get builds.build.openshift.io -A -o yaml
oc get imagestreams.image.openshift.io -A -o yaml

# Operators / OLM
oc get subscriptions.operators.coreos.com -A -o yaml
oc get installplans.operators.coreos.com -A -o yaml
oc get clusterserviceversions.operators.coreos.com -A -o yaml
oc get operatorgroups.operators.coreos.com -A -o yaml

# Machine config (node-level write = node takeover)
oc get machineconfigs.machineconfiguration.openshift.io -A -o yaml
oc get machineconfigpools.machineconfiguration.openshift.io -A -o yaml

# Tekton (if installed)
oc get tektonconfigs.operator.tekton.dev -A -o yaml
oc get pipelineruns.tekton.dev -A -o yaml
oc get taskruns.tekton.dev -A -o yaml

# Cloud credentials & cluster info
oc get credentialsrequests.cloudcredential.openshift.io -A -o yaml
oc get infrastructures.config.openshift.io -A -o yaml
oc get clusterversions.config.openshift.io -A -o yaml
```

**Secrets & ConfigMaps — handle with care:**

```bash
# Secrets: METADATA ONLY — do NOT export values. Names/types are all the graph needs.
oc get secrets -A -o yaml --show-managed-fields=false \
  -o jsonpath='{range .items[*]}{.metadata.namespace}{"/"}{.metadata.name}{" "}{.type}{"\n"}{end}'

# ConfigMaps: for the graph, metadata is enough. For `scan` (to catch a secret
# hardcoded in a ConfigMap), you DO want the data:
oc get configmaps -A -o yaml > configmaps.yaml
openshifthound scan configmaps.yaml
```

### History (optional)

For secrets in past revisions, also dump:

```bash
oc get replicasets.apps -A -o yaml                 # Deployment history
oc get replicationcontrollers -A -o yaml           # DeploymentConfig history
oc get controllerrevisions.apps -A -o yaml         # StatefulSet/DaemonSet history
```

### Feeding it in

- To build the **graph** from `oc`, run the dump script (it produces the folder `analyze` expects) and then `analyze`:
  ```bash
  ./scripts/oc-dump.sh ./dump            # add --history for the three above
  openshifthound analyze ./dump
  ```
- To **scan for hardcoded secrets** from `oc`, dump whatever you like as YAML and point `scan` at it:
  ```bash
  oc get deploy,ds,sts,cronjob,job,pods,cm -A -o yaml > manifests.yaml
  openshifthound scan manifests.yaml
  ```

`openshifthound collect --list-targets` prints this resource set at any time.
