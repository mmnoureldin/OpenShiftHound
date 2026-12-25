# Runtime verification (the in-pod companion to the graph)

OpenShiftHound is a **static, API/manifest analyzer**: it collects over the
Kubernetes API with client-go and reasons over *specs and RBAC/SCC rules* to map
who could reach what. By design it never execs into a pod, so it answers
*"where would a compromise of this pod spread?"* — the blast radius — but not
*"is this specific pod actually breakable right now?"*.

The scripts in [`../runtime/`](../runtime/) answer that second question from the
inside. They are the **runtime verification layer**: a separate, read-only
toolkit you run against a live cluster to confirm, on the ground, what the graph
only predicts. They are deliberately *not* folded into the collector — exec-based
runtime inspection is a different trust and permission model (it needs
`pods/exec`, it runs code inside workloads, and its output is live kernel/FS/token
state), so it stays an out-of-process companion.

```
  OpenShiftHound (static graph)        runtime/ (live verification)
  ────────────────────────────        ───────────────────────────────
  collect  → analyze → BloodHound      audit-runall / Invoke-PodEscapeAudit
  "blast radius & attack paths"   ──►   pick 1 pod per posture
                                        container-escape-audit.sh  (in pod)
                                        openshift-cluster-audit.sh (workstation)
                                  ◄──   "confirmed exploitable here"
```

## What each script adds that the graph cannot

| Script | Runs | Answers (not derivable from manifests) |
|---|---|---|
| `container-escape-audit.sh` (v1.5) | inside a pod | effective **+ ambient/inheritable** caps vs *requested* caps, kernel CVE windows (Dirty COW/Pipe, 0185/0492/22555/0386/1086) **+ runtime CVEs (runc 5736, 21626 Leaky Vessels), PwnKit, Looney Tunables, GameOver(lay)**, live seccomp/LSM/userns, gid-0 writable surface (`/etc/passwd`, sudoers, `ld.so.preload`, modprobe, PATH), SUID/file-caps, runtime sockets, `release_agent`, `/proc/1/root` host reach, **co-tenant `/proc/*/environ`**, live SA-token RBAC, **on-disk credential loot (kubeconfig, cloud/docker/ssh/git creds, mounted configmaps — masked)**, **egress & lateral map (live sockets, process tree, declared endpoints, reachability probes + Server-header fingerprint)** |
| `openshift-cluster-audit.sh` (v1.3) | your workstation (`oc login`) | the **live authorizer's** answer (`SelfSubjectAccessReview` / `can-i`) for the pod's *actual* token — catching aggregation/admission/impersonation that static RBAC resolution can miss — plus OAuth well-known recon, degraded operators, no-TLS routes, kubelet/metadata probes, **broad/implicit-group bindings (self-provisioner, `system:authenticated[:oauth]`), CSR approve/sign + `oauthaccesstokens` theft, namespace PSA enforce labels, NodePort/LoadBalancer services, fail-open admission webhooks, NetworkPolicy coverage (no-policy namespaces, default-deny detection)** |
| `audit-runall.sh` (v1.1) | your workstation (bash) | posture fingerprint + exec driver: collapses an N-pod namespace to its distinct **postures** and runs the in-pod audit once per posture — **auditing every container and flagging distroless/scratch containers** with the `kubectl debug` fallback |
| `Invoke-PodEscapeAudit.ps1` | your workstation (**Windows PowerShell 5.1+**) | the same driver as `audit-runall.sh` (multi-container + distroless-aware), for operators with no bash/WSL |

The cluster script overlaps OpenShiftHound's own RBAC/SCC/dangling-SA/Tekton
modelling — but on a different axis: OpenShiftHound **computes** reachability
offline; the script **asks the live API server**. Treat it as a second opinion
that validates the graph, not a reimplementation of it.

> **Authorized assessment only.** Everything here is read-only (the one exception
> is a transient empty user namespace the escape script creates and destroys to
> test `unshare -Ur`). `oc exec` push/run/cleanup land in the cluster audit log —
> inform the platform team. Fetched SA tokens are **live credentials**: keep the
> output directory private and delete the `token-*.token` files after use.

---

## Running across many pods — Windows PowerShell (primary path)

The in-pod audit is a POSIX `sh` script, but it executes *inside the pod*, so your
Windows shell only drives it over `oc exec`. Use the PowerShell driver.

Prerequisites: `oc` logged in and on `PATH` (or drop `oc.exe` next to the script),
PowerShell 5.1+.

```powershell
# one run per pod in a namespace (reports land in .\oc-audit-<ns>\)
.\runtime\Invoke-PodEscapeAudit.ps1 -Namespace myproject

# one run per distinct security posture (a 40-pod ns usually -> 2-5 runs)
.\runtime\Invoke-PodEscapeAudit.ps1 -Namespace myproject -ByPosture

# also grab each pod's SA token for the cluster-side pass (LIVE creds!)
.\runtime\Invoke-PodEscapeAudit.ps1 -Namespace myproject -ByPosture -FetchTokens

# plan a cluster-wide, probe-free sweep without touching a pod
.\runtime\Invoke-PodEscapeAudit.ps1 -AllNamespaces -ByPosture -NetProbe 0 -DryRun
```

**Console-paste variant:** if you'd rather paste the driver straight into a
PowerShell window than run a file, use `Invoke-PodEscapeAudit-console.ps1` — same
driver with no `param()` block (paste-safe), settings as editable variables at the
top, and all audit options on by default. `cd` into `runtime\` first so it finds
`container-escape-audit.sh`, then paste the whole block.

Reports are written as `oc-audit-<ns>\report-<pod>.txt`; the driver prints the
`CRIT`/`HIGH` lines across all of them at the end. Triage one report with:

```powershell
Select-String -Path .\oc-audit-myproject\report-*.txt -Pattern '^\[(CRIT|HIGH)\]'
```

### The same thing as a hand-run loop (no driver)

If you'd rather not use the script, this is the whole idea in a few lines. The
one-time normalisation step matters: a CRLF or a UTF-8 BOM makes the pod's
`/bin/sh` fail on line 1.

The push must feed the script into `oc exec`'s stdin as raw bytes — do **not** use
`Start-Process -RedirectStandardInput` on Windows PowerShell 5.1, which can leave
stdin empty so the file is never created (`sh: can't open '/tmp/.cea.sh'`). Use a
`ProcessStartInfo` + `BaseStream.Write` push, which is what the drivers do:

```powershell
# normalise the audit script to LF / no-BOM once
$lf  = (Get-Content -Raw .\container-escape-audit.sh) -replace "`r`n","`n" -replace "`r","`n"
$tmp = Join-Path $env:TEMP 'cea.sh'
[IO.File]::WriteAllText($tmp, $lf, (New-Object Text.UTF8Encoding($false)))
$oc  = (Get-Command oc).Source

function Push-PodFile($ns,$pod,$remote,$file) {
  $psi = New-Object System.Diagnostics.ProcessStartInfo
  $psi.FileName  = $oc
  $psi.Arguments = "exec -i -n $ns $pod -- sh -c ""cat > $remote"""
  $psi.RedirectStandardInput = $true; $psi.UseShellExecute = $false; $psi.CreateNoWindow = $true
  $p = [System.Diagnostics.Process]::Start($psi)
  $b = [IO.File]::ReadAllBytes($file); $p.StandardInput.BaseStream.Write($b,0,$b.Length); $p.StandardInput.Close(); $p.WaitForExit()
}

$ns = 'myproject'
oc get pods -n $ns -o name | ForEach-Object {
  $pod = $_ -replace '^pod/',''
  Write-Host "=== $pod ==="
  Push-PodFile $ns $pod '/tmp/.cea.sh' $tmp
  oc exec -n $ns $pod -- sh -c 'NET_PROBE=1 sh /tmp/.cea.sh' 2>&1 | Out-File -Encoding utf8 "report-$pod.txt"
  oc exec -n $ns $pod -- rm -f /tmp/.cea.sh
}
```

### One pod, manually

```powershell
$ns='myproject'; $pod='web-abc123'; $oc=(Get-Command oc).Source
$lf=(Get-Content -Raw .\container-escape-audit.sh) -replace "`r`n","`n" -replace "`r","`n"
$tmp="$env:TEMP\cea.sh"; [IO.File]::WriteAllText($tmp,$lf,(New-Object Text.UTF8Encoding($false)))
$psi=New-Object System.Diagnostics.ProcessStartInfo
$psi.FileName=$oc; $psi.Arguments="exec -i -n $ns $pod -- sh -c ""cat > /tmp/.cea.sh"""
$psi.RedirectStandardInput=$true; $psi.UseShellExecute=$false; $psi.CreateNoWindow=$true
$p=[System.Diagnostics.Process]::Start($psi); $b=[IO.File]::ReadAllBytes($tmp)
$p.StandardInput.BaseStream.Write($b,0,$b.Length); $p.StandardInput.Close(); $p.WaitForExit()
oc exec -n $ns $pod -- sh -c 'NET_PROBE=1 sh /tmp/.cea.sh' 2>&1 | Out-File -Encoding utf8 report-$pod.txt
oc exec -n $ns $pod -- rm -f /tmp/.cea.sh
```

(If the container has no shell, the push fails by design — audit it with
`kubectl debug` instead, as in the distroless section below.)

---

## Running across many pods — bash / Linux / macOS / WSL

```sh
# posture-deduped driver (one run per posture, fetches tokens, writes ./oc-audit-<ns>/)
./runtime/audit-runall.sh -n myproject

# plan only
./runtime/audit-runall.sh -n myproject --dry-run

# single pod, by hand
oc exec -i -n myproject web-abc123 -- sh -c 'cat > /tmp/.cea.sh' < runtime/container-escape-audit.sh
oc exec    -n myproject web-abc123 -- sh -c 'sh /tmp/.cea.sh' > report-web-abc123.txt 2>&1
oc exec    -n myproject web-abc123 -- rm -f /tmp/.cea.sh
```

## Distroless / scratch containers (no shell)

Some images ship no `/bin/sh` (distroless, `scratch`, many Go/Rust static builds).
Both drivers detect this and skip the container rather than failing silently — the
in-pod script can't run where there's no shell. Audit those with an **ephemeral
debug container** that shares the target's namespaces:

```sh
kubectl debug -n <ns> <pod> -it --image=busybox:latest --target=<container> -- sh
# then paste or transfer runtime/container-escape-audit.sh into the debug shell and run it
```

The debug container joins the target's PID/network and (with `--target`) its process
namespace, so the audit sees the same caps, mounts, and SA token.

## The cluster-side pass

After the in-pod reports, run the workstation audit per identity.

**bash** (`openshift-cluster-audit.sh`) — needs a POSIX shell (Linux/macOS/WSL/Git
Bash on Windows); `jq` and `curl` are optional:

```sh
# with the token the driver fetched
./runtime/openshift-cluster-audit.sh -n myproject -p web-abc123 -t oc-audit-myproject/token-web-abc123.token

# louder, admin-level sweeps
./runtime/openshift-cluster-audit.sh -n myproject --loud    # wildcard-SA sweep
./runtime/openshift-cluster-audit.sh -n myproject --admin   # dangling SA references
```

**PowerShell, no bash needed** (`Invoke-ClusterAudit.ps1`) — a native port using
only `oc` (JSON parsed with `ConvertFrom-Json`, no `jq`). Paste-safe or run as a
file; edit the settings block at the top (`$Namespace`, optional `$Pod`,
`$TokenFile`, `$Loud`, `$Admin`):

```powershell
powershell -ExecutionPolicy Bypass -File .\runtime\Invoke-ClusterAudit.ps1
```

This is the Windows-only path when you have `oc` but no bash/WSL. It covers the
same checks: recon, OAuth metadata, current-identity + token RBAC matrix (incl.
CSR approve/sign and oauthaccesstokens), pod context, SCC surface, PSA labels,
cluster-admin + broad-group bindings, routes/NodePort/webhooks, and NetworkPolicy
coverage.

---

## Egress mapping & network segmentation

Pods shouldn't have uniform reach to internal or external resources. The runtime
layer checks this from two angles:

- **Control plane** — `openshift-cluster-audit.sh` section 11b reports which
  namespaces have no `NetworkPolicy` (default allow-all), lists the target
  namespace's policies, and flags the absence of a default-deny ingress policy.
- **Data plane** — `container-escape-audit.sh` section R enumerates the pod's
  live sockets (listening = exposed, established = active dependency) and process
  tree, extracts the service endpoints declared in its env/config, then (under
  `NET_PROBE`) TCP-connect-tests those endpoints and grabs a `Server:` header for
  a light fingerprint. A reachable endpoint that isn't an intended dependency is
  a segmentation gap.

To validate reachability **between** pods (a segmentation matrix), feed one pod a
list of other pods' `host:port` via `OSH_PROBE_TARGETS`:

```sh
# can pod A reach pod B's service and the DB, when policy says it shouldn't?
oc exec -n <ns> <podA> -- env OSH_PROBE_TARGETS="10.128.3.14:8080,db.data.svc:5432" NET_PROBE=1 sh /tmp/.cea-audit.sh
```

Each target is reported REACHABLE (policy allows this hop) or blocked (segmentation
holds). A driver can collect pod IPs cluster-side and fan this across pods to build
the full matrix.

## Feeding results back into the graph

A confirmed-exploitable pod is worth marking on the OpenGraph. The intended loop:

1. `openshifthound collect` → `analyze` → ingest into BloodHound (the predicted paths).
2. Pick representatives per posture (the driver does this) and run the in-pod audit.
3. For each pod the audit rates `CRIT`, treat the corresponding `OSHPod` node as
   *verified* rather than *theoretical*.

A planned `--import-runtime-report` flag (see `ROADMAP.md`) will parse these
`report-*.txt` files and set a `runtime_verified` property on the matching nodes,
so a Cypher query can separate confirmed escapes from modelled ones.
