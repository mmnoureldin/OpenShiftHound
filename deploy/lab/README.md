# Vulnerable lab (test fixtures)

> **WARNING — these manifests are insecure on purpose.** Each one creates a
> misconfiguration OpenShiftHound is meant to detect. **Apply them only to a
> throwaway cluster you own** (OpenShift Local / CRC, or a disposable test
> cluster) — never to anything real. Delete them when you're done.

Their purpose is validation: after applying them, run `collect` then `analyze`
against the lab cluster and confirm each expected edge shows up in BloodHound.
This is how each detection is proven to correspond to a real, reachable
weakness, the same practice KubeHound and similar tools use.

## Apply / remove

```bash
oc apply -f deploy/lab/            # into a throwaway cluster only
# ... collect + analyze ...
oc delete -f deploy/lab/
```

## What each fixture should produce

| File | Misconfiguration | Expected in the graph |
|---|---|---|
| `00-namespace.yaml` | the lab namespace `osh-lab` | — |
| `privileged-pod.yaml` | a privileged pod | Pod → Node `CanEscapeToNode` |
| `hostpid-pod.yaml` | a hostPID pod | Pod → Node `CanEscapeToNode` |
| `scc-use-role.yaml` | SA granted `use` on the `privileged` SCC | SA → SCC `CanUseSCC` → Node |
| `everyone-reads-secrets.yaml` | `system:authenticated` bound to a secret reader | authenticated users → `CanReadSecret` |
| `cluster-admin-binding.yaml` | a test group bound to `cluster-admin` | Group → `cluster-admin` (Tier Zero) |
| `impersonator-role.yaml` | SA that can impersonate users | SA → Users `CanImpersonate` |
| `exec-role.yaml` | SA that can exec into pods | SA → `CanExec` |
| `docker-buildconfig.yaml` | a Docker-strategy BuildConfig | SA → BuildConfig `CanTriggerBuild` → Node |
| `machineconfig-writer.yaml` | SA that can write MachineConfigs | SA → Nodes `CanWriteNodeConfig` |
