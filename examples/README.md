# Examples

## sample-collection

A small, ready-to-analyze collection folder (the output format of
`openshifthound collect`), so you can see a graph without a cluster:

```bash
openshifthound analyze examples/sample-collection
# writes examples/sample-collection/openshifthound-graph.json
```

Then ingest that file into BloodHound CE (**Administration → File Ingest**) and
run the queries in [`../queries`](../queries).

### What the sample models

A tiny cluster with namespaces `ci`, `prod` and `openshift-cloud`, built so
each class of finding shows up:

| Finding | In the sample |
|---|---|
| User → cluster-admin | group `dev-leads` (member `alice`) is bound to `cluster-admin` |
| Any authenticated user → secrets | `system:authenticated` is bound to a secret reader |
| Service account → node escape | `ci:builder` may use the `privileged` SCC; a privileged pod already runs on `worker-0` |
| Privileged pod creatable | `ci` has no Pod Security Admission label, so privileged pods are allowed there |
| Admission blocks escape | `prod` has `pod-security.kubernetes.io/enforce: restricted`, so privileged pods are blocked there |
| Non-enforcing policy | a Kyverno `ClusterPolicy` in Audit mode (`require-team-label`) |
| External exposure | Route `web` → Service `web` → Pod `web` → service account `deployer` in `prod` |
| Cloud bridge | a `CredentialsRequest` whose secret (`aws-creds`) maps to a cloud identity (Tier Zero) |
| SCC/PSA exemption | `legacy` is labelled `openshift.io/run-level: 0`, so privileged pods are creatable there regardless of any policy |
| Non-privileged escape | pod `node-agent` in `ci` escapes via a mounted CRI-O socket + `CAP_SYS_ADMIN`, without `privileged` |
| Control-plane secret | a secret in `openshift-etcd` is marked Tier Zero |
| Insecure route | `legacy-web` has no TLS block (cleartext exposure) |
| ConfigMap secret | `ci-env` carries a (redacted) AWS-key finding, so it is a Tier Zero node |
| Identity provider | an HTPasswd provider, flagged weak, linked to `alice`'s identity |

The contrast between `ci` (open) and `prod` (PSA-restricted) is what the
admission-aware queries key on: the "create a privileged pod and escape" path is
live in `ci` and blocked in `prod`.
