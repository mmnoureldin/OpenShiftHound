# BloodHound integration

How to get an OpenShiftHound graph into BloodHound Community Edition and make it readable.

## 1. Ingest the graph

1. Run the analyzer: `openshifthound analyze <collection-folder>` → `openshifthound-graph.json`.
2. In BloodHound CE, go to **Administration → File Ingest** and upload that file.
3. Open the **Explore** tab and search, or run a query from [`../queries`](../queries).

## 2. Give the nodes icons (optional but recommended)

Without this, every OpenShiftHound node shows as a generic icon. `custom-nodes.json` maps each kind to an icon and colour; `register-custom-nodes.sh` sends it to BloodHound's API:

```bash
export BLOODHOUND_URL=http://localhost:8080
export BLOODHOUND_TOKEN=<your BloodHound API token>
./register-custom-nodes.sh
```

The custom-node API has changed across BloodHound releases, so if the script gets a 400/404, check your instance's API docs and adjust the endpoint or payload shape — the icon definitions themselves live in `custom-nodes.json` and don't need to change. See the comments in the script.

## 3. Try it with the sample data

No cluster handy? Analyze the bundled sample and ingest the result:

```bash
openshifthound analyze examples/sample-collection
# writes examples/sample-collection/openshifthound-graph.json
```

The sample models a small cluster with several deliberate problems: `dev-leads`
is bound to `cluster-admin` (so `alice` reaches Tier Zero), the `ci` `builder`
service account may use the `privileged` SCC (so it can escape to a node), an
exposed Route reaches a `prod` workload, and `ci` has no Pod Security Admission
label while `prod` enforces `restricted` — so the "create a privileged pod and
escape" path is live in `ci` and blocked in `prod`. See
[`../examples/README.md`](../examples/README.md) for the full list, and the Tier
Zero, exposure and admission queries in [`../queries`](../queries) light them up.

## Verifying findings

Click any edge in BloodHound's **Explore** view: its entity panel shows a
`description` (what the relationship means) and an `oc` property with a command
to confirm it against the cluster. The full table is in
[`../docs/EDGES.md`](../docs/EDGES.md).

