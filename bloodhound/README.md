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

The sample models a small cluster with two deliberate problems: the `dev-leads`
group is bound to `cluster-admin` (so `alice` reaches Tier Zero), and the `ci`
`builder` service account may use the `privileged` SCC (so it can escape to a
node). The Tier Zero path queries should light both up.
