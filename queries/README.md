# Cypher query pack

Ready-made queries for exploring an OpenShiftHound graph in BloodHound CE.

`openshifthound-queries.json` is an array of `{name, description, query}`. Two ways to use it:

- **Paste a single query.** Open the **Cypher** tab in BloodHound, paste the `query` value, and run it.
- **Save them as custom queries.** BloodHound CE lets you save searches; paste each one and save it under the given name, or import the file if your BloodHound version supports importing custom searches.

The queries assume the node kinds and edge kinds this tool emits (all prefixed `OSH`). Tier Zero nodes carry `system_tags` containing `admin_tier_0`.

## The questions they answer

| Query | Question |
|---|---|
| Tier Zero nodes | What are the crown jewels in this cluster? |
| Shortest paths from any user to Tier Zero | How could a user reach total control? |
| Shortest paths from any service account to Tier Zero | How could a compromised pod reach total control? |
| What can every authenticated user reach | The worst findings: anyone logged in reaching Tier Zero |
| Who can escape to a node (via SCC) | Who can run a node-escaping pod? |
| Pods that can escape to their node | Which running pods are already dangerous? |
| Who can use a privileged SCC | The direct SCC-usage surface |
| Who can read secrets | Token-theft surface |
| Paths to a cloud identity | Where the cluster bridges into the cloud account |
| Who can write node configuration | MachineConfig = root on nodes |
| Who can install operators | OLM as a route to a cluster-admin operator |
| Who can trigger privileged builds | Docker/Custom builds run privileged |

## A note on path queries

The `shortestPath(...-[*1..8]->...)` queries bound the depth to keep them fast. Raise the bound if you suspect longer chains, but expect slower queries on large clusters. If a query returns too much, add `LIMIT` or start it from a specific principal, e.g.:

```cypher
MATCH p=shortestPath((u:OSHUser {name:'alice'})-[*1..8]->(t))
WHERE t.system_tags CONTAINS 'admin_tier_0'
RETURN p
```
