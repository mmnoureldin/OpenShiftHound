# Contributing

OpenShiftHound is a read-only OpenShift attack-path analyzer that emits
BloodHound OpenGraph. Contributions welcome — especially new collectors,
analyzer edges, and Cypher queries.

## Layout

| Path | What |
|---|---|
| `cmd/openshifthound` | CLI (`check`, `whoami`, `collect`, `analyze`) |
| `internal/collector` | reads the API, writes raw JSON + manifest |
| `internal/rbac` | RBAC rule matching and binding resolution |
| `internal/graph` | node/edge model + OpenGraph writer |
| `internal/analyzer` | turns collected data into nodes/edges, pass by pass |
| `scripts/oc-dump.sh` | offline collection with `oc` + `jq` |
| `deploy/` | read-only RBAC, in-cluster Job, vulnerable lab |
| `queries/`, `bloodhound/`, `docs/` | query pack, icons, reference docs |

## Dev loop

```bash
make tidy        # deps
make test        # unit tests (fake clients, no cluster)
make vet
make build
```

CI runs gofmt, vet, `go test -race`, a 5-platform build, and a container build.
Keep `go.mod`/`go.sum` committed (CI fails if they drift).

## Adding an analyzer edge

1. Add the kind to `internal/graph/kinds.go` (and an ID helper if a new node type).
2. Emit it in the relevant pass under `internal/analyzer/` (see `rbac.go`, `scc.go`, `openshift.go`, `network.go`, …).
3. Give it an `oc` verification command + description in `annotate.go`, and a severity in `severityOf`.
4. Add a test (fake clients — see `analyzer_test.go`) and a row in `docs/EDGES.md`.
5. Consider a query in `queries/openshifthound-queries.json`.

## Scope

This models cluster *attack paths* from cluster objects. Out of scope: runtime
detection, application-internal permissions (e.g. Jenkins pipeline rights), and
anything requiring secret *values* to leave the cluster.
