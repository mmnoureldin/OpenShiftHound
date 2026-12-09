# Installation guide

## 1. Prerequisites

| Requirement | Why | Check |
|---|---|---|
| **Go 1.24 or newer** | To build the binary | `go version` |
| **git** | To clone the repository | `git --version` |
| **make** (optional) | Shortcuts for build/test/release | `make --version` |
| **oc** (optional) | Only to log in and create the service account; the collector itself does not need it | `oc version` |

### Installing Go

- **Linux**: download the archive from <https://go.dev/dl/>, then:
  ```bash
  sudo rm -rf /usr/local/go
  sudo tar -C /usr/local -xzf go1.*.linux-amd64.tar.gz
  echo 'export PATH=$PATH:/usr/local/go/bin:$HOME/go/bin' >> ~/.bashrc
  source ~/.bashrc
  ```
- **macOS**: `brew install go`
- **Windows**: run the `.msi` installer from <https://go.dev/dl/>.

Verify with `go version`.

## 2. Build from source

```bash
git clone https://github.com/mmnoureldin/OpenShiftHound.git
cd OpenShiftHound

# Download dependencies (Kubernetes client libraries) and write go.sum.
make tidy          # same as: go mod tidy

# Build bin/openshifthound for your machine.
make build         # same as: go build -o bin/openshifthound ./cmd/openshifthound

# Optional: run the unit tests (no cluster needed).
make test

./bin/openshifthound version
```

Without `make`:

```bash
go mod tidy
go build -o bin/openshifthound ./cmd/openshifthound
```

On Windows the binary is `bin\openshifthound.exe` (add `.exe` to `-o`).

## 3. Cross-compile for other machines

Go can build for any OS from any OS. The binary is static (no dependencies), so you can copy it to a jump host and run it directly.

```bash
make release
ls dist/
# openshifthound-linux-amd64  openshifthound-linux-arm64
# openshifthound-darwin-amd64 openshifthound-darwin-arm64
# openshifthound-windows-amd64.exe
```

Single target by hand:

```bash
CGO_ENABLED=0 GOOS=linux GOARCH=amd64 go build -o openshifthound-linux-amd64 ./cmd/openshifthound
```

## 4. (Recommended) Create a read-only service account

You can run the collector as yourself after `oc login`. For repeatable assessments, a dedicated read-only identity is cleaner: it has exactly the permissions the tool needs and shows up clearly in audit logs.

Needs cluster-admin once, to create the role:

```bash
oc apply -f deploy/rbac.yaml

# Short-lived token (8 hours). Re-run when it expires.
export OPENSHIFTHOUND_TOKEN="$(oc create token openshifthound -n openshifthound --duration=8h)"
```

`deploy/rbac.yaml` grants only `get`/`list`. Read the comment at its top about Secrets: if the role must not include secrets at all, remove that rule and use `--skip-secrets`.

To remove everything later:

```bash
oc delete -f deploy/rbac.yaml
```

## 5. Container image (for running inside the cluster)

The `Dockerfile` builds a small image based on Red Hat UBI:

```bash
podman build -t openshifthound:dev .      # or: docker build -t openshifthound:dev .
podman run --rm openshifthound:dev version
```

To build it inside OpenShift and run it as a Job, see "Running inside the cluster" in the [usage guide](USAGE.md#6-running-inside-the-cluster).

## 6. Install BloodHound CE (for later milestones)

The analyzer (next milestone) produces OpenGraph JSON for BloodHound Community Edition. To prepare, follow the Community Edition quick start in the official documentation (<https://bloodhound.specterops.io>). It runs as a Docker Compose stack and is served on `http://localhost:8080`.

## Troubleshooting installation

| Problem | Fix |
|---|---|
| `go: command not found` | Go's `bin` folder is not on `PATH`; see step 1. |
| `missing go.sum entry` | Run `go mod tidy` (or `make tidy`). |
| `go: ... dial tcp ... i/o timeout` behind a corporate proxy | Set `HTTPS_PROXY`, or set `GOPROXY` to your internal Go module mirror. |
| `go.mod requires go >= 1.24` | Upgrade Go. |
