# Container image for running the collector inside a cluster.
#
# Build:  podman build -t openshifthound:dev .
#    or:  docker build -t openshifthound:dev .
#
# Two stages: a full Go toolchain compiles the binary, and only the binary is
# copied into a small Red Hat UBI base image. The final image has no compiler.

# ---- stage 1: build -------------------------------------------------------
FROM docker.io/library/golang:1.24 AS build
WORKDIR /src

# Download dependencies first, in their own layer: they change rarely, so
# rebuilds after a code change reuse this cached layer.
COPY go.mod go.sum ./
RUN go mod download

COPY . .
ARG VERSION=dev
RUN CGO_ENABLED=0 go build -trimpath -ldflags "-s -w -X main.version=${VERSION}" \
      -o /out/openshifthound ./cmd/openshifthound \
 && mkdir -p /out/data && chmod 0770 /out/data

# ---- stage 2: runtime -----------------------------------------------------
# ubi-minimal keeps a shell and `sleep`, which deploy/job.yaml uses to keep
# the pod alive long enough to copy the results out with `oc cp`.
FROM registry.access.redhat.com/ubi9/ubi-minimal:latest

COPY --from=build /out/openshifthound /usr/local/bin/openshifthound
# OpenShift runs containers with a random UID in group 0 (root group), so the
# output folder must be writable by group 0.
COPY --from=build --chown=1001:0 /out/data /data

USER 1001
WORKDIR /data
ENTRYPOINT ["/usr/local/bin/openshifthound"]
CMD ["--help"]
