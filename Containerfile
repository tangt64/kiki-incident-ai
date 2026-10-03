ARG GO_IMAGE=golang:1.25-bookworm
FROM ${GO_IMAGE} AS build
WORKDIR /src
COPY go.mod go.sum ./
RUN go mod download
COPY cmd ./cmd
COPY internal ./internal
RUN CGO_ENABLED=0 GOMAXPROCS=2 go build -p 1 -trimpath -ldflags="-s -w" -o /out/incident-server ./cmd/server

FROM debian:bookworm-slim AS runtime
ARG TOFU_VERSION=1.12.3
# Tools run on the controller; Podman/systemd are managed on registered nodes.
RUN apt-get update && apt-get install -y --no-install-recommends \
    ca-certificates curl gnupg openssh-client sshpass python3 ansible-core bash tar \
    && install -d -m 0755 /etc/apt/keyrings \
    && curl -fsSL https://get.opentofu.org/opentofu.gpg -o /etc/apt/keyrings/opentofu.gpg \
    && curl -fsSL https://packages.opentofu.org/opentofu/tofu/gpgkey -o /etc/apt/keyrings/opentofu-repo.asc \
    && gpg --batch --dearmor -o /etc/apt/keyrings/opentofu-repo.gpg /etc/apt/keyrings/opentofu-repo.asc \
    && printf '%s\n' 'deb [signed-by=/etc/apt/keyrings/opentofu.gpg,/etc/apt/keyrings/opentofu-repo.gpg] https://packages.opentofu.org/opentofu/tofu/any/ any main' > /etc/apt/sources.list.d/opentofu.list \
    && apt-get update && apt-get install -y --no-install-recommends "tofu=${TOFU_VERSION}" \
    && rm -rf /var/lib/apt/lists/* \
    && useradd --uid 10001 --home-dir /data/home --no-create-home --shell /usr/sbin/nologin incidentai \
    && install -d -o incidentai -g incidentai -m 0700 /data /data/home /data/home/.ssh
WORKDIR /app
COPY --from=build /out/incident-server /app/incident-server
COPY web /app/web
COPY runbooks /app/runbooks
ENV HOME=/data/home \
    INCIDENT_ADDR=127.0.0.1:8088 \
    INCIDENT_DATA=/data/incidents.json \
    INCIDENT_GATEWAYD_TARGETS_FILE=/data/gatewayd-targets.json \
    INCIDENT_REGISTER_LOCAL_NODE=false
USER 10001:10001
EXPOSE 8088
VOLUME ["/data"]
HEALTHCHECK --interval=30s --timeout=5s --start-period=15s --retries=3 \
    CMD curl --fail --silent http://127.0.0.1:8088/health > /dev/null || exit 1
ENTRYPOINT ["/app/incident-server"]
