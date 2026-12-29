# tikstat

Clean-room, stateless **Prometheus Pull** exporter (`tikstat_*`) for the **MikroTik RouterOS v7 HTTPS REST API**.

- **License:** [Apache-2.0](LICENSE)
- **Metrics prefix:** `tikstat_` (strict `snake_case`, Prometheus v3 / `promlint` compliant)
- **Transport:** RouterOS v7 HTTPS REST API behind a Go `Transport` interface, with per-router sequential request serialization and `live`-profile priority
- **Secrets:** Zero plaintext credentials in YAML (`*_env` / `*_file` only; unknown fields including `password:` fail startup)

## Quickstart

### Build and Run Locally

```bash
go build -trimpath -o tikstat ./cmd/tikstat
./tikstat -version
export TIKSTAT_USER=tikstat-ro
./tikstat -config configs/tikstat.example.yaml
```

### Container

Multi-arch images (`linux/amd64`, `linux/arm64`) are built on `gcr.io/distroless/static-debian12:nonroot` and expose port `9436`:

```bash
docker run --rm -p 9436:9436 \
  -e TIKSTAT_USER=tikstat-ro \
  -v /path/to/config.yaml:/etc/tikstat/config.yaml:ro \
  -v /path/to/ros_pw:/run/secrets/ros_pw:ro \
  ghcr.io/akeeltaj/tikstat:latest
```

## HTTP Endpoints & Scrape Profiles

| Method & Path | Behavior | Status Codes |
|---|---|---|
| `GET /metrics` | Scrapes all routers using `?profile=<name>` (default `full`). Includes Go/process metrics only when `server.expose_go_metrics: true` and `profile=full`. | `200`, `400` (unknown profile) |
| `GET /metrics/live` | Shorthand for `live` profile (`interface_counters`, `wifi_clients`). Never includes Go/process metrics. | `200`, `400` (conflicting/invalid `?profile=`) |
| `GET /probe?target=<name>&profile=<name>` | SSRF-allowlisted single-router scrape matching `target` strictly by configured `router.name` (default profile `full`). Never includes Go/process metrics. | `200`, `400` (missing target/bad profile), `404` (unknown target), `503` (local gate busy / `ErrBusy`) |
| `GET /healthz` | Liveness probe (`ok\n`). Never triggers router scrapes. | `200` |
| `GET /readyz` | Readiness probe (`ready\n`). Flips to `503` on graceful shutdown. Never triggers router scrapes. | `200`, `503` |

### Default Profiles

- **`live`** (`4s` timeout): `interface_counters`, `wifi_clients`
- **`inventory`** (`15s` timeout): `system`, `health`, `disk`, `interface_inventory`, `poe`, `dhcp`, `wifi_radios`, `bridge_host`, `arp`
- **`full`** (`20s` timeout): all 11 collectors

### Metric Naming Highlights

To satisfy `promlint` conventions, gauges do not use `_count` or `_total` suffixes, and Wi-Fi client traffic explicitly encodes RouterOS's AP perspective:

- Gauges: `tikstat_system_cpu_cores`, `tikstat_dhcp_leases`, `tikstat_bridge_hosts`, `tikstat_arp_entries`
- AP-perspective Wi-Fi client metrics: `tikstat_wifi_client_ap_{tx,rx}_*`
  - `ap_tx` = AP -> client (client download)
  - `ap_rx` = client -> AP (client upload)

### Zero-Duplication PromQL Join (`live` + `inventory`)

Keep high-frequency `live` scrapes lean and enrich counters with `inventory` metadata in Prometheus:

```promql
# Live interface receive throughput enriched with inventory default_name/comment:
rate(tikstat_interface_rx_bytes_total[30s]) * 8
  * on(router, interface) group_left(default_name, comment)
  tikstat_interface_info
```

## Least-Privilege RouterOS v7 Setup

Create a dedicated read-only REST API group and user, and enable HTTPS (`www-ssl`):

```routeros
/user/group add name=tikstat-ro policy=read,api,rest-api
/user add name=tikstat-ro group=tikstat-ro password="REPLACE_WITH_STRONG_PASSWORD"
/ip/service enable www-ssl
```

> **Note:** RouterOS serializes REST calls per user session. Use a dedicated user for `tikstat` so interactive WinBox/API sessions do not contend with scrapes.

## Label Hygiene Warning (`external_labels` / `honor_labels`)

Every per-router metric carries `router` plus any custom `labels` configured under `routers[].labels`. Avoid naming custom router labels identically to Prometheus `external_labels` unless you intentionally configure `honor_labels: true` on the scrape job. Reserved built-in metric labels (such as `router`, `interface`, `status`, `collector`, `profile`, `mac_address`, `address`, `id`) are rejected at startup.

## Development

```bash
go test -race ./...
golangci-lint run
govulncheck ./...
CGO_ENABLED=0 go build -trimpath -o /tmp/tikstat ./cmd/tikstat
```
