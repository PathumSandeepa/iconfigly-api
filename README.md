<div align="center">

# iconfigly-api

**Go 1.27 modular-monolith control-plane API for the iconfigly Internal Developer Platform.**

[![Release](https://img.shields.io/badge/release-v4.0.2-A7F175?style=flat-square&labelColor=0e1318)](https://github.com/PathumSandeepa/iconfigly-api/releases)
[![Go](https://img.shields.io/badge/Go-1.27.2-00ADD8?style=flat-square&logo=go&logoColor=white&labelColor=0e1318)](https://go.dev/)
[![PostgreSQL](https://img.shields.io/badge/PostgreSQL-18-4169E1?style=flat-square&logo=postgresql&logoColor=white&labelColor=0e1318)](https://www.postgresql.org/)
[![OpenBao](https://img.shields.io/badge/OpenBao-2.1.0-000000?style=flat-square&labelColor=0e1318)](https://openbao.org/)
[![License: MIT](https://img.shields.io/badge/license-MIT-white?style=flat-square&labelColor=0e1318)](https://opensource.org/licenses/MIT)

[Live Docs](https://pathumsandeepa.github.io/iconfigly-docs/) | [Architecture & ADRs](https://pathumsandeepa.github.io/iconfigly-docs/architecture) | [OpenAPI Spec](./api/openapi.yaml) | [Releases](https://github.com/PathumSandeepa/iconfigly-api/releases)

</div>

---

## Overview

`iconfigly-api` is the authoritative backend engine of **iconfigly**. Built with Go's standard library `net/http` router, Domain-Driven Design (DDD), and Clean Architecture, it unifies multi-tenant service cataloging, blast-radius impact analysis, approval-gated change workflows, OpenBao secret rotation and ephemeral PostgreSQL leases, conditional `ETag` runtime bundles, live fleet drift telemetry, and a tamper-evident SHA-256 audit ledger.

```mermaid
flowchart LR
    Web["iconfigly-web\n(Next.js BFF)"] --> API
    CLI["iconfigly-cli\n(Zero-Disk Run)"] --> API
    SDKs["Polyglot SDKs\n(JS / Go / Java 21)"] --> API

    subgraph API["iconfigly-api (Go 1.27 Modular Monolith)"]
        HTTP["net/http ServeMux\n+ Auth / RBAC Middleware"]
        Domains["27 internal/ DDD Packages\n(catalog, change, runtime, telemetry, secretref)"]
        Workers["Background Workers\n(Outbox, Expiry, Drift)"]
    end

    API --> PG[("PostgreSQL 18\n(Migrations 000001 to 000019)")]
    API --> Bao["OpenBao 2.1\n(KV v2 & Dynamic SQL)"]
    Workers --> Mail["Mailpit / SMTP\n& HMAC Webhooks"]
```

---

## Key Capabilities

### Platform Core & Change Governance
- **Standard Library HTTP Server**: Zero external web frameworks. Uses native Go `1.27.2` `http.ServeMux` routing with context cancellation and RFC 9457 Problem Details errors.
- **Hierarchical Deny-by-Default RBAC**: Evaluates effective permissions down `Organization -> Project -> Environment -> Service/Resource` with ancestor inheritance and reverse-lookup queries.
- **Dual Authentication**: Argon2id password hashing with revocable PostgreSQL `HttpOnly` sessions (`SHA-256` token digests) and prefix-indexed Personal Access Tokens (`icfg_pat_...`) verified in constant time.
- **Change Safety & Blast Radius**: Versioned configuration items, recursive CTE dependency impact analysis, multi-approver change requests with separation of duties (`approver != requester`), and time-boxed temporary access grants.
- **Immutable Audit Ledger**: Append-only `audit_logs` protected by PostgreSQL triggers (`BEFORE UPDATE / DELETE`), recursive metadata sanitization, and `SHA256(prev || payload)` chaining with on-demand integrity verification.

### Secrets Engine & Break-Glass
- **Zero-Dependency OpenBao Client**: `internal/secretprovider` routes `openbao://` URIs to `OpenBaoProvider` (KV v2 reads/rotations and ephemeral PostgreSQL role leases) while keeping `MockProvider` for fast in-memory tests.
- **Dynamic Ephemeral SQL Leases**: On-demand temporary PostgreSQL credentials with automatic expiry revocation and `REVOCATION_FAILED` retry sweeps via `ExpiryWorker`. Raw passwords are never persisted in PostgreSQL.
- **Emergency Break-Glass**: Time-capped (`15 to 60 min`) incident access requiring a ticket ID and justification, rate-limited per user, firing `CRITICAL` alerts, and enforcing peer post-incident review.
- **Type-Level Redaction**: `internal/shared/redact.SecretString` masks secrets in `String()`, `GoString()`, `MarshalJSON()`, and `slog.LogValue()`, exposing raw values only via explicit `.Expose()`.

### Runtime Delivery & Fleet Telemetry
- **Atomic Runtime Bundles & 304 ETag Caching**: `GET /api/v1/runtime/bundle` merges `config_items`, bound resource metadata, and resolved secrets with deterministic `SHA-256` `VersionVector` ETags, short-circuiting `304 Not Modified` before calling OpenBao.
- **Multi-Dimensional Drift Detection**: Evaluates reported `ConfigVersion`, `ResourceVersions`, and `SecretVersions` per `(environment_id, service_id, instance_id)` with graceful deregistration (`POST /api/v1/telemetry/deregister`).
- **Rollout Convergence & DriftWorker**: Tracks `service_rollouts` (`IN_PROGRESS -> COMPLETED | STALLED | SUPERSEDED`), marks silent instances `STALE` after `90s`, alerts stalled rollouts after `10m`, and prunes old heartbeats after 7 days.

---

## Architecture & Project Structure

```text
api/
└── openapi.yaml                  # OpenAPI contract for REST endpoints
cmd/
├── server/                       # HTTP API server (+ optional embedded workers)
└── worker/                       # Standalone background worker runner
migrations/
└── 000001..000019_*.{up,down}.sql # 19 versioned PostgreSQL 18 migrations
internal/
├── access/                       # Hierarchical RBAC, role bindings & break-glass
├── approval/                     # Multi-approver workflow rules
├── audit/                        # SHA-256 hash-chained immutable ledger
├── auth/                         # Argon2id auth, sessions, PATs & middleware
├── binding/                      # Service-to-resource binding matrix
├── change/                       # Change requests & rollout initialization
├── config/                       # 12-factor env loader & validation
├── configitem/                   # Versioned service configuration items
├── database/                     # pgxpool & TxManager unit-of-work
├── environment/                  # DEV / QA / UAT / PROD environment tiers
├── health/                       # /health (liveness) & /ready (DB + OpenBao)
├── impact/                       # Recursive CTE blast-radius scoring
├── notification/                 # In-app, SMTP & HMAC webhook dispatch
├── organization/                 # Root tenant aggregate & cluster bootstrap
├── project/                      # Project workspaces
├── resource/                     # Shared infra resources (Postgres, Redis, Kafka)
├── runtime/                      # Unified bundle assembler & ETag engine
├── secretprovider/               # ProviderRegistry, OpenBaoProvider & MockProvider
├── secretref/                    # Secret pointers, KV v2 rotation & leases
├── server/                       # ServeMux route wiring & lifecycle
├── service/                      # Microservice catalog & dependency edges
├── shared/                       # apperror, crypto, httputil, redact, valueobject
├── team/                         # Teams & membership rosters
├── telemetry/                    # Heartbeats, drift evaluator & rollouts
├── user/                         # User identities & lifecycle
├── version/                      # Build & release version metadata
└── worker/                       # OutboxWorker, ExpiryWorker & DriftWorker
```

---

## Prerequisites

- **Docker Compose** (recommended, via [`iconfigly-infra`](https://github.com/PathumSandeepa/iconfigly-infra)): requires zero local toolchains.
- **Or locally**: Go `1.27.2+`, PostgreSQL `18+`, and optionally OpenBao `2.1.0`.

---

## Quick Start

### Via Docker Compose (Recommended)

From the sibling `iconfigly-infra` repository:

```bash
docker compose up -d
docker compose --profile tools run --rm migrate
curl -s http://localhost:8080/ready
```

### Run Locally

```bash
export DATABASE_URL="postgres://iconfigly:change-me@localhost:5432/iconfigly?sslmode=disable"
go run ./cmd/server

# Optional standalone worker process (when ICONFIGLY_RUN_EMBEDDED_WORKER=false)
go run ./cmd/worker
```

---

## Configuration

All settings are loaded and validated in `internal/config/config.go`:

| Variable | Required | Default | Description |
| :--- | :---: | :--- | :--- |
| `DATABASE_URL` | **Yes** | (none) | PostgreSQL connection string |
| `PORT` | No | `8080` | HTTP listen port |
| `ICONFIGLY_ENV` | No | `development` | Runtime environment (`development` allows default dev master key) |
| `ICONFIGLY_MASTER_KEY` | Prod | dev-derived | 64-character hex key (32 bytes) for encrypting sensitive records |
| `ICONFIGLY_SESSION_COOKIE` | No | `iconfigly_session` | Browser session cookie name |
| `ICONFIGLY_SESSION_TTL_HOURS` | No | `24` | Session lifetime in hours |
| `ICONFIGLY_SMTP_HOST` | No | `localhost` | Outbound SMTP host (`mailpit` in Compose) |
| `ICONFIGLY_SMTP_PORT` | No | `1025` | Outbound SMTP port (`1 to 65535`) |
| `ICONFIGLY_SMTP_FROM` | No | `noreply@iconfigly.local` | Notification sender email |
| `ICONFIGLY_RUN_EMBEDDED_WORKER` | No | `true` | Run Outbox, Expiry, and Drift workers inside `cmd/server` |
| `ICONFIGLY_WORKER_POLL_MS` | No | `2000` | Worker poll interval in milliseconds |
| `ICONFIGLY_OPENBAO_ADDR` | No | `http://localhost:8200` | OpenBao base URL |
| `ICONFIGLY_OPENBAO_TOKEN` | No | `""` | OpenBao token (stored in `redact.SecretString`) |
| `ICONFIGLY_OPENBAO_TIMEOUT_MS` | No | `5000` | OpenBao HTTP timeout in milliseconds |
| `ICONFIGLY_BREAK_GLASS_MAX_MINUTES` | No | `60` | Emergency break-glass max duration (`15 to 60`) |
| `ICONFIGLY_HEARTBEAT_STALE_SECONDS` | No | `90` | Seconds before silent instances transition to `STALE` |
| `ICONFIGLY_ROLLOUT_STALL_MINUTES` | No | `10` | Minutes before drifted rollouts transition to `STALLED` |

---

## Testing & Verification

```bash
# Run all unit & contract tests
go test ./...

# Run with race detector enabled
go test -race ./...

# Static analysis & formatting
go vet ./...
gofmt -l .

# Coverage profile
go test -coverprofile=coverage.out ./...
go tool cover -func=coverage.out

# Build production binaries
CGO_ENABLED=0 go build -trimpath -ldflags="-s -w" -o bin/server ./cmd/server
CGO_ENABLED=0 go build -trimpath -ldflags="-s -w" -o bin/worker ./cmd/worker
```

Inside Docker Compose:

```bash
docker exec -it iconfigly-api go test -race ./...
```

---

## API Surface Overview

Full request/response schemas live in [`api/openapi.yaml`](./api/openapi.yaml). Key route groups:

| Group | Example Endpoints |
| :--- | :--- |
| **Health** | `GET /health`, `GET /ready`, `GET /api/v1/integrations/status` |
| **Auth & Setup** | `GET /api/v1/setup/status`, `POST /api/v1/auth/{setup,login,logout}`, `GET /api/v1/auth/me` |
| **Org & Catalog** | `/api/v1/organizations`, `/api/v1/projects`, `/environments`, `/services`, `/resources`, `/bindings` |
| **Change Safety** | `/configs`, `/change-requests`, `/impact`, `/approvals`, `/notifications` |
| **Secrets & Break-Glass** | `/secret-refs/{id}/verify`, `/access-requests/{id}/credentials`, `/access-requests/break-glass`, `/post-incident-review` |
| **Runtime & Telemetry** | `GET /api/v1/runtime/bundle`, `POST /api/v1/telemetry/{heartbeat,deregister}`, `/fleet`, `/rollouts` |
| **Audit & Identity** | `GET /api/v1/audit/{events,verify}`, `/api/v1/users`, `/api/v1/teams`, `/api/v1/tokens` |

All non-2xx responses return **RFC 9457 Problem Details** (`application/problem+json`) with a correlated `request_id`.

---

## CLI & SDK Clients

Clients that consume `GET /api/v1/runtime/bundle` and report heartbeats to `/api/v1/telemetry/*`:

- **[`iconfigly-cli`](https://github.com/PathumSandeepa/iconfigly-cli)**: Terminal tool (`iconfigly` / `icfg`) that authenticates with a PAT, inspects service contexts, diffs configs across environments, requests temporary OpenBao database credentials (with optional `psql` launch), and runs local commands with secrets injected strictly into child process memory (no `.env` files on disk).
- **[`iconfigly-sdk-js`](https://github.com/PathumSandeepa/iconfigly-sdk-js)**: Zero-dependency Node.js and TypeScript SDK (`@iconfigly/sdk`). Fetches runtime bundles on startup, caches them with conditional `ETag` polling, keeps secrets in a private `#bundle` field, emits update/rotation/drift events, and deregisters cleanly on `SIGTERM`/`SIGINT`.
- **[`iconfigly-sdk-go`](https://github.com/PathumSandeepa/iconfigly-sdk-go)**: Zero-dependency Go SDK using only the standard library. Stores the active bundle in an `atomic.Pointer` for lock-free concurrent reads, polls with `If-None-Match` ETags, sends jittered heartbeats, and deregisters on `Close(ctx)`.
- **[`iconfigly-sdk-ja`](https://github.com/PathumSandeepa/iconfigly-sdk-ja)**: Two-module Maven SDK providing a pure Java 21 client (`iconfigly-client`) and a Spring Boot 3.4 starter (`iconfigly-spring-boot-starter`) that loads runtime config into Spring's `Environment` before bean initialization and normalizes property names for `@Value` and `@ConfigurationProperties`.

---

## Versioning & Releases

Releases follow SemVer (`v*` tags) coordinated from `iconfigly-infra`. Pushing a tag triggers `.github/workflows/release.yml` to test, build/publish container images to GHCR, and create a GitHub Release.

---

## Ecosystem

| Repository | Role |
| :--- | :--- |
| [**iconfigly-api**](https://github.com/PathumSandeepa/iconfigly-api) | Go 1.27 modular monolith control-plane API (this repo) |
| [iconfigly-web](https://github.com/PathumSandeepa/iconfigly-web) | Next.js 16 web console |
| [iconfigly-infra](https://github.com/PathumSandeepa/iconfigly-infra) | Docker Compose stack, OpenBao bootstrap & release orchestration |
| [iconfigly-docs](https://github.com/PathumSandeepa/iconfigly-docs) | Marketing site, docs & engineering blueprints |
| [iconfigly-cli](https://github.com/PathumSandeepa/iconfigly-cli) | Cross-platform Go CLI (`iconfigly run` zero-disk injection) |
| [iconfigly-sdk-js](https://github.com/PathumSandeepa/iconfigly-sdk-js) | Zero-dependency Node.js / TypeScript SDK (`@iconfigly/sdk`) |
| [iconfigly-sdk-go](https://github.com/PathumSandeepa/iconfigly-sdk-go) | Zero-dependency Go SDK (`atomic.Pointer` snapshots) |
| [iconfigly-sdk-ja](https://github.com/PathumSandeepa/iconfigly-sdk-ja) | Java 21 client & Spring Boot 3.4 Starter SDK |
| [iconfigly-operator](https://github.com/PathumSandeepa/iconfigly-operator) | Kubernetes Operator for `ServiceConfigBinding` CRDs |

---

## License

MIT License.
