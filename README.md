# TraceLens AI

TraceLens finds leaked secrets, ranks findings by repository context, offers an opt-in reversible fix on a retained upload copy, and tracks findings across scans as new, persistent, regressed or fixed.

## What it does and does not do

- Scans uploaded ZIP repositories or public GitHub repositories.
- Uses a Python-only application graph to identify when a finding is statically linked to a public route through imports. This is a heuristic, not proof of runtime reachability or exploitability.
- Redacts evidence in API responses and database records.
- Requires API-key scopes for protected routes.
- Keeps retained copies for a configurable TTL; containment does not rotate the original secret.

```mermaid
flowchart LR
  U[User] --> AUTH[API key + rate limit]
  AUTH --> ING[Ingestion]
  ING --> SCAN[TraceLens scanners]
  SCAN --> SEC[Optional SecuVanta detector]
  SCAN --> GRAPH[Python import graph]
  SEC --> GRAPH
  GRAPH --> SCORE[Context scoring]
  SCORE --> DB[(PostgreSQL)]
  SCORE --> HISTORY[Lifecycle history]
  AUTH --> FIX[Retained workspace]
  FIX --> CONTAIN[Containment + rollback]
```

## Fix flow

```mermaid
sequenceDiagram
  participant U as User
  participant API as TraceLens API
  participant W as Retained workspace
  participant C as Containment engine
  U->>API: Upload with retain_for_fix
  API->>W: Copy scan tree, start TTL
  U->>API: Contain finding fingerprint
  API->>C: Recover secret and verify fingerprint
  C->>W: Backup outside tree, replace bytes atomically
  C->>C: Rescan and verify
  C-->>U: Result + rotation_required
```

## Security model

Uploads are untrusted data and are never executed or imported. API keys are stored as SHA-256 hashes with a short lookup prefix. Projects and retained workspaces are owner-scoped. The in-process rate limiter is per process and not suitable for several workers. Retained copies expire after `TRACELENS_WORKSPACE_TTL_MINUTES`. Containment changes only the retained copy and never the original repository or Git history.

## Environment variables

See [docs/DEPLOY.md](docs/DEPLOY.md) for the full list.

## Run with Docker Compose

```bash
docker compose up --build
```

## Live demo

<!-- TODO: owner to add the live URL after the first successful deploy. -->

## Project structure

- `backend/app/`: FastAPI application
- `backend/app/scanner/`: detectors and scanner engine
- `backend/app/identity/`: HMAC fingerprints
- `backend/app/history/`: lifecycle and project history
- `backend/app/containment/`: reversible retained-copy fixes
- `frontend/src/`: Next.js UI
- `benchmarks/`: benchmark protocol and synthetic corpus
