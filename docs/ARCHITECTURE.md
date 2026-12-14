# Architecture

## Components

```mermaid
flowchart LR
  UPLOAD[Untrusted ZIP/GitHub] --> AUTH[API-key auth]
  AUTH --> INGEST[Archive ingestion]
  INGEST --> TRACE[TraceLens detectors]
  INGEST --> SECONDARY[Optional SecuVanta detector]
  TRACE --> MERGE[Fingerprint merge]
  SECONDARY --> MERGE
  MERGE --> GRAPH[Python import graph]
  GRAPH --> SCORE[Context score]
  SCORE --> STORE[(PostgreSQL)]
  STORE --> HISTORY[Lifecycle]
  STORE --> WORKSPACE[Retained workspace]
  WORKSPACE --> CONTAIN[Containment + rollback]
```

## Data model

```mermaid
erDiagram
  OWNER ||--o{ PROJECT : owns
  PROJECT ||--o{ SCAN : has
  SCAN ||--o{ FINDING : contains
  PROJECT ||--o{ FINDING_HISTORY : tracks
  OWNER ||--o{ API_KEY : has
  OWNER ||--o{ WORKSPACE : owns
  SCAN ||--o| WORKSPACE : retains
  OWNER ||--o{ CONTAINMENT : audits
  SCAN ||--o{ CONTAINMENT : contains
```
