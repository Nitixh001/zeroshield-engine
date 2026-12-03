# Engineering Decisions & Architecture

## 1. System Design

ZeroShield Engine is a deterministic, tenant-isolated correlation service built with **NestJS**, **TypeScript**, and **Prisma (SQLite)**.

```mermaid
flowchart LR
    A["POST /events or events.jsonl"] --> B["TenantGuard & DTO Validation"]
    B --> C["Normalize & Fix Clock Skew"]
    C --> D["SHA-256 Fingerprint Deduplication"]
    D --> E["Per-Tenant Union-Find Correlator"]
    E --> F{"Actionable or Noise?"}
    F -- "Multi-stage / Critical / Secret" --> G["Open Incident + Reasons"]
    F -- "Single-host chatter / Repetitive loop" --> H["Suppressed Noise Record"]
    G --> I["Prisma / SQLite + IncidentHistory"]
    H --> I
```

Every event is partitioned strictly by `tenant_id`, normalized (`effectiveAt = receivedAt` if `occurred_at > received_at + 5m`), deduplicated by payload fingerprint, and grouped via **Union-Find** over `(effectiveAt, fingerprint)`-sorted events. Each `IncidentEvent` stores a human-readable `reason`, and every change appends an immutable `IncidentHistory` record.

---

## 2. Three Hardest Decisions

### Decision 1: Order-Independent Graph Correlation vs. Streaming Sliding Windows
- **Options:** (A) Single-pass streaming sliding window; (B) Order-independent Union-Find over a tenant's events.
- **Choice:** **B (Union-Find connected components).**
- **Reason:** Late-arriving events (e.g., `evt-01239`, `evt-01242` arriving 5 hours late) must bridge earlier events regardless of arrival order. A streaming window cannot guarantee identical final incidents when events arrive shuffled.
- **What would change my mind:** If tenants generated >100k events/hour in a single window, full-tenant recomputation would be too slow; we would switch to incremental Union-Find over a bounded lookback window in Redis.

### Decision 2: Suppressing Single-Host Chatter & Repetitive Loops Without Hardcoding IDs
- **Options:** (A) Keep all `high` events as open incidents; (B) Hardcode `ci-runner-shared` / `backup-01` allowlists; (C) Structural classification (`isMultiStage || hasCritical || non-loop secret`).
- **Choice:** **C (Structural classification).**
- **Reason:** Keeping every `high` host alert creates 11+ open incidents for `acme` alone (violating the `<= 10/day` limit). Hardcoding IDs fails on tomorrow's file. Structural rules suppress repetitive single-asset loops (`>= 5` events with no escalation) and isolated host chatter while catching all 3 real attacks (`3` open for `acme`, `1` for `northwind`).
- **What would change my mind:** If a customer explicitly wants every single `high` `login_failure` paged immediately, we would add a per-tenant policy config.

### Decision 3: Allowing Late Events to Update Published Incidents
- **Options:** (A) Freeze incidents after 5 minutes; (B) Update incidents when late events arrive, and track an immutable `IncidentHistory` + `updatedAfterPublish` flag.
- **Choice:** **B (Update + immutable history).**
- **Reason:** Freezing incidents misses real attacks from offline sites (`plant-02` arrived 5 hours late). Showing `version`, `updatedAfterPublish`, and the exact `LATE_EVENT_ADDED` history explains *why* an incident changed after an analyst read it.
- **What would change my mind:** If compliance required strict read-only snapshots, we would emit a *linked addendum* incident instead of mutating the original.

---

## 3. Answers to Conflicting Stakeholder Requests

| Stakeholder | Conflict | Decision |
| :--- | :--- | :--- |
| **Customer Security Lead** (`<= 10/day`, never miss real attack) | Noise vs. recall | Deduplicate retries, suppress repetitive single-asset loops and isolated non-secret host chatter, and promote multi-stage/secret/critical chains (`3` open for `acme`, `1` for `northwind`). |
| **Product Manager** (`< 5s` latency, use AI?) | Speed & AI vs. Compliance | **Yes to `< 5s`, No to AI for grouping.** Deterministic rules run in milliseconds and always give the same explainable answer. AI can be added later only for optional text summaries. |
| **Support Lead** (late events vs. changing incidents) | Latency vs. immutability | Emit within 5s, allow late events to enrich/merge incidents, and expose `version`, `updatedAfterPublish`, and `IncidentHistory` so changes are transparent. |
| **Compliance Lead** (explainable & deterministic) | Order-dependent drift | Sort by `(effectiveAt, fingerprint)` + Union-Find + per-event `reason` + immutable audit log. Same events always produce the exact same incidents. |

---

## 4. What We Chose Not to Build
- **No LLM/AI grouping:** Violates determinism and explainability.
- **No dashboard UI:** Task explicitly states API-only.
- **No external message broker (Kafka/Redis) or Postgres:** SQLite + Prisma keeps the deliverable runnable in one command for a 6-hour scope.
- **No hardcoded ID allowlists/denylists:** Must generalize to any day's file.

---

## 5. Scaling to 5,000 Events/Second (What Breaks First)
1. **What breaks first:**
   - **SQLite single-writer lock** (`SQLITE_BUSY` under concurrent writes).
   - **Full-tenant `reconcileTenant()` reload:** Loading all events for a tenant on every `POST /events` is $O(N^2)$ and will bottleneck CPU/DB within seconds at 5,000 req/s.
2. **How the design changes:**
   - **Ingest:** API writes raw events to **Kafka/PubSub** partitioned by `tenant_id` (preserving per-tenant isolation and horizontal scaling).
   - **Storage:** Replace SQLite with **PostgreSQL** (partitioned by `tenant_id` + time) and **Redis** for hot state (last 4 hours of active secret/asset keys per tenant).
   - **Correlation:** Stateful stream processors (Flink or Kafka Streams) keyed by `tenant_id` maintain incremental Union-Find state over a 4-hour sliding window + a dead-letter/reconciliation path for >4h late events.

---

## 6. Safe Release, Monitoring, and Rollback
- **Safe release:** Deploy behind a **shadow/dark-launch mode** (`CORRELATOR_V2_SHADOW=true`) that runs V2 on live traffic and logs diffs against V1 without changing customer-facing incidents, then canary to 1 internal/opt-in tenant.
- **Notice mistakes:** Alert on: (1) open incidents/tenant/day jumping `> 10` or dropping to `0`, (2) `critical` event drop rate, (3) malformed-line spike, (4) `POST /events` p99 latency `> 1s`.
- **Undo release:** Flip the feature flag back to V1 immediately; because raw `Event` rows are stored immutably with `fingerprint`, incidents can be deterministically recomputed cleanly after rollback.

---

## 7. Where Our Solution Would Fail (Honesty About Limits)
1. **Slow-and-low attacks > 4 hours between steps:** Our secret-link window is 4 hours; an attacker waiting 6 hours between steps would split into two incidents.
2. **Lateral movement without shared `secret_id` or `asset_id`:** If an attacker moves from `host-A` to `host-B` with no shared secret label, our current schema has no `user_id` or `source_ip` to link them.
3. **Critical alert inside a noisy asset:** If a real `critical` attack happens on a host that only ever sends `low` noise, it is caught; however, if an attacker mimics a high-frequency loop *without* triggering `critical` or `unusual_outbound`, it could be suppressed.
