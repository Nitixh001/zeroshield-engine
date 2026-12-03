# ZeroShield Correlation Engine

Deterministic, tenant-isolated security event correlation service built with **NestJS**, **TypeScript**, **Prisma**, and **SQLite**.

## One Command to Run
```bash
npm start
```
*(Automatically pushes the Prisma SQLite schema, generates the Prisma client, and starts the API on `http://localhost:3000`.)*

To ingest `events.jsonl` into the local database:
```bash
npm run ingest
```

To compare the old rule vs. the new engine on `events.jsonl`:
```bash
npm run compare
```

## One Command to Test
```bash
npm test
```

## API Endpoints
All endpoints require `x-tenant-id: <tenant>` (or `Authorization: Bearer <tenant>`) and enforce strict tenant isolation:
- `POST /events` — Ingest a single event (idempotent; rejects `tenant_id` mismatch with `403`).
- `GET /incidents` — List open incidents for the authenticated tenant (`?includeNoise=true` to include suppressed noise).
- `GET /incidents/:id` — Read one incident with its correlated events, per-event `reason`, and immutable `history`.

## Documentation
- [INVESTIGATION.md](INVESTIGATION.md) — Data anomalies, old rule failures, and real attacks with `event_id` proof.
- [DECISIONS.md](DECISIONS.md) — Architecture diagram, 3 hardest decisions, stakeholder conflicts, 5k/sec scaling, rollback, and known limits.
- [CUSTOMER.md](CUSTOMER.md) — Non-technical summary for the customer security lead (<= 150 words).

---

## Short Log of Wrong Turns
1. **Assuming `events.jsonl` was clean JSON:** Running `JSON.parse` on every line crashed at line 1917 (`{"event_id": "evt-9`), revealing a truncated collector line. *Learned:* Always quarantine malformed lines at ingestion.
2. **Suppressing only 1-event host noise:** Our first noise filter only suppressed 1-event components, which still left `124` open incidents for `acme` and `34` for `northwind` due to 2–4 event host chatter (`port_scan`, `login_failure`). *Learned:* Always validate heuristics against the full dataset; switching to structural actionability (`isMultiStage || hasCritical || non-loop secret`) brought open incidents down to `3` (`acme`) and `1` (`northwind`) with 0 missed attacks.
3. **Jest `testRegex` skipping e2e tests:** Default `.*\\.spec\\.ts$` missed `test/app.e2e-spec.ts`. *Learned:* Updated `testRegex` to `.*\\.(e2e-)?spec\\.ts$` so `npm test` runs both suites.

## Note on AI
- **Tool used:** Antigravity AI coding assistant (NestJS/TypeScript/Prisma scaffolding, data exploration scripts, and test generation).
- **One useful answer:** Identifying the exact `+2h` clock skew on `agent-31` (`evt-01143`) and how it broke the `acme` `s-558` / `hr-03` attack chain under the old 30-minute rule.
- **One answer rejected/corrected:** The initial noise-suppression heuristic suggested suppressing only single-event components (`length === 1`), which produced 158 open incidents on `events.jsonl`. We corrected it to a structural actionability check (`isMultiStage || hasCritical || non-loop secret`), reducing open incidents to 3 (`acme`) and 1 (`northwind`).
