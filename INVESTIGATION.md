# Investigation Report: ZeroShield Event Data & Correlation Failures

## 1. Dataset Overview
- **Source file:** `events.jsonl` (raw collector output, uncleaned)
- **Total lines:** `1,917`
  - **Valid JSON events:** `1,916`
  - **Corrupted / truncated lines:** `1` (line 1917: `{"event_id": "evt-9`)
- **Customers (`tenant_id`):** `acme` (`1,370` events), `northwind` (`546` events)
- **Severity distribution:** `low` (`941`), `medium` (`386`), `high` (`587`), `critical` (`2`)
- **Products:** `AIMesh Firewall` (`760`), `ThreatShield` (`651`), `AIGuardX` (`277`), `DevSecShield` (`228`)

---

## 2. What Is Wrong With the Data

1. **Malformed / Truncated Collector Output (Line 1917)**
   - Line 1917 is truncated mid-JSON (`{"event_id": "evt-9`), which crashes naive line-by-line `JSON.parse` pipelines.
   - **Fix:** Parse defensively, log/quarantine malformed lines, and continue ingesting.

2. **Duplicate Events From Collector Retries (`150` duplicates)**
   - Collectors assign a *new* `event_id` on retry, typically **2 minutes** after the original `received_at`, with identical `(tenant_id, product, event_type, severity, asset_id, agent_id, secret_id, occurred_at)`.
   - **Proof:**
     - `evt-00012` (`received_at: 2026-11-30T00:12:16Z`) and `evt-00014` (`received_at: 2026-11-30T00:14:16Z`) — identical `acme` / `ci-runner-shared` / `s-000` / `occurred_at: 00:11:48Z`.
     - `evt-01076` (`received_at: 13:14:45Z`) and `evt-01078` (`received_at: 13:16:45Z`) — identical `acme-host-154` `policy_block` (`high`).
     - `evt-00136` (`received_at: 01:47:21Z`) and `evt-00140` (`received_at: 01:49:21Z`) — identical `northwind` `backup-01`.
   - **Fix:** Deduplicate by payload fingerprint, not `event_id`.

3. **Agent Clock Skew (+2 Hours Ahead on `agent-31`, `42` events)**
   - All `42` events from `agent-31` (`acme`) report `occurred_at` **~2 hours in the future** relative to `received_at`.
   - **Proof:** `evt-00026` (`occurred_at: 02:20:00Z`, `received_at: 00:20:44Z`), `evt-01143` (`occurred_at: 16:08:00Z`, `received_at: 14:08:33Z`).
   - **Impact:** Breaks time-window correlation when `agent-31` events must correlate with events from accurately clocked agents (`agent-11`, `agent-13`).

4. **Late-Arriving Events From Offline Sites (`~5` Hours Late)**
   - Events from `plant-02` (`northwind`) arrived ~5 hours after they occurred.
   - **Proof:**
     - `evt-01239` (`occurred_at: 10:15:00Z`, `received_at: 15:15:00Z`, +300 min)
     - `evt-01242` (`occurred_at: 10:21:00Z`, `received_at: 15:17:00Z`, +296 min)

5. **High-Frequency Repetitive Baseline Noise**
   - **`acme` CI Runner (`ci-runner-shared`, `agent-14`, `s-000`):** `457` `high` events alternating between `AIGuardX` (`secret_in_prompt`) and `DevSecShield` (`secret_exposure`) every ~3.5 minutes for 24 hours (`evt-00004`, `evt-00008`, `evt-00012`, ...). Likely a test/dummy secret or misconfigured CI job, not an active exfiltration attack.
   - **`northwind` Scheduled Backup (`backup-01`, `agent-23`):** `107` `high` `unusual_outbound` events (+ retries) firing every 15 minutes on the dot (`:02`, `:17`, `:32`, `:47` past each hour: `evt-00002`, `evt-00019`, `evt-00037`, ...).

6. **Cross-Tenant Secret Label Collision (`s-204`)**
   - `s-204` appears in **both** `northwind` (`evt-00838`, `evt-01239`) and `acme` (`evt-00853` on `chat-44`). Any correlation engine that does not strictly partition by `tenant_id` will leak/mix customer data.

---

## 3. What Is Wrong With the Old Rule
> Old Rule: *"Group `high` and `critical` events from the same customer if they share an `asset_id` or `secret_id` and are within 30 minutes of each other."*

1. **Generates Massive Noise / Alert Fatigue:**
   - With a fixed 30-minute window, `ci-runner-shared` (`457` events) and `backup-01` (`107` events) produce **hundreds of alerts**. With transitive chaining, it collapses them into 24 incidents, **16 of which are isolated single-host `high` events** (`acme-host-115`, `acme-host-111`, `northwind-host-150`, etc.), still exceeding the 10/day limit for `acme` (`11+` incidents).
2. **Breaks on Clock Skew:**
   - Splits the `acme` `hr-03` / `s-558` attack into **3 separate 1-event fragments** (`evt-01135`, `evt-01143`, `evt-01154`) because `evt-01143` appears 2 hours in the future.
3. **Misses Slow-and-Low Attacks:**
   - Completely ignores `low` and `medium` events and cuts off at 30 minutes, missing the `acme` `s-917` / `pay-07` attack (`evt-00412` → `evt-00538` → `evt-00635`).
4. **Fails on Late Events in Streaming:**
   - Without out-of-order/late-event reconciliation, `evt-01239` and `evt-01242` (5 hours late) are never linked back to `evt-00838`.

---

## 4. Real Attacks Identified (With Evidence & Confidence)

### Attack 1: `acme` — HR Secret Leak & Exfiltration (`s-558` / `hr-03`)
- **Confidence:** **High (95%)**
- **Chain:**
  1. `evt-01135` (`14:00:00Z`, `DevSecShield`, `secret_exposure`, `high`, `repo-hr`, `secret_id: s-558`) — Secret `s-558` exposed in HR repository.
  2. `evt-01143` (`received_at: 14:08:33Z`, `occurred_at: 16:08:00Z` [skewed +2h], `AIGuardX`, `secret_in_prompt`, `high`, `hr-03`, `secret_id: s-558`) — Same secret pasted into AI prompt on `hr-03`.
  3. `evt-01154` (`14:15:00Z`, `AIMesh Firewall`, `unusual_outbound`, `critical`, `hr-03`, `secret_id: null`) — Critical unusual outbound traffic from `hr-03` 7 minutes later.
- **Why old rule failed:** `evt-01143` clock skew broke the 30-minute link, splitting this into 3 isolated events.

### Attack 2: `northwind` — Plant Secret Leak & Exfiltration (`s-204` / `plant-02`)
- **Confidence:** **High (95%)**
- **Chain:**
  1. `evt-00838` (`occurred_at: 10:10:00Z`, `received_at: 10:10:54Z`, `DevSecShield`, `secret_exposure`, `high`, `repo-plant`, `secret_id: s-204`) — Secret `s-204` exposed in `repo-plant`.
  2. `evt-01239` (`occurred_at: 10:15:00Z`, `received_at: 15:15:00Z` [+5h late], `AIGuardX`, `secret_in_prompt`, `high`, `plant-02`, `secret_id: s-204`) — Same secret used in prompt on `plant-02`.
  3. `evt-01242` (`occurred_at: 10:21:00Z`, `received_at: 15:17:00Z` [+5h late], `AIMesh Firewall`, `unusual_outbound`, `critical`, `plant-02`, `secret_id: null`) — Critical exfiltration from `plant-02`.
- **Why old rule failed:** In real-time, `evt-01239` and `evt-01242` arrive 5 hours after `evt-00838`.

### Attack 3: `acme` — Slow-and-Low Payments Secret Exfiltration (`s-917` / `pay-07`)
- **Confidence:** **High (85–90%)**
- **Chain:**
  1. `evt-00412` (`05:02:00Z`, `DevSecShield`, `secret_exposure`, `medium`, `repo-payments`, `secret_id: s-917`)
  2. `evt-00538` (`06:31:00Z`, `AIGuardX`, `secret_in_prompt`, `medium`, `pay-07`, `secret_id: s-917`) — 89 minutes later.
  3. `evt-00635` (`07:52:00Z`, `AIMesh Firewall`, `unusual_outbound`, `low`, `pay-07`, `secret_id: null`) — 81 minutes later.
- **Why old rule failed:** All 3 events are `medium`/`low` severity and spaced >30 minutes apart (~2h 50m total).

### Suspicious Single-Stage Signal: `acme` — Prompt Secret on `chat-44` (`s-204`)
- **Confidence:** **Medium (60%)**
- **Event:** `evt-00853` (`10:17:00Z`, `AIGuardX`, `secret_in_prompt`, `high`, `chat-44`, `secret_id: s-204`).
- **Assessment:** Worth surfacing as a secret-in-prompt incident for `acme` (since a `high` secret prompt leak on `chat-44` is actionable), while strictly **never** merging it with `northwind`'s `s-204` incident.
