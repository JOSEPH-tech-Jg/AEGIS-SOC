# AEGIS SOC — DFIR workflow

How an analyst uses AEGIS end to end (with the evidence-grounded AI).

## 1. Triage the Command Center

`/` (dashboard) shows: open incidents by risk band, open alerts, events ingested, entities tracked, and observed MITRE attack stages. Realtime WS feed surfaces new alerts/incidents/AI analyses as they land.

## 2. Investigate an alert → incident

Open **Incidents** → an incident detail page. The tabs:

### AI Analysis
- `assessment` (narrative), `groundingStatus` (`GROUNDED | PARTIAL | UNGROUNDED`), overall `confidence`, `insufficientEvidence` flag.
- Reasoning **statements** typed `fact | inference | assumption | hypothesis`, each with its own confidence — so an analyst can see exactly what is known vs. inferred.
- **Missing evidence** list = the gaps that would raise confidence.
- **Evidence grounding** table links every claim to its source (event/indicator/detection).
- Recommendations with priority, required authorization, benefit, risk, and rollback possibility.

> The analyzer is designed to say "not enough evidence" explicitly instead of over-reaching. Run `Re-analyze` anytime.

### Evidence
- The alerts that fired, each with **Why this alert?** — the per-factor risk contribution (severity, confidence, privilege, attack stage, reputation).
- The raw evidence events that triggered them (user, process, network, severity).

### Timeline
- Auto-appended correlation events (alert → incident, attack-chain merges, status changes) plus analyst notes.

### Response
- Recommended actions from the latest analysis.
- Execute a response action manually (policy-gated; HIGH/CRITICAL go to approval).
- Run an active playbook against the incident.
- Pending approvals: **Approve / Deny / More evidence** — approving re-executes the blocked action atomically.
- Response-action history (status, authorization, reason, time).

### Graph
- Event-derived entity graph (users, devices, processes, IPs, domains) with click-to-highlight connections.

## 3. Deep dive on an entity

**Entities & Graph**: search an IP/host/user/hash → global investigation context (incidents, alerts, events, indicator hits) and a neighborhood relationship graph (depth ≤ 3), plus shortest-path between two entities to spot lateral movement.

## 4. Threat intelligence

**Threat Intel**: watchlist indicators (type, confidence, classification, source, TTP, first seen), add indicators manually, or import a STIX 2.1 bundle. The worker enriches every event against the watchlist; matches raise entity reputation and contribute to risk.

## 5. Cases

**Cases** lets the team formalize a follow-up: title/severity/status, notes, and tasks (TODO → IN_PROGRESS → DONE). Cases link to incidents.

## 6. Prove it

**Audit Log** shows every action across the platform (who/what/when/result). **Events** preserves raw payloads — the DFIR source of truth. **System Health** reports db/bus/ai status.

## Investigation hygiene baked in

- Every AI claim is typed and confidence-scored; grounding shows the source.
- Every action, approval, and analysis is auditable.
- Response is human-approved for anything beyond LOW risk.
- Simulation data is labeled `synthetic`/`seed` and never shown as real telemetry.
