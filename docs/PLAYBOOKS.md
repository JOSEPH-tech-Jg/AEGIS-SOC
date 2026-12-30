# AEGIS SOC — Response playbooks & actions

`packages/response-engine` executes actions and playbooks under a hard policy gate. This is a **defensive** playbook library: containment, revocation, collection, and notification.

## Action catalog

| Action | Risk | Notes |
| --- | --- | --- |
| `collect_telemetry` | LOW | gather evidence |
| `add_indicator_to_watchlist` | MEDIUM | block-listing via TI |
| `create_firewall_rule` | MEDIUM | egress/ingress block |
| `quarantine_file` | HIGH | needs approval |
| `isolate_endpoint` | HIGH | needs approval |
| `revoke_session` | HIGH | needs approval |
| `force_password_reset` | HIGH | needs approval |
| `disable_account` | HIGH | needs approval |
| `create_ticket` | LOW | case/ticket |
| `notify_soc` | LOW | notification |

`riskForAction(action)` fixes the risk; `authorizationFor(risk)` fixes the required gate:

- LOW/MEDIUM → execute directly (audited).
- HIGH → requires an `APPROVED_HIGH` approval. The action is recorded as blocked, an approval request is created, and an approving decision re-runs the exact blocked action.
- CRITICAL → requires `EXPLICIT_CRITICAL` (a human explicitly asserting authorization). The API returns 403 otherwise.

External connectors (EDR/AD/firewall) are pluggable adapters matching the `Repo` interface. When unconfigured, execution records `PENDING`/`FAILED` with an explicit `connector not configured` reason — nothing fakes success.

## Playbook schema

```jsonc
{
  "name": "Contain Compromised Endpoint",
  "triggers": ["incident", "manual"],
  "requiresApproval": true,
  "steps": [
    { "id": "s1", "type": "action", "name": "Enrich entity", "action": "collect_telemetry", "targetType": "incident", "targetValue": "${incidentId}" },
    { "id": "s2", "type": "condition", "name": "High risk?", "condition": "riskLevel == HIGH",
      "branchThen": [
        { "id": "s2a", "type": "approval", "name": "Approve isolation", "approval": { "reason": "…", "risk": "HIGH", "requiredRoles": ["INCIDENT_RESPONDER", "SOC_MANAGER", "SUPER_ADMIN"] } },
        { "id": "s2b", "type": "action", "name": "Isolate", "action": "isolate_endpoint", "targetType": "endpoint", "targetValue": "${endpointHostname}" }
      ],
      "branchElse": [
        { "id": "s2c", "type": "action", "name": "Collect telemetry", "action": "collect_telemetry", "targetType": "endpoint", "targetValue": "${endpointHostname}" }
      ] },
    { "id": "s3", "type": "action", "name": "Create case", "action": "create_ticket", "message": "…" },
    { "id": "s4", "type": "notify", "name": "Notify SOC", "message": "…" }
  ]
}
```

Step types: `action` (executes a response action), `approval` (gates), `condition` (branch on `riskLevel`, `severity`, …), `notify`.

Template variables: `${incidentId}`, `${riskLevel}`, `${endpointHostname}`, `${accountName}`, `${indicatorValue}` are substituted at run time.

## Execution

- **Manual**: `POST /api/incidents/:id/playbooks/:pbId/run` (needs `playbook.execute`).
- **Automated**: the worker runs `maybeRunAutomatedPlaybook` for incidents where a playbook is ACTIVE, approval-free, and triggered by `incident` — currently gated to LOW-risk context.
- Executions are recorded (`playbook_executions`) with a per-step log: status, start/end, and per-step details.

## Validation

`POST /api/playbooks` and PATCH validate the step graph structurally (`apps/api/src/routes/playbook-validate.ts`): unknown step types, invalid branch refs, missing actions, and circular/duplicate branches are rejected with 422 + `issues`.

## Baseline playbooks (deployed at bootstrap)

1. **Automated Incident Triage** (LOW, no approval) — collect telemetry → create case → notify SOC. Runs automatically on new incidents.
2. **Contain Compromised Endpoint** (HIGH, approval-gated) — enrich → approve isolation → isolate → case → notify.
3. **Credential Compromise Response** (HIGH, approval-gated) — approve → revoke sessions → force password reset → block indicator → notify identity team.
