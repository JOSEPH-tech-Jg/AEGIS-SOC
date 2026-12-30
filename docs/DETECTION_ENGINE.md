# AEGIS SOC — Detection engine

`packages/detection-engine` matches normalized events against rules and ships detections **as code**. Every detection carries metadata, logic, MITRE ATT&CK mapping, and embedded test cases.

## Rule logic types

| `logic.type` | Purpose | Key fields |
| --- | --- | --- |
| `sigma` | Field-match rule (single event) | `sigma.selections[].fields`, `sigma.condition` (`any`/`all`) |
| `threshold` | Fire after N matching events in a window, deduped per entity | `threshold.field`, `threshold.value`, `threshold.windowMinutes` |
| `correlation` | Fire when two prerequisite rules both match in a window | `correlation.ruleRefs[]`, `correlation.windowMinutes`, `correlation.minHits` |
| `sequence` | Events matching A then B in order | `sequence.steps[]` |
| `ioc` | Match observed values against the indicator watchlist | `ioc.indicatorTypes[]` |
| `behavioral` | Windowed behavioral evaluation | `behavioral.*` |

The engine is time-window aware (`evaluationIntervalMs`, `maxEventsPerRule`); threshold/correlation/sequence rules maintain per-tenant, per-key windows.

## Built-in detections (19)

Deployed at bootstrap by `apps/api/src/bootstrap.ts` → `builtInDetections()`. Examples:

| Detection | Logic | MITRE | Seeds an alert like |
| --- | --- | --- | --- |
| Successful Login After Failed Attempts | threshold | T1110 (Brute Force) | credential-stuffing success |
| MFA Failure Burst | threshold | T1621 (MFA Request Generation) | MFA fatigue |
| Privileged Account On Non-Privileged Host | sigma | T1078 (Valid Accounts) | privilege boundary crossing |
| Suspicious Process Executed | sigma | T1059 (Scripting) | powershell -enc, mimikatz, wget/powershell download cradle |
| Credential Dump Tool Present | sigma/ioc | T1003 (Credential Dumping) | mimikatz observed |
| C2 Domain Communication | ioc | T1071 (App Layer Protocol) | connection to watchlist domain |
| Ransomware File Pattern | sigma | T1486/T1490 (Impact) | mass file modifications / shadow-copy deletion |
| Remote Service Lateral Movement | sequence | T1021 (Remote Services) | PSExec/WinRM style moves |
| … | | | 19 total |

Each built-in detection includes `testCases` (positive/negative) — `npm run test` executes them, and the UI can run them ad hoc (`POST /api/detections/:id/test`).

## Detection-as-code workflow

1. **Create**: `POST /api/detections` (or the web UI form). The definition is validated (`validateDetection`); errors block creation (422 with `issues`).
2. **Version**: any update bumps `version` and snapshots the previous logic (`detection_versions`). Rollback via `POST /api/detections/:id/rollback`.
3. **Deploy**: `POST /api/detections/:id/deploy` → status `ACTIVE`. Only ACTIVE rules load into the worker engine.
4. **Monitor**: the worker reloads active detections on its poll cycle and reports the count.

## MITRE ATT&CK

- `MITRE_TECHNIQUES` covers tactics from INITIAL_ACCESS through IMPACT; each detection declares `mitre: [{ id, name, stage }]`.
- `GET /api/mitre/coverage` returns the matrix with per-technique coverage counts of ACTIVE rules.
- Incident attack chains use the same stage taxonomy (`mergeAttackChain` in the worker).

## Writing a custom detection

```jsonc
{
  "name": "Rare PowerShell From Internet IP",
  "description": "Flags PowerShell invocation sourced from an internet-reachable IP with encoded payloads",
  "severity": "HIGH",
  "confidence": 0.85,
  "logic": {
    "type": "sigma",
    "sigma": {
      "selections": [
        { "eventType": ["process.executed"], "process": ["powershell*"], "network": ["*"] }
      ],
      "condition": "any"
    }
  },
  "mitre": [{ "id": "T1059", "name": "Command and Scripting Interpreter", "stage": "EXECUTION" }],
  "testCases": [
    { "name": "detects encoded powershell", "expected": "match", "event": { "eventType": "process.executed", "process": { "name": "powershell.exe", "command_line": "powershell -enc JAB..." } } },
    { "name": "ignores benign", "expected": "no_match", "event": { "eventType": "process.executed", "process": { "name": "explorer.exe", "command_line": "explorer" } } }
  ]
}
```

## Behavioral / risk context

Detection is only half of triage. When a rule fires, the worker computes `computeRisk()` (severity + confidence + account privilege + attack stage + entity reputation), producing an alert with a **why** breakdown — see `docs/DFIR.md` for the analyst view.
