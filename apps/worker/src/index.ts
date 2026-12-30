import { WebSocket } from 'ws';
import { openDb, Repo } from '@aegis/db';
import { getConfig, assertSafeConfig } from '@aegis/config';
import { createLogger } from '@aegis/logging';
import { DetectionEngine, stageFromTechniqueId, type WindowMatch } from '@aegis/detection-engine';
import { computeRisk, attackProgression, aggregateRisk } from '@aegis/risk-engine';
import { buildAiProvider, type AIProvider } from '@aegis/ai-engine';
import { enrichValue } from '@aegis/threat-intelligence';
import { PlaybookExecutor, createPlaybookRuntime, createActionContext, authorizationFor } from '@aegis/response-engine';
import type { Alert, AttackChainNode, Detection, Incident, Indicator, IncidentTimelineEvent, Playbook, UniversalEvent } from '@aegis/types';

const log = createLogger('worker');

interface PubClient {
  publish(topic: string, payload: unknown): void;
  close(): void;
}

/** No-op publisher when running standalone without the API bus in-process. */
function createApiWsPublisher(): PubClient | null {
  const cfg = getConfig();
  const url = cfg.api.publicUrl.replace(/^http/, 'ws');
  try {
    const ws = new WebSocket(`${url}/ws`, { headers: { authorization: `Bearer ${cfg.collectorToken}` } });
    ws.on('error', (err) => {
      log.warn(`api ws publisher connection failed: ${err.message}`);
    });
    ws.on('unexpected-response', () => {
      log.warn('api ws publisher received an unexpected response from the API');
    });
    const client: PubClient = {
      publish(topic: string, payload: unknown) {
        if (ws.readyState === WebSocket.OPEN) {
          ws.send(JSON.stringify({ type: 'publish', topic, payload, token: cfg.collectorToken }));
        }
      },
      close: () => {
        try { ws.close(); } catch { /* ignore */ }
      },
    };
    return client;
  } catch {
    return null;
  }
}

function pickEventValues(e: UniversalEvent): Array<{ type: string; value: string }> {
  const out: Array<{ type: string; value: string }> = [];
  const push = (type: string, value: string | undefined) => {
    if (value && value.length) out.push({ type, value });
  };
  push('host', e.network?.srcIp);
  push('host', e.network?.dstIp);
  push('host', e.device?.hostname);
  push('domain', e.network?.dnsQuery);
  push('url', e.network?.http?.url);
  push('email', e.user?.email);
  push('user', e.user?.name);
  push('process', e.process?.name);
  push('file:hash:sha256', e.file?.hashSha256);
  push('file:name', e.file?.name);
  return out;
}

export function startWorker(opts: { repo?: Repo; publish?: (topic: string, payload: unknown) => void; onAlert?: (alert: Alert) => void; onIncident?: (incident: Incident) => void } = {}) {
  const cfg = getConfig();
  assertSafeConfig(cfg);
  const repo = opts.repo ?? new Repo(openDb(cfg.db.path));
  const ai: AIProvider = buildAiProvider({
    provider: cfg.ai.provider,
    model: cfg.ai.model,
    openaiApiKey: cfg.ai.openaiApiKey,
    openaiBaseUrl: cfg.ai.openaiBaseUrl,
    maxEvidencePerCall: cfg.ai.maxEvidencePerCall,
  });

  const engines = new Map<string, DetectionEngine>();
  const pub: PubClient = opts.publish ? { publish: opts.publish, close: () => undefined } : (createApiWsPublisher() ?? { publish: () => undefined, close: () => undefined });

  function engineFor(tenantId: string): DetectionEngine {
    let e = engines.get(tenantId);
    if (!e) {
      e = new DetectionEngine();
      engines.set(tenantId, e);
      reloadDetections(tenantId, e);
    }
    return e;
  }

  function reloadDetections(tenantId: string, engine: DetectionEngine): void {
    engine.resetWindows();
    const dets = repo.listDetections(tenantId, 'ACTIVE');
    engine.registerMany(dets);
    log.info(`[${tenantId}] loaded ${dets.length} active detections into engine`);
  }

  function tiIndicators(tenantId: string): Indicator[] {
    return repo.listIndicators(tenantId);
  }

  function enrichEvent(e: UniversalEvent, indicators: Indicator[]): { enrichment: Record<string, unknown>; matched: string[]; confidence: number | undefined } {
    const matched: string[] = [];
    let topConfidence: number | undefined;
    const enrichment: Record<string, unknown> = {};
    for (const { value } of pickEventValues(e)) {
      const res = enrichValue(indicators, value, e.tenantId);
      if (res.indicators.length) {
        matched.push(value);
        if (!topConfidence || res.maxConfidence > topConfidence) topConfidence = res.maxConfidence;
      }
    }
    if (matched.length) enrichment.threatIntel = { matched, topConfidence: topConfidence ?? 0 };
    return { enrichment, matched, confidence: topConfidence };
  }

  function makeAlert(detection: Detection, e: UniversalEvent, eventIds: string[], reason: string, severity: Detection['severity'], confidence: number, tiConfidence: number | undefined): Alert {
    const stages = detection.mitre.map((m) => m.stage);
    const risk = computeRisk({
      severity,
      confidence,
      threatIntelConfidence: tiConfidence,
      privileged: e.user?.privileged,
      attackStages: stages,
    });
    const now = new Date().toISOString();
    return {
      id: repo.newId(),
      tenantId: detection.tenantId,
      timestamp: e.timestamp,
      detectionId: detection.id,
      detectionName: detection.name,
      title: `${detection.name} on ${e.user?.name ?? e.device?.hostname ?? e.network?.srcIp ?? 'unknown'}`,
      severity,
      confidence,
      status: 'NEW',
      riskScore: Math.round(risk.score),
      why: {
        factors: [reason, ...risk.contributions.map((c) => c.factor)],
        contributions: risk.contributions.map((c) => ({ factor: c.factor, delta: Math.round(c.contribution) })),
        riskBefore: 0,
        riskAfter: Math.round(risk.score),
      },
      sourceEventIds: eventIds,
      entityValue: e.user?.name ?? e.device?.hostname ?? e.network?.srcIp,
      entityType: e.user?.name ? 'user' : e.device?.hostname ? 'host' : 'ip',
      tags: detection.tags,
      createdAt: now,
    };
  }

  function correlateIntoIncident(alert: Alert): Incident | undefined {
    const tenantId = alert.tenantId;
    // Find an open incident for the same entity.
    const existing = repo.listIncidents(tenantId, { limit: 200 }).find((i) => i.status !== 'CLOSED' && i.entityValue && i.entityValue === alert.entityValue);
    const detection = repo.getDetection(alert.detectionId);
    const technique = detection?.mitre[0];
    const stage = technique ? stageFromTechniqueId(technique.id) ?? technique.stage : undefined;
    const ts = new Date().toISOString();

    if (existing) {
      // Merge: update severity/risk, append detection + events, add timeline entry.
      const alerts = repo.incidentAlerts(existing.id);
      const events = repo.incidentEvents(existing.id);
      const risks = alerts.map((a) => computeRisk({ severity: a.severity, confidence: a.confidence, attackStages: detection?.mitre.map((m) => m.stage) }));
      const agg = aggregateRisk(risks);
      const newTechniques = existing.mitreTechniques.some((t) => t.id === technique?.id) ? existing.mitreTechniques : [...existing.mitreTechniques, ...(technique ? [technique] : [])];
      const newChain = mergeAttackChain(existing.attackChain, technique, stage, events.length);
      repo.linkAlertToIncident(existing.id, alert.id);
      for (const evId of alert.sourceEventIds) repo.linkEventToIncident(existing.id, evId);
      repo.updateIncident(existing.id, {
        severity: rank(alert.severity) > rank(existing.severity) ? alert.severity : existing.severity,
        riskScore: Math.round(Math.max(existing.riskScore, agg.score)),
        riskLevel: agg.level,
        confidence: Math.round(Math.max(existing.confidence, agg.confidence * 100)),
        mitreTechniques: newTechniques,
        attackChain: newChain,
        detectionIds: Array.from(new Set([...existing.detectionIds, alert.detectionId])),
        sourceEventIds: Array.from(new Set([...existing.sourceEventIds, ...alert.sourceEventIds])),
      });
      repo.addTimelineEvent({ id: repo.newId(), incidentId: existing.id, timestamp: ts, kind: 'alert', title: `Alert escalated: ${alert.title}`, detail: `${alert.detectionName} (risk ${alert.riskScore})`, entityType: alert.entityType, entityValue: alert.entityValue, metadata: { alertId: alert.id } });
      return repo.getIncident(existing.id);
    }

    // Create a new incident.
    const chain = buildChain(detection, stage, 1);
    const risk = computeRisk({ severity: alert.severity, confidence: alert.confidence, attackStages: detection?.mitre.map((m) => m.stage) });
    const incident: Incident = {
      id: repo.newId(),
      tenantId,
      title: `${detection?.mitre[0]?.name ?? detection?.name ?? 'Security'} activity on ${alert.entityValue ?? 'unknown'}`,
      summary: `Detection "${alert.detectionName}" fired: ${alert.title}`,
      severity: alert.severity,
      riskLevel: risk.level,
      riskScore: Math.round(risk.score),
      confidence: Math.round(risk.confidence * 100),
      status: 'NEW',
      attackChain: chain,
      narrative: null,
      mitreTechniques: detection?.mitre ?? [],
      entityValue: alert.entityValue,
      entityType: alert.entityType,
      detectionIds: [alert.detectionId],
      sourceEventIds: alert.sourceEventIds,
      createdAt: ts,
      updatedAt: ts,
      startedAt: ts,
      tags: detection?.tags,
    };
    repo.insertIncident(incident);
    repo.linkAlertToIncident(incident.id, alert.id);
    for (const evId of alert.sourceEventIds) repo.linkEventToIncident(incident.id, evId);
    repo.addTimelineEvent({ id: repo.newId(), incidentId: incident.id, timestamp: ts, kind: 'alert', title: `Incident created from alert: ${alert.title}`, detail: alert.detectionName, entityType: alert.entityType, entityValue: alert.entityValue, metadata: { alertId: alert.id } });
    return incident;
  }

  async function analyzeIncident(incident: Incident): Promise<void> {
    const ctx = buildContext(repo, incident);
    try {
      const analysis = await ai.analyze(ctx);
      repo.run(
        `INSERT INTO ai_analyses (id, tenant_id, incident_id, provider, model, created_at, assessment, confidence, statements, evidence, missing_evidence, attack_chain, mitre_techniques, recommendations, insufficient_evidence, grounding_status, reasoning_record, input_context) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)`,
        [analysis.id, incident.tenantId, incident.id, analysis.provider, analysis.model, analysis.createdAt, analysis.assessment, analysis.confidence, JSON.stringify(analysis.statements), JSON.stringify(analysis.evidence), JSON.stringify(analysis.missingEvidence), JSON.stringify(analysis.attackChain), JSON.stringify(analysis.mitreTechniques), JSON.stringify(analysis.recommendations), analysis.insufficientEvidence ? 1 : 0, analysis.groundingStatus, JSON.stringify(analysis.reasoningRecord), JSON.stringify({ auto: true })],
      );
      repo.addTimelineEvent({ id: repo.newId(), incidentId: incident.id, timestamp: new Date().toISOString(), kind: 'ai', title: `AI analysis completed (${analysis.provider}:${analysis.model})`, detail: `grounding ${analysis.groundingStatus}, confidence ${analysis.confidence}%`, metadata: { analysisId: analysis.id } });
      pub.publish('ai.analysis', { incidentId: incident.id, tenantId: incident.tenantId, analysisId: analysis.id });
    } catch (err) {
      log.error(`AI analysis failed for incident ${incident.id}: ${(err as Error).message}`);
    }
  }

  async function maybeRunAutomatedPlaybook(incident: Incident): Promise<void> {
    const playbooks = repo.listPlaybooks(incident.tenantId).filter((p) => p.status === 'ACTIVE' && p.triggers.includes('incident') && p.requiresApproval === false);
    for (const p of playbooks.slice(0, 1)) {
      const ctx = createActionContext(repo, { tenantId: incident.tenantId, incidentId: incident.id, actor: 'worker:automation', authorization: authorizationFor('LOW'), external: {} });
      const rt = createPlaybookRuntime(repo, ctx);
      const executor = new PlaybookExecutor();
      const result = await executor.run(p, rt, { incidentId: incident.id, riskLevel: incident.riskLevel, endpointHostname: incident.entityValue ?? '', accountName: incident.entityValue ?? '', indicatorValue: '' });
      pub.publish('response.action', { incidentId: incident.id, tenantId: incident.tenantId, playbookExecutionId: result.executionId, status: result.status });
      log.info(`automated playbook ${p.name} on incident ${incident.id} finished ${result.status}`);
    }
  }

  let stopped = false;

  async function poll(): Promise<void> {
    const pending = repo.pendingEvents(200);
    if (pending.length) log.info(`processing ${pending.length} pending events`);
    for (const { rowid, event } of pending) {
      try {
        const indicators = tiIndicators(event.tenantId);
        const { enrichment, matched, confidence } = enrichEvent(event, indicators);
        if (matched.length) {
          repo.updateEventEnrichment(event.id, enrichment, matched, confidence);
          event.indicators = matched; // feed TI context into the engine for this pass
        } else if (Object.keys(enrichment).length) {
          repo.updateEventEnrichment(event.id, enrichment, undefined, undefined);
        }
        repo.markEventProcessed(rowid);
        const engine = engineFor(event.tenantId);
        engine.processEvent(event);
        repo.upsertEntity(event.tenantId, event.actor?.type ?? 'entity', event.actor?.value ?? event.user?.name ?? event.network?.srcIp ?? 'unknown', undefined, 2);
      } catch (err) {
        log.error(`failed to process event ${event.id}: ${(err as Error).message}`);
        repo.markEventProcessed(rowid);
      }
    }

    // Evaluate windowed rules and create alerts.
    for (const tenantId of engines.keys()) {
      const fires: WindowMatch[] = engines.get(tenantId)!.evaluateWindows();
      for (const f of fires) {
        const events = f.eventIds.map((id) => repo.getEvent(id)).filter((x): x is UniversalEvent => Boolean(x));
        const detection = f.detection;
        const alert = makeAlert(detection, events[0] ?? emptyEvent(tenantId), f.eventIds, f.reason, f.severity, f.confidence, undefined);
        repo.insertAlert(alert);
        opts.onAlert?.(alert);
        pub.publish('alert.created', { tenantId, alertId: alert.id, severity: alert.severity, riskScore: alert.riskScore });
        log.info(`alert created: ${alert.title} (risk ${alert.riskScore})`);
        const incident = correlateIntoIncident(alert);
        if (incident) {
          opts.onIncident?.(incident);
          pub.publish('incident.updated', { incidentId: incident.id, tenantId, status: incident.status });
          log.info(`incident ${incident.id} updated/created (risk ${incident.riskScore})`);
          const analyses = repo.query<Record<string, unknown>>('SELECT id FROM ai_analyses WHERE incident_id = ? ORDER BY created_at DESC LIMIT 1', [incident.id]);
          if (!analyses.length) {
            await analyzeIncident(incident);
            await maybeRunAutomatedPlaybook(incident);
          }
        }
      }
    }
  }

  const timer = setInterval(() => {
    if (stopped) return;
    poll().catch((err) => log.error(`poll cycle failed: ${(err as Error).message}`));
  }, cfg.worker.pollIntervalMs);

  log.info(`worker started (poll interval ${cfg.worker.pollIntervalMs}ms)`);

  return {
    stop: () => {
      stopped = true;
      clearInterval(timer);
      pub.close();
    },
  };
}

// ------------------------------------------------------------------ helpers
function buildChain(detection: Detection | undefined, stage: string | undefined, count: number): AttackChainNode[] {
  if (!detection) return [];
  return [{
    stage: (stage ?? 'INITIAL_ACCESS') as AttackChainNode['stage'],
    detected: true,
    confidence: detection.confidence,
    techniques: detection.mitre,
    evidenceCount: count,
    firstSeen: new Date().toISOString(),
    lastSeen: new Date().toISOString(),
  }];
}

function mergeAttackChain(existing: AttackChainNode[], technique: { id: string; name: string; stage: AttackChainNode['stage'] } | undefined, stage: string | undefined, evidenceCount: number): AttackChainNode[] {
  const now = new Date().toISOString();
  const arr = existing.map((n) => ({ ...n }));
  const target = stage ?? (technique ? technique.stage : undefined);
  if (!target) return arr;
  const found = arr.find((n) => n.stage === target);
  if (found) {
    found.confidence = Math.min(1, found.confidence + 0.1);
    found.evidenceCount = (found.evidenceCount ?? 0) + evidenceCount;
    found.lastSeen = now;
    if (technique && !found.techniques.some((t) => t.id === technique.id)) found.techniques.push(technique);
  } else {
    arr.push({
      stage: target as AttackChainNode['stage'],
      detected: true,
      confidence: 0.75,
      techniques: technique ? [technique] : [],
      evidenceCount,
      firstSeen: now,
      lastSeen: now,
    });
  }
  return arr;
}

function buildContext(repo: Repo, incident: Incident) {
  const events = repo.incidentEvents(incident.id);
  const alerts = repo.incidentAlerts(incident.id);
  const indicators = repo.listIndicators(incident.tenantId);
  const entities = repo.query<Record<string, unknown>>('SELECT id, type, value, risk_score FROM entities WHERE tenant_id = ? ORDER BY risk_score DESC LIMIT 25', [incident.tenantId]);
  const historical = repo.listIncidents(incident.tenantId, { limit: 5 }).filter((i) => i.id !== incident.id);
  const playbooks = repo.listPlaybooks(incident.tenantId).filter((p) => p.status === 'ACTIVE');
  return {
    incidentId: incident.id,
    tenantId: incident.tenantId,
    title: incident.title,
    summary: incident.summary,
    severity: incident.severity,
    riskScore: incident.riskScore,
    attackStages: incident.attackChain.map((n) => n.stage),
    mitre: incident.mitreTechniques,
    alerts: alerts.map((a) => ({ id: a.id, title: a.title, detectionName: a.detectionName, severity: a.severity, confidence: a.confidence, riskScore: a.riskScore, entityValue: a.entityValue, why: a.why })),
    events,
    indicators: indicators.map((i) => ({ id: i.id, type: i.type, value: i.value, confidence: i.confidence, classification: i.classification, source: i.source })),
    entities: entities.map((e) => ({ id: e.id as string, type: e.type as string, value: e.value as string, riskScore: Number(e.risk_score ?? 0) })),
    historicalIncidents: historical.map((i) => ({ id: i.id, title: i.title, summary: i.summary, attackStages: i.attackChain.map((n) => n.stage) })),
    availablePlaybooks: playbooks.map((p) => ({ id: p.id, name: p.name, triggers: p.triggers })),
  };
}

function emptyEvent(tenantId: string): UniversalEvent {
  const now = new Date().toISOString();
  return { id: 'window', tenantId, timestamp: now, source: 'detection-engine', sourceType: 'engine', eventType: 'correlation', severity: 'MEDIUM', dedupeKey: '', rawEvent: {}, normalizedEvent: {} };
}

function rank(s: string): number {
  return { INFO: 0, LOW: 1, MEDIUM: 2, HIGH: 3, CRITICAL: 4 }[s] ?? 0;
}

const isMain = process.argv[1] && import.meta.url.endsWith(process.argv[1]?.split(/[\\/]/).pop() ?? '');
if (isMain) {
  startWorker();
  const shutdown = () => process.exit(0);
  process.on('SIGINT', shutdown);
  process.on('SIGTERM', shutdown);
}
