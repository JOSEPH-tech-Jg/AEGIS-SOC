import type { AIAnalysis, AIEvidenceRef, AIRecommendation, AIStatementKind, AttackStage, UniversalEvent } from '@aegis/types';
import type { AIContext, AIProvider } from './provider.js';
import { ATTACK_STAGES } from '@aegis/detection-engine';

interface EvidenceGroup {
  id: string;
  kind: string;
  summary: string;
  items: Array<{ id: string; ts: string; title: string; detail?: string; confidence?: number; source: string }>;
}

export interface HeuristicOptions {
  minEvidenceForConfident: number;
}

/**
 * "AEGIS INTELLIGENCE" — the built-in evidence-grounded analyst.
 *
 * OBSERVE → VERIFY → CORRELATE → ASSESS → EXPLAIN → RECOMMEND
 *
 * Every conclusion references evidence. If evidence is insufficient, the
 * analyzer says so explicitly. It NEVER fabricates telemetry.
 */
export class HeuristicAIProvider implements AIProvider {
  readonly id = 'aegis-intelligence-heuristic';
  readonly model = 'aegis-heuristic-v1';
  readonly available = true;
  readonly alwaysAvailable = true;

  constructor(private readonly opts: HeuristicOptions = { minEvidenceForConfident: 3 }) {}

  health() {
    return { ok: true, detail: 'built-in evidence-grounded analyzer (always available)' };
  }

  async analyze(ctx: AIContext): Promise<AIAnalysis> {
    const evidence = this.buildEvidence(ctx);
    const facts = this.facts(ctx);
    const inferences = this.inferences(ctx, evidence);
    const attackChain = this.attackChain(ctx);
    const confidence = this.computeConfidence(ctx, evidence);
    const insufficient = evidence.length < this.opts.minEvidenceForConfident || ctx.events.length === 0;

    const statements: AIAnalysis['statements'] = [
      ...facts.map((f) => ({ kind: 'FACT' as AIStatementKind, text: f.text, confidence: Math.round(f.confidence * 100), evidenceIds: f.evidenceIds })),
      ...inferences.map((i) => ({ kind: 'INFERENCE' as AIStatementKind, text: i.text, confidence: Math.round(i.confidence * 100), evidenceIds: i.evidenceIds })),
    ];

    if (insufficient) {
      statements.push({
        kind: 'HYPOTHESIS',
        text: 'Insufficient evidence to form a confident hypothesis. Additional telemetry (authentication logs, process execution, network flows, file hashes) is required before concluding this is an active compromise.',
        confidence: 20,
        evidenceIds: [],
      });
    } else {
      const hypothesis = this.hypothesis(ctx, attackChain);
      if (hypothesis) {
        statements.push({ kind: 'HYPOTHESIS', text: hypothesis.text, confidence: Math.round(hypothesis.confidence * 100), evidenceIds: hypothesis.evidenceIds });
      }
    }

    const recommendations = this.recommendations(ctx, attackChain, insufficient);
    for (const r of recommendations) {
      statements.push({
        kind: 'RECOMMENDATION',
        text: `${r.priority}. ${r.action} — ${r.reason}`,
        confidence: Math.round((r.confidence ?? 0.7) * 100),
        evidenceIds: [],
      });
    }

    const missing = this.missingEvidence(ctx);
    const groundingStatus: AIAnalysis['groundingStatus'] = insufficient ? 'INSUFFICIENT' : confidence >= 0.6 ? 'GROUNDED' : 'PARTIAL';

    return {
      id: `ai-${ctx.incidentId.slice(0, 8)}-${Date.now()}`,
      tenantId: ctx.tenantId,
      incidentId: ctx.incidentId,
      provider: this.id,
      model: this.model,
      createdAt: new Date().toISOString(),
      assessment: this.assessment(ctx, attackChain, insufficient),
      confidence: Math.round(confidence * 100),
      statements,
      evidence: evidence.map((g) => g.items).flat().map((it) => ({
        id: it.id, kind: gKind(it), summary: it.title, confidence: it.confidence, source: it.source,
      })),
      missingEvidence: missing,
      attackChain: attackChain.map((s) => s.stage),
      mitreTechniques: ctx.mitre,
      recommendations,
      insufficientEvidence: insufficient,
      groundingStatus,
      reasoningRecord: {
        steps: [
          { step: 'OBSERVE', detail: `Ingested ${ctx.events.length} events, ${ctx.alerts.length} alerts, ${ctx.indicators.length} indicators` },
          { step: 'VERIFY', detail: `Evidence groups: ${evidence.map((g) => `${g.id}(${g.items.length})`).join(', ') || 'none'}` },
          { step: 'CORRELATE', detail: `Attack chain reconstructed: ${attackChain.map((s) => s.stage).join(' -> ') || 'unknown'}` },
          { step: 'ASSESS', detail: `Confidence ${Math.round(confidence * 100)}%${insufficient ? ' — flagged insufficient evidence' : ''}` },
        ],
      },
    };
  }

  // ------------------------------------------------------------------------
  private buildEvidence(ctx: AIContext): EvidenceGroup[] {
    const groups: EvidenceGroup[] = [];
    const add = (kind: string, id: string, ts: string, title: string, detail: string | undefined, confidence: number | undefined, source: string) => {
      let g = groups.find((x) => x.kind === kind);
      if (!g) {
        g = { id: `ev-${kind}`, kind, summary: this.kindLabel(kind), items: [] };
        groups.push(g);
      }
      if (g.items.length >= 25) return;
      g.items.push({ id, ts, title, detail, confidence, source });
    };

    const events = [...ctx.events].sort((a, b) => a.timestamp.localeCompare(b.timestamp));
    for (const e of events) {
      if (e.eventType.includes('login') || e.eventType.includes('authentication') || e.eventType.includes('auth')) {
        const res = e.authentication?.result ?? 'unknown';
        add('authentication', e.id, e.timestamp, `Authentication ${res} for ${e.user?.name ?? 'unknown user'}`, e.eventType, e.confidence, e.source);
      }
      if (e.eventType.includes('process') || e.eventType.includes('exec')) {
        const p = e.process;
        add('process', e.id, e.timestamp, `Process activity: ${p?.name ?? 'unknown'}`, p?.commandLine ?? p?.path ?? e.eventType, e.confidence, e.source);
      }
      if (e.network) {
        if (e.network.dnsQuery) {
          add('dns', e.id, e.timestamp, `DNS query: ${e.network.dnsQuery}`, `src ${e.network.srcIp ?? '?'}`, e.confidence, e.source);
        }
        if (e.network.dstIp) {
          add('network', e.id, e.timestamp, `Network connection to ${e.network.dstIp}:${e.network.dstPort ?? '?'}`, e.network.protocol, e.confidence, e.source);
        }
      }
      if (e.device?.hostname) {
        add('device', e.id, e.timestamp, `Device observed: ${e.device.hostname}`, e.device.os, e.confidence, e.source);
      }
      if (e.indicators?.length) {
        add('indicator', e.id, e.timestamp, `Matched known indicators: ${e.indicators.join(', ')}`, undefined, e.confidence, e.source);
      }
      if (e.file?.name) {
        add('file', e.id, e.timestamp, `File activity: ${e.file.name}`, e.file.hashSha256 ? `sha256 ${e.file.hashSha256.slice(0, 16)}…` : undefined, e.confidence, e.source);
      }
    }

    for (const a of ctx.alerts) {
      const group = groups.find((g) => g.kind === 'alert');
      if (group) {
        group.items.push({ id: a.id, ts: '', title: `Detection: ${a.title}`, detail: a.detectionName, confidence: a.confidence, source: 'detection-engine' });
      } else {
        groups.push({
          id: 'ev-alert',
          kind: 'alert',
          summary: 'Detection activity',
          items: [{ id: a.id, ts: '', title: `Detection: ${a.title}`, detail: a.detectionName, confidence: a.confidence, source: 'detection-engine' }],
        });
      }
    }

    for (const i of ctx.indicators) {
      const group = groups.find((g) => g.kind === 'indicator');
      if (group) {
        group.items.push({ id: i.id, ts: '', title: `Threat indicator: ${i.value} (${i.classification}, ${i.source})`, detail: i.type, confidence: i.confidence, source: i.source });
      } else {
        groups.push({
          id: 'ev-indicator',
          kind: 'indicator',
          summary: 'Threat intelligence',
          items: [{ id: i.id, ts: '', title: `Threat indicator: ${i.value} (${i.classification}, ${i.source})`, detail: i.type, confidence: i.confidence, source: i.source }],
        });
      }
    }

    return groups;
  }

  private kindLabel(kind: string): string {
    return {
      authentication: 'Authentication events',
      process: 'Process execution',
      dns: 'DNS resolution',
      network: 'Network connections',
      device: 'Device activity',
      indicator: 'Threat intelligence indicators',
      file: 'File activity',
      alert: 'Detection alerts',
    }[kind] ?? kind;
  }

  private facts(ctx: AIContext): Array<{ text: string; confidence: number; evidenceIds: string[] }> {
    const f: Array<{ text: string; confidence: number; evidenceIds: string[] }> = [];
    const failed = ctx.events.filter((e) => e.authentication?.result === 'failure' || e.eventType.includes('failed'));
    if (failed.length) {
      f.push({ text: `${failed.length} failed authentication attempt(s) recorded.`, confidence: 0.98, evidenceIds: failed.slice(0, 5).map((e) => e.id) });
    }
    const success = ctx.events.filter((e) => e.authentication?.result === 'success' || e.eventType.includes('success'));
    if (success.length) {
      f.push({ text: `${success.length} successful authentication(s) recorded (${success[0]?.user?.name ?? 'unknown user'}).`, confidence: 0.98, evidenceIds: success.slice(0, 5).map((e) => e.id) });
    }
    const procs = ctx.events.filter((e) => e.eventType.includes('process'));
    if (procs.length) {
      const names = [...new Set(procs.map((p) => p.process?.name).filter(Boolean))].slice(0, 5);
      f.push({ text: `Process execution observed: ${names.join(', ') || 'unknown'}.`, confidence: 0.97, evidenceIds: procs.slice(0, 5).map((e) => e.id) });
    }
    const dns = ctx.events.filter((e) => e.network?.dnsQuery);
    if (dns.length) {
      const queries = [...new Set(dns.map((d) => d.network?.dnsQuery).filter(Boolean))].slice(0, 5);
      f.push({ text: `DNS queries observed: ${queries.join(', ')}.`, confidence: 0.97, evidenceIds: dns.slice(0, 5).map((e) => e.id) });
    }
    const ioc = ctx.events.filter((e) => (e.indicators ?? []).length);
    if (ioc.length) {
      f.push({ text: `${ioc.length} event(s) matched known threat indicators.`, confidence: 0.95, evidenceIds: ioc.slice(0, 5).map((e) => e.id) });
    }
    for (const a of ctx.alerts) {
      f.push({ text: `Detection "${a.title}" fired (severity ${a.severity}, confidence ${Math.round(a.confidence * 100)}%).`, confidence: 0.95, evidenceIds: [a.id] });
    }
    return f;
  }

  private inferences(ctx: AIContext, groups: EvidenceGroup[]): Array<{ text: string; confidence: number; evidenceIds: string[] }> {
    const out: Array<{ text: string; confidence: number; evidenceIds: string[] }> = [];
    const ev = ctx.events;
    const failed = ev.filter((e) => e.authentication?.result === 'failure');
    const success = ev.filter((e) => e.authentication?.result === 'success');

    if (failed.length >= 5 && success.length >= 1) {
      out.push({
        text: 'Pattern of repeated failed logins followed by a successful authentication is consistent with credential stuffing or account compromise. This is an inference, not a confirmed fact.',
        confidence: 0.72,
        evidenceIds: [...failed.slice(-3), success[0]!].map((e) => e.id),
      });
    } else if (failed.length >= 8) {
      out.push({
        text: 'High volume of failed authentications is consistent with a brute-force attempt against an account. Consider rate limiting and lockout verification.',
        confidence: 0.68,
        evidenceIds: failed.slice(-5).map((e) => e.id),
      });
    }

    const suspiciousProcs = ev.filter((e) => {
      const p = e.process;
      return p && /temp|public|roaming|programdata/i.test(p.path ?? '');
    });
    if (suspiciousProcs.length) {
      out.push({
        text: `Process executed from an unusual directory (${suspiciousProcs[0]?.process?.path}) is an indicator of potential suspicious executable behavior. Requires file reputation to confirm.`,
        confidence: 0.65,
        evidenceIds: suspiciousProcs.slice(0, 3).map((e) => e.id),
      });
    }

    const dns = ev.filter((e) => e.network?.dnsQuery);
    if (dns.length && (iocEvents(ctx).length || suspiciousProcs.length)) {
      out.push({
        text: 'Combination of process execution and DNS/network activity suggests a potential command-and-control or data-exfiltration channel.',
        confidence: 0.6,
        evidenceIds: [...dns.slice(0, 3), ...suspiciousProcs.slice(0, 2)].map((e) => e.id),
      });
    }

    if (groups.some((g) => g.kind === 'indicator' && g.items.some((i) => (i.confidence ?? 0) >= 0.8))) {
      out.push({
        text: 'Event(s) matched high-confidence known malicious indicators; treat network and process context accordingly.',
        confidence: 0.88,
        evidenceIds: groups.find((g) => g.kind === 'indicator')?.items.map((i) => i.id) ?? [],
      });
    }
    return out;
  }

  private hypothesis(ctx: AIContext, chain: Array<{ stage: AttackStage; confidence: number }>): { text: string; confidence: number; evidenceIds: string[] } | null {
    const hasInitial = chain.some((c) => c.stage === 'INITIAL_ACCESS' || c.stage === 'CREDENTIAL_ACCESS');
    const hasExecution = chain.some((c) => c.stage === 'EXECUTION' || c.stage === 'PRIVILEGE_ESCALATION');
    const hasMove = chain.some((c) => c.stage === 'LATERAL_MOVEMENT' || c.stage === 'EXFILTRATION' || c.stage === 'IMPACT');
    if (hasInitial && hasExecution) {
      return {
        text: hasMove
          ? 'Most likely hypothesis: account compromise with execution and lateral movement potential. Verify by confirming user intent, reviewing privileged session logs, and checking sibling hosts.'
          : 'Most likely hypothesis: potential account compromise followed by endpoint execution. Verify with file reputation and user acknowledgment before escalating.',
        confidence: hasMove ? 0.78 : 0.65,
        evidenceIds: ctx.events.slice(0, 6).map((e) => e.id),
      };
    }
    return null;
  }

  private attackChain(ctx: AIContext): Array<{ stage: AttackStage; confidence: number }> {
    const present = new Set<AttackStage>();
    for (const a of ctx.alerts) {
      for (const t of ctx.mitre) {
        if (a.detectionName && (a.title.includes(t.name) || ctx.alerts.some((x) => x.detectionName === t.name))) present.add(t.stage);
      }
    }
    for (const e of ctx.events) {
      if (e.eventType.includes('login') || e.authentication) {
        if (e.authentication?.result === 'failure') present.add('INITIAL_ACCESS');
        if (e.authentication?.result === 'success') present.add('INITIAL_ACCESS');
      }
      if (e.eventType.includes('process') || e.process) present.add('EXECUTION');
      if (e.eventType.includes('privilege') || e.eventType.includes('elevat') || e.authentication?.type === 'privilege') present.add('PRIVILEGE_ESCALATION');
      if (e.network?.dnsQuery || e.network?.dstIp) present.add('COMMAND_AND_CONTROL');
      if (e.eventType.includes('lateral') || e.network?.direction === 'lateral' || e.network?.dstPort === 3389) present.add('LATERAL_MOVEMENT');
      if (e.eventType.includes('discover') || e.eventType.includes('enum')) present.add('DISCOVERY');
      if (e.eventType.includes('exfil') || e.eventType.includes('transfer')) present.add('EXFILTRATION');
      if (e.eventType.includes('encrypt') || e.eventType.includes('ransom')) present.add('IMPACT');
    }
    for (const t of ctx.mitre) present.add(t.stage);
    return ATTACK_STAGES.filter((s) => present.has(s)).map((stage) => ({ stage, confidence: 0.75 }));
  }

  private computeConfidence(ctx: AIContext, groups: EvidenceGroup[]): number {
    let score = 0;
    score += Math.min(0.4, ctx.events.length * 0.03);
    score += Math.min(0.2, ctx.alerts.length * 0.05);
    if (ctx.indicators.some((i) => i.confidence >= 0.8)) score += 0.2;
    if (ctx.indicators.some((i) => i.classification === 'malicious')) score += 0.1;
    if (ctx.events.some((e) => e.user?.privileged)) score += 0.05;
    if (groups.some((g) => g.kind === 'authentication')) score += 0.05;
    if (groups.some((g) => g.kind === 'process')) score += 0.05;
    return Math.min(0.95, score);
  }

  private missingEvidence(ctx: AIContext): string[] {
    const missing: string[] = [];
    const evTypes = new Set(ctx.events.map((e) => e.eventType));
    if (![...evTypes].some((t) => t.includes('process') || t.includes('exec'))) missing.push('Process execution telemetry');
    if (![...evTypes].some((t) => t.includes('login') || t.includes('auth'))) missing.push('Authentication logs');
    if (!ctx.events.some((e) => e.network)) missing.push('Network flow / DNS telemetry');
    if (!ctx.indicators.length) missing.push('Threat intelligence correlation (file reputation, prevalence)');
    if (!ctx.events.some((e) => e.file)) missing.push('File metadata / hashes');
    if (ctx.events.length < 3) missing.push('Additional supporting events');
    if (!ctx.events.some((e) => e.user?.privileged)) missing.push('Privilege level context for affected accounts');
    return missing;
  }

  private assessment(ctx: AIContext, chain: Array<{ stage: AttackStage; confidence: number }>, insufficient: boolean): string {
    if (insufficient) {
      return `Insufficient evidence to assess incident "${ctx.title}". ${ctx.events.length} event(s) and ${ctx.alerts.length} detection(s) observed, but the available telemetry does not support a confident security conclusion.`;
    }
    const stages = chain.map((c) => c.stage).join(' → ');
    const severity = ctx.severity;
    const risk = ctx.riskScore;
    return `Assessment: ${severity} severity incident (risk ${risk}/100). Activity pattern indicates ${stages || 'unknown'} progression. ` +
      `Based on ${ctx.events.length} events and ${ctx.alerts.length} detections, the most likely explanation is ${this.hypothesisText(ctx, chain)}. ` +
      `Confidence is ${Math.round(this.computeConfidence(ctx, this.buildEvidence(ctx)) * 100)}%. Verify with the referenced evidence before acting.`;
  }

  private hypothesisText(ctx: AIContext, chain: Array<{ stage: AttackStage; confidence: number }>): string {
    const hyp = this.hypothesis(ctx, chain);
    return hyp ? hyp.text.split('Most likely hypothesis: ')[1]?.split('. Verify')[0] ?? 'account compromise with endpoint execution' : 'an account or credential-related anomaly requiring review';
  }

  private recommendations(ctx: AIContext, chain: Array<{ stage: AttackStage; confidence: number }>, insufficient: boolean): AIRecommendation[] {
    const recs: AIRecommendation[] = [];
    const hasEndpoint = ctx.events.some((e) => e.device?.hostname);
    const hasUser = ctx.events.some((e) => e.user?.name);
    const hasIndicators = ctx.indicators.length > 0;
    const isDeep = chain.some((c) => ['LATERAL_MOVEMENT', 'EXFILTRATION', 'IMPACT'].includes(c.stage));

    if (insufficient) {
      recs.push(this.rec(1, 'Collect additional telemetry', 'Evidence is insufficient to reach a confident conclusion. Gather authentication logs, process execution, and network flows for the affected entity.', 'Enables a grounded assessment.', 'Low', 'HIGH', 'No destructive action; collecting more telemetry is fully reversible.'));
      return recs;
    }

    if (hasEndpoint) {
      const auth = isDeep ? 'CRITICAL' : 'HIGH';
      recs.push(this.rec(recs.length + 1, 'Isolate endpoint(s) from the network', 'High-confidence active compromise indicators present; containment limits lateral movement and data exfiltration.', 'Stops propagation.', 'Medium', auth, 'Reversible: endpoint can be reconnected after investigation.'));
    }
    if (hasUser) {
      recs.push(this.rec(recs.length + 1, 'Revoke sessions and force password reset for affected accounts', 'Account-level compromise suspected; invalidating sessions cuts off unauthorized access.', 'Removes attacker persistence via credentials.', 'Medium', 'HIGH', 'Reversible: accounts can be re-enabled.'));
      recs.push(this.rec(recs.length + 1, 'Audit privileged access for affected accounts', 'Verify whether privilege was abused and review session history.', 'Confirms scope.', 'Low', 'MEDIUM', 'Read-only review.'));
    }
    if (hasIndicators) {
      recs.push(this.rec(recs.length + 1, 'Search enterprise-wide for the confirmed indicators', 'Determine if other hosts or accounts are affected by the same campaign.', 'Expands scope understanding.', 'Low', 'MEDIUM', 'Read-only search.'));
    }
    recs.push(this.rec(recs.length + 1, 'Create an incident case and begin evidence preservation', 'Preserve chain of custody for potential forensic analysis and reporting.', 'Protects evidence.', 'Low', 'LOW', 'Reversible.'));
    return recs;
  }

  private rec(priority: number, action: string, reason: string, benefit: string, risk: string, auth: string, rollback: string): AIRecommendation {
    return { id: `rec-${priority}`, priority, action, reason, expectedBenefit: benefit, risk, requiredAuthorization: auth, rollbackPossibility: rollback, confidence: 0.7 };
  }
}

function iocEvents(ctx: AIContext): UniversalEvent[] {
  return ctx.events.filter((e) => (e.indicators ?? []).length > 0);
}

function gKind(it: { id: string }): string {
  return it.id.startsWith('ev-') ? it.id : 'event';
}
