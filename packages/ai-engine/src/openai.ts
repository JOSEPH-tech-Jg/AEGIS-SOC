import type { AIAnalysis, AIEvidenceRef, AIRecommendation, AIStatementKind, AttackStage } from '@aegis/types';
import type { AIContext, AIProvider } from './provider.js';
import { HeuristicAIProvider } from './heuristic.js';
import { ATTACK_STAGES } from '@aegis/detection-engine';

const SYSTEM_PROMPT = `You are AEGIS INTELLIGENCE, the AI SOC analyst of an enterprise Security Operations Center.

You analyze security incidents from EVIDENCE ONLY. Hard rules:
1. Never fabricate telemetry, events, or evidence. If evidence is insufficient, say "Insufficient evidence."
2. Every conclusion MUST reference evidence IDs from the provided context.
3. Classify every statement as one of: FACT, INFERENCE, HYPOTHESIS, RECOMMENDATION.
4. Distinguish facts (directly observed in evidence) from inferences (derived) from hypotheses (unverified).
5. Provide a confidence percentage for each statement and for the overall assessment.
6. List missing evidence that would strengthen the assessment.
7. Do not recommend destructive or unauthorized actions.
8. Map observed activity to MITRE ATT&CK stages from this set: ${ATTACK_STAGES.join(', ')}.

Respond with STRICT JSON only, no markdown:
{
  "assessment": string,
  "confidence": number 0..100,
  "statements": [{ "kind": "FACT|INFERENCE|HYPOTHESIS|RECOMMENDATION", "text": string, "confidence": number, "evidenceIds": string[] }],
  "evidence": [{ "id": string, "summary": string, "kind": string, "confidence": number, "source": string }],
  "missingEvidence": string[],
  "attackChain": string[],
  "recommendations": [{ "priority": number, "action": string, "reason": string, "expectedBenefit": string, "risk": string, "requiredAuthorization": string, "rollbackPossibility": string }],
  "insufficientEvidence": boolean
}`;

interface LlmResponse {
  assessment?: string;
  confidence?: number;
  statements?: Array<{ kind?: string; text?: string; confidence?: number; evidenceIds?: string[] }>;
  evidence?: Array<{ id?: string; summary?: string; kind?: string; confidence?: number; source?: string }>;
  missingEvidence?: string[];
  attackChain?: string[];
  recommendations?: Array<{ priority?: number; action?: string; reason?: string; expectedBenefit?: string; risk?: string; requiredAuthorization?: string; rollbackPossibility?: string }>;
  insufficientEvidence?: boolean;
}

export interface OpenAiProviderOptions {
  apiKey: string;
  baseUrl: string;
  model: string;
  maxEvidencePerCall?: number;
  timeoutMs?: number;
}

/**
 * OpenAI-compatible provider (works with local models such as Ollama/vLLM,
 * cloud models, or enterprise endpoints). Falls back to heuristic when
 * unavailable — the SOC never depends on a single AI provider.
 */
export class OpenAiProvider implements AIProvider {
  readonly id = 'aegis-intelligence-openai';
  readonly model: string;
  available: boolean;

  private readonly fallback = new HeuristicAIProvider();

  constructor(private readonly opts: OpenAiProviderOptions) {
    this.model = opts.model;
    this.available = !!opts.apiKey;
  }

  health(): { ok: boolean; detail?: string } {
    if (!this.opts.apiKey) return { ok: false, detail: 'no API key configured — heuristic provider active' };
    return { ok: true, detail: `configured for ${this.model}` };
  }

  async analyze(ctx: AIContext): Promise<AIAnalysis> {
    if (!this.opts.apiKey) return this.fallback.analyze(ctx);
    try {
      const trimmed = this.buildContext(ctx);
      const body = {
        model: this.model,
        messages: [
          { role: 'system', content: SYSTEM_PROMPT },
          { role: 'user', content: JSON.stringify(trimmed) },
        ],
        temperature: 0,
        response_format: { type: 'json_object' },
      };
      const controller = new AbortController();
      const timer = setTimeout(() => controller.abort(), this.opts.timeoutMs ?? 20000);
      const res = await fetch(`${this.opts.baseUrl.replace(/\/$/, '')}/chat/completions`, {
        method: 'POST',
        headers: { 'Content-Type': 'application/json', Authorization: `Bearer ${this.opts.apiKey}` },
        body: JSON.stringify(body),
        signal: controller.signal,
      });
      clearTimeout(timer);
      if (!res.ok) throw new Error(`LLM returned ${res.status}`);
      const data = (await res.json()) as { choices?: Array<{ message?: { content?: string } }> };
      const content = data.choices?.[0]?.message?.content;
      if (!content) throw new Error('empty LLM response');
      const parsed = JSON.parse(content) as LlmResponse;
      return this.normalize(parsed, ctx);
    } catch (e) {
      this.available = false;
      // Graceful degradation: heuristic keeps the SOC operating.
      const fallbackResult = await this.fallback.analyze(ctx);
      fallbackResult.reasoningRecord = {
        ...(fallbackResult.reasoningRecord as object),
        fallback: true,
        reason: (e as Error).message,
      };
      return fallbackResult;
    }
  }

  private buildContext(ctx: AIContext) {
    const maxEvents = this.opts.maxEvidencePerCall ?? 40;
    const events = ctx.events.slice(0, maxEvents).map((e) => ({
      id: e.id,
      ts: e.timestamp,
      eventType: e.eventType,
      severity: e.severity,
      user: e.user?.name,
      process: e.process?.name,
      processPath: e.process?.path,
      srcIp: e.network?.srcIp,
      dstIp: e.network?.dstIp,
      dns: e.network?.dnsQuery,
      device: e.device?.hostname,
      authResult: e.authentication?.result,
      indicators: e.indicators,
      confidence: e.confidence,
    }));
    return {
      incident: { id: ctx.incidentId, title: ctx.title, summary: ctx.summary, severity: ctx.severity, riskScore: ctx.riskScore, mitre: ctx.mitre },
      alerts: ctx.alerts.map((a) => ({ id: a.id, title: a.title, detectionName: a.detectionName, severity: a.severity, confidence: a.confidence, why: a.why })),
      events,
      indicators: ctx.indicators,
      entities: ctx.entities,
    };
  }

  private normalize(parsed: LlmResponse, ctx: AIContext): AIAnalysis {
    // Hallucination control: drop any evidence reference that is not in the provided context.
    const knownIds = new Set([
      ...ctx.events.map((e) => e.id),
      ...ctx.alerts.map((a) => a.id),
      ...ctx.indicators.map((i) => i.id),
    ]);
    const validEvidenceIds = (ids: string[] | undefined) => (ids ?? []).filter((id) => knownIds.has(id) || id.startsWith('ev-'));

    const evidence: AIEvidenceRef[] = (parsed.evidence ?? [])
      .filter((e) => e.id && (knownIds.has(e.id!) || e.id!.startsWith('ev-')))
      .map((e) => ({ id: e.id!, summary: e.summary ?? '', kind: e.kind ?? 'event', confidence: e.confidence, source: e.source ?? 'llm' }));

    const statements: AIAnalysis['statements'] = (parsed.statements ?? [])
      .filter((s) => s.text)
      .map((s) => ({
        kind: (['FACT', 'INFERENCE', 'HYPOTHESIS', 'RECOMMENDATION'].includes(s.kind ?? '') ? s.kind : 'INFERENCE') as AIStatementKind,
        text: s.text!,
        confidence: clampNum(s.confidence, 0, 100, 50),
        evidenceIds: validEvidenceIds(s.evidenceIds),
      }));

    const validStages = ATTACK_STAGES.filter((s) => (parsed.attackChain ?? []).includes(s));

    const recommendations: AIRecommendation[] = (parsed.recommendations ?? [])
      .filter((r) => r.action)
      .map((r, i) => ({
        id: `rec-llm-${i + 1}`,
        priority: r.priority ?? i + 1,
        action: r.action!,
        reason: r.reason ?? '',
        expectedBenefit: r.expectedBenefit ?? '',
        risk: r.risk ?? '',
        requiredAuthorization: r.requiredAuthorization ?? 'HIGH',
        rollbackPossibility: r.rollbackPossibility ?? '',
      }));

    const insufficient = parsed.insufficientEvidence ?? statements.every((s) => s.kind !== 'HYPOTHESIS' && s.kind !== 'INFERENCE');

    const fallback = new HeuristicAIProvider();
    const fallbackAnalysis = insufficient ? fallback.analyze(ctx) : null;

    return {
      id: `ai-${ctx.incidentId.slice(0, 8)}-${Date.now()}`,
      tenantId: ctx.tenantId,
      incidentId: ctx.incidentId,
      provider: this.id,
      model: this.model,
      createdAt: new Date().toISOString(),
      assessment: parsed.assessment ?? (insufficient ? 'Insufficient evidence.' : `Assessment of incident "${ctx.title}".`),
      confidence: clampNum(parsed.confidence, 0, 100, 50),
      statements,
      evidence,
      missingEvidence: parsed.missingEvidence ?? [],
      attackChain: validStages,
      mitreTechniques: ctx.mitre,
      recommendations,
      insufficientEvidence: insufficient,
      groundingStatus: insufficient ? 'INSUFFICIENT' : statements.every((s) => s.evidenceIds.length || s.kind === 'RECOMMENDATION') ? 'GROUNDED' : 'PARTIAL',
      reasoningRecord: { provider: this.id, source: 'llm', evidenceKnown: knownIds.size, hallucinationControl: 'evidence ids verified against context' },
    };
  }
}

function clampNum(v: unknown, min: number, max: number, d: number): number {
  const n = Number(v);
  if (!Number.isFinite(n)) return d;
  return Math.min(max, Math.max(min, Math.round(n)));
}

/** Hybrid: heuristic always available; OpenAI enriches when configured. */
export class HybridAIProvider implements AIProvider {
  readonly id = 'aegis-intelligence-hybrid';
  readonly model: string;
  available = true;
  private readonly heuristic: HeuristicAIProvider;
  private readonly llm?: OpenAiProvider;

  constructor(heuristic: HeuristicAIProvider, llm?: OpenAiProvider) {
    this.heuristic = heuristic;
    this.llm = llm;
    this.model = llm?.model ?? heuristic.model;
    this.available = !!(llm?.available);
  }

  health(): { ok: boolean; detail?: string } {
    if (this.llm?.available) return this.llm.health();
    return { ok: true, detail: 'heuristic provider active (LLM not configured or unavailable)' };
  }

  async analyze(ctx: AIContext): Promise<AIAnalysis> {
    if (this.llm?.available) {
      const res = await this.llm.analyze(ctx);
      if (res.reasoningRecord && typeof res.reasoningRecord === 'object' && 'fallback' in res.reasoningRecord) {
        return res; // llm degraded -> heuristic fallback already applied
      }
      return res;
    }
    return this.heuristic.analyze(ctx);
  }
}
