import type { Detection, EventSeverity, UniversalEvent } from '@aegis/types';
import { matchesSelection } from './matcher.js';

export interface DetectionMatch {
  detection: Detection;
  matched: boolean;
  reasons: string[];
}

export interface WindowMatch {
  detection: Detection;
  reason: string;
  eventIds: string[];
  severity: EventSeverity;
  confidence: number;
}

interface WindowState {
  key: string;
  count: number;
  firstTs: number;
  lastTs: number;
  eventIds: string[];
  /** correlation: distinct rule refs seen */
  ruleHits: Map<string, number>;
  /** sequence: last matched step index */
  seqStep: number;
}

interface MatchWindow {
  detection: Detection;
  key: string;
  eventId: string;
  ts: number;
  ruleRef?: string;
  seqStep?: number;
}

export interface EngineOptions {
  now?: () => Date;
  maxWindowKeyLength?: number;
}

/**
 * Event-driven detection engine.
 * - sigma / ioc / behavioral rules are evaluated immediately per event.
 * - threshold / correlation / sequence rules use sliding-window state.
 */
export class DetectionEngine {
  private detections = new Map<string, Detection>();
  private windows = new Map<string, WindowState>();
  private now: () => Date;

  constructor(private readonly opts: EngineOptions = {}) {
    this.now = opts.now ?? (() => new Date());
  }

  register(d: Detection): void {
    this.detections.set(d.id, d);
  }

  registerMany(ds: Detection[]): void {
    for (const d of ds) this.register(d);
  }

  unregister(id: string): void {
    this.detections.delete(id);
  }

  list(): Detection[] {
    return [...this.detections.values()];
  }

  /** Feed an event into the engine; returns immediate matches and records window state. */
  processEvent(event: UniversalEvent): DetectionMatch[] {
    const results: DetectionMatch[] = [];
    for (const d of this.detections.values()) {
      if (d.status !== 'ACTIVE') continue;
      const reasons: string[] = [];
      let matched = false;
      switch (d.logic.type) {
        case 'sigma': {
          if (this.matchSigma(d, event)) {
            matched = true;
            reasons.push(`Sigma rule "${d.name}" selection matched`);
          }
          break;
        }
        case 'ioc': {
          const iocs = event.indicators ?? [];
          if (iocs.length) {
            matched = true;
            reasons.push(`Event matched indicators: ${iocs.join(', ')}`);
          }
          break;
        }
        case 'behavioral':
        case 'anomaly':
          // Baseline deviation: implemented by the baseline engine feeding
          // anomaly markers; direct evaluation falls through to sigma filters.
          if (d.logic.sigma && this.matchSigma(d, event)) {
            matched = true;
            reasons.push(`Behavioral filter matched (baseline engine integration)`);
          }
          break;
        case 'threshold':
        case 'correlation':
        case 'sequence':
          this.recordWindow(d, event);
          break;
      }
      results.push({ detection: d, matched, reasons });
    }
    return results;
  }

  /** Prune expired windows and check for threshold/correlation/sequence fires. */
  evaluateWindows(): WindowMatch[] {
    const now = this.now().getTime();
    const fires: WindowMatch[] = [];
    for (const d of this.detections.values()) {
      if (d.status !== 'ACTIVE') continue;
      switch (d.logic.type) {
        case 'threshold':
          fires.push(...this.checkThreshold(d, now));
          break;
        case 'correlation':
          fires.push(...this.checkCorrelation(d, now));
          break;
        case 'sequence':
          fires.push(...this.checkSequence(d, now));
          break;
      }
    }
    return fires;
  }

  private matchSigma(d: Detection, event: UniversalEvent): boolean {
    const s = d.logic.sigma;
    if (!s) return false;
    if (s.condition === 'all') {
      return s.selections.every((sel) => matchesSelection(event, sel));
    }
    return s.selections.some((sel) => matchesSelection(event, sel));
  }

  private windowKey(d: Detection, event: UniversalEvent, extra?: string): string {
    const keyField = d.logic.threshold?.field ?? 'user';
    let value: unknown;
    if (keyField === 'user') value = event.user?.name;
    else if (keyField === 'src_ip') value = event.network?.srcIp;
    else if (keyField === 'dst_ip') value = event.network?.dstIp;
    else if (keyField === 'process') value = event.process?.name;
    else if (keyField === 'hostname') value = event.device?.hostname;
    else if (keyField === 'entity') value = event.actor?.value ?? event.user?.name;
    else value = event.user?.name;
    const group = String(value ?? 'any').slice(0, 128);
    return `${d.id}:${group}${extra ? `:${extra}` : ''}`;
  }

  private recordWindow(d: Detection, event: UniversalEvent): void {
    const ts = new Date(event.timestamp).getTime();
    const w = d.logic;
    let keys: string[] = [];
    if (w.type === 'threshold') keys = [this.windowKey(d, event)];
    else if (w.type === 'correlation' || w.type === 'sequence') keys = [this.windowKey(d, event, 'corr')];
    for (const key of keys) {
      let state = this.windows.get(key);
      if (!state) {
        state = { key, count: 0, firstTs: ts, lastTs: ts, eventIds: [], ruleHits: new Map(), seqStep: 0 };
        this.windows.set(key, state);
      }
      state.count += 1;
      state.lastTs = ts;
      if (state.eventIds.length < 200) state.eventIds.push(event.id);
    }
    // Correlation / sequence need per-detection hit bookkeeping keyed by rule ref.
    if (w.type === 'correlation') this.recordRuleHit(d, event, ts);
    if (w.type === 'sequence') this.recordSeqStep(d, event, ts);
  }

  private recordRuleHit(d: Detection, event: UniversalEvent, ts: number): void {
    const key = this.windowKey(d, event, 'corr');
    let state = this.windows.get(key);
    if (!state) {
      state = { key, count: 0, firstTs: ts, lastTs: ts, eventIds: [], ruleHits: new Map(), seqStep: 0 };
      this.windows.set(key, state);
    }
    // Map each incoming event to a ruleRef by running the referenced rules' sigma filters.
    const refs = d.logic.correlation?.ruleRefs ?? [];
    for (const ref of refs) {
      const refDet = this.findByRef(ref);
      if (refDet && refDet.logic.sigma) {
        const ok = this.matchSigma(refDet, event);
        if (ok) state.ruleHits.set(ref, ts);
      }
    }
    // IOC-based correlation: any detection with ioc logic referencing event indicators counts.
    for (const ref of refs) {
      const refDet = this.findByRef(ref);
      if (refDet && refDet.logic.type === 'ioc' && (event.indicators ?? []).length > 0) {
        state.ruleHits.set(ref, ts);
      }
    }
    if (state.eventIds.length < 200) state.eventIds.push(event.id);
  }

  private recordSeqStep(d: Detection, event: UniversalEvent, ts: number): void {
    const key = this.windowKey(d, event, 'corr');
    let state = this.windows.get(key);
    if (!state) {
      state = { key, count: 0, firstTs: ts, lastTs: ts, eventIds: [], ruleHits: new Map(), seqStep: 0 };
      this.windows.set(key, state);
    }
    const steps = d.logic.sequence?.steps ?? [];
    const step = steps[state.seqStep];
    if (step) {
      const refDet = this.findByRef(step.ruleRef);
      if (refDet && refDet.logic.sigma && this.matchSigma(refDet, event)) {
        const stepWindow = step.withinMinutes * 60000;
        if (state.seqStep === 0 || ts - state.lastTs <= stepWindow) {
          state.seqStep += 1;
        }
      }
    }
  }

  private findByRef(ref: string): Detection | undefined {
    for (const d of this.detections.values()) {
      if (d.id === ref || d.name === ref) return d;
    }
    return undefined;
  }

  private checkThreshold(d: Detection, now: number): WindowMatch[] {
    const t = d.logic.threshold!;
    const windowMs = t.windowMinutes * 60000;
    const fires: WindowMatch[] = [];
    for (const state of this.windows.values()) {
      if (!state.key.startsWith(`${d.id}:`)) continue;
      if (now - state.lastTs > windowMs) {
        this.windows.delete(state.key);
        continue;
      }
      if (state.count >= t.value) {
        fires.push({
          detection: d,
          reason: `Threshold "${d.name}" exceeded: ${state.count} matching events in ${t.windowMinutes} min (threshold ${t.value})`,
          eventIds: [...state.eventIds],
          severity: d.severity,
          confidence: d.confidence,
        });
        this.windows.delete(state.key);
      }
    }
    return fires;
  }

  private checkCorrelation(d: Detection, now: number): WindowMatch[] {
    const c = d.logic.correlation!;
    const windowMs = c.windowMinutes * 60000;
    const fires: WindowMatch[] = [];
    for (const state of this.windows.values()) {
      if (!state.key.startsWith(`${d.id}:`)) continue;
      if (now - state.lastTs > windowMs) {
        this.windows.delete(state.key);
        continue;
      }
      let distinct = 0;
      for (const [, ts] of state.ruleHits) {
        if (now - ts <= windowMs) distinct++;
      }
      if (distinct >= c.minHits) {
        fires.push({
          detection: d,
          reason: `Correlation "${d.name}": ${distinct} prerequisite rules fired within ${c.windowMinutes} min (required ${c.minHits})`,
          eventIds: [...state.eventIds],
          severity: d.severity,
          confidence: d.confidence,
        });
        this.windows.delete(state.key);
      }
    }
    return fires;
  }

  private checkSequence(d: Detection, now: number): WindowMatch[] {
    const s = d.logic.sequence!;
    const windowMs = s.windowMinutes * 60000;
    const fires: WindowMatch[] = [];
    for (const state of this.windows.values()) {
      if (!state.key.startsWith(`${d.id}:`)) continue;
      if (now - state.lastTs > windowMs) {
        this.windows.delete(state.key);
        continue;
      }
      if (state.seqStep >= s.steps.length) {
        fires.push({
          detection: d,
          reason: `Sequence "${d.name}": all ${s.steps.length} ordered steps completed within ${s.windowMinutes} min`,
          eventIds: [...state.eventIds],
          severity: d.severity,
          confidence: d.confidence,
        });
        this.windows.delete(state.key);
      }
    }
    return fires;
  }

  /** Drop all window state (e.g., on rule redeploy). */
  resetWindows(): void {
    this.windows.clear();
  }
}
