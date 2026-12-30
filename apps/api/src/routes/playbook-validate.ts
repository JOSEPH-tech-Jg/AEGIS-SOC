import type { PlaybookStep } from '@aegis/types';

/** Structural validation of a playbook step graph (visual-playbook editor backend). */
export function validatePlaybook(steps: PlaybookStep[]): Array<{ severity: 'error' | 'warning'; message: string; step?: string }> {
  const issues: Array<{ severity: 'error' | 'warning'; message: string; step?: string }> = [];
  const walk = (list: PlaybookStep[], parent?: string) => {
    for (const s of list) {
      if (!s.id) issues.push({ severity: 'error', message: 'step missing id', step: s.name });
      if (!s.type) issues.push({ severity: 'error', message: 'step missing type', step: s.name });
      if (s.type === 'action' && !s.action) issues.push({ severity: 'error', message: 'action step missing action type', step: s.name });
      if (s.type === 'condition' && !s.condition) issues.push({ severity: 'warning', message: 'condition step missing expression', step: s.name });
      if (s.type === 'approval') {
        if (!s.approval?.reason) issues.push({ severity: 'warning', message: 'approval step missing reason', step: s.name });
        if (!s.approval?.risk) issues.push({ severity: 'warning', message: 'approval step missing risk level', step: s.name });
      }
      if (s.delayMs !== undefined && s.delayMs < 0) issues.push({ severity: 'error', message: 'delayMs must be non-negative', step: s.name });
      if (s.branchThen?.length) walk(s.branchThen, s.id);
      if (s.branchElse?.length) walk(s.branchElse, s.id);
    }
  };
  if (!Array.isArray(steps)) {
    issues.push({ severity: 'error', message: 'steps must be an array' });
    return issues;
  }
  walk(steps);
  return issues;
}
