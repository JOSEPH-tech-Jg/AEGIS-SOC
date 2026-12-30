import type { AIContext, AIProvider } from './provider.js';
import { HeuristicAIProvider } from './heuristic.js';
import { OpenAiProvider, HybridAIProvider } from './openai.js';

export type { AIContext, AIProvider } from './provider.js';
export { HeuristicAIProvider } from './heuristic.js';
export { OpenAiProvider, HybridAIProvider } from './openai.js';

/** Factory: builds the provider for the configured AI mode. */
export function buildAiProvider(cfg: {
  provider: 'heuristic' | 'openai' | 'hybrid';
  model: string;
  openaiApiKey?: string;
  openaiBaseUrl: string;
  maxEvidencePerCall?: number;
}): AIProvider {
  const heuristic = new HeuristicAIProvider();
  const llm = cfg.openaiApiKey
    ? new OpenAiProvider({ apiKey: cfg.openaiApiKey, baseUrl: cfg.openaiBaseUrl, model: cfg.model, maxEvidencePerCall: cfg.maxEvidencePerCall })
    : undefined;
  switch (cfg.provider) {
    case 'heuristic':
      return heuristic;
    case 'openai':
      return llm ?? heuristic;
    case 'hybrid':
    default:
      return new HybridAIProvider(heuristic, llm);
  }
}
