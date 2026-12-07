/**
 * Zero-dependency BM25F ranking over tool descriptors, with prefix matching and exact-ID boosts.
 */
import {
  DEFAULT_SEARCH_LIMIT,
  MAX_SEARCH_LIMIT,
  MAX_SEARCH_QUERY_CHARS,
} from '../contracts/limits.ts';
import { compareRisk } from '../contracts/types.ts';
import type {
  PackRuntimeState,
  Platform,
  RiskTier,
  ToolCategory,
  ToolDescriptor,
  ToolSearchHit,
} from '../contracts/types.ts';

export interface CatalogSearchQuery {
  readonly query: string;
  readonly category?: ToolCategory;
  readonly riskMax?: RiskTier;
  readonly limit?: number;
  readonly getState?: (tool: ToolDescriptor) => PackRuntimeState;
  readonly platform?: Platform;
}

const K1 = 1.2;
const B = 0.75;
const PREFIX_FACTOR = 0.5;
const MIN_PREFIX_CHARS = 3;

const FIELD_WEIGHTS = {
  idName: 3.0,
  keywords: 2.5,
  categoryPack: 2.0,
  summary: 1.0,
} as const;

/** Light singularization so plural queries match singular keywords and vice versa. */
function stem(token: string): string {
  if (token.length <= 3) return token;
  if (token.endsWith('ies') && token.length > 4) return `${token.slice(0, -3)}y`;
  if (token.endsWith('sses')) return token.slice(0, -2);
  if (token.endsWith('ss') || token.endsWith('us') || token.endsWith('is')) return token;
  if (token.endsWith('s')) return token.slice(0, -1);
  return token;
}

export function tokenize(text: string): string[] {
  const spaced = text
    .replace(/([a-z0-9])([A-Z])/g, '$1 $2')
    .replace(/([A-Z]+)([A-Z][a-z])/g, '$1 $2')
    .toLowerCase()
    .replace(/[^a-z0-9]+/g, ' ');
  const tokens: string[] = [];
  for (const raw of spaced.split(' ')) {
    if (raw.length > 0) tokens.push(stem(raw));
  }
  return tokens;
}

interface IndexedDoc {
  /** Weighted term frequency per token across all fields. */
  readonly tf: ReadonlyMap<string, number>;
  readonly length: number;
  readonly idLower: string;
}

const docCache = new WeakMap<ToolDescriptor, IndexedDoc>();

function indexDoc(tool: ToolDescriptor): IndexedDoc {
  const cached = docCache.get(tool);
  if (cached) return cached;
  const tf = new Map<string, number>();
  let length = 0;
  const add = (text: string, weight: number): void => {
    for (const token of tokenize(text)) {
      tf.set(token, (tf.get(token) ?? 0) + weight);
      length += weight;
    }
  };
  add(tool.id, FIELD_WEIGHTS.idName);
  add(tool.name, FIELD_WEIGHTS.idName);
  for (const keyword of tool.keywords) add(keyword, FIELD_WEIGHTS.keywords);
  add(tool.category, FIELD_WEIGHTS.categoryPack);
  add(tool.packId, FIELD_WEIGHTS.categoryPack);
  add(tool.summary, FIELD_WEIGHTS.summary);
  const doc: IndexedDoc = { tf, length, idLower: tool.id.toLowerCase() };
  docCache.set(tool, doc);
  return doc;
}

/** Weighted frequency of `term` in `doc`: exact hits count fully, prefix hits at PREFIX_FACTOR. */
function termFrequency(doc: IndexedDoc, term: string): number {
  let freq = doc.tf.get(term) ?? 0;
  if (term.length >= MIN_PREFIX_CHARS) {
    for (const [token, weight] of doc.tf) {
      if (token !== term && token.startsWith(term)) freq += weight * PREFIX_FACTOR;
    }
  }
  return freq;
}

function clampLimit(limit: number | undefined): number {
  if (limit === undefined || !Number.isFinite(limit)) return DEFAULT_SEARCH_LIMIT;
  return Math.min(MAX_SEARCH_LIMIT, Math.max(1, Math.floor(limit)));
}

function exactIdBoost(idLower: string, queryLower: string, queryTokens: readonly string[], idTokens: ReadonlySet<string>): number {
  if (queryLower === idLower) return 100;
  let boost = 0;
  if (queryLower.includes(idLower)) boost += 50;
  else if (queryLower.length >= MIN_PREFIX_CHARS && !queryLower.includes(' ') && idLower.includes(queryLower)) boost += 10;
  if (queryTokens.length > 0 && queryTokens.every((t) => idTokens.has(t))) boost += 5;
  return boost;
}

function byPackRiskName(a: ToolDescriptor, b: ToolDescriptor): number {
  return a.packId.localeCompare(b.packId) || compareRisk(a.risk, b.risk) || a.name.localeCompare(b.name);
}

export function searchCatalog(tools: readonly ToolDescriptor[], query: CatalogSearchQuery): ToolSearchHit[] {
  const limit = clampLimit(query.limit);
  const text = query.query.slice(0, MAX_SEARCH_QUERY_CHARS).trim();
  const candidates = tools.filter(
    (tool) =>
      (query.category === undefined || tool.category === query.category) &&
      (query.riskMax === undefined || compareRisk(tool.risk, query.riskMax) <= 0) &&
      (query.platform === undefined || tool.platforms.includes(query.platform)),
  );
  const stateOf = query.getState ?? ((): PackRuntimeState => 'ready');
  const toHit = (tool: ToolDescriptor, score: number): ToolSearchHit => ({
    id: tool.id,
    packId: tool.packId,
    category: tool.category,
    risk: tool.risk,
    summary: tool.summary,
    state: stateOf(tool),
    score: Math.round(score * 1000) / 1000,
  });

  const queryTokens = [...new Set(tokenize(text))];
  if (text === '' || text === '*' || queryTokens.length === 0) {
    return [...candidates].sort(byPackRiskName).slice(0, limit).map((tool) => toHit(tool, 0));
  }

  const docs = candidates.map(indexDoc);
  const avgLength = docs.reduce((sum, doc) => sum + doc.length, 0) / Math.max(1, docs.length);
  const idf = new Map<string, number>();
  for (const term of queryTokens) {
    const containing = docs.filter((doc) => termFrequency(doc, term) > 0).length;
    idf.set(term, Math.log(1 + (docs.length - containing + 0.5) / (containing + 0.5)));
  }

  const queryLower = text.toLowerCase();
  const scored: Array<{ tool: ToolDescriptor; score: number }> = [];
  candidates.forEach((tool, index) => {
    const doc = docs[index];
    if (!doc) return;
    let score = 0;
    let matched = 0;
    for (const term of queryTokens) {
      const freq = termFrequency(doc, term);
      if (freq === 0) continue;
      matched += 1;
      const norm = freq + K1 * (1 - B + (B * doc.length) / avgLength);
      score += (idf.get(term) ?? 0) * ((freq * (K1 + 1)) / norm);
    }
    if (matched === 0 && !doc.idLower.includes(queryLower)) return;
    score *= 0.5 + (0.5 * matched) / queryTokens.length;
    score += exactIdBoost(doc.idLower, queryLower, queryTokens, new Set(tokenize(tool.id)));
    if (score > 0) scored.push({ tool, score });
  });

  scored.sort((a, b) => b.score - a.score || byPackRiskName(a.tool, b.tool));
  return scored.slice(0, limit).map(({ tool, score }) => toHit(tool, score));
}
