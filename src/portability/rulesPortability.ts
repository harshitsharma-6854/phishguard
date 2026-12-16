import type { UserRuleLists } from '@/shared/types';
import { normalizeDomainInput } from '@/shared/urlUtils';

export const RULES_EXPORT_SCHEMA_VERSION = 1;
export const MAX_RULES_IMPORT_BYTES = 512 * 1024;
export const MAX_RULES_IMPORT_ENTRIES = 2000;

export type RulesExportType = 'allowlist' | 'blocklist' | 'combined';

export interface ExportedRuleItem {
  ruleType: 'allowlist' | 'blocklist';
  domain: string;
  note?: string;
  createdAt?: string;
}

export interface RulesExportBundle {
  schemaVersion: 1;
  exportedAt: string;
  exportType: RulesExportType;
  rules: ExportedRuleItem[];
}

export interface RulesImportPreview {
  valid: boolean;
  error?: string;
  schemaVersion?: number;
  exportType?: string;
  totalEntries: number;
  validCount: number;
  invalidCount: number;
  duplicateCount: number;
  skippedCount: number;
  parsedRules: UserRuleLists;
  invalidSamples: string[];
}

const DANGEROUS_SCHEME_REGEX = /^\s*(?:javascript|data|vbscript|file):/i;

export function exportRulesBundle(
  rules: UserRuleLists,
  exportType: RulesExportType = 'combined',
): RulesExportBundle {
  const exportedAt = new Date().toISOString();
  const items: ExportedRuleItem[] = [];

  if (exportType === 'allowlist' || exportType === 'combined') {
    for (const domain of rules.allowlist) {
      const normalized = normalizeDomainInput(domain);
      if (normalized) {
        items.push({
          ruleType: 'allowlist',
          domain: normalized,
          createdAt: exportedAt,
        });
      }
    }
  }

  if (exportType === 'blocklist' || exportType === 'combined') {
    for (const domain of rules.blocklist) {
      const normalized = normalizeDomainInput(domain);
      if (normalized) {
        items.push({
          ruleType: 'blocklist',
          domain: normalized,
          createdAt: exportedAt,
        });
      }
    }
  }

  return {
    schemaVersion: RULES_EXPORT_SCHEMA_VERSION,
    exportedAt,
    exportType,
    rules: items,
  };
}

export function serializeRulesExport(
  rules: UserRuleLists,
  exportType: RulesExportType = 'combined',
): string {
  return JSON.stringify(exportRulesBundle(rules, exportType), null, 2);
}

export function previewRulesImport(
  rawJson: string,
  existingRules: UserRuleLists,
  options: {
    expectedType?: RulesExportType;
    mode?: 'merge' | 'replace';
    maxBytes?: number;
    maxEntries?: number;
  } = {},
): RulesImportPreview {
  const maxBytes = options.maxBytes ?? MAX_RULES_IMPORT_BYTES;
  const maxEntries = options.maxEntries ?? MAX_RULES_IMPORT_ENTRIES;
  const mode = options.mode ?? 'merge';
  const expectedType = options.expectedType ?? 'combined';

  if (typeof rawJson !== 'string' || !rawJson.trim()) {
    return emptyInvalidPreview('Import file is empty.');
  }
  if (rawJson.length > maxBytes) {
    return emptyInvalidPreview(
      `Import file exceeds maximum allowed size (${Math.round(maxBytes / 1024)} KB).`,
    );
  }

  let parsed: unknown;
  try {
    parsed = JSON.parse(rawJson);
  } catch {
    return emptyInvalidPreview('Invalid JSON syntax.');
  }

  if (typeof parsed !== 'object' || parsed === null || Array.isArray(parsed)) {
    return emptyInvalidPreview('Root JSON value must be an object.');
  }

  const record = parsed as Record<string, unknown>;
  if (record.schemaVersion !== RULES_EXPORT_SCHEMA_VERSION) {
    return emptyInvalidPreview(
      `Unsupported schema version (${String(record.schemaVersion ?? 'missing')}). Expected schemaVersion ${RULES_EXPORT_SCHEMA_VERSION}.`,
    );
  }

  if (!Array.isArray(record.rules)) {
    return emptyInvalidPreview('Missing "rules" array in import payload.');
  }

  if (record.rules.length > maxEntries) {
    return emptyInvalidPreview(
      `Import contains ${record.rules.length} entries, exceeding the ${maxEntries}-entry safety limit.`,
    );
  }

  const existingAllow = new Set(existingRules.allowlist.map((d) => d.toLowerCase()));
  const existingBlock = new Set(existingRules.blocklist.map((d) => d.toLowerCase()));
  const importAllow = new Set<string>();
  const importBlock = new Set<string>();

  let validCount = 0;
  let invalidCount = 0;
  let duplicateCount = 0;
  let skippedCount = 0;
  const invalidSamples: string[] = [];

  for (const item of record.rules) {
    if (typeof item !== 'object' || item === null) {
      invalidCount += 1;
      continue;
    }

    const entry = item as Record<string, unknown>;
    const ruleType = entry.ruleType;
    const rawDomain = typeof entry.domain === 'string' ? entry.domain.trim() : '';

    if (ruleType !== 'allowlist' && ruleType !== 'blocklist') {
      invalidCount += 1;
      if (invalidSamples.length < 5) {
        invalidSamples.push(rawDomain || '<invalid ruleType>');
      }
      continue;
    }

    if (expectedType !== 'combined' && ruleType !== expectedType) {
      skippedCount += 1;
      continue;
    }

    if (!rawDomain || DANGEROUS_SCHEME_REGEX.test(rawDomain)) {
      invalidCount += 1;
      if (invalidSamples.length < 5) {
        invalidSamples.push(rawDomain || '<empty>');
      }
      continue;
    }

    const normalizedDomain = normalizeDomainInput(rawDomain);
    if (!normalizedDomain) {
      invalidCount += 1;
      if (invalidSamples.length < 5) {
        invalidSamples.push(rawDomain.slice(0, 60));
      }
      continue;
    }

    const targetSet = ruleType === 'allowlist' ? importAllow : importBlock;
    const otherImportSet = ruleType === 'allowlist' ? importBlock : importAllow;
    const existingSameSet = ruleType === 'allowlist' ? existingAllow : existingBlock;

    if (targetSet.has(normalizedDomain)) {
      duplicateCount += 1;
      continue;
    }

    if (mode === 'merge' && existingSameSet.has(normalizedDomain)) {
      duplicateCount += 1;
      continue;
    }

    otherImportSet.delete(normalizedDomain);
    targetSet.add(normalizedDomain);
    validCount += 1;
  }

  return {
    valid: true,
    schemaVersion: RULES_EXPORT_SCHEMA_VERSION,
    exportType: typeof record.exportType === 'string' ? record.exportType : 'combined',
    totalEntries: record.rules.length,
    validCount,
    invalidCount,
    duplicateCount,
    skippedCount,
    parsedRules: {
      allowlist: Array.from(importAllow),
      blocklist: Array.from(importBlock),
    },
    invalidSamples,
  };
}

export function mergeUserRules(
  existing: UserRuleLists,
  imported: UserRuleLists,
): { merged: UserRuleLists; addedCount: number } {
  const allowSet = new Set(existing.allowlist);
  const blockSet = new Set(existing.blocklist);
  let addedCount = 0;

  for (const domain of imported.allowlist) {
    blockSet.delete(domain);
    if (!allowSet.has(domain)) {
      allowSet.add(domain);
      addedCount += 1;
    }
  }

  for (const domain of imported.blocklist) {
    allowSet.delete(domain);
    if (!blockSet.has(domain)) {
      blockSet.add(domain);
      addedCount += 1;
    }
  }

  return {
    merged: {
      allowlist: Array.from(allowSet),
      blocklist: Array.from(blockSet),
    },
    addedCount,
  };
}

function emptyInvalidPreview(error: string): RulesImportPreview {
  return {
    valid: false,
    error,
    totalEntries: 0,
    validCount: 0,
    invalidCount: 0,
    duplicateCount: 0,
    skippedCount: 0,
    parsedRules: { allowlist: [], blocklist: [] },
    invalidSamples: [],
  };
}
