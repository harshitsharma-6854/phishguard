import type {
  DetectionSignal,
  ExtensionSettings,
  RiskVerdict,
  ScanHistoryEntry,
  TransportProtocol,
} from '@/shared/types';
import { isInspectableUrl, parseUrlSafely, sanitizeUrlForPrivacy } from '@/shared/urlUtils';

export const AUDIT_EXPORT_SCHEMA_VERSION = 1;
export const MAX_AUDIT_IMPORT_BYTES = 2 * 1024 * 1024;
export const MAX_AUDIT_IMPORT_RECORDS = 500;

const MIN_PLAUSIBLE_TIMESTAMP = Date.UTC(2020, 0, 1);
const VALID_VERDICTS = new Set<RiskVerdict>([
  'not_evaluated',
  'low',
  'moderate',
  'elevated',
  'high',
]);
const VALID_PROTOCOLS = new Set<TransportProtocol>(['https', 'http', 'other']);
const VALID_CATEGORIES = new Set<DetectionSignal['category']>([
  'url',
  'domain',
  'brand',
  'threat-intel',
  'dom-structure',
]);
const VALID_SEVERITIES = new Set<DetectionSignal['severity']>([
  'info',
  'low',
  'medium',
  'high',
]);

export interface AuditLogExportBundle {
  schemaVersion: 1;
  exportedAt: string;
  privacy: {
    anonymizedOriginOnly: boolean;
    queryParametersStripped: boolean;
  };
  records: ScanHistoryEntry[];
}

export interface AuditLogImportPreview {
  valid: boolean;
  error?: string;
  totalEntries: number;
  validCount: number;
  invalidCount: number;
  duplicateCount: number;
  recordsToImport: ScanHistoryEntry[];
}

export function sanitizeAssessmentForExport(
  entry: ScanHistoryEntry,
  settings: Pick<ExtensionSettings, 'anonymizeLocalHistoryUrl' | 'stripQueryParams'>,
): ScanHistoryEntry {
  const parsed = parseUrlSafely(entry.url) ?? parseUrlSafely(entry.origin);
  const safeOrigin = parsed ? parsed.origin : entry.origin;
  const sanitizedUrl = settings.anonymizeLocalHistoryUrl
    ? safeOrigin
    : sanitizeUrlForPrivacy(parsed?.toString() ?? entry.url, true);

  return {
    ...entry,
    tabId: undefined,
    url: sanitizedUrl,
    origin: safeOrigin,
    urlMetadata: entry.urlMetadata
      ? {
          ...entry.urlMetadata,
          pathname: settings.anonymizeLocalHistoryUrl ? '/' : entry.urlMetadata.pathname,
          queryParametersStripped: true,
        }
      : undefined,
  };
}

export function exportAuditLogBundle(
  history: ScanHistoryEntry[],
  settings: Pick<ExtensionSettings, 'anonymizeLocalHistoryUrl' | 'stripQueryParams'>,
): AuditLogExportBundle {
  return {
    schemaVersion: AUDIT_EXPORT_SCHEMA_VERSION,
    exportedAt: new Date().toISOString(),
    privacy: {
      anonymizedOriginOnly: settings.anonymizeLocalHistoryUrl,
      queryParametersStripped: true,
    },
    records: history.map((entry) => sanitizeAssessmentForExport(entry, settings)),
  };
}

export function serializeAuditLogJson(
  history: ScanHistoryEntry[],
  settings: Pick<ExtensionSettings, 'anonymizeLocalHistoryUrl' | 'stripQueryParams'>,
): string {
  return JSON.stringify(exportAuditLogBundle(history, settings), null, 2);
}

export function serializeAuditLogCsv(
  history: ScanHistoryEntry[],
  settings: Pick<ExtensionSettings, 'anonymizeLocalHistoryUrl' | 'stripQueryParams'>,
): string {
  const header = [
    'id',
    'evaluatedAt',
    'hostname',
    'url',
    'protocol',
    'verdict',
    'score',
    'confidence',
    'signalCount',
    'summary',
  ].join(',');

  const rows = history.map((raw) => {
    const entry = sanitizeAssessmentForExport(raw, settings);
    return [
      escapeCsvCell(entry.id),
      escapeCsvCell(new Date(entry.evaluatedAt).toISOString()),
      escapeCsvCell(entry.hostname),
      escapeCsvCell(entry.url),
      escapeCsvCell(entry.protocol),
      escapeCsvCell(entry.verdict),
      escapeCsvCell(entry.score === null ? 'not_evaluated' : String(entry.score)),
      escapeCsvCell(
        entry.confidence === null || entry.confidence === undefined
          ? 'N/A'
          : String(entry.confidence),
      ),
      escapeCsvCell(String(entry.signals.length)),
      escapeCsvCell(entry.summary),
    ].join(',');
  });

  return [header, ...rows].join('\n');
}

function escapeCsvCell(value: string): string {
  const clean = value.replace(/[\r\n]+/g, ' ');
  // Guard against spreadsheet formula injection (=, +, -, @, leading tab/whitespace)
  const neutralized = /^[\s\t]*[=+\-@\t]/.test(clean) ? `'${clean}` : clean;
  return `"${neutralized.replace(/"/g, '""')}"`;
}

export function computeAuditFingerprint(entry: {
  hostname: string;
  url: string;
  evaluatedAt: number;
  verdict: RiskVerdict;
}): string {
  return `${entry.hostname.toLowerCase()}|${entry.url}|${entry.evaluatedAt}|${entry.verdict}`;
}

export function previewAuditLogImport(
  rawJson: string,
  existingHistory: ScanHistoryEntry[],
  options: { maxBytes?: number; maxRecords?: number; now?: number } = {},
): AuditLogImportPreview {
  const maxBytes = options.maxBytes ?? MAX_AUDIT_IMPORT_BYTES;
  const maxRecords = options.maxRecords ?? MAX_AUDIT_IMPORT_RECORDS;
  const now = options.now ?? Date.now();

  if (typeof rawJson !== 'string' || !rawJson.trim()) {
    return invalidAuditPreview('Import file is empty.');
  }
  const byteLength = new TextEncoder().encode(rawJson).length;
  if (byteLength > maxBytes) {
    return invalidAuditPreview(
      `Audit log exceeds maximum allowed size (${Math.round(maxBytes / 1024)} KB).`,
    );
  }

  let parsed: unknown;
  try {
    parsed = JSON.parse(rawJson);
  } catch {
    return invalidAuditPreview('Invalid JSON syntax.');
  }

  if (typeof parsed !== 'object' || parsed === null || Array.isArray(parsed)) {
    return invalidAuditPreview('Root JSON value must be an object.');
  }

  const root = parsed as Record<string, unknown>;
  if (root.schemaVersion !== AUDIT_EXPORT_SCHEMA_VERSION) {
    return invalidAuditPreview(
      `Unsupported schema version (${String(root.schemaVersion ?? 'missing')}). Expected ${AUDIT_EXPORT_SCHEMA_VERSION}.`,
    );
  }

  if (!Array.isArray(root.records)) {
    return invalidAuditPreview('Missing "records" array in audit log backup.');
  }

  if (root.records.length > maxRecords) {
    return invalidAuditPreview(
      `Backup contains ${root.records.length} records, exceeding the ${maxRecords}-record safety limit.`,
    );
  }

  const seenIds = new Set(existingHistory.map((item) => item.id));
  const seenFingerprints = new Set(
    existingHistory.map((item) => computeAuditFingerprint(item)),
  );

  const recordsToImport: ScanHistoryEntry[] = [];
  let validCount = 0;
  let invalidCount = 0;
  let duplicateCount = 0;

  for (const item of root.records) {
    const validated = validateImportedRecord(item, now);
    if (!validated) {
      invalidCount += 1;
      continue;
    }

    const fingerprint = computeAuditFingerprint(validated);
    if (seenIds.has(validated.id) || seenFingerprints.has(fingerprint)) {
      duplicateCount += 1;
      continue;
    }

    seenIds.add(validated.id);
    seenFingerprints.add(fingerprint);
    recordsToImport.push(validated);
    validCount += 1;
  }

  return {
    valid: true,
    totalEntries: root.records.length,
    validCount,
    invalidCount,
    duplicateCount,
    recordsToImport,
  };
}

function validateImportedRecord(raw: unknown, nowMs: number): ScanHistoryEntry | null {
  if (typeof raw !== 'object' || raw === null) {
    return null;
  }
  const r = raw as Record<string, unknown>;

  if (typeof r.id !== 'string' || !r.id.trim() || r.id.length > 120) {
    return null;
  }
  if (typeof r.url !== 'string' || !isInspectableUrl(r.url)) {
    return null;
  }
  const parsedUrl = parseUrlSafely(r.url);
  if (!parsedUrl) {
    return null;
  }

  if (
    typeof r.evaluatedAt !== 'number' ||
    !Number.isFinite(r.evaluatedAt) ||
    r.evaluatedAt < MIN_PLAUSIBLE_TIMESTAMP ||
    r.evaluatedAt > nowMs + 86_400_000
  ) {
    return null;
  }

  if (typeof r.verdict !== 'string' || !VALID_VERDICTS.has(r.verdict as RiskVerdict)) {
    return null;
  }

  const scoreValid =
    r.score === null ||
    (typeof r.score === 'number' &&
      Number.isFinite(r.score) &&
      r.score >= 0 &&
      r.score <= 100);
  if (!scoreValid) {
    return null;
  }

  const confidenceValid =
    r.confidence === undefined ||
    r.confidence === null ||
    (typeof r.confidence === 'number' &&
      Number.isFinite(r.confidence) &&
      r.confidence >= 0 &&
      r.confidence <= 100);
  if (!confidenceValid) {
    return null;
  }

  if (!Array.isArray(r.signals)) {
    return null;
  }

  const sanitizedSignals: DetectionSignal[] = [];
  for (const sig of r.signals.slice(0, 50)) {
    if (typeof sig !== 'object' || sig === null) {
      return null;
    }
    const s = sig as Record<string, unknown>;
    if (
      typeof s.id !== 'string' ||
      typeof s.title !== 'string' ||
      typeof s.explanation !== 'string' ||
      typeof s.category !== 'string' ||
      !VALID_CATEGORIES.has(s.category as DetectionSignal['category']) ||
      typeof s.severity !== 'string' ||
      !VALID_SEVERITIES.has(s.severity as DetectionSignal['severity']) ||
      typeof s.weight !== 'number' ||
      typeof s.scoreImpact !== 'number'
    ) {
      return null;
    }

    sanitizedSignals.push({
      id: s.id.slice(0, 80),
      moduleId:
        typeof s.moduleId === 'string'
          ? (s.moduleId as DetectionSignal['moduleId'])
          : 'url-analysis',
      category: s.category as DetectionSignal['category'],
      severity: s.severity as DetectionSignal['severity'],
      weight: Math.min(1, Math.max(0, s.weight)),
      scoreImpact: Math.min(100, Math.max(0, s.scoreImpact)),
      confidence:
        typeof s.confidence === 'number' && Number.isFinite(s.confidence)
          ? Math.min(100, Math.max(0, s.confidence))
          : undefined,
      dedupeKey: typeof s.dedupeKey === 'string' ? s.dedupeKey.slice(0, 80) : undefined,
      title: s.title.slice(0, 200),
      explanation: s.explanation.slice(0, 500),
    });
  }

  const sanitizedUrl = sanitizeUrlForPrivacy(parsedUrl.toString(), true);
  const hostname =
    typeof r.hostname === 'string' && r.hostname.trim()
      ? r.hostname.trim().toLowerCase().slice(0, 253)
      : parsedUrl.hostname.toLowerCase();

  const protocol: TransportProtocol =
    typeof r.protocol === 'string' && VALID_PROTOCOLS.has(r.protocol as TransportProtocol)
      ? (r.protocol as TransportProtocol)
      : parsedUrl.protocol === 'https:'
        ? 'https'
        : 'http';

  return {
    id: r.id.trim(),
    url: sanitizedUrl,
    origin: parsedUrl.origin,
    hostname,
    protocol,
    evaluatedAt: r.evaluatedAt,
    assessmentState:
      r.verdict === 'not_evaluated' ? 'not_evaluated' : 'evaluated',
    verdict: r.verdict as RiskVerdict,
    score: r.score === null ? null : Math.round(r.score as number),
    confidence:
      typeof r.confidence === 'number' ? Math.round(r.confidence) : null,
    summary:
      typeof r.summary === 'string'
        ? r.summary.slice(0, 400)
        : 'Imported historical scan record.',
    signals: sanitizedSignals,
    contributions: Array.isArray(r.contributions) ? r.contributions.slice(0, 50) : [],
    moduleSummaries: Array.isArray(r.moduleSummaries)
      ? r.moduleSummaries.slice(0, 12)
      : [],
    pageSignals: null,
    threatIntelResults: Array.isArray(r.threatIntelResults)
      ? r.threatIntelResults.slice(0, 10)
      : undefined,
    limitations: Array.isArray(r.limitations)
      ? r.limitations.filter((l): l is string => typeof l === 'string').slice(0, 10)
      : ['Imported historical audit record.'],
    importedHistorical: true,
  };
}

function invalidAuditPreview(error: string): AuditLogImportPreview {
  return {
    valid: false,
    error,
    totalEntries: 0,
    validCount: 0,
    invalidCount: 0,
    duplicateCount: 0,
    recordsToImport: [],
  };
}
