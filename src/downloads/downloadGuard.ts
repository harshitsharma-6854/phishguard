import { isLoopbackAddress, parseDomainStructure } from '@/analysis/domain/publicSuffix';
import type { DownloadRiskRecord, RiskVerdict } from '@/shared/types';
import { getTransportProtocol, isInspectableUrl, parseUrlSafely } from '@/shared/urlUtils';

const HIGH_RISK_EXECUTABLE_EXTENSIONS = new Set([
  'exe',
  'msi',
  'scr',
  'hta',
  'lnk',
  'bat',
  'cmd',
  'vbs',
  'vbe',
  'ps1',
  'jse',
  'wsf',
  'iso',
  'img',
]);

const MASQUERADE_INNER_EXTENSIONS = new Set([
  'pdf',
  'doc',
  'docx',
  'xls',
  'xlsx',
  'ppt',
  'pptx',
  'txt',
  'png',
  'jpg',
  'jpeg',
  'zip',
]);

export interface DownloadInspectionInput {
  id: string;
  filename: string;
  url: string;
  sourceVerdict?: RiskVerdict;
}

export function extractDownloadBasename(rawFilename: string, rawUrl: string): string {
  const cleanName = rawFilename.split(/[/\\]/).pop()?.trim() ?? '';
  if (cleanName) {
    return cleanName;
  }
  const parsed = parseUrlSafely(rawUrl);
  const pathPart = parsed?.pathname.split('/').filter(Boolean).pop() ?? '';
  return pathPart || 'download';
}

export function hasDoubleExtensionMasquerade(basename: string): boolean {
  const parts = basename.toLowerCase().split('.').filter(Boolean);
  if (parts.length < 3) {
    return false;
  }
  const outer = parts[parts.length - 1] ?? '';
  const inner = parts[parts.length - 2] ?? '';
  return HIGH_RISK_EXECUTABLE_EXTENSIONS.has(outer) && MASQUERADE_INNER_EXTENSIONS.has(inner);
}

/**
 * Evaluates Chrome download metadata (filename + source URL host/scheme) without
 * inspecting file contents or modifying files. Returns null when benign.
 */
export function evaluateDownloadRisk(
  input: DownloadInspectionInput,
): DownloadRiskRecord | null {
  if (!isInspectableUrl(input.url)) {
    return null;
  }
  const parsedUrl = parseUrlSafely(input.url);
  if (!parsedUrl) {
    return null;
  }

  const basename = extractDownloadBasename(input.filename, input.url);
  const ext = basename.toLowerCase().split('.').pop() ?? '';
  const isExecutable = HIGH_RISK_EXECUTABLE_EXTENSIONS.has(ext);
  const isMasquerade = hasDoubleExtensionMasquerade(basename);

  const domain = parseDomainStructure(parsedUrl.hostname);
  const hostname = domain.normalizedHostname;
  const protocol = getTransportProtocol(parsedUrl);
  const isLoopback = isLoopbackAddress(hostname);

  const reasons: string[] = [];
  let verdict: RiskVerdict = 'low';

  if (isMasquerade) {
    reasons.push(`Double-extension executable masquerading as document (${basename})`);
    verdict = 'high';
  }

  if (input.sourceVerdict === 'high') {
    reasons.push(
      isExecutable
        ? `Executable (.${ext}) downloaded from a High Risk origin`
        : 'Download initiated from a High Risk / blocklisted origin',
    );
    verdict = 'high';
  }

  if (isExecutable && protocol === 'http' && !isLoopback) {
    reasons.push(`Unencrypted HTTP executable download (.${ext})`);
    if (verdict !== 'high') {
      verdict = 'elevated';
    }
  }

  if (isExecutable && domain.isIpLiteral && !isLoopback) {
    reasons.push(`Executable (.${ext}) downloaded from raw IP host (${hostname})`);
    verdict = 'high';
  }

  if (isExecutable && input.sourceVerdict === 'moderate') {
    reasons.push(`Executable (.${ext}) downloaded from a suspicious origin`);
    if (verdict === 'low') {
      verdict = 'moderate';
    }
  }

  if (reasons.length === 0) {
    return null;
  }

  return {
    id: input.id,
    filename: basename.slice(0, 120),
    hostname,
    protocol,
    verdict,
    reasons,
    evaluatedAt: Date.now(),
  };
}
