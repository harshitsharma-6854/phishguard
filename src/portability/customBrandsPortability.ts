import {
  MAX_CUSTOM_BRANDS,
  validateCustomBrandDraft,
} from '@/analysis/brand/customBrands';
import type { CustomBrandEntry } from '@/shared/types';

export const CUSTOM_BRANDS_EXPORT_SCHEMA_VERSION = 1;
export const MAX_CUSTOM_BRANDS_IMPORT_BYTES = 256 * 1024;
export const MAX_CUSTOM_BRANDS_IMPORT_ENTRIES = MAX_CUSTOM_BRANDS;

export interface ExportedCustomBrandItem {
  brandName: string;
  officialDomain: string;
  commonVariants: string[];
  aliases: string[];
  description?: string;
  enabled: boolean;
  createdAt: string;
  updatedAt: string;
}

export interface CustomBrandsExportBundle {
  schemaVersion: 1;
  exportedAt: string;
  exportType: 'custom-brands';
  brands: ExportedCustomBrandItem[];
}

export interface CustomBrandsImportPreview {
  valid: boolean;
  error?: string;
  schemaVersion?: number;
  totalEntries: number;
  validCount: number;
  invalidCount: number;
  duplicateCount: number;
  existingMatchCount: number;
  skippedCount: number;
  parsedBrands: CustomBrandEntry[];
  invalidSamples: string[];
}

export function exportCustomBrandsBundle(
  brands: CustomBrandEntry[],
): CustomBrandsExportBundle {
  return {
    schemaVersion: CUSTOM_BRANDS_EXPORT_SCHEMA_VERSION,
    exportedAt: new Date().toISOString(),
    exportType: 'custom-brands',
    brands: brands.map((item) => ({
      brandName: item.brandName,
      officialDomain: item.officialDomain,
      commonVariants: [...item.commonVariants],
      aliases: [...item.aliases],
      ...(item.description ? { description: item.description } : {}),
      enabled: item.enabled,
      createdAt: new Date(item.createdAt).toISOString(),
      updatedAt: new Date(item.updatedAt).toISOString(),
    })),
  };
}

export function serializeCustomBrandsExport(brands: CustomBrandEntry[]): string {
  return JSON.stringify(exportCustomBrandsBundle(brands), null, 2);
}

function emptyPreview(error: string): CustomBrandsImportPreview {
  return {
    valid: false,
    error,
    totalEntries: 0,
    validCount: 0,
    invalidCount: 0,
    duplicateCount: 0,
    existingMatchCount: 0,
    skippedCount: 0,
    parsedBrands: [],
    invalidSamples: [],
  };
}

export function previewCustomBrandsImport(
  rawJson: string,
  existingBrands: CustomBrandEntry[],
  options: {
    mode?: 'merge' | 'replace';
    maxBytes?: number;
    maxEntries?: number;
  } = {},
): CustomBrandsImportPreview {
  const maxBytes = options.maxBytes ?? MAX_CUSTOM_BRANDS_IMPORT_BYTES;
  const maxEntries = options.maxEntries ?? MAX_CUSTOM_BRANDS_IMPORT_ENTRIES;
  const mode = options.mode ?? 'merge';

  if (typeof rawJson !== 'string' || !rawJson.trim()) {
    return emptyPreview('Select or paste a JSON custom brands export file.');
  }

  const byteSize = new TextEncoder().encode(rawJson).length;
  if (byteSize > maxBytes) {
    return emptyPreview(
      `Import file (${Math.round(byteSize / 1024)} KB) exceeds the ${Math.round(maxBytes / 1024)} KB safety limit.`,
    );
  }

  let parsed: unknown;
  try {
    parsed = JSON.parse(rawJson);
  } catch {
    return emptyPreview('Invalid JSON format. Unable to parse custom brands file.');
  }

  if (typeof parsed !== 'object' || parsed === null || Array.isArray(parsed)) {
    return emptyPreview('Root JSON value must be a versioned PhishGuard custom brands bundle.');
  }

  const root = parsed as Record<string, unknown>;
  if (root.schemaVersion !== CUSTOM_BRANDS_EXPORT_SCHEMA_VERSION) {
    return emptyPreview(
      `Unsupported schemaVersion "${String(root.schemaVersion ?? 'missing')}". Expected version ${CUSTOM_BRANDS_EXPORT_SCHEMA_VERSION}.`,
    );
  }

  if (root.exportType !== 'custom-brands') {
    return emptyPreview(
      `Unexpected exportType "${String(root.exportType ?? 'missing')}". Expected "custom-brands".`,
    );
  }

  if (!Array.isArray(root.brands)) {
    return emptyPreview('Missing "brands" array in export payload.');
  }

  if (root.brands.length > maxEntries) {
    return emptyPreview(
      `Import contains ${root.brands.length} entries, exceeding the maximum allowed ${maxEntries} custom brands.`,
    );
  }

  const now = Date.now();
  const workingAccepted: CustomBrandEntry[] = [];
  const invalidSamples: string[] = [];
  let invalidCount = 0;
  let duplicateCount = 0;
  let existingMatchCount = 0;
  let skippedCount = 0;

  for (const rawItem of root.brands) {
    if (typeof rawItem !== 'object' || rawItem === null || Array.isArray(rawItem)) {
      invalidCount += 1;
      if (invalidSamples.length < 5) {
        invalidSamples.push('(non-object entry)');
      }
      continue;
    }

    const item = rawItem as Record<string, unknown>;
    if (
      typeof item.brandName !== 'string' ||
      typeof item.officialDomain !== 'string'
    ) {
      invalidCount += 1;
      if (invalidSamples.length < 5) {
        invalidSamples.push(String(item.officialDomain ?? item.brandName ?? '(missing fields)'));
      }
      continue;
    }

    const commonVariants = Array.isArray(item.commonVariants)
      ? item.commonVariants.filter((v): v is string => typeof v === 'string')
      : [];
    const aliases = Array.isArray(item.aliases)
      ? item.aliases.filter((v): v is string => typeof v === 'string')
      : [];
    const description =
      typeof item.description === 'string' ? item.description : undefined;
    const enabled = typeof item.enabled === 'boolean' ? item.enabled : true;

    const validation = validateCustomBrandDraft(
      {
        brandName: item.brandName,
        officialDomain: item.officialDomain,
        commonVariants,
        aliases,
        description,
        enabled,
      },
      workingAccepted,
      now,
    );

    if (!validation.valid || !validation.entry) {
      // Check if duplicate inside import file vs genuinely invalid format
      if (validation.error?.includes('already exists')) {
        duplicateCount += 1;
      } else {
        invalidCount += 1;
        if (invalidSamples.length < 5) {
          invalidSamples.push(`${item.brandName} (${item.officialDomain})`);
        }
      }
      continue;
    }

    const entry = validation.entry;
    if (typeof item.createdAt === 'string') {
      const parsedCreated = Date.parse(item.createdAt);
      if (Number.isFinite(parsedCreated) && parsedCreated > 0) {
        entry.createdAt = parsedCreated;
      }
    }

    const matchesExisting = existingBrands.some(
      (existing) =>
        existing.officialDomain === entry.officialDomain ||
        existing.brandName.toLowerCase() === entry.brandName.toLowerCase(),
    );

    if (matchesExisting && mode === 'merge') {
      existingMatchCount += 1;
    }

    workingAccepted.push(entry);
  }

  if (mode === 'merge') {
    const projectedTotal = existingBrands.length + (workingAccepted.length - existingMatchCount);
    if (projectedTotal > MAX_CUSTOM_BRANDS) {
      const overflow = projectedTotal - MAX_CUSTOM_BRANDS;
      skippedCount += overflow;
    }
  }

  return {
    valid: workingAccepted.length > 0,
    error:
      workingAccepted.length === 0
        ? 'No valid custom brand entries found in the import file.'
        : undefined,
    schemaVersion: CUSTOM_BRANDS_EXPORT_SCHEMA_VERSION,
    totalEntries: root.brands.length,
    validCount: workingAccepted.length,
    invalidCount,
    duplicateCount,
    existingMatchCount,
    skippedCount,
    parsedBrands: workingAccepted,
    invalidSamples,
  };
}
