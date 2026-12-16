import { parseDomainStructure } from '@/analysis/domain/publicSuffix';
import type { CustomBrandEntry } from '@/shared/types';
import type { BrandCatalogEntry } from './types';

export const MAX_CUSTOM_BRANDS = 50;
export const MAX_BRAND_NAME_LENGTH = 60;
export const MAX_BRAND_DESCRIPTION_LENGTH = 180;
export const MAX_VARIANTS_PER_BRAND = 10;
export const MAX_ALIASES_PER_BRAND = 10;

const UNSAFE_SCHEME_PATTERN = /^(javascript|data|vbscript|file|blob):/i;
const SAFE_ALIAS_PATTERN = /^[a-z0-9][a-z0-9-]{1,39}$/;

export interface CustomBrandDraft {
  id?: string;
  brandName: string;
  officialDomain: string;
  commonVariants?: string[];
  aliases?: string[];
  description?: string;
  enabled?: boolean;
}

export interface CustomBrandValidationResult {
  valid: boolean;
  entry?: CustomBrandEntry;
  error?: string;
}

/**
 * Normalizes a brand domain (including Unicode IDNs) into canonical lowercase ASCII
 * via WHATWG URL parsing. Rejects empty values, IP literals, unsafe URI schemes,
 * explicit path/query payloads, and single-label hostnames.
 */
export function normalizeCustomBrandDomain(rawValue: string): string | null {
  const trimmed = rawValue.trim();
  if (!trimmed || UNSAFE_SCHEME_PATTERN.test(trimmed)) {
    return null;
  }

  // Reject HTML/script characters immediately.
  if (/[<>\s"'`\\]/.test(trimmed)) {
    return null;
  }

  // Reject explicit non-HTTP(S) schemes like ftp:// or mailto:.
  const explicitSchemeMatch = trimmed.match(/^([a-z][a-z0-9+.-]*):/i);
  const matchedScheme = explicitSchemeMatch?.[1]?.toLowerCase();
  if (matchedScheme && matchedScheme !== 'http' && matchedScheme !== 'https') {
    return null;
  }

  const candidateUrl = /^https?:\/\//i.test(trimmed)
    ? trimmed
    : `https://${trimmed}`;

  let parsed: URL;
  try {
    parsed = new URL(candidateUrl);
  } catch {
    return null;
  }

  if (parsed.protocol !== 'http:' && parsed.protocol !== 'https:') {
    return null;
  }

  if (parsed.username || parsed.password || parsed.port) {
    return null;
  }

  if ((parsed.pathname && parsed.pathname !== '/') || parsed.search || parsed.hash) {
    return null;
  }

  const asciiHost = parsed.hostname.toLowerCase().replace(/\.+$/, '');
  if (!asciiHost || asciiHost.length > 253 || !asciiHost.includes('.')) {
    return null;
  }

  const structure = parseDomainStructure(asciiHost);
  if (!structure.normalizedHostname || structure.isIpLiteral) {
    return null;
  }

  // Validate individual ASCII DNS labels after IDN Punycode conversion.
  const labels = asciiHost.split('.');
  const allLabelsValid = labels.every(
    (label) =>
      label.length >= 1 &&
      label.length <= 63 &&
      /^[a-z0-9](?:[a-z0-9-]*[a-z0-9])?$/.test(label),
  );
  if (!allLabelsValid) {
    return null;
  }

  return asciiHost;
}

export function normalizeBrandAlias(rawAlias: string): string | null {
  const cleaned = rawAlias
    .trim()
    .toLowerCase()
    .replace(/[^a-z0-9-]/g, '')
    .replace(/^-+|-+$/g, '');
  if (!SAFE_ALIAS_PATTERN.test(cleaned)) {
    return null;
  }
  return cleaned;
}

function sanitizeText(raw: string, maxLength: number): string {
  return raw.replace(/[\u0000-\u001f\u007f<>]/g, '').trim().slice(0, maxLength);
}

export function deriveDefaultAlias(brandName: string, officialDomain: string): string | null {
  const fromBrand = normalizeBrandAlias(brandName);
  if (fromBrand) {
    return fromBrand;
  }
  const sld = officialDomain.split('.')[0] ?? '';
  return normalizeBrandAlias(sld);
}

export function generateCustomBrandId(officialDomain: string): string {
  const slug = officialDomain
    .replace(/[^a-z0-9]+/g, '-')
    .replace(/^-+|-+$/g, '')
    .slice(0, 28);
  const randomSuffix = Math.random().toString(36).slice(2, 8);
  return `${slug || 'brand'}-${randomSuffix}`;
}

/**
 * Validates and normalizes a CustomBrandDraft against existing custom entries.
 */
export function validateCustomBrandDraft(
  draft: CustomBrandDraft,
  existingBrands: CustomBrandEntry[],
  now = Date.now(),
): CustomBrandValidationResult {
  const brandName = sanitizeText(draft.brandName ?? '', MAX_BRAND_NAME_LENGTH);
  if (brandName.length < 2) {
    return {
      valid: false,
      error: 'Brand name must be at least 2 characters.',
    };
  }

  const officialDomain = normalizeCustomBrandDomain(draft.officialDomain ?? '');
  if (!officialDomain) {
    return {
      valid: false,
      error:
        'Enter a valid official domain name (e.g., acme-bank.com). IP addresses, paths, and unsafe URL schemes are rejected.',
    };
  }

  const existingMatch = draft.id
    ? existingBrands.find((item) => item.id === draft.id)
    : undefined;

  if (!existingMatch && existingBrands.length >= MAX_CUSTOM_BRANDS) {
    return {
      valid: false,
      error: `Maximum limit of ${MAX_CUSTOM_BRANDS} custom protected brands reached.`,
    };
  }

  const duplicateNameOrDomain = existingBrands.find((item) => {
    if (existingMatch && item.id === existingMatch.id) {
      return false;
    }
    return (
      item.officialDomain === officialDomain ||
      item.brandName.toLowerCase() === brandName.toLowerCase()
    );
  });

  if (duplicateNameOrDomain) {
    return {
      valid: false,
      error: `A custom brand for "${duplicateNameOrDomain.brandName}" (${duplicateNameOrDomain.officialDomain}) already exists.`,
    };
  }

  const variantsRaw = Array.isArray(draft.commonVariants) ? draft.commonVariants : [];
  if (variantsRaw.length > MAX_VARIANTS_PER_BRAND) {
    return {
      valid: false,
      error: `At most ${MAX_VARIANTS_PER_BRAND} legitimate variant domains are allowed per brand.`,
    };
  }

  const normalizedVariants: string[] = [];
  for (const rawVariant of variantsRaw) {
    const trimmedVariant = rawVariant.trim();
    if (!trimmedVariant) {
      continue;
    }
    const normalized = normalizeCustomBrandDomain(trimmedVariant);
    if (!normalized) {
      return {
        valid: false,
        error: `Invalid variant domain "${trimmedVariant}". Variant domains must be valid DNS hostnames without paths or IPs.`,
      };
    }
    if (normalized !== officialDomain && !normalizedVariants.includes(normalized)) {
      normalizedVariants.push(normalized);
    }
  }

  const aliasesRaw = Array.isArray(draft.aliases) ? draft.aliases : [];
  if (aliasesRaw.length > MAX_ALIASES_PER_BRAND) {
    return {
      valid: false,
      error: `At most ${MAX_ALIASES_PER_BRAND} aliases are allowed per brand.`,
    };
  }

  const normalizedAliases: string[] = [];
  for (const rawAlias of aliasesRaw) {
    const trimmedAlias = rawAlias.trim();
    if (!trimmedAlias) {
      continue;
    }
    const normalized = normalizeBrandAlias(trimmedAlias);
    if (!normalized) {
      return {
        valid: false,
        error: `Invalid brand alias "${trimmedAlias}". Aliases must be 2–40 lowercase letters, digits, or hyphens.`,
      };
    }
    if (!normalizedAliases.includes(normalized)) {
      normalizedAliases.push(normalized);
    }
  }

  if (normalizedAliases.length === 0) {
    const fallbackAlias = deriveDefaultAlias(brandName, officialDomain);
    if (fallbackAlias) {
      normalizedAliases.push(fallbackAlias);
    }
  }

  const description = draft.description
    ? sanitizeText(draft.description, MAX_BRAND_DESCRIPTION_LENGTH)
    : undefined;

  const entry: CustomBrandEntry = {
    id: existingMatch?.id ?? generateCustomBrandId(officialDomain),
    brandName,
    officialDomain,
    commonVariants: normalizedVariants,
    aliases: normalizedAliases,
    ...(description ? { description } : {}),
    enabled: draft.enabled ?? existingMatch?.enabled ?? true,
    createdAt: existingMatch?.createdAt ?? now,
    updatedAt: now,
  };

  return { valid: true, entry };
}

/**
 * Converts enabled CustomBrandEntry records into BrandCatalogEntry records
 * without mutating CURATED_BRAND_CATALOG.
 */
export function toCustomBrandCatalogEntries(
  customBrands: CustomBrandEntry[],
): BrandCatalogEntry[] {
  return customBrands
    .filter((entry) => entry.enabled)
    .map((entry) => {
      const derivedAlias = deriveDefaultAlias(entry.brandName, entry.officialDomain);
      const aliases = [...entry.aliases];
      if (derivedAlias && !aliases.includes(derivedAlias)) {
        aliases.push(derivedAlias);
      }

      return {
        id: `custom:${entry.id}`,
        brandName: entry.brandName,
        officialDomains: [entry.officialDomain],
        commonVariants: [...entry.commonVariants],
        aliases,
        category: 'custom',
      };
    });
}
