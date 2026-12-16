import enMessages from '../../public/_locales/en/messages.json';

interface LocaleEntry {
  message: string;
  description?: string;
}

const EN_CATALOG = enMessages as Record<string, LocaleEntry>;

function applySubstitutions(template: string, substitutions?: string | string[]): string {
  if (!substitutions) {
    return template;
  }
  const list = Array.isArray(substitutions) ? substitutions : [substitutions];
  return template.replace(/\$(\d+)/g, (_match, rawIndex: string) => {
    const index = Number(rawIndex) - 1;
    return index >= 0 && index < list.length ? (list[index] ?? '') : '';
  });
}

/**
 * Resolves a Chrome i18n message key via `chrome.i18n.getMessage` when running inside
 * the extension runtime, falling back cleanly to the bundled English catalog in unit tests
 * or when a key is absent from a secondary locale.
 */
export function t(key: string, substitutions?: string | string[]): string {
  if (typeof chrome !== 'undefined' && chrome.i18n && typeof chrome.i18n.getMessage === 'function') {
    try {
      const localized = chrome.i18n.getMessage(key, substitutions);
      if (localized) {
        return localized;
      }
    } catch {
      // Fall through to bundled default catalog.
    }
  }

  const fallback = EN_CATALOG[key];
  if (fallback?.message) {
    return applySubstitutions(fallback.message, substitutions);
  }

  return key;
}

export function getSupportedLocaleKeys(): string[] {
  return Object.keys(EN_CATALOG);
}
