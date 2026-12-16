const CONFUSABLE_CHAR_MAP: Record<string, string> = {
  // Cyrillic lookalikes
  '\u0430': 'a', // а
  '\u0410': 'a', // А
  '\u0435': 'e', // е
  '\u0415': 'e', // Е
  '\u0451': 'e', // ё
  '\u043E': 'o', // о
  '\u041E': 'o', // О
  '\u0440': 'p', // р
  '\u0420': 'p', // Р
  '\u0441': 'c', // с
  '\u0421': 'c', // С
  '\u0445': 'x', // х
  '\u0425': 'x', // Х
  '\u0443': 'y', // у
  '\u0423': 'y', // У
  '\u0456': 'i', // і
  '\u0406': 'i', // І
  '\u0458': 'j', // ј
  '\u043A': 'k', // к
  '\u043C': 'm', // м
  '\u0442': 't', // т
  '\u043D': 'h', // н
  '\u0432': 'b', // в
  '\u0455': 's', // ѕ
  // Greek lookalikes
  '\u03B1': 'a', // α
  '\u03B5': 'e', // ε
  '\u03BF': 'o', // ο
  '\u03C1': 'p', // ρ
  '\u03B9': 'i', // ι
  '\u03BA': 'k', // κ
  '\u03BD': 'v', // ν
  '\u03C5': 'u', // υ
  '\u03C7': 'x', // χ
  // Common Latin diacritics & lookalikes
  '\u00E0': 'a',
  '\u00E1': 'a',
  '\u00E2': 'a',
  '\u00E3': 'a',
  '\u00E4': 'a',
  '\u00E5': 'a',
  '\u0101': 'a',
  '\u00E7': 'c',
  '\u00E8': 'e',
  '\u00E9': 'e',
  '\u00EA': 'e',
  '\u00EB': 'e',
  '\u0113': 'e',
  '\u00EC': 'i',
  '\u00ED': 'i',
  '\u00EE': 'i',
  '\u00EF': 'i',
  '\u0131': 'i', // dotless i
  '\u00F1': 'n',
  '\u00F2': 'o',
  '\u00F3': 'o',
  '\u00F4': 'o',
  '\u00F5': 'o',
  '\u00F6': 'o',
  '\u00F8': 'o',
  '\u014D': 'o',
  '\u00F9': 'u',
  '\u00FA': 'u',
  '\u00FB': 'u',
  '\u00FC': 'u',
  '\u00FD': 'y',
  '\u00FF': 'y',
};

const BASE = 36;
const TMIN = 1;
const TMAX = 26;
const SKEW = 38;
const DAMP = 700;
const INITIAL_BIAS = 72;
const INITIAL_N = 128;

function decodeDigit(cp: number): number {
  if (cp >= 48 && cp <= 57) {
    return cp - 22;
  }
  if (cp >= 65 && cp <= 90) {
    return cp - 65;
  }
  if (cp >= 97 && cp <= 122) {
    return cp - 97;
  }
  return BASE;
}

function adaptBias(delta: number, numPoints: number, firstTime: boolean): number {
  let d = firstTime ? Math.floor(delta / DAMP) : delta >> 1;
  d += Math.floor(d / numPoints);
  let k = 0;
  while (d > ((BASE - TMIN) * TMAX) >> 1) {
    d = Math.floor(d / (BASE - TMIN));
    k += BASE;
  }
  return k + Math.floor(((BASE - TMIN + 1) * d) / (d + SKEW));
}

/**
 * Pure TypeScript RFC 3492 Bootstring punycode label decoder.
 * Decodes "xn--..." labels back to Unicode code points for homoglyph inspection.
 */
export function decodePunycodeLabel(label: string): string {
  const lower = label.toLowerCase();
  if (!lower.startsWith('xn--')) {
    return label;
  }
  const encoded = lower.slice(4);
  const output: number[] = [];

  const delimIndex = encoded.lastIndexOf('-');
  let pos = 0;
  if (delimIndex > 0) {
    for (let i = 0; i < delimIndex; i += 1) {
      output.push(encoded.charCodeAt(i));
    }
    pos = delimIndex + 1;
  }

  let n = INITIAL_N;
  let i = 0;
  let bias = INITIAL_BIAS;

  while (pos < encoded.length) {
    const oldi = i;
    let w = 1;
    for (let k = BASE; ; k += BASE) {
      if (pos >= encoded.length) {
        return label; // malformed punycode
      }
      const digit = decodeDigit(encoded.charCodeAt(pos));
      pos += 1;
      if (digit >= BASE) {
        return label;
      }
      i += digit * w;
      const t = k <= bias ? TMIN : k >= bias + TMAX ? TMAX : k - bias;
      if (digit < t) {
        break;
      }
      w *= BASE - t;
    }

    const outLen = output.length + 1;
    bias = adaptBias(i - oldi, outLen, oldi === 0);
    n += Math.floor(i / outLen);
    i %= outLen;
    if (n > 0x10ffff) {
      return label;
    }
    output.splice(i, 0, n);
    i += 1;
  }

  try {
    return String.fromCodePoint(...output);
  } catch {
    return label;
  }
}

export function decodePunycodeHostname(hostname: string): string {
  return hostname
    .split('.')
    .map((label) => decodePunycodeLabel(label))
    .join('.');
}

export interface HomoglyphNormalizationResult {
  skeleton: string;
  hasConfusableChars: boolean;
  hasMixedScripts: boolean;
}

export function normalizeHomoglyphs(input: string): HomoglyphNormalizationResult {
  let skeleton = '';
  let hasConfusableChars = false;
  let hasAsciiLatin = false;
  let hasNonAsciiScript = false;

  for (const ch of input.toLowerCase()) {
    if (ch >= 'a' && ch <= 'z') {
      hasAsciiLatin = true;
      skeleton += ch;
      continue;
    }
    const mapped = CONFUSABLE_CHAR_MAP[ch];
    if (mapped) {
      hasConfusableChars = true;
      hasNonAsciiScript = true;
      skeleton += mapped;
      continue;
    }
    if (ch.charCodeAt(0) > 127) {
      hasNonAsciiScript = true;
    }
    skeleton += ch;
  }

  return {
    skeleton,
    hasConfusableChars,
    hasMixedScripts: hasAsciiLatin && hasNonAsciiScript,
  };
}

export function normalizeLeetspeakVariants(input: string): string[] {
  const base = input
    .toLowerCase()
    .replace(/rn/g, 'm')
    .replace(/vv/g, 'w')
    .replace(/0/g, 'o')
    .replace(/3/g, 'e')
    .replace(/4/g, 'a')
    .replace(/5/g, 's')
    .replace(/7/g, 't')
    .replace(/8/g, 'b');

  if (!base.includes('1') && !base.includes('!')) {
    return [base];
  }
  return [
    base.replace(/[1!]/g, 'l'),
    base.replace(/[1!]/g, 'i'),
  ];
}

/**
 * Computes Damerau-Levenshtein distance (including adjacent transpositions).
 */
export function damerauLevenshtein(a: string, b: string): number {
  const m = a.length;
  const n = b.length;
  if (m === 0) {
    return n;
  }
  if (n === 0) {
    return m;
  }

  const dp: number[][] = Array.from({ length: m + 1 }, () =>
    new Array<number>(n + 1).fill(0),
  );

  for (let i = 0; i <= m; i += 1) {
    const row = dp[i];
    if (row) {
      row[0] = i;
    }
  }
  for (let j = 0; j <= n; j += 1) {
    const row0 = dp[0];
    if (row0) {
      row0[j] = j;
    }
  }

  for (let i = 1; i <= m; i += 1) {
    const row = dp[i]!;
    const prevRow = dp[i - 1]!;
    for (let j = 1; j <= n; j += 1) {
      const cost = a[i - 1] === b[j - 1] ? 0 : 1;
      let val = Math.min(
        prevRow[j]! + 1,
        row[j - 1]! + 1,
        prevRow[j - 1]! + cost,
      );
      if (
        i > 1 &&
        j > 1 &&
        a[i - 1] === b[j - 2] &&
        a[i - 2] === b[j - 1]
      ) {
        val = Math.min(val, dp[i - 2]![j - 2]! + cost);
      }
      row[j] = val;
    }
  }

  return dp[m]![n]!;
}

export function normalizedSimilarity(a: string, b: string): number {
  const maxLen = Math.max(a.length, b.length);
  if (maxLen === 0) {
    return 1;
  }
  const dist = damerauLevenshtein(a, b);
  return Number((1 - dist / maxLen).toFixed(3));
}
