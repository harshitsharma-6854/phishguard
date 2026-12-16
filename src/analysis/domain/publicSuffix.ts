export interface ParsedDomainStructure {
  normalizedHostname: string;
  labels: string[];
  labelCount: number;
  tld: string;
  publicSuffix: string;
  registrableDomain: string;
  subdomains: string[];
  subdomainCount: number;
  isIpLiteral: boolean;
  isObfuscatedIp: boolean;
  isLoopbackOrLocal: boolean;
}

const MULTI_LABEL_PUBLIC_SUFFIXES = new Set([
  // Country-code second-level domains
  'co.uk',
  'org.uk',
  'ac.uk',
  'gov.uk',
  'me.uk',
  'net.uk',
  'com.au',
  'net.au',
  'org.au',
  'edu.au',
  'gov.au',
  'co.jp',
  'ne.jp',
  'or.jp',
  'ac.jp',
  'go.jp',
  'co.in',
  'net.in',
  'org.in',
  'ac.in',
  'gov.in',
  'com.br',
  'net.br',
  'org.br',
  'com.cn',
  'net.cn',
  'org.cn',
  'com.mx',
  'co.nz',
  'org.nz',
  'co.za',
  'com.sg',
  'com.hk',
  'co.kr',
  'com.tw',
  'co.il',
  'com.tr',
  'com.ar',
  'com.co',
  'com.my',
  'com.ph',
  'com.vn',
  'co.id',
  'co.th',
  'com.ua',
  'com.pl',
  // Shared hosting & multi-tenant platform suffixes
  'github.io',
  'gitlab.io',
  'netlify.app',
  'vercel.app',
  'herokuapp.com',
  'pages.dev',
  'workers.dev',
  'web.app',
  'firebaseapp.com',
  'blogspot.com',
  'wordpress.com',
  'appspot.com',
  'azurewebsites.net',
  'cloudfront.net',
  's3.amazonaws.com',
  'duckdns.org',
  'ngrok.io',
  'ngrok-free.app',
  'nip.io',
  'sslip.io',
]);

const STANDARD_IPV4_REGEX = /^(?:\d{1,3}\.){3}\d{1,3}$/;
export const HEX_OR_INTEGER_IP_REGEX = /^(?:0x[0-9a-f]+|\d{7,10})$/i;
export const MIXED_OCTAL_HEX_IPV4_REGEX =
  /^(?:(?:0x[0-9a-f]+|0[0-7]+|\d+)\.){3}(?:0x[0-9a-f]+|0[0-7]+|\d+)$/i;

export function isObfuscatedIpLiteral(host: string): boolean {
  const cleaned = host.trim().toLowerCase().replace(/^\[|\]$/g, '');
  if (isValidStandardIpv4(cleaned) || cleaned.includes(':')) {
    return false;
  }
  return (
    HEX_OR_INTEGER_IP_REGEX.test(cleaned) ||
    MIXED_OCTAL_HEX_IPV4_REGEX.test(cleaned)
  );
}

function isValidStandardIpv4(host: string): boolean {
  if (!STANDARD_IPV4_REGEX.test(host)) {
    return false;
  }
  const octets = host.split('.').map(Number);
  return octets.every((octet) => Number.isInteger(octet) && octet >= 0 && octet <= 255);
}

export function isLoopbackAddress(host: string): boolean {
  const cleaned = host.replace(/^\[|\]$/g, '').toLowerCase();
  if (cleaned === 'localhost' || cleaned.endsWith('.localhost')) {
    return true;
  }
  if (cleaned === '::1' || cleaned === '0:0:0:0:0:0:0:1') {
    return true;
  }
  if (isValidStandardIpv4(cleaned) && cleaned.startsWith('127.')) {
    return true;
  }
  return false;
}

export function parseDomainStructure(rawHostname: string): ParsedDomainStructure {
  const normalizedHostname = rawHostname
    .trim()
    .toLowerCase()
    .replace(/\.+$/, '');

  if (!normalizedHostname) {
    return {
      normalizedHostname: '',
      labels: [],
      labelCount: 0,
      tld: '',
      publicSuffix: '',
      registrableDomain: '',
      subdomains: [],
      subdomainCount: 0,
      isIpLiteral: false,
      isObfuscatedIp: false,
      isLoopbackOrLocal: false,
    };
  }

  const bracketStripped = normalizedHostname.replace(/^\[|\]$/g, '');
  const standardIpv4 = isValidStandardIpv4(bracketStripped);
  const ipv6 = bracketStripped.includes(':');
  const obfuscatedIp =
    !standardIpv4 &&
    !ipv6 &&
    (HEX_OR_INTEGER_IP_REGEX.test(bracketStripped) ||
      MIXED_OCTAL_HEX_IPV4_REGEX.test(bracketStripped));

  const isIpLiteral = standardIpv4 || ipv6 || obfuscatedIp;
  const isLoopbackOrLocal = isLoopbackAddress(normalizedHostname);

  if (isIpLiteral) {
    return {
      normalizedHostname,
      labels: [],
      labelCount: 0,
      tld: '',
      publicSuffix: '',
      registrableDomain: normalizedHostname,
      subdomains: [],
      subdomainCount: 0,
      isIpLiteral: true,
      isObfuscatedIp: obfuscatedIp,
      isLoopbackOrLocal,
    };
  }

  const labels = normalizedHostname.split('.').filter(Boolean);
  if (labels.length === 0) {
    return {
      normalizedHostname,
      labels: [],
      labelCount: 0,
      tld: '',
      publicSuffix: '',
      registrableDomain: normalizedHostname,
      subdomains: [],
      subdomainCount: 0,
      isIpLiteral: false,
      isObfuscatedIp: false,
      isLoopbackOrLocal,
    };
  }

  const tld = labels.length >= 2 ? (labels[labels.length - 1] ?? '') : '';

  let suffixLabelCount = 1;
  if (labels.length >= 4) {
    const lastThree = labels.slice(-3).join('.');
    if (MULTI_LABEL_PUBLIC_SUFFIXES.has(lastThree)) {
      suffixLabelCount = 3;
    }
  }
  if (suffixLabelCount === 1 && labels.length >= 3) {
    const lastTwo = labels.slice(-2).join('.');
    if (MULTI_LABEL_PUBLIC_SUFFIXES.has(lastTwo)) {
      suffixLabelCount = 2;
    }
  }

  const publicSuffix =
    labels.length >= 2 ? labels.slice(-suffixLabelCount).join('.') : '';
  const registrableLabelCount = Math.min(labels.length, suffixLabelCount + 1);
  const registrableDomain = labels.slice(-registrableLabelCount).join('.');
  const subdomains =
    labels.length > registrableLabelCount
      ? labels.slice(0, labels.length - registrableLabelCount)
      : [];

  return {
    normalizedHostname,
    labels,
    labelCount: labels.length,
    tld,
    publicSuffix,
    registrableDomain,
    subdomains,
    subdomainCount: subdomains.length,
    isIpLiteral: false,
    isObfuscatedIp: false,
    isLoopbackOrLocal,
  };
}
