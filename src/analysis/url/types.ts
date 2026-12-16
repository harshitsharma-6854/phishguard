import type { TransportProtocol } from '@/shared/types';

export interface UrlAnalysisInput {
  rawUrl: string;
  stripQueryParams: boolean;
}

export interface UrlStructuralMetadata {
  valid: boolean;
  sanitizedUrl: string;
  protocol: TransportProtocol;
  hostname: string;
  registrableDomain: string;
  port: string;
  pathname: string;
  pathDepth: number;
  queryParamCount: number;
  hasPunycodeLabel: boolean;
  hasUnicodeHostname: boolean;
  urlLength: number;
  domainLength: number;
  subdomainCount: number;
  shannonEntropy: number;
  isIpAddress: boolean;
}
