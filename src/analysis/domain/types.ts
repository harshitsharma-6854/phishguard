export interface DomainAnalysisInput {
  hostname: string;
  rdapEnabled?: boolean;
  dohEnabled?: boolean;
}

export type RdapEnrichmentStatus =
  | 'disabled'
  | 'ok'
  | 'unavailable'
  | 'timeout'
  | 'error';

export interface DomainIntelligenceMetadata {
  hostname: string;
  labels: string[];
  labelCount: number;
  subdomainCount: number;
  tld: string;
  publicSuffix: string;
  registrableDomain: string;
  isIpLiteral: boolean;
  isObfuscatedIp: boolean;
  isLoopbackOrLocal: boolean;
  tlsCertificateInspectionSupported: false;
  rdapStatus: RdapEnrichmentStatus;
  registrationDate: string | null;
  domainAgeDays: number | null;
  dohStatus?: RdapEnrichmentStatus;
  dohResolvedIpCount?: number;
  dohHasMx?: boolean;
}

export interface DomainEnrichmentResult {
  providerId: string;
  status: Exclude<RdapEnrichmentStatus, 'disabled'>;
  registrationDate: string | null;
  domainAgeDays: number | null;
  note: string;
}

export interface DomainEnrichmentProvider {
  readonly id: string;
  readonly name: string;
  isConfigured(): boolean;
  lookupDomain(registrableDomain: string): Promise<DomainEnrichmentResult>;
}
