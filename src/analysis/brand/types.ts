export interface BrandCatalogEntry {
  id: string;
  brandName: string;
  officialDomains: string[];
  commonVariants: string[];
  aliases: string[];
  category: string;
}

export type BrandClassification =
  | 'official_brand_domain'
  | 'unrelated_brand_mention'
  | 'suspicious_lookalike'
  | 'impersonating_brand'
  | 'none';

export interface BrandAnalysisInput {
  hostname: string;
  origin: string;
  pathname?: string;
  customBrands?: BrandCatalogEntry[];
}

export interface BrandImpersonationMetadata {
  evaluated: boolean;
  classification: BrandClassification;
  candidateBrand: string | null;
  matchedAlias: string | null;
  similarityScore: number | null;
  punycodeDecodedHostname: string | null;
  homoglyphDetected: boolean;
  note: string;
}

export interface BrandMatcherProvider {
  readonly id: string;
  matchHostname(hostname: string, pathname?: string): Promise<BrandImpersonationMetadata>;
}
