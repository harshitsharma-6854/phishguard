import { useEffect, useState } from 'react';
import { CheckCircle2, Info, Lock, ShieldCheck, X } from 'lucide-react';
import type { ExtensionSettings } from '@/shared/types';
import { Badge } from './Badge';

interface TransparencyAuditModalProps {
  open: boolean;
  onClose: () => void;
  settings: ExtensionSettings;
}

interface PermissionAuditRow {
  label: string;
  scope: string;
  granted: boolean;
}

export function TransparencyAuditModal({
  open,
  onClose,
  settings,
}: TransparencyAuditModalProps) {
  const [optionalPerms, setOptionalPerms] = useState<PermissionAuditRow[]>([]);

  useEffect(() => {
    if (!open) {
      return;
    }

    const handleKeyDown = (event: KeyboardEvent) => {
      if (event.key === 'Escape') {
        onClose();
      }
    };
    window.addEventListener('keydown', handleKeyDown);

    let active = true;
    const inspectPermissions = async () => {
      const checks: Array<{
        label: string;
        scope: string;
        query: chrome.permissions.Permissions;
      }> = [
        {
          label: 'Download Risk Guard',
          scope: 'permissions: downloads',
          query: { permissions: ['downloads'] },
        },
        {
          label: 'OpenPhish Feed Host',
          scope: 'https://openphish.com/*',
          query: { origins: ['https://openphish.com/*'] },
        },
        {
          label: 'abuse.ch URLhaus Host',
          scope: 'https://urlhaus-api.abuse.ch/*',
          query: { origins: ['https://urlhaus-api.abuse.ch/*'] },
        },
        {
          label: 'Cloudflare DoH Host',
          scope: 'https://cloudflare-dns.com/*',
          query: { origins: ['https://cloudflare-dns.com/*'] },
        },
      ];

      const rows: PermissionAuditRow[] = await Promise.all(
        checks.map(async (item) => {
          let granted = false;
          if (typeof chrome !== 'undefined' && chrome.permissions?.contains) {
            try {
              granted = await chrome.permissions.contains(item.query);
            } catch {
              granted = false;
            }
          }
          return { label: item.label, scope: item.scope, granted };
        }),
      );
      if (active) {
        setOptionalPerms(rows);
      }
    };

    void inspectPermissions();
    return () => {
      active = false;
      window.removeEventListener('keydown', handleKeyDown);
    };
  }, [open, onClose]);

  if (!open) {
    return null;
  }

  const outboundCallsActive =
    settings.externalThreatIntelOptIn ||
    settings.rdapEnrichmentEnabled ||
    Boolean(settings.dohEnrichmentEnabled);

  return (
    <div
      className="fixed inset-0 z-50 flex items-center justify-center bg-black/75 p-4"
      role="dialog"
      aria-modal="true"
      aria-labelledby="transparency-audit-title"
    >
      <div className="max-h-[90vh] w-full max-w-2xl overflow-y-auto rounded-md border border-outline-variant bg-surface-container-lowest p-5 text-xs text-on-surface shadow-2xl">
        <div className="flex items-start justify-between gap-3 border-b border-outline-variant pb-3">
          <div>
            <p className="font-mono text-[10px] font-semibold uppercase tracking-widest text-primary">
              TRUST & METHODOLOGY // LIVE AUDIT
            </p>
            <h2
              id="transparency-audit-title"
              className="mt-0.5 font-headline text-base font-semibold text-on-surface"
            >
              Scoring Methodology & Privacy Audit
            </h2>
          </div>
          <button
            type="button"
            aria-label="Close audit modal"
            onClick={onClose}
            className="inline-flex h-7 w-7 items-center justify-center rounded border border-outline-variant bg-surface-container-high text-on-surface-variant hover:text-on-surface"
          >
            <X aria-hidden="true" className="h-4 w-4" />
          </button>
        </div>

        <div className="mt-4 space-y-4">
          {/* Live Network & Privacy Guarantees */}
          <section className="rounded-sm border border-outline-variant bg-surface-container-low p-3.5">
            <div className="flex flex-wrap items-center justify-between gap-2">
              <span className="flex items-center gap-1.5 font-mono text-[11px] font-semibold uppercase tracking-wider text-on-surface">
                <Lock aria-hidden="true" className="h-3.5 w-3.5 text-primary" />
                Live Network & Data Boundary
              </span>
              <Badge tone={outboundCallsActive ? 'info' : 'success'}>
                {outboundCallsActive
                  ? 'Opt-in Enrichment Active'
                  : 'Strict Offline Mode (0 External Requests)'}
              </Badge>
            </div>
            <ul className="mt-2.5 space-y-1.5 text-[11px] text-on-surface-variant">
              <li className="flex items-center gap-1.5">
                <CheckCircle2 aria-hidden="true" className="h-3.5 w-3.5 shrink-0 text-primary" />
                <span>
                  <strong className="text-on-surface">Zero Credential Capture:</strong> Passwords, input values, cookies, and page text are never read or transmitted.
                </span>
              </li>
              <li className="flex items-center gap-1.5">
                <CheckCircle2 aria-hidden="true" className="h-3.5 w-3.5 shrink-0 text-primary" />
                <span>
                  <strong className="text-on-surface">No Broad All-Sites Host Permission:</strong> External enrichment uses opt-in domain-only queries or local feed caches.
                </span>
              </li>
              <li className="flex items-center gap-1.5">
                <Info aria-hidden="true" className="h-3.5 w-3.5 shrink-0 text-secondary" />
                <span>
                  <strong className="text-on-surface">MV3 Scope:</strong> Chrome does not expose raw X.509 SSL certificates; only transport scheme (`https` vs `http`) is inspected.
                </span>
              </li>
            </ul>
          </section>

          {/* Optional Permissions Live State */}
          <section className="rounded-sm border border-outline-variant bg-surface-container-low p-3.5">
            <p className="mb-2 flex items-center gap-1.5 font-mono text-[11px] font-semibold uppercase tracking-wider text-on-surface">
              <ShieldCheck aria-hidden="true" className="h-3.5 w-3.5 text-primary" />
              Optional Browser Permissions
            </p>
            <ul className="divide-y divide-outline-variant border border-outline-variant bg-surface-container-lowest">
              {optionalPerms.map((perm) => (
                <li
                  key={perm.label}
                  className="flex items-center justify-between gap-2 px-3 py-2 text-[11px]"
                >
                  <div>
                    <p className="font-semibold text-on-surface">{perm.label}</p>
                    <p className="font-mono text-[10px] text-outline">{perm.scope}</p>
                  </div>
                  <Badge tone={perm.granted ? 'success' : 'neutral'}>
                    {perm.granted ? 'Granted' : 'Not Requested'}
                  </Badge>
                </li>
              ))}
            </ul>
          </section>

          {/* Transparent Scoring Scale */}
          <section className="rounded-sm border border-outline-variant bg-surface-container-low p-3.5">
            <p className="mb-2 font-mono text-[11px] font-semibold uppercase tracking-wider text-on-surface">
              Deterministic Verdict Thresholds (0–100 Scale)
            </p>
            <div className="grid grid-cols-2 gap-2 sm:grid-cols-4">
              <div className="rounded-sm border border-primary/30 bg-primary/10 p-2">
                <p className="font-mono text-[10px] font-bold text-primary">0 – 24</p>
                <p className="mt-0.5 font-semibold text-on-surface">Safe (Low)</p>
              </div>
              <div className="rounded-sm border border-warning/30 bg-warning/10 p-2">
                <p className="font-mono text-[10px] font-bold text-warning">25 – 54</p>
                <p className="mt-0.5 font-semibold text-on-surface">Suspicious</p>
              </div>
              <div className="rounded-sm border border-warning/40 bg-warning/15 p-2">
                <p className="font-mono text-[10px] font-bold text-warning">55 – 74</p>
                <p className="mt-0.5 font-semibold text-on-surface">Elevated</p>
              </div>
              <div className="rounded-sm border border-error/40 bg-error/15 p-2">
                <p className="font-mono text-[10px] font-bold text-error">75 – 100</p>
                <p className="mt-0.5 font-semibold text-on-surface">High Risk</p>
              </div>
            </div>
            <p className="mt-2.5 text-[11px] leading-relaxed text-on-surface-variant">
              Overlapping signals share canonical <code className="font-mono text-on-surface">dedupeKey</code> identifiers so duplicate indicators are never double-counted. Risk Score (severity) is calculated separately from Confidence (corroboration breadth).
            </p>
          </section>
        </div>
      </div>
    </div>
  );
}
