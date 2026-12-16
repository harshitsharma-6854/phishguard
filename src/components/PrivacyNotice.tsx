import { Lock, ShieldCheck } from 'lucide-react';
import { CHROME_TLS_LIMITATION_NOTE } from '@/shared/constants';

interface PrivacyNoticeProps {
  compact?: boolean;
}

export function PrivacyNotice({ compact = false }: PrivacyNoticeProps) {
  return (
    <div className="rounded-md border border-outline-variant border-l-2 border-l-primary bg-surface-container-low px-3.5 py-2.5 text-xs text-on-surface-variant">
      <div className="flex items-start gap-2.5">
        <ShieldCheck aria-hidden="true" className="mt-0.5 h-4 w-4 shrink-0 text-primary" />
        <div className="space-y-1">
          <div className="flex flex-wrap items-center gap-2">
            <p className="font-headline text-xs font-semibold tracking-tight text-on-surface">
              Local-First Privacy Guarantee
            </p>
            <span className="font-mono text-[10px] uppercase tracking-wider text-primary">
              ZERO CREDENTIAL CAPTURE
            </span>
          </div>
          <p className="leading-relaxed">
            Zero passwords, form values, cookies, or page contents leave your browser.
            All inspection records reside strictly in local storage.
          </p>
          {!compact && (
            <p className="flex items-start gap-1.5 pt-0.5 font-mono text-[11px] text-outline">
              <Lock aria-hidden="true" className="mt-0.5 h-3 w-3 shrink-0" />
              <span>{CHROME_TLS_LIMITATION_NOTE}</span>
            </p>
          )}
        </div>
      </div>
    </div>
  );
}
