import { APP_NAME, APP_VERSION } from '@/shared/constants';
import { t } from '@/shared/i18n';
import { Badge } from './Badge';
import { PhishGuardLogo } from './PhishGuardLogo';

interface BrandMarkProps {
  compact?: boolean;
  showVersion?: boolean;
}

export function BrandMark({ compact = false, showVersion = true }: BrandMarkProps) {
  return (
    <div className="flex items-center gap-2.5">
      <div className="flex shrink-0 items-center justify-center rounded-sm border border-outline-variant bg-surface-container-lowest p-1">
        <PhishGuardLogo size={compact ? 26 : 30} />
      </div>
      <div className="min-w-0">
        <div className="flex items-center gap-2">
          <h1
            className={`font-headline font-bold tracking-tight text-on-surface ${
              compact ? 'text-sm' : 'text-[15px]'
            }`}
          >
            {APP_NAME}
          </h1>
          {showVersion && <Badge tone="success">v{APP_VERSION}</Badge>}
        </div>
        <p className="truncate font-sans text-[11px] text-on-surface-variant">
          {t('appTagline')}
        </p>
      </div>
    </div>
  );
}
