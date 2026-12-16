import type { ReactNode } from 'react';

interface CardProps {
  title?: string;
  subtitle?: string;
  code?: string;
  action?: ReactNode;
  children: ReactNode;
  className?: string;
}

export function Card({
  title,
  subtitle,
  code,
  action,
  children,
  className = '',
}: CardProps) {
  return (
    <section
      className={`rounded-md border border-outline-variant bg-surface-container-low p-4 ${className}`}
    >
      {(title || action || code) && (
        <header className="mb-3.5 flex items-start justify-between gap-3 border-b border-outline-variant/80 pb-3">
          <div className="min-w-0">
            {code && (
              <p className="mb-0.5 font-mono text-[10px] font-medium uppercase tracking-widest text-outline">
                {code}
              </p>
            )}
            {title && (
              <h2 className="font-headline text-sm font-semibold tracking-tight text-on-surface">
                {title}
              </h2>
            )}
            {subtitle && (
              <p className="mt-0.5 text-xs text-on-surface-variant">{subtitle}</p>
            )}
          </div>
          {action && <div className="shrink-0">{action}</div>}
        </header>
      )}
      {children}
    </section>
  );
}
