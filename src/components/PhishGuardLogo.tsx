interface PhishGuardLogoProps {
  size?: number;
  className?: string;
}

/**
 * Custom geometric PhishGuard tactical crest: chamfered carbon housing,
 * Signal Emerald perimeter frame, precision inspection reticle, and angular ward core.
 */
export function PhishGuardLogo({ size = 28, className = '' }: PhishGuardLogoProps) {
  return (
    <svg
      width={size}
      height={size}
      viewBox="0 0 64 64"
      fill="none"
      xmlns="http://www.w3.org/2000/svg"
      aria-hidden="true"
      className={className}
    >
      {/* Outer chamfered tactical armor shell */}
      <path
        d="M14 6H50L58 14V35C58 46.5 47 55.5 32 60C17 55.5 6 46.5 6 35V14L14 6Z"
        fill="#090A0C"
        stroke="#2E3036"
        strokeWidth="2.5"
      />
      {/* Precision inner Signal Emerald perimeter */}
      <path
        d="M16.5 10.5H47.5L53.5 16.5V34.5C53.5 43.8 44.5 51.3 32 55.2C19.5 51.3 10.5 43.8 10.5 34.5V16.5L16.5 10.5Z"
        fill="#14161A"
        stroke="#26C289"
        strokeWidth="2.4"
      />
      {/* Corner tactical ticks */}
      <path d="M10.5 22H16.5M47.5 22H53.5" stroke="#26C289" strokeOpacity="0.45" strokeWidth="1.5" />
      {/* Interlocking P-chevron & telemetry ward core */}
      <path
        d="M23 41V20H37.5L42 24.5V30.5L37.5 35H28.5V41H23Z"
        fill="#26C289"
      />
      <path
        d="M28.5 25V30H36V25H28.5Z"
        fill="#090A0C"
      />
      {/* Verification aperture accent */}
      <path
        d="M33.5 39L38 43.5L45.5 34.5"
        stroke="#7BD0FF"
        strokeWidth="3"
        strokeLinecap="square"
      />
    </svg>
  );
}
