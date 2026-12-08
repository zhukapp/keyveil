export function KeyveilLogo({ size = 30, className = '' }: { size?: number; className?: string }) {
  return (
    <svg
      width={size}
      height={size}
      viewBox="0 0 64 64"
      fill="none"
      className={className}
      aria-hidden="true"
    >
      <defs>
        <linearGradient id="kv-shield-stroke" x1="12" y1="8" x2="52" y2="57" gradientUnits="userSpaceOnUse">
          <stop offset="0%" stopColor="#10b981" />
          <stop offset="100%" stopColor="#06b6d4" />
        </linearGradient>
        <linearGradient id="kv-shield-fill" x1="32" y1="10" x2="32" y2="56" gradientUnits="userSpaceOnUse">
          <stop offset="0%" stopColor="#10b981" stopOpacity="0.2" />
          <stop offset="100%" stopColor="#06b6d4" stopOpacity="0.04" />
        </linearGradient>
      </defs>
      <path
        d="M32 6L54 15.5V31.5C54 44.8 44.6 55.2 32 59C19.4 55.2 10 44.8 10 31.5V15.5L32 6Z"
        fill="url(#kv-shield-fill)"
        stroke="url(#kv-shield-stroke)"
        strokeWidth="2.4"
        strokeLinejoin="round"
      />
      <path
        d="M32 14L46.5 20.4V31.3C46.5 40.2 40.3 47.4 32 50.3C23.7 47.4 17.5 40.2 17.5 31.3V20.4L32 14Z"
        stroke="#06b6d4"
        strokeOpacity="0.38"
        strokeWidth="1.2"
        strokeDasharray="3 2.5"
      />
      <circle cx="32" cy="28.5" r="5.2" fill="#10b981" />
      <path d="M29.4 32.4L27.8 43.2H36.2L34.6 32.4H29.4Z" fill="#06b6d4" />
      <line x1="17" y1="31.5" x2="23.5" y2="31.5" stroke="#10b981" strokeOpacity="0.55" strokeWidth="1.4" />
      <line x1="40.5" y1="31.5" x2="47" y2="31.5" stroke="#06b6d4" strokeOpacity="0.55" strokeWidth="1.4" />
    </svg>
  );
}
