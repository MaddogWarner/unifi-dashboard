export function UniFiMark({ className = "h-6 w-6" }: { className?: string }) {
  return (
    <svg
      viewBox="0 0 32 32"
      fill="none"
      aria-hidden="true"
      className={className}
    >
      {/* Pixelated top-left accent inspired by UniFi U mark */}
      <rect x="4" y="4" width="2.5" height="2.5" rx="0.5" fill="currentColor" opacity="0.55" />
      <rect x="7.5" y="4" width="2.5" height="2.5" rx="0.5" fill="currentColor" opacity="0.85" />
      <rect x="4" y="7.5" width="2.5" height="2.5" rx="0.5" fill="currentColor" opacity="0.85" />
      <rect x="7.5" y="7.5" width="2.5" height="2.5" rx="0.5" fill="currentColor" />
      <rect x="11" y="7.5" width="2" height="2" rx="0.5" fill="currentColor" opacity="0.5" />
      {/* Core U silhouette */}
      <path
        d="M7.5 11.5V18.5C7.5 23.2 11.3 27 16 27C20.7 27 24.5 23.2 24.5 18.5V6.5H20.2V18.5C20.2 20.8 18.3 22.7 16 22.7C13.7 22.7 11.8 20.8 11.8 18.5V11.5H7.5Z"
        fill="currentColor"
      />
    </svg>
  );
}

export function UniFiWordmark({
  suffix = "OS",
  size = "md"
}: {
  suffix?: string;
  size?: "sm" | "md" | "lg";
}) {
  const sizes = {
    sm: { icon: "h-4 w-4", text: "text-sm", suffix: "text-sm" },
    md: { icon: "h-5 w-5", text: "text-base", suffix: "text-base" },
    lg: { icon: "h-8 w-8", text: "text-3xl", suffix: "text-3xl" }
  }[size];

  return (
    <span className="inline-flex items-center gap-1.5 select-none">
      <UniFiMark className={`${sizes.icon} text-fg-muted`} />
      <span className={`${sizes.text} font-bold tracking-tight text-fg-muted`}>UniFi</span>
      {suffix ? (
        <span className={`${sizes.suffix} font-light tracking-tight text-fg-muted/80`}>{suffix}</span>
      ) : null}
    </span>
  );
}

export function UniFiConsoleIllustration() {
  return (
    <div className="relative flex flex-col items-center">
      <svg
        viewBox="0 0 260 400"
        fill="none"
        aria-hidden="true"
        className="w-56 sm:w-64 drop-shadow-[0_24px_40px_rgba(0,0,0,0.12)] dark:drop-shadow-[0_24px_40px_rgba(0,0,0,0.55)]"
      >
        <defs>
          <linearGradient id="udr-body" x1="48" y1="0" x2="212" y2="0" gradientUnits="userSpaceOnUse">
            <stop offset="0%" stopColor="#d7dbe2" />
            <stop offset="18%" stopColor="#f5f6f8" />
            <stop offset="50%" stopColor="#ffffff" />
            <stop offset="82%" stopColor="#e8ebf0" />
            <stop offset="100%" stopColor="#c5cbd4" />
          </linearGradient>
          <linearGradient id="udr-top" x1="48" y1="24" x2="212" y2="24" gradientUnits="userSpaceOnUse">
            <stop offset="0%" stopColor="#dfe3e9" />
            <stop offset="50%" stopColor="#ffffff" />
            <stop offset="100%" stopColor="#cfd5de" />
          </linearGradient>
          <linearGradient id="udr-screen" x1="130" y1="102" x2="130" y2="264" gradientUnits="userSpaceOnUse">
            <stop offset="0%" stopColor="#141724" />
            <stop offset="50%" stopColor="#0d101b" />
            <stop offset="100%" stopColor="#13192e" />
          </linearGradient>
          <linearGradient id="udr-wave" x1="104" y1="185" x2="156" y2="185" gradientUnits="userSpaceOnUse">
            <stop offset="0%" stopColor="#006fff" stopOpacity="0.4" />
            <stop offset="100%" stopColor="#60a5fa" stopOpacity="0.1" />
          </linearGradient>
          <linearGradient id="udr-led" x1="54" y1="0" x2="206" y2="0" gradientUnits="userSpaceOnUse">
            <stop offset="0%" stopColor="#0052cc" />
            <stop offset="25%" stopColor="#2684ff" />
            <stop offset="50%" stopColor="#66aaff" />
            <stop offset="75%" stopColor="#2684ff" />
            <stop offset="100%" stopColor="#0052cc" />
          </linearGradient>
          <radialGradient id="udr-glow" cx="50%" cy="50%" r="50%">
            <stop offset="0%" stopColor="#006fff" stopOpacity="0.55" />
            <stop offset="65%" stopColor="#006fff" stopOpacity="0.12" />
            <stop offset="100%" stopColor="#006fff" stopOpacity="0" />
          </radialGradient>
          <linearGradient id="udr-reflect" x1="130" y1="332" x2="130" y2="386" gradientUnits="userSpaceOnUse">
            <stop offset="0%" stopColor="#d8dde6" stopOpacity="0.55" />
            <stop offset="100%" stopColor="#d8dde6" stopOpacity="0" />
          </linearGradient>
        </defs>

        {/* Soft ambient floor glow from LED ring */}
        <ellipse cx="130" cy="336" rx="92" ry="18" fill="url(#udr-glow)" />

        {/* Subtle floor reflection */}
        <rect x="54" y="334" width="152" height="48" rx="6" fill="url(#udr-reflect)" className="opacity-55 dark:opacity-15" />

        {/* Top beveled cap */}
        <path d="M58 24H202L208 32H52L58 24Z" fill="url(#udr-top)" />

        {/* Main cylinder chassis */}
        <rect x="52" y="30" width="156" height="296" rx="6" fill="url(#udr-body)" />

        {/* Subtle vertical specular highlight */}
        <rect x="74" y="30" width="18" height="296" fill="#ffffff" opacity="0.35" />

        {/* Iconic UniFi Blue LED Ring at base */}
        <rect x="54" y="324" width="152" height="7" rx="3" fill="url(#udr-led)" />
        <rect x="60" y="331" width="140" height="3" rx="1.5" fill="#1e222b" opacity="0.55" />

        {/* Front OLED pill display */}
        <rect x="102" y="102" width="56" height="162" rx="28" fill="#090b10" stroke="#2c313d" strokeWidth="1.5" />
        <rect x="106" y="106" width="48" height="154" rx="24" fill="url(#udr-screen)" />

        {/* Telemetry widgets inside OLED display */}
        <circle cx="130" cy="122" r="3" fill="#22c55e" />
        <rect x="115" y="132" width="30" height="3" rx="1.5" fill="#4d9bff" opacity="0.9" />
        <rect x="118" y="139" width="24" height="2" rx="1" fill="#94a3b8" opacity="0.45" />

        {/* Mini throughput sparkline */}
        <path
          d="M110 192 C118 186, 124 176, 132 180 C140 184, 144 170, 150 174 L150 202 L110 202 Z"
          fill="url(#udr-wave)"
        />
        <path
          d="M110 192 C118 186, 124 176, 132 180 C140 184, 144 170, 150 174"
          stroke="#4d9bff"
          strokeWidth="1.5"
          strokeLinecap="round"
        />

        {/* Mini bar graph */}
        <rect x="112" y="220" width="3" height="12" rx="1" fill="#388bff" opacity="0.7" />
        <rect x="118" y="214" width="3" height="18" rx="1" fill="#388bff" opacity="0.85" />
        <rect x="124" y="218" width="3" height="14" rx="1" fill="#388bff" opacity="0.75" />
        <rect x="130" y="210" width="3" height="22" rx="1" fill="#60a5fa" />
        <rect x="136" y="216" width="3" height="16" rx="1" fill="#388bff" opacity="0.8" />
        <rect x="142" y="212" width="3" height="20" rx="1" fill="#4d9bff" />

        {/* Bottom OLED status dots */}
        <circle cx="123" cy="246" r="1.5" fill="#4d9bff" />
        <circle cx="130" cy="246" r="1.5" fill="#4d9bff" opacity="0.5" />
        <circle cx="137" cy="246" r="1.5" fill="#4d9bff" opacity="0.5" />

        {/* Subtle chassis imprint */}
        <text
          x="130"
          y="280"
          textAnchor="middle"
          fill="#8c929e"
          fontSize="6.5"
          fontWeight="500"
          letterSpacing="0.8"
          fontFamily="Inter, system-ui, sans-serif"
        >
          UniFi Security
        </text>
      </svg>
    </div>
  );
}
