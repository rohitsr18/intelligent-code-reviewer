import { useId } from "react";

export function CodeClapMark({ className = "brand-svg" }) {
  const uid = useId().replace(/[^a-zA-Z0-9_-]/g, "");
  const bgId = `${uid}-bg`;
  const haloId = `${uid}-halo`;
  const indigoId = `${uid}-indigo`;
  const topId = `${uid}-top`;
  const rimId = `${uid}-rim`;
  const leftId = `${uid}-left`;
  const rightId = `${uid}-right`;
  const starId = `${uid}-star`;
  const clipId = `${uid}-clip`;
  return (
    <svg className={className} viewBox="0 0 64 64" width="32" height="32" aria-hidden="true">
      <defs>
        <linearGradient id={bgId} x1="4" y1="2" x2="60" y2="62" gradientUnits="userSpaceOnUse">
          <stop offset="0%" stopColor="#132238" />
          <stop offset="48%" stopColor="#09111e" />
          <stop offset="100%" stopColor="#04070e" />
        </linearGradient>
        <radialGradient id={haloId} cx="32" cy="32" r="24" gradientUnits="userSpaceOnUse">
          <stop offset="0%" stopColor="#5eead4" stopOpacity="0.48" />
          <stop offset="32%" stopColor="#14b8a6" stopOpacity="0.24" />
          <stop offset="68%" stopColor="#0ea5e9" stopOpacity="0.08" />
          <stop offset="100%" stopColor="#0ea5e9" stopOpacity="0" />
        </radialGradient>
        <radialGradient id={indigoId} cx="56" cy="56" r="32" gradientUnits="userSpaceOnUse">
          <stop offset="0%" stopColor="#6366f1" stopOpacity="0.38" />
          <stop offset="100%" stopColor="#6366f1" stopOpacity="0" />
        </radialGradient>
        <radialGradient id={topId} cx="22" cy="6" r="36" gradientUnits="userSpaceOnUse">
          <stop offset="0%" stopColor="#99f6e4" stopOpacity="0.18" />
          <stop offset="100%" stopColor="#99f6e4" stopOpacity="0" />
        </radialGradient>
        <linearGradient id={rimId} x1="2" y1="2" x2="62" y2="62" gradientUnits="userSpaceOnUse">
          <stop offset="0%" stopColor="#99f6e4" stopOpacity="0.82" />
          <stop offset="44%" stopColor="#2dd4bf" stopOpacity="0.38" />
          <stop offset="76%" stopColor="#38bdf8" stopOpacity="0.52" />
          <stop offset="100%" stopColor="#818cf8" stopOpacity="0.72" />
        </linearGradient>
        <linearGradient id={leftId} x1="10" y1="18" x2="26" y2="46" gradientUnits="userSpaceOnUse">
          <stop offset="0%" stopColor="#a7f3d0" />
          <stop offset="50%" stopColor="#2dd4bf" />
          <stop offset="100%" stopColor="#0d9488" />
        </linearGradient>
        <linearGradient id={rightId} x1="38" y1="18" x2="54" y2="46" gradientUnits="userSpaceOnUse">
          <stop offset="0%" stopColor="#7dd3fc" />
          <stop offset="50%" stopColor="#0ea5e9" />
          <stop offset="100%" stopColor="#4f46e5" />
        </linearGradient>
        <linearGradient id={starId} x1="32" y1="17" x2="32" y2="47" gradientUnits="userSpaceOnUse">
          <stop offset="0%" stopColor="#ffffff" />
          <stop offset="52%" stopColor="#e6fffb" />
          <stop offset="100%" stopColor="#7dd3fc" />
        </linearGradient>
        <clipPath id={clipId}>
          <rect x="2" y="2" width="60" height="60" rx="16" />
        </clipPath>
      </defs>
      <rect x="2" y="2" width="60" height="60" rx="16" fill={`url(#${bgId})`} />
      <g clipPath={`url(#${clipId})`}>
        <rect x="2" y="2" width="60" height="60" fill={`url(#${indigoId})`} />
        <rect x="2" y="2" width="60" height="60" fill={`url(#${topId})`} />
        <rect x="2" y="2" width="60" height="60" fill={`url(#${haloId})`} />
      </g>
      <rect
        x="2"
        y="2"
        width="60"
        height="60"
        rx="16"
        fill="none"
        stroke={`url(#${rimId})`}
        strokeWidth="1.4"
      />
      <path
        d="M23 19L11 32L23 45"
        fill="none"
        stroke={`url(#${leftId})`}
        strokeWidth="6.4"
        strokeLinecap="round"
        strokeLinejoin="round"
      />
      <path
        d="M41 19L53 32L41 45"
        fill="none"
        stroke={`url(#${rightId})`}
        strokeWidth="6.4"
        strokeLinecap="round"
        strokeLinejoin="round"
      />
      <path
        d="M32 16.5C33.4 25.2 36.2 29.4 42.5 32C36.2 34.6 33.4 38.8 32 47.5C30.6 38.8 27.8 34.6 21.5 32C27.8 29.4 30.6 25.2 32 16.5Z"
        fill={`url(#${starId})`}
      />
    </svg>
  );
}

export function CodeClapWordmark({ className = "brand-name" }) {
  return (
    <strong className={className}>
      <span className="brand-word-code">code</span>
      <span className="brand-word-clap">Clap</span>
    </strong>
  );
}
