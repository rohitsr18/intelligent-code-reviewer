import { useId } from "react";

export function CodeClapMark({ className = "brand-svg" }) {
  const uid = useId().replace(/[^a-zA-Z0-9_-]/g, "");
  const bgId = `${uid}-bg`;
  const tealId = `${uid}-teal`;
  const sparkId = `${uid}-spark`;
  return (
    <svg className={className} viewBox="0 0 64 64" width="32" height="32" aria-hidden="true">
      <defs>
        <linearGradient id={bgId} x1="0" y1="0" x2="64" y2="64" gradientUnits="userSpaceOnUse">
          <stop offset="0%" stopColor="#111827" />
          <stop offset="100%" stopColor="#050811" />
        </linearGradient>
        <linearGradient id={tealId} x1="12" y1="14" x2="52" y2="52" gradientUnits="userSpaceOnUse">
          <stop offset="0%" stopColor="#5eead4" />
          <stop offset="52%" stopColor="#14b8a6" />
          <stop offset="100%" stopColor="#0ea5e9" />
        </linearGradient>
        <linearGradient id={sparkId} x1="32" y1="7" x2="32" y2="23" gradientUnits="userSpaceOnUse">
          <stop offset="0%" stopColor="#a7f3d0" />
          <stop offset="100%" stopColor="#2dd4bf" />
        </linearGradient>
      </defs>
      <rect x="2" y="2" width="60" height="60" rx="15" fill={`url(#${bgId})`} stroke="#2dd4bf" strokeOpacity="0.48" strokeWidth="2" />
      <path d="M32 9.5L32 16.5M22.5 13L26 18.2M41.5 13L38 18.2" stroke={`url(#${sparkId})`} strokeWidth="3.4" strokeLinecap="round" />
      <path d="M27.5 24.5L13.5 36.5L27.5 48.5" fill="none" stroke={`url(#${tealId})`} strokeWidth="5.4" strokeLinecap="round" strokeLinejoin="round" />
      <path d="M36.5 24.5L50.5 36.5L36.5 48.5" fill="none" stroke={`url(#${tealId})`} strokeWidth="5.4" strokeLinecap="round" strokeLinejoin="round" />
      <path d="M32 30.8L35.2 36.5L32 42.2L28.8 36.5Z" fill="#5eead4" />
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
