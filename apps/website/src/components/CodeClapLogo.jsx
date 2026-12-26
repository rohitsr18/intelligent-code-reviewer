import { useId } from "react";

const LEFT_PALM_OUTER =
  "M 27 22.8 C 33.8 25.8 39.2 31.8 39.2 39.4 C 39.2 47.0 33.8 53.0 27 56.0 C 23.6 57.5 19.8 56.6 17.2 54.4 L 6.4 44.2 C 3.4 41.5 3.4 37.1 6.4 34.4 L 17.2 24.4 C 19.8 22.1 23.6 21.3 27 22.8 Z";
const LEFT_PALM =
  "M 27.2 22.8 C 34.0 25.8 39.2 31.8 39.2 39.4 C 39.2 47.0 34.0 53.0 27.2 56.0 C 23.7 57.5 19.7 56.6 17.1 54.4 L 6.4 44.2 C 3.4 41.5 3.4 37.1 6.4 34.4 L 17.1 24.4 C 19.7 22.1 23.7 21.3 27.2 22.8 Z M 23.5 29.6 L 13.0 39.3 L 23.5 49.0 C 27.4 44.2 27.4 34.4 23.5 29.6 Z";
const RIGHT_PALM =
  "M 36.8 22.8 C 30.0 25.8 24.8 31.8 24.8 39.4 C 24.8 47.0 30.0 53.0 36.8 56.0 C 40.3 57.5 44.3 56.6 46.9 54.4 L 57.6 44.2 C 60.6 41.5 60.6 37.1 57.6 34.4 L 46.9 24.4 C 44.3 22.1 40.3 21.3 36.8 22.8 Z M 40.5 29.6 L 51.0 39.3 L 40.5 49.0 C 36.6 44.2 36.6 34.4 40.5 29.6 Z";
const RIGHT_PALM_OUTER =
  "M 36.8 22.8 C 30.0 25.8 24.8 31.8 24.8 39.4 C 24.8 47.0 30.0 53.0 36.8 56.0 C 40.3 57.5 44.3 56.6 46.9 54.4 L 57.6 44.2 C 60.6 41.5 60.6 37.1 57.6 34.4 L 46.9 24.4 C 44.3 22.1 40.3 21.3 36.8 22.8 Z";

export function CodeClapMark({ className = "brand-svg" }) {
  const uid = useId().replace(/[^a-zA-Z0-9_-]/g, "");
  const leftId = `${uid}-l`;
  const rightId = `${uid}-r`;
  const lensId = `${uid}-lens`;
  const rayLId = `${uid}-rl`;
  const rayCId = `${uid}-rc`;
  const rayRId = `${uid}-rr`;
  const clipId = `${uid}-lc`;
  return (
    <svg className={className} viewBox="0 0 64 64" width="36" height="36" aria-hidden="true">
      <defs>
        <linearGradient id={leftId} x1="6" y1="22" x2="36" y2="56" gradientUnits="userSpaceOnUse">
          <stop offset="0%" stopColor="#2dd4bf" />
          <stop offset="52%" stopColor="#0d9488" />
          <stop offset="100%" stopColor="#0284c7" />
        </linearGradient>
        <linearGradient id={rightId} x1="58" y1="22" x2="28" y2="56" gradientUnits="userSpaceOnUse">
          <stop offset="0%" stopColor="#38bdf8" />
          <stop offset="50%" stopColor="#2563eb" />
          <stop offset="100%" stopColor="#4f46e5" />
        </linearGradient>
        <linearGradient id={lensId} x1="32" y1="26" x2="32" y2="53" gradientUnits="userSpaceOnUse">
          <stop offset="0%" stopColor="#f0fdfa" />
          <stop offset="55%" stopColor="#e0f2fe" />
          <stop offset="100%" stopColor="#bae6fd" />
        </linearGradient>
        <linearGradient id={rayLId} x1="18" y1="7" x2="27" y2="20" gradientUnits="userSpaceOnUse">
          <stop offset="0%" stopColor="#14b8a6" />
          <stop offset="100%" stopColor="#0f766e" />
        </linearGradient>
        <linearGradient id={rayCId} x1="32" y1="4" x2="32" y2="18" gradientUnits="userSpaceOnUse">
          <stop offset="0%" stopColor="#0ea5e9" />
          <stop offset="100%" stopColor="#0284c7" />
        </linearGradient>
        <linearGradient id={rayRId} x1="46" y1="7" x2="37" y2="20" gradientUnits="userSpaceOnUse">
          <stop offset="0%" stopColor="#6366f1" />
          <stop offset="100%" stopColor="#4338ca" />
        </linearGradient>
        <clipPath id={clipId}>
          <path d={LEFT_PALM_OUTER} />
        </clipPath>
      </defs>
      <g transform="translate(0 -0.5)">
        <path
          d="M 19.2 10.6 C 18.6 9.3 20.3 8.0 21.6 8.9 L 26.8 16.0 C 27.3 16.8 26.9 17.9 26.1 18.2 L 25.1 18.6 C 24.3 18.9 23.3 18.5 22.9 17.6 Z"
          fill={`url(#${rayLId})`}
        />
        <path
          d="M 29.8 6.4 C 30.1 4.9 33.9 4.9 34.2 6.4 L 33.6 15.2 C 33.5 16.2 32.7 16.9 32.0 16.9 C 31.3 16.9 30.5 16.2 30.4 15.2 Z"
          fill={`url(#${rayCId})`}
        />
        <path
          d="M 42.4 8.9 C 43.7 8.0 45.4 9.3 44.8 10.6 L 41.1 17.6 C 40.7 18.5 39.7 18.9 38.9 18.6 L 37.9 18.2 C 37.1 17.9 36.7 16.8 37.2 16.0 Z"
          fill={`url(#${rayRId})`}
        />
        <path fillRule="evenodd" fill={`url(#${leftId})`} d={LEFT_PALM} />
        <path fillRule="evenodd" fill={`url(#${rightId})`} d={RIGHT_PALM} />
        <path clipPath={`url(#${clipId})`} fill={`url(#${lensId})`} d={RIGHT_PALM_OUTER} />
      </g>
    </svg>
  );
}

export function CodeClapWordmark({ className = "brand-name" }) {
  return (
    <strong className={className}>
      <span className="brand-word-code">Code</span>
      <span className="brand-word-clap">Clap</span>
    </strong>
  );
}
