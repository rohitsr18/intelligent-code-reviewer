const BRAND_LABELS = {
  visa: "Visa",
  mastercard: "Mastercard",
  amex: "American Express",
  jcb: "JCB",
  diners: "Diners Club",
  rupay: "RuPay",
  upi: "UPI",
};

export function CardBrandLogo({ id, label, className = "card-logo-svg", size = "md" }) {
  const key = String(id || "").toLowerCase();
  const title = label || BRAND_LABELS[key] || String(id || "Card");
  const w = size === "sm" ? 36 : 50;
  const h = size === "sm" ? 23 : 32;

  if (key === "visa") {
    return (
      <svg
        className={`${className} card-logo-${size}`}
        viewBox="0 0 60 38"
        width={w}
        height={h}
        role="img"
        aria-label={title}
      >
        <title>{title}</title>
        <rect x="0.75" y="0.75" width="58.5" height="36.5" rx="5" fill="#FFFFFF" stroke="#D1D5DB" strokeWidth="1.5" />
        <polygon points="8,12 16,12 14,15 11.2,15" fill="#F7B600" />
        <text
          x="30"
          y="25.5"
          textAnchor="middle"
          fill="#1434CB"
          fontFamily="Arial, Helvetica, sans-serif"
          fontWeight="900"
          fontStyle="italic"
          fontSize="16.5"
          letterSpacing="-0.5"
        >
          VISA
        </text>
      </svg>
    );
  }

  if (key === "mastercard") {
    return (
      <svg
        className={`${className} card-logo-${size}`}
        viewBox="0 0 60 38"
        width={w}
        height={h}
        role="img"
        aria-label={title}
      >
        <title>{title}</title>
        <rect x="0.75" y="0.75" width="58.5" height="36.5" rx="5" fill="#FFFFFF" stroke="#D1D5DB" strokeWidth="1.5" />
        <circle cx="23.5" cy="19" r="10.2" fill="#EB001B" />
        <circle cx="36.5" cy="19" r="10.2" fill="#F79E1B" />
        <path
          d="M30 11.08a10.2 10.2 0 0 1 0 15.84 10.2 10.2 0 0 1 0-15.84Z"
          fill="#FF5F00"
        />
      </svg>
    );
  }

  if (key === "amex") {
    return (
      <svg
        className={`${className} card-logo-${size}`}
        viewBox="0 0 60 38"
        width={w}
        height={h}
        role="img"
        aria-label={title}
      >
        <title>{title}</title>
        <rect x="0.75" y="0.75" width="58.5" height="36.5" rx="5" fill="#016FD0" stroke="#015CAE" strokeWidth="1.5" />
        <text
          x="30"
          y="17.5"
          textAnchor="middle"
          fill="#FFFFFF"
          fontFamily="Arial, Helvetica, sans-serif"
          fontWeight="800"
          fontSize="7.4"
          letterSpacing="0.4"
        >
          AMERICAN
        </text>
        <text
          x="30"
          y="26.5"
          textAnchor="middle"
          fill="#FFFFFF"
          fontFamily="Arial, Helvetica, sans-serif"
          fontWeight="800"
          fontSize="8.4"
          letterSpacing="0.5"
        >
          EXPRESS
        </text>
      </svg>
    );
  }

  if (key === "jcb") {
    return (
      <svg
        className={`${className} card-logo-${size}`}
        viewBox="0 0 60 38"
        width={w}
        height={h}
        role="img"
        aria-label={title}
      >
        <title>{title}</title>
        <rect x="0.75" y="0.75" width="58.5" height="36.5" rx="5" fill="#FFFFFF" stroke="#D1D5DB" strokeWidth="1.5" />
        <rect x="9.5" y="7" width="12.5" height="24" rx="3.2" fill="#0E4C96" />
        <rect x="23.75" y="7" width="12.5" height="24" rx="3.2" fill="#E4002B" />
        <rect x="38" y="7" width="12.5" height="24" rx="3.2" fill="#007A3D" />
        <text x="15.75" y="23" textAnchor="middle" fill="#FFFFFF" fontFamily="Arial, Helvetica, sans-serif" fontWeight="900" fontSize="11.5">J</text>
        <text x="30" y="23" textAnchor="middle" fill="#FFFFFF" fontFamily="Arial, Helvetica, sans-serif" fontWeight="900" fontSize="11.5">C</text>
        <text x="44.25" y="23" textAnchor="middle" fill="#FFFFFF" fontFamily="Arial, Helvetica, sans-serif" fontWeight="900" fontSize="11.5">B</text>
      </svg>
    );
  }

  if (key === "diners") {
    return (
      <svg
        className={`${className} card-logo-${size}`}
        viewBox="0 0 60 38"
        width={w}
        height={h}
        role="img"
        aria-label={title}
      >
        <title>{title}</title>
        <rect x="0.75" y="0.75" width="58.5" height="36.5" rx="5" fill="#FFFFFF" stroke="#D1D5DB" strokeWidth="1.5" />
        <circle cx="21" cy="19" r="9.5" fill="none" stroke="#0079BE" strokeWidth="2.1" />
        <path d="M18.6 13.5a6.2 6.2 0 0 0 0 11Z" fill="#0079BE" />
        <path d="M23.4 13.5a6.2 6.2 0 0 1 0 11Z" fill="#0079BE" />
        <text x="33.5" y="17.5" fill="#004A7C" fontFamily="Arial, Helvetica, sans-serif" fontWeight="700" fontSize="7.1">Diners</text>
        <text x="33.5" y="25.5" fill="#0079BE" fontFamily="Arial, Helvetica, sans-serif" fontWeight="700" fontSize="7.1">Club</text>
      </svg>
    );
  }

  if (key === "rupay") {
    return (
      <svg
        className={`${className} card-logo-${size}`}
        viewBox="0 0 60 38"
        width={w}
        height={h}
        role="img"
        aria-label={title}
      >
        <title>{title}</title>
        <rect x="0.75" y="0.75" width="58.5" height="36.5" rx="5" fill="#FFFFFF" stroke="#D1D5DB" strokeWidth="1.5" />
        <text
          x="25.5"
          y="23"
          textAnchor="middle"
          fontFamily="Arial, Helvetica, sans-serif"
          fontWeight="900"
          fontStyle="italic"
          fontSize="11.2"
          letterSpacing="-0.3"
        >
          <tspan fill="#1A3C8B">Ru</tspan>
          <tspan fill="#E46B22">Pay</tspan>
        </text>
        <polygon points="43.5,14 47.2,19 43.5,24 45.8,24 49.5,19 45.8,14" fill="#E46B22" />
        <polygon points="47.5,14 51.2,19 47.5,24 49.8,24 53.5,19 49.8,14" fill="#097939" />
      </svg>
    );
  }

  if (key === "upi") {
    return (
      <svg
        className={`${className} card-logo-${size}`}
        viewBox="0 0 60 38"
        width={w}
        height={h}
        role="img"
        aria-label={title}
      >
        <title>{title}</title>
        <rect x="0.75" y="0.75" width="58.5" height="36.5" rx="5" fill="#FFFFFF" stroke="#D1D5DB" strokeWidth="1.5" />
        <text
          x="23.5"
          y="23.5"
          textAnchor="middle"
          fill="#2E3192"
          fontFamily="Arial, Helvetica, sans-serif"
          fontWeight="900"
          fontStyle="italic"
          fontSize="14.5"
          letterSpacing="-0.2"
        >
          UPI
        </text>
        <polygon points="39.5,12 44.7,19 39.5,26 42.7,26 47.9,19 42.7,12" fill="#ED752E" />
        <polygon points="44.5,12 49.7,19 44.5,26 47.7,26 52.9,19 47.7,12" fill="#097939" />
      </svg>
    );
  }

  return (
    <svg
      className={`${className} card-logo-${size}`}
      viewBox="0 0 60 38"
      width={w}
      height={h}
      role="img"
      aria-label={title}
    >
      <title>{title}</title>
      <rect x="0.75" y="0.75" width="58.5" height="36.5" rx="5" fill="#F3F4F6" stroke="#D1D5DB" strokeWidth="1.5" />
      <rect x="6" y="10" width="48" height="6" fill="#374151" />
      <rect x="6" y="22" width="20" height="4" rx="1" fill="#9CA3AF" />
    </svg>
  );
}
