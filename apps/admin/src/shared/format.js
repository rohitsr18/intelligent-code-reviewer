export function fmtMoney(minor, currency = "USD", exponent = 2) {
  const exp = Number.isInteger(exponent) ? exponent : 2;
  const amount = (Number(minor) || 0) / 10 ** exp;
  try {
    return new Intl.NumberFormat(undefined, {
      style: "currency",
      currency,
      minimumFractionDigits: exp,
      maximumFractionDigits: exp,
    }).format(amount);
  } catch {
    return `${currency} ${amount.toFixed(exp)}`;
  }
}

export function makeIdemKey() {
  if (typeof window !== "undefined" && window.crypto && typeof window.crypto.randomUUID === "function") {
    return `sub-${window.crypto.randomUUID()}`;
  }
  return `sub-${Date.now()}-${Math.random().toString(16).slice(2, 12)}`;
}

export function parseMajorToMinor(rawVal, exponent = 2) {
  const trimmed = String(rawVal ?? "").trim();
  const parsed = Number(trimmed);
  if (!trimmed || !Number.isFinite(parsed) || parsed < 0) return null;
  const factor = 10 ** (Number.isInteger(exponent) ? exponent : 2);
  return Math.round(parsed * factor);
}

export function parseOverrideBps(rawVal) {
  const trimmed = String(rawVal ?? "").trim();
  if (!trimmed) return { valid: true, bps: null };
  const pct = Number(trimmed);
  if (!Number.isFinite(pct) || pct < 0 || pct > 50) return { valid: false, bps: null };
  return { valid: true, bps: Math.round(pct * 100) };
}

export async function copyToClipboard(text) {
  if (navigator.clipboard && typeof navigator.clipboard.writeText === "function") {
    await navigator.clipboard.writeText(String(text || ""));
    return true;
  }
  return false;
}
