const TIMEZONE_TO_COUNTRY = {
  "Asia/Kolkata": "IN",
  "Asia/Calcutta": "IN",
  "Asia/Singapore": "SG",
  "Asia/Dubai": "AE",
  "Asia/Muscat": "AE",
  "Asia/Riyadh": "SA",
  "Asia/Tokyo": "JP",
  "Asia/Seoul": "KR",
  "Asia/Bangkok": "TH",
  "Asia/Jakarta": "ID",
  "Asia/Pontianak": "ID",
  "Asia/Makassar": "ID",
  "Asia/Jayapura": "ID",
  "Asia/Kuala_Lumpur": "MY",
  "Asia/Kuching": "MY",
  "Asia/Manila": "PH",
  "Asia/Ho_Chi_Minh": "VN",
  "Asia/Saigon": "VN",
  "Africa/Johannesburg": "ZA",
  "Pacific/Auckland": "NZ",
  "Pacific/Chatham": "NZ",
  "Europe/London": "GB",
  "Europe/Dublin": "IE",
  "Europe/Paris": "FR",
  "Europe/Berlin": "DE",
  "Europe/Busingen": "DE",
  "Europe/Amsterdam": "NL",
  "Europe/Brussels": "BE",
  "Europe/Vienna": "AT",
  "Europe/Zurich": "CH",
  "Europe/Rome": "IT",
  "Europe/Madrid": "ES",
  "Europe/Ceuta": "ES",
  "Atlantic/Canary": "ES",
  "Europe/Lisbon": "PT",
  "Atlantic/Madeira": "PT",
  "Atlantic/Azores": "PT",
  "Europe/Warsaw": "PL",
  "Europe/Stockholm": "SE",
  "Europe/Oslo": "NO",
  "Europe/Copenhagen": "DK",
  "Europe/Helsinki": "FI",
  "America/New_York": "US",
  "America/Detroit": "US",
  "America/Kentucky/Louisville": "US",
  "America/Kentucky/Monticello": "US",
  "America/Indiana/Indianapolis": "US",
  "America/Indiana/Vincennes": "US",
  "America/Indiana/Winamac": "US",
  "America/Indiana/Marengo": "US",
  "America/Indiana/Petersburg": "US",
  "America/Indiana/Vevay": "US",
  "America/Chicago": "US",
  "America/Indiana/Tell_City": "US",
  "America/Indiana/Knox": "US",
  "America/Menominee": "US",
  "America/North_Dakota/Center": "US",
  "America/North_Dakota/New_Salem": "US",
  "America/North_Dakota/Beulah": "US",
  "America/Denver": "US",
  "America/Boise": "US",
  "America/Phoenix": "US",
  "America/Los_Angeles": "US",
  "America/Anchorage": "US",
  "America/Juneau": "US",
  "America/Sitka": "US",
  "America/Metlakatla": "US",
  "America/Yakutat": "US",
  "America/Nome": "US",
  "America/Adak": "US",
  "Pacific/Honolulu": "US",
  "America/Toronto": "CA",
  "America/Vancouver": "CA",
  "America/Edmonton": "CA",
  "America/Winnipeg": "CA",
  "America/Halifax": "CA",
  "America/St_Johns": "CA",
  "America/Regina": "CA",
  "America/Montreal": "CA",
  "America/Mexico_City": "MX",
  "America/Cancun": "MX",
  "America/Merida": "MX",
  "America/Monterrey": "MX",
  "America/Tijuana": "MX",
  "America/Sao_Paulo": "BR",
  "America/Manaus": "BR",
  "America/Recife": "BR",
  "America/Fortaleza": "BR",
  "America/Belem": "BR",
  "America/Curitiba": "BR",
};

export function countryFromTimezone(timeZone) {
  if (!timeZone || typeof timeZone !== "string") return "";
  const tz = timeZone.trim();
  if (TIMEZONE_TO_COUNTRY[tz]) return TIMEZONE_TO_COUNTRY[tz];
  if (tz.startsWith("Australia/")) return "AU";
  if (tz.startsWith("Brazil/")) return "BR";
  if (tz.startsWith("Canada/")) return "CA";
  if (tz.startsWith("US/")) return "US";
  if (tz.startsWith("Mexico/")) return "MX";
  return "";
}

export function countryFromLocales(locales) {
  if (!Array.isArray(locales)) return "";
  for (const tag of locales) {
    const match = /^[a-zA-Z]{2,3}[-_]([a-zA-Z]{2})(?:$|[-_])/.exec(String(tag || "").trim());
    if (match) return match[1].toUpperCase();
  }
  return "";
}

/**
 * Privacy-safe offline device country hint (zero external API calls, CSP-strict).
 * Used ONLY as a display default when trusted server edge geo headers are unavailable;
 * authoritative pricing floors remain strictly server-side.
 */
export function detectDeviceCountry({ timeZone, locales } = {}) {
  let tz = timeZone;
  if (tz === undefined && typeof Intl !== "undefined" && Intl.DateTimeFormat) {
    try {
      tz = Intl.DateTimeFormat().resolvedOptions().timeZone || "";
    } catch {
      tz = "";
    }
  }
  const byTz = countryFromTimezone(tz);
  if (byTz) {
    return { countryCode: byTz, source: "device_timezone", detected: true };
  }
  let langs = locales;
  if (langs === undefined && typeof navigator !== "undefined") {
    langs = Array.isArray(navigator.languages) && navigator.languages.length
      ? navigator.languages
      : navigator.language
        ? [navigator.language]
        : [];
  }
  const byLocale = countryFromLocales(langs);
  if (byLocale) {
    return { countryCode: byLocale, source: "device_locale", detected: true };
  }
  return { countryCode: "", source: "none", detected: false };
}

export function detectClientDevice() {
  if (typeof navigator === "undefined") {
    return { os: "macos", label: "macOS", hint: "Default selection", detected: false };
  }
  const uad = navigator.userAgentData;
  const plat = String((uad && uad.platform) || navigator.platform || "").toLowerCase();
  const ua = String(navigator.userAgent || "").toLowerCase();

  if (plat.includes("win") || ua.includes("windows")) {
    const isArm = ua.includes("arm64") || ua.includes("aarch64");
    return {
      os: "windows",
      label: "Windows",
      hint: isArm ? "Windows ARM64 detected" : "Windows x64 detected",
      detected: true,
    };
  }
  if (plat.includes("mac") || ua.includes("macintosh") || ua.includes("mac os x")) {
    return {
      os: "macos",
      label: "macOS",
      hint: "macOS detected (Apple Silicon & Intel compatible)",
      detected: true,
    };
  }
  return {
    os: "macos",
    label: "macOS / Windows",
    hint: "Select your target workstation OS",
    detected: false,
  };
}
