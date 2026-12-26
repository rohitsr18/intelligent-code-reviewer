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
