import { useState } from "react";
import { downloadCodeClapPackage } from "../shared/download.js";
import { copyToClipboard } from "../shared/format.js";

const OS_LABELS = {
  macos: "macOS",
  windows: "Windows",
};

export default function PlatformSwitcher({
  platforms = [],
  activePlatform,
  device,
  onSelectPlatform,
  onSubscribe,
}) {
  const [copiedKey, setCopiedKey] = useState("");
  const [downloading, setDownloading] = useState("");
  const [dlMsg, setDlMsg] = useState("");
  const [dlErr, setDlErr] = useState("");
  const osPlatforms = (
    platforms.length ? platforms : [{ id: "macos" }, { id: "windows" }]
  ).filter((p) => p.id === "macos" || p.id === "windows");
  const selectedOs = activePlatform === "windows" ? "windows" : "macos";
  const current = osPlatforms.find((p) => p.id === selectedOs) || osPlatforms[0] || null;
  const activeLabel = current?.id === "windows" ? "Windows" : "macOS";
  const isDetectedOs = Boolean(device?.detected && current && device.os === current.id);

  const handleDownload = async (osId) => {
    setDlErr("");
    setDlMsg("");
    setDownloading(osId);
    try {
      const summary = await downloadCodeClapPackage(osId);
      setDlMsg(`Download started: ${summary}`);
    } catch (err) {
      setDlErr(`Download failed: ${err.message || err}`);
    } finally {
      setDownloading("");
    }
  };

  const handleCopy = async (key, text) => {
    try {
      const ok = await copyToClipboard(text);
      setCopiedKey(ok ? key : "manual");
    } catch {
      setCopiedKey("manual");
    }
    setTimeout(() => setCopiedKey(""), 1600);
  };

  return (
    <section id="workflow" className="section">
      <div className="container">
        <div className="section-head left reveal">
          <span className="eyebrow-mono">Local &amp; CI Workflow</span>
          <h2>One subscription covers macOS and Windows.</h2>
          <p>
            Run deterministic checks locally before pushing, then choose the bootstrap package for
            whichever workstation you are using.
          </p>
        </div>

        <div className="os-tabs reveal reveal-delay-1" role="tablist" aria-label="Operating system selector">
          {osPlatforms.map((plat) => {
            const label = OS_LABELS[plat.id] || plat.name || plat.id;
            const active = plat.id === current?.id;
            return (
              <button
                key={plat.id}
                type="button"
                className={`os-tab${active ? " is-active" : ""}`}
                role="tab"
                aria-selected={active}
                onClick={() => onSelectPlatform(plat.id)}
              >
                {label}
              </button>
            );
          })}
        </div>

        {device?.detected ? (
          <p className="req-line mono reveal reveal-delay-1">
            {device.hint} — CodeClap for {device.os === "windows" ? "Windows" : "macOS"} is
            selected automatically.
          </p>
        ) : null}

        {current ? (
          <div key={current.id} className="workflow-grid panel-swap reveal reveal-delay-2" role="tabpanel" aria-live="polite">
            <div className="workflow-info">
              <div className="panel-kicker mono">
                {current.shell}
                {isDetectedOs ? " · Detected for your device" : ""}
              </div>
              <h3>{current.name}</h3>
              <p className="muted">{current.subtitle}</p>
              <p className="req-line mono">{current.requirements}</p>
              <ul className="panel-list">
                {(current.highlights || []).map((item) => (
                  <li key={item}>{item}</li>
                ))}
              </ul>
              <div className="workflow-actions">
                <button
                  type="button"
                  className="btn btn-primary"
                  disabled={Boolean(downloading)}
                  onClick={() => handleDownload(current.id)}
                >
                  {downloading === current.id ? "Preparing…" : `Download for ${activeLabel}`}
                </button>
                <button
                  type="button"
                  className="btn btn-ghost btn-sm"
                  onClick={(e) => onSubscribe("individual", e.currentTarget)}
                >
                  Subscribe to Unlock Service
                </button>
              </div>
              <p className="fine-print left">
                Free to download without a subscription. Sign in or sign up with a valid,
                payment-confirmed subscription to use full CodeClap services.
              </p>
              {dlErr ? (
                <div className="inline-alert inline-danger" role="alert">
                  {dlErr}
                </div>
              ) : null}
              {dlMsg ? (
                <div className="inline-alert inline-ok" role="status">
                  {dlMsg}
                </div>
              ) : null}
            </div>

            <div className="terminal-card">
              <div className="terminal-head">
                <span className="term-title">
                  <span className="term-dots" aria-hidden="true">
                    <i />
                    <i />
                    <i />
                  </span>
                  <span className="mono">{current.shell} — pre-push dry run</span>
                </span>
                <button
                  type="button"
                  className="btn-quiet"
                  onClick={() => handleCopy("install", current.install_command)}
                >
                  {copiedKey === "install"
                    ? "Copied"
                    : copiedKey === "manual"
                      ? "Select & Copy"
                      : "Copy"}
                </button>
              </div>
              <pre className="terminal-body">
                <span className="prompt-sig">$ </span>
                {current.install_command}
              </pre>
              <div className="terminal-head terminal-divider">
                <span className="mono">start local service</span>
                <button
                  type="button"
                  className="btn-quiet"
                  onClick={() => handleCopy("launch", current.launch_command)}
                >
                  {copiedKey === "launch" ? "Copied" : "Copy"}
                </button>
              </div>
              <pre className="terminal-body">
                <span className="prompt-sig">$ </span>
                {current.launch_command}
              </pre>
              <p className="terminal-note">
                Packaging note: Downloads are SHA-256-verified bootstrap launcher archives (.zip)
                requiring Python 3.11+ and Git—not notarized .dmg or EV-signed .msi installers.
              </p>
            </div>
          </div>
        ) : null}
      </div>
    </section>
  );
}
