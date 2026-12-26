import { useState } from "react";
import { copyToClipboard } from "../shared/format.js";

const OS_LABELS = {
  macos: "macOS",
  windows: "Windows",
  both: "Cross-Platform Teams",
};

export default function PlatformSwitcher({
  platforms = [],
  activePlatform,
  onSelectPlatform,
  onSubscribe,
}) {
  const [copiedKey, setCopiedKey] = useState("");
  const current = platforms.find((p) => p.id === activePlatform) || platforms[0] || null;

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
          {(platforms.length ? platforms : [{ id: "macos" }, { id: "windows" }, { id: "both" }]).map(
            (plat) => {
              const label = OS_LABELS[plat.id] || plat.name || plat.id;
              const active = plat.id === activePlatform;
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
            }
          )}
        </div>

        {current ? (
          <div key={current.id} className="workflow-grid panel-swap reveal reveal-delay-2" role="tabpanel" aria-live="polite">
            <div className="workflow-info">
              <div className="panel-kicker mono">{current.shell}</div>
              <h3>{current.name}</h3>
              <p className="muted">{current.subtitle}</p>
              <p className="req-line mono">{current.requirements}</p>
              <ul className="panel-list">
                {current.highlights.map((item) => (
                  <li key={item}>{item}</li>
                ))}
              </ul>
              <button
                type="button"
                className="btn btn-primary"
                onClick={(e) => onSubscribe("individual", e.currentTarget)}
              >
                Subscribe — Includes macOS &amp; Windows
              </button>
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
