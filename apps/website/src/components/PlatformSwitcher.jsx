import { useState } from "react";
import { copyToClipboard } from "../shared/format.js";

const OS_LABELS = {
  macos: { glyph: "\uF8FF", label: "macOS (Apple Silicon & Intel)" },
  windows: { glyph: "\u25A6", label: "Windows 10 / 11 (x64 & ARM64)" },
  both: { glyph: "", label: "macOS + Windows Teams" },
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
    <section id="platforms" className="section section-alt">
      <div className="container">
        <div className="section-head reveal">
          <span className="section-kicker">Cross-Platform Workflows</span>
          <h2>
            First-class experience on <span className="gradient-text">macOS</span> and{" "}
            <span className="gradient-text">Windows</span>.
          </h2>
          <p>
            One flat subscription unlocks the Web Studio, pre-push Gatekeeper CLI with local secret
            redaction, and self-hosted VPC Docker bundles across every workstation.
          </p>
        </div>

        <div className="os-switcher reveal" role="tablist" aria-label="Operating system selector">
          {(platforms.length ? platforms : [{ id: "macos" }, { id: "windows" }, { id: "both" }]).map(
            (plat) => {
              const meta = OS_LABELS[plat.id] || { glyph: "", label: plat.name || plat.id };
              const active = plat.id === activePlatform;
              return (
                <button
                  key={plat.id}
                  type="button"
                  className={`os-btn${active ? " is-active" : ""}`}
                  role="tab"
                  aria-selected={active}
                  onClick={() => onSelectPlatform(plat.id)}
                >
                  {meta.glyph ? (
                    <span className="os-glyph" aria-hidden="true">
                      {meta.glyph}
                    </span>
                  ) : null}
                  {meta.label}
                </button>
              );
            }
          )}
        </div>

        {current ? (
          <div className="os-panel reveal" role="tabpanel" aria-live="polite">
            <div className="os-info">
              <span className="badge-glow">{current.shell}</span>
              <h3>{current.name}</h3>
              <p className="muted">{current.subtitle}</p>
              <p className="req-line">{current.requirements}</p>
              <ul className="check-list">
                {current.highlights.map((item) => (
                  <li key={item}>{item}</li>
                ))}
              </ul>
              <button
                type="button"
                className="btn btn-primary"
                onClick={(e) => onSubscribe("team_flat", e.currentTarget)}
              >
                Subscribe — Includes macOS &amp; Windows
              </button>
            </div>
            <div className="os-terminal">
              <div className="terminal-head">
                <span>{current.shell} — Local Gatekeeper Quickstart</span>
                <button
                  type="button"
                  className="btn-chip"
                  onClick={() => handleCopy("install", current.install_command)}
                >
                  {copiedKey === "install"
                    ? "Copied!"
                    : copiedKey === "manual"
                      ? "Select & Copy"
                      : "Copy"}
                </button>
              </div>
              <pre className="terminal-body">{current.install_command}</pre>
              <div className="terminal-head terminal-subhead">
                <span>Launch Local Web Studio</span>
                <button
                  type="button"
                  className="btn-chip"
                  onClick={() => handleCopy("launch", current.launch_command)}
                >
                  {copiedKey === "launch" ? "Copied!" : "Copy"}
                </button>
              </div>
              <pre className="terminal-body">{current.launch_command}</pre>
              <p className="terminal-note">
                Honest packaging note: Runs via Python 3.11+, Git, and optional Docker
                Desktop/OrbStack — no unsigned binary downloads required.
              </p>
            </div>
          </div>
        ) : null}
      </div>
    </section>
  );
}
