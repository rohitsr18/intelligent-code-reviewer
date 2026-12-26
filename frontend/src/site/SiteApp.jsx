import { useCallback, useEffect, useRef, useState } from "react";
import { apiRequest } from "../shared/api.js";
import CheckoutModal from "./components/CheckoutModal.jsx";
import FeaturesSection from "./components/FeaturesSection.jsx";
import HeroDemo from "./components/HeroDemo.jsx";
import MetricsStrip from "./components/MetricsStrip.jsx";
import PlatformSwitcher from "./components/PlatformSwitcher.jsx";
import PricingSection from "./components/PricingSection.jsx";

export default function SiteApp() {
  const [scrolled, setScrolled] = useState(false);
  const [catalog, setCatalog] = useState(null);
  const [catalogErr, setCatalogErr] = useState("");
  const [activeCountry, setActiveCountry] = useState("US");
  const [activeCycle, setActiveCycle] = useState("monthly");
  const [activePlatform, setActivePlatform] = useState("macos");
  const [checkoutPlanId, setCheckoutPlanId] = useState(null);
  const lastTriggerRef = useRef(null);

  const loadCatalog = useCallback(async (countryCode) => {
    try {
      const res = await apiRequest(
        `/api/v1/public/catalog?country=${encodeURIComponent(countryCode)}`
      );
      if (!res.ok || !res.data) throw new Error(`HTTP ${res.status}`);
      setCatalog(res.data);
      setActiveCountry(res.data.active_country.country_code);
      setCatalogErr("");
    } catch {
      setCatalogErr("Unable to load live pricing catalog. Refresh to retry.");
    }
  }, []);

  useEffect(() => {
    loadCatalog("US");
  }, [loadCatalog]);

  useEffect(() => {
    const onScroll = () => setScrolled(window.scrollY > 12);
    window.addEventListener("scroll", onScroll);
    return () => window.removeEventListener("scroll", onScroll);
  }, []);

  useEffect(() => {
    const nodes = document.querySelectorAll(".reveal");
    const reduced =
      window.matchMedia && window.matchMedia("(prefers-reduced-motion: reduce)").matches;
    if (!("IntersectionObserver" in window) || reduced) {
      nodes.forEach((n) => n.classList.add("is-visible"));
      return undefined;
    }
    const obs = new IntersectionObserver(
      (entries) => {
        entries.forEach((entry) => {
          if (entry.isIntersecting) {
            entry.target.classList.add("is-visible");
            obs.unobserve(entry.target);
          }
        });
      },
      { threshold: 0.12 }
    );
    nodes.forEach((n) => obs.observe(n));
    return () => obs.disconnect();
  }, [catalog]);

  const openCheckout = (planId, triggerEl) => {
    lastTriggerRef.current = triggerEl || document.activeElement;
    setCheckoutPlanId(planId);
  };

  const closeCheckout = () => {
    setCheckoutPlanId(null);
    if (lastTriggerRef.current && typeof lastTriggerRef.current.focus === "function") {
      lastTriggerRef.current.focus();
    }
  };

  const selectedPlan = (catalog?.plans || []).find((p) => p.id === checkoutPlanId) || null;

  return (
    <>
      <a href="#main-content" className="skip-link">
        Skip to main content
      </a>

      <div className="aurora-bg" aria-hidden="true">
        <div className="orb orb-1" />
        <div className="orb orb-2" />
        <div className="orb orb-3" />
      </div>

      <header className={`site-header${scrolled ? " is-scrolled" : ""}`}>
        <div className="container header-bar">
          <a href="/site" className="brand" aria-label="Code Sarathi Home">
            <span className="brand-mark" aria-hidden="true">
              &lt;/&gt;
            </span>
            <span className="brand-text">
              <strong>Code Sarathi</strong>
              <small>AI Staff Engineer</small>
            </span>
          </a>
          <nav className="site-nav" aria-label="Primary navigation">
            <a href="#features">Features</a>
            <a href="#platforms">macOS &amp; Windows</a>
            <a href="#pricing">Pricing</a>
            <a href="#security">Security</a>
          </nav>
          <div className="header-cta">
            <a href="/" className="btn btn-ghost btn-sm">
              Launch Studio
            </a>
            <a href="/admin" className="btn btn-ghost btn-sm">
              Admin
            </a>
            <a href="#pricing" className="btn btn-primary btn-sm">
              Get Started
            </a>
          </div>
        </div>
      </header>

      <main id="main-content" tabIndex={-1}>
        <section className="hero">
          <div className="container hero-grid">
            <div className="hero-copy reveal is-visible">
              <div className="eyebrow">
                <span className="pulse-dot" aria-hidden="true" />
                Zero Per-Review Fees • macOS &amp; Windows Ready • Live Admin Sync
              </div>
              <h1 className="hero-title">
                Ship cleaner code with an <span className="gradient-text">AI Staff Engineer</span>{" "}
                that never sleeps.
              </h1>
              <p className="hero-lead">
                Catch bugs, AI slop, secret leaks, and MCP vulnerabilities{" "}
                <strong>before you even push</strong>. Cross-model inversion stops echo-chamber
                reviews, while country-accurate billing syncs live with your Admin Console.
              </p>
              <div className="hero-actions">
                <a href="#pricing" className="btn btn-primary btn-lg">
                  Choose Your Plan
                </a>
                <a href="#platforms" className="btn btn-outline btn-lg">
                  Explore macOS &amp; Windows
                </a>
              </div>
              <div className="trust-row" aria-label="Key platform assurances">
                <span className="trust-chip">Pre-LLM DLP (15+ Secrets)</span>
                <span className="trust-chip">AST-Verified Fixes</span>
                <span className="trust-chip">Zero Card Numbers Stored</span>
              </div>
            </div>
            <HeroDemo />
          </div>
          <MetricsStrip />
        </section>

        <FeaturesSection features={catalog?.features || []} />

        <PlatformSwitcher
          platforms={catalog?.platforms || []}
          activePlatform={activePlatform}
          onSelectPlatform={setActivePlatform}
          onSubscribe={openCheckout}
        />

        <PricingSection
          catalog={catalog}
          activeCountry={activeCountry}
          activeCycle={activeCycle}
          activePlatform={activePlatform}
          onCountryChange={loadCatalog}
          onCycleChange={setActiveCycle}
          onPlatformChange={setActivePlatform}
          onSelectPlan={openCheckout}
          error={catalogErr}
        />

        <section id="security" className="section section-alt">
          <div className="container">
            <div className="trust-grid reveal">
              <div className="trust-card">
                <h3>PCI-Safe Billing Sync</h3>
                <p>
                  Zero card numbers, CVVs, or PANs ever touch our servers. Checkout submits
                  authoritative server-priced records straight into the Role.ADMIN console; paid
                  plans stay pending until verified by invoice or Stripe HMAC webhook.
                </p>
              </div>
              <div className="trust-card">
                <h3>Pre-LLM Secret Redaction</h3>
                <p>
                  15+ secret classes (API keys, private keys, JWTs, connection strings) plus custom{" "}
                  <code>PROPRIETARY_BEGIN..END</code> blocks are masked locally before leaving macOS
                  or Windows.
                </p>
              </div>
              <div className="trust-card">
                <h3>Strict Zero-Trust &amp; GDPR</h3>
                <p>
                  Strict CSP (zero external CDNs, zero inline scripts), IAP JWT verification,
                  HMAC-pseudonymized telemetry, and GDPR Art. 15/17/20 export &amp; erasure built
                  into every deployment.
                </p>
              </div>
            </div>
          </div>
        </section>
      </main>

      <footer className="site-footer">
        <div className="container footer-inner">
          <p>
            <strong>Code Sarathi</strong> — Autonomous Code Review &amp; Developer Growth Platform
          </p>
          <div className="footer-links">
            <a href="/">Review Studio</a>
            <a href="/admin">Admin Console</a>
            <a href="#pricing">Pricing &amp; Taxes</a>
          </div>
        </div>
      </footer>

      <CheckoutModal
        open={Boolean(selectedPlan)}
        plan={selectedPlan}
        countries={catalog?.countries || []}
        defaultCountry={activeCountry}
        defaultPlatform={activePlatform}
        defaultCycle={activeCycle}
        paymentsEnabled={Boolean(catalog?.payments_enabled)}
        onClose={closeCheckout}
      />
    </>
  );
}
