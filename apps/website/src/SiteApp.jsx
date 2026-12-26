import { useCallback, useEffect, useMemo, useRef, useState } from "react";
import { apiRequest, setUserCsrfToken } from "./shared/api.js";
import { detectClientDevice } from "./shared/device.js";
import AccountDownloadsPanel from "./components/AccountDownloadsPanel.jsx";
import CheckoutModal from "./components/CheckoutModal.jsx";
import CompareSection from "./components/CompareSection.jsx";
import FeaturesSection from "./components/FeaturesSection.jsx";
import HeroDemo from "./components/HeroDemo.jsx";
import MetricsStrip from "./components/MetricsStrip.jsx";
import PlatformSwitcher from "./components/PlatformSwitcher.jsx";
import PricingSection from "./components/PricingSection.jsx";
import UserAuthModal from "./components/UserAuthModal.jsx";

export default function SiteApp() {
  const device = useMemo(() => detectClientDevice(), []);
  const [scrolled, setScrolled] = useState(false);
  const [catalog, setCatalog] = useState(null);
  const [catalogErr, setCatalogErr] = useState("");
  const [activeCountry, setActiveCountry] = useState("US");
  const [activeCycle, setActiveCycle] = useState("monthly");
  const [activePlatform, setActivePlatform] = useState(device.os);

  const [user, setUser] = useState(null);
  const [entitlement, setEntitlement] = useState(null);
  const [authModalOpen, setAuthModalOpen] = useState(false);
  const [authModalMode, setAuthModalMode] = useState("login");
  const [authReason, setAuthReason] = useState("");
  const [pendingPlanId, setPendingPlanId] = useState(null);

  const [checkoutPlanId, setCheckoutPlanId] = useState(null);
  const lastTriggerRef = useRef(null);

  const loadCatalog = useCallback(async (countryCode) => {
    try {
      const qs = countryCode ? `?country=${encodeURIComponent(countryCode)}` : "";
      const res = await apiRequest(`/api/v1/public/catalog${qs}`);
      if (!res.ok || !res.data) throw new Error(`HTTP ${res.status}`);
      setCatalog(res.data);
      setActiveCountry(res.data.active_country.country_code);
      setCatalogErr("");
    } catch {
      setCatalogErr("Unable to load live pricing catalog. Refresh to retry.");
    }
  }, []);

  const refreshAccount = useCallback(async () => {
    try {
      const res = await apiRequest("/api/v1/public/auth/me");
      if (res.ok && res.data?.user) {
        setUserCsrfToken(res.data.csrf_token || "");
        setUser(res.data.user);
        setEntitlement(res.data.entitlement || null);
      } else {
        setUser(null);
        setEntitlement(null);
      }
    } catch {
      // stay signed out
    }
  }, []);

  useEffect(() => {
    // Omit country query param on initial load so server detects geographical country.
    loadCatalog();
    refreshAccount();
  }, [loadCatalog, refreshAccount]);

  useEffect(() => {
    const onScroll = () => setScrolled(window.scrollY > 12);
    window.addEventListener("scroll", onScroll);
    return () => window.removeEventListener("scroll", onScroll);
  }, []);

  // Require sign-in BEFORE initiating any subscription
  const requestSubscribe = (planId, triggerEl) => {
    lastTriggerRef.current = triggerEl || document.activeElement;
    if (!user) {
      setPendingPlanId(planId);
      setAuthModalMode("login");
      setAuthReason("Please sign in or create an account before starting your subscription.");
      setAuthModalOpen(true);
      return;
    }
    setCheckoutPlanId(planId);
  };

  const handleAuthenticated = async (signedInUser) => {
    setUser(signedInUser);
    setAuthModalOpen(false);
    setAuthReason("");
    await refreshAccount();
    if (pendingPlanId) {
      const next = pendingPlanId;
      setPendingPlanId(null);
      setCheckoutPlanId(next);
    }
  };

  const handleSignOut = async () => {
    await apiRequest("/api/v1/public/auth/logout", { method: "POST" }).catch(() => {});
    setUserCsrfToken("");
    setUser(null);
    setEntitlement(null);
    setCheckoutPlanId(null);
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

      <header className={`site-header${scrolled ? " is-scrolled" : ""}`}>
        <div className="container header-bar">
          <a href="/site" className="brand" aria-label="Code Sarathi Home">
            <span className="brand-mark mono" aria-hidden="true">
              &lt;/&gt;
            </span>
            <strong className="brand-name">Code Sarathi</strong>
          </a>
          <nav className="site-nav" aria-label="Primary navigation">
            <a href="#capabilities">Capabilities</a>
            <a href="#compare">Compare</a>
            <a href="#workflow">Workflow</a>
            <a href="#pricing">Pricing</a>
            <a href="#security">Security</a>
            {user ? <a href="#account">Downloads</a> : null}
          </nav>
          <div className="header-cta">
            {user ? (
              <>
                <a href="#account" className="btn btn-ghost btn-sm">
                  {user.display_name}
                </a>
                <button type="button" className="btn btn-outline btn-sm" onClick={handleSignOut}>
                  Sign Out
                </button>
              </>
            ) : (
              <>
                <button
                  type="button"
                  className="btn btn-ghost btn-sm"
                  onClick={() => {
                    setPendingPlanId(null);
                    setAuthModalMode("login");
                    setAuthReason("");
                    setAuthModalOpen(true);
                  }}
                >
                  Sign In
                </button>
                <button
                  type="button"
                  className="btn btn-primary btn-sm"
                  onClick={() => {
                    setPendingPlanId(null);
                    setAuthModalMode("register");
                    setAuthReason("");
                    setAuthModalOpen(true);
                  }}
                >
                  Get Started
                </button>
              </>
            )}
          </div>
        </div>
      </header>

      <main id="main-content" tabIndex={-1}>
        <section className="hero">
          <div className="hero-grid-bg" aria-hidden="true" />
          <div className="container hero-layout">
            <div className="hero-copy">
              <div className="eyebrow-line mono">
                <span className="accent-dot" aria-hidden="true" />
                Cross-model review · Pre-push redaction
              </div>
              <h1 className="hero-title">Code review built for agent-written code.</h1>
              <p className="hero-lead">
                Route reviews to a different model family than the one that wrote your diff, redact
                secrets locally before any prompt leaves your machine, and keep PR feedback anchored
                to verifiable evidence.
              </p>
              <div className="hero-actions">
                <a href="#pricing" className="btn btn-primary btn-lg">
                  View Pricing
                </a>
                <a href="#compare" className="btn btn-outline btn-lg">
                  How It Differs
                </a>
              </div>
              <div className="hero-notes mono">
                <span>{device.hint}</span>
                <span>macOS &amp; Windows included</span>
                <span>Self-hosted VPC ready</span>
              </div>
            </div>
            <HeroDemo />
          </div>
        </section>

        <MetricsStrip />

        <AccountDownloadsPanel
          user={user}
          entitlement={entitlement}
          device={device}
          onRefresh={refreshAccount}
          onChoosePlan={() => {
            document.getElementById("pricing")?.scrollIntoView({ behavior: "smooth" });
          }}
        />

        <FeaturesSection />

        <CompareSection />

        <PlatformSwitcher
          platforms={catalog?.platforms || []}
          activePlatform={activePlatform}
          onSelectPlatform={setActivePlatform}
          onSubscribe={requestSubscribe}
        />

        <PricingSection
          catalog={catalog}
          activeCycle={activeCycle}
          onCycleChange={setActiveCycle}
          onSelectPlan={requestSubscribe}
          error={catalogErr}
        />

        <section id="security" className="section">
          <div className="container">
            <div className="section-head left">
              <span className="eyebrow-mono">Security &amp; Compliance</span>
              <h2>Built for teams with strict data boundaries.</h2>
            </div>
            <div className="trust-grid">
              <div className="trust-cell">
                <h3>Local Secret Redaction</h3>
                <p>
                  15+ credential classes and custom <code>PROPRIETARY_BEGIN..END</code> sections are
                  redacted before generating outbound LLM context.
                </p>
              </div>
              <div className="trust-cell">
                <h3>Verified Cross-Platform Access</h3>
                <p>
                  Every customer signs in before subscribing. One active plan unlocks SHA-256
                  verified bootstrap archives for both macOS and Windows.
                </p>
              </div>
              <div className="trust-cell">
                <h3>PCI-Safe &amp; Privacy Ready</h3>
                <p>
                  Zero raw card numbers stored, PBKDF2-SHA256 salted password hashes, strict CSP
                  with zero external CDNs, and GDPR Art. 15/17/20 endpoints.
                </p>
              </div>
            </div>
          </div>
        </section>

        <section className="cta-band">
          <div className="container cta-inner">
            <div>
              <h2>Flat team pricing. Evidence-only reviews.</h2>
              <p className="muted">
                Start with Community BYOK or subscribe once for macOS, Windows, and CI coverage.
              </p>
            </div>
            <div className="hero-actions">
              <button
                type="button"
                className="btn btn-primary btn-lg"
                onClick={() => requestSubscribe("team_flat")}
              >
                Start Team Plan
              </button>
              <a href="#pricing" className="btn btn-outline btn-lg">
                Compare Plans
              </a>
            </div>
          </div>
        </section>
      </main>

      <footer className="site-footer">
        <div className="container footer-grid">
          <div className="footer-brand">
            <div className="brand">
              <span className="brand-mark mono" aria-hidden="true">
                &lt;/&gt;
              </span>
              <strong className="brand-name">Code Sarathi</strong>
            </div>
            <p className="muted">
              Autonomous code review with cross-model checks, local pre-push redaction, and
              evidence-gated pull request feedback.
            </p>
          </div>
          <div className="footer-col">
            <span className="footer-heading mono">Product</span>
            <a href="#capabilities">Capabilities</a>
            <a href="#compare">How It Differs</a>
            <a href="#workflow">Workflow</a>
            <a href="#pricing">Pricing</a>
          </div>
          <div className="footer-col">
            <span className="footer-heading mono">Trust</span>
            <a href="#security">Security</a>
            <a href="#security">Local Redaction</a>
            <a href="#workflow">macOS &amp; Windows</a>
          </div>
          <div className="footer-country">
            <label htmlFor="footer-country" className="footer-heading mono">
              Region &amp; Currency
            </label>
            <select
              id="footer-country"
              value={activeCountry}
              onChange={(e) => loadCatalog(e.target.value)}
            >
              {(catalog?.countries || []).map((c) => (
                <option key={c.country_code} value={c.country_code}>
                  {c.country_name} — {c.currency} ({c.tax_name} {c.tax_rate_pct}%)
                </option>
              ))}
            </select>
            <span className="geo-status">
              {catalog?.detected_country?.detected
                ? `Detected: ${catalog.detected_country.country_name} (${catalog.detected_country.country_code})`
                : "Default region shown — verified at checkout"}
            </span>
          </div>
        </div>
      </footer>

      <UserAuthModal
        open={authModalOpen}
        initialMode={authModalMode}
        reasonText={authReason}
        onClose={() => {
          setAuthModalOpen(false);
          setPendingPlanId(null);
        }}
        onAuthenticated={handleAuthenticated}
      />

      <CheckoutModal
        open={Boolean(selectedPlan)}
        plan={selectedPlan}
        user={user}
        countries={catalog?.countries || []}
        defaultCountry={activeCountry}
        defaultPlatform={activePlatform}
        defaultCycle={activeCycle}
        paymentsEnabled={Boolean(catalog?.payments_enabled)}
        onClose={closeCheckout}
        onSubscribed={() => {
          refreshAccount();
        }}
      />
    </>
  );
}
