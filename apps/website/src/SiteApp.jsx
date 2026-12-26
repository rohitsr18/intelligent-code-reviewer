import { useCallback, useEffect, useMemo, useRef, useState } from "react";
import { apiRequest, setUserCsrfToken } from "./shared/api.js";
import { detectClientDevice } from "./shared/device.js";
import AccountDownloadsPanel from "./components/AccountDownloadsPanel.jsx";
import CheckoutModal from "./components/CheckoutModal.jsx";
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
  }, [catalog, user]);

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
              <small>Autonomous Code Reviewer</small>
            </span>
          </a>
          <nav className="site-nav" aria-label="Primary navigation">
            <a href="#features">Features</a>
            <a href="#platforms">macOS &amp; Windows</a>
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
                  Create Account
                </button>
              </>
            )}
          </div>
        </div>
      </header>

      <main id="main-content" tabIndex={-1}>
        <section className="hero">
          <div className="container hero-grid">
            <div className="hero-copy reveal is-visible">
              <div className="eyebrow">
                <span className="pulse-dot" aria-hidden="true" />
                {device.hint} • Zero Per-Review Fees
              </div>
              <h1 className="hero-title">
                Ship cleaner code with an <span className="gradient-text">AI Staff Engineer</span>{" "}
                that never sleeps.
              </h1>
              <p className="hero-lead">
                Catch bugs, AI slop, secret leaks, and MCP vulnerabilities{" "}
                <strong>before you push</strong>. Sign in, subscribe in your local currency &amp;
                tax regime, and download Code Sarathi built for your device.
              </p>
              <div className="hero-actions">
                <a href="#pricing" className="btn btn-primary btn-lg">
                  View Plans &amp; Subscribe
                </a>
                <a href="#platforms" className="btn btn-outline btn-lg">
                  Explore {device.os === "windows" ? "Windows" : "macOS"} &amp; Desktop
                </a>
              </div>
              <div className="trust-row" aria-label="Key platform assurances">
                <span className="trust-chip">Pre-LLM DLP (15+ Secrets)</span>
                <span className="trust-chip">AST-Verified Fixes</span>
                <span className="trust-chip">SHA-256 Verified Downloads</span>
              </div>
            </div>
            <HeroDemo />
          </div>
          <MetricsStrip />
        </section>

        <AccountDownloadsPanel
          user={user}
          entitlement={entitlement}
          device={device}
          onRefresh={refreshAccount}
          onChoosePlan={() => {
            document.getElementById("pricing")?.scrollIntoView({ behavior: "smooth" });
          }}
        />

        <FeaturesSection features={catalog?.features || []} />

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

        <section id="security" className="section section-alt">
          <div className="container">
            <div className="trust-grid reveal">
              <div className="trust-card">
                <h3>Subscription-Gated Access</h3>
                <p>
                  One unified subscription covers both macOS and Windows. Sign in, subscribe once,
                  and download the software build for whichever device you are using.
                </p>
              </div>
              <div className="trust-card">
                <h3>Pre-LLM Secret Redaction</h3>
                <p>
                  15+ secret classes plus custom <code>PROPRIETARY_BEGIN..END</code> blocks are
                  masked locally before leaving your workstation.
                </p>
              </div>
              <div className="trust-card">
                <h3>Zero-Trust &amp; PCI-Safe</h3>
                <p>
                  Zero raw card numbers stored, PBKDF2-SHA256 salted password hashes, strict CSP
                  with zero external CDNs, and GDPR Art. 15/17/20 privacy controls.
                </p>
              </div>
            </div>
          </div>
        </section>
      </main>

      <footer className="site-footer">
        <div className="container footer-inner">
          <div>
            <p>
              <strong>Code Sarathi</strong> — Autonomous Code Review &amp; Developer Growth Platform
            </p>
            <div className="footer-links">
              <a href="#features">Features</a>
              <a href="#platforms">macOS &amp; Windows</a>
              <a href="#pricing">Pricing &amp; Taxes</a>
              <a href="#security">Security</a>
            </div>
          </div>
          <div className="footer-country">
            <label htmlFor="footer-country">Country / Currency</label>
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
                : "Default region shown — verified on checkout"}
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
