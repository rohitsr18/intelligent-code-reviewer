import { useCallback, useEffect, useMemo, useRef, useState } from "react";
import { apiRequest, setUserCsrfToken } from "./shared/api.js";
import { detectClientDevice, detectDeviceCountry } from "./shared/device.js";
import { downloadCodeClapPackage } from "./shared/download.js";
import AccountDownloadsPanel from "./components/AccountDownloadsPanel.jsx";
import { CodeClapMark, CodeClapWordmark } from "./components/CodeClapLogo.jsx";
import CheckoutModal from "./components/CheckoutModal.jsx";
import CompareSection from "./components/CompareSection.jsx";
import FeaturesSection from "./components/FeaturesSection.jsx";
import HeroDemo from "./components/HeroDemo.jsx";
import MetricsStrip from "./components/MetricsStrip.jsx";
import PlatformSwitcher from "./components/PlatformSwitcher.jsx";
import PricingSection from "./components/PricingSection.jsx";
import QualityScoresSection from "./components/QualityScoresSection.jsx";
import UserAccountMenu from "./components/UserAccountMenu.jsx";
import UserAuthModal from "./components/UserAuthModal.jsx";

export default function SiteApp() {
  const device = useMemo(() => detectClientDevice(), []);
  const [scrolled, setScrolled] = useState(false);
  const [activeSection, setActiveSection] = useState("capabilities");
  const progressRef = useRef(null);
  const [catalog, setCatalog] = useState(null);
  const [catalogErr, setCatalogErr] = useState("");
  const [qualityScores, setQualityScores] = useState(null);
  const [qualityScoresErr, setQualityScoresErr] = useState("");
  const [activeCountry, setActiveCountry] = useState("US");
  const [deviceCountryMeta, setDeviceCountryMeta] = useState(null);
  const manualCountryRef = useRef(false);
  const [activeCycle, setActiveCycle] = useState("monthly");
  const [activePlatform, setActivePlatform] = useState(device.os);

  const [user, setUser] = useState(null);
  const [entitlement, setEntitlement] = useState(null);
  const [authChecked, setAuthChecked] = useState(false);
  const [accountOpen, setAccountOpen] = useState(false);
  const pendingAccountRef = useRef(false);
  const accountTriggerRef = useRef(null);
  const [authModalOpen, setAuthModalOpen] = useState(false);
  const [authModalMode, setAuthModalMode] = useState("login");
  const [authReason, setAuthReason] = useState("");
  const [authError, setAuthError] = useState("");
  const [pendingPlanId, setPendingPlanId] = useState(null);

  const [checkoutPlanId, setCheckoutPlanId] = useState(null);
  const [heroDlBusy, setHeroDlBusy] = useState(false);
  const [heroDlNotice, setHeroDlNotice] = useState("");
  const lastTriggerRef = useRef(null);
  const detectedOsLabel = device.os === "windows" ? "Windows" : "macOS";

  const handleHeroDownload = async () => {
    setHeroDlNotice("");
    setHeroDlBusy(true);
    try {
      const summary = await downloadCodeClapPackage(device.os);
      setHeroDlNotice(`Download started: ${summary}`);
    } catch (err) {
      setHeroDlNotice(`Download failed: ${err.message || err}`);
    } finally {
      setHeroDlBusy(false);
    }
  };

  const loadCatalog = useCallback(async (countryCode, { userInitiated = false } = {}) => {
    if (userInitiated) manualCountryRef.current = true;
    try {
      const qs = countryCode ? `?country=${encodeURIComponent(countryCode)}` : "";
      const res = await apiRequest(`/api/v1/public/catalog${qs}`);
      if (!res.ok || !res.data) throw new Error(`HTTP ${res.status}`);
      let nextData = res.data;
      if (!countryCode && !manualCountryRef.current && !res.data?.detected_country?.detected) {
        const hint = detectDeviceCountry();
        const available = new Set((res.data.countries || []).map((c) => c.country_code));
        if (hint.detected && available.has(hint.countryCode)) {
          const match = (res.data.countries || []).find(
            (c) => c.country_code === hint.countryCode
          );
          if (match) {
            setDeviceCountryMeta({
              country_code: match.country_code,
              country_name: match.country_name,
              source: hint.source,
            });
          }
          if (hint.countryCode !== res.data.active_country.country_code) {
            const devRes = await apiRequest(
              `/api/v1/public/catalog?country=${encodeURIComponent(hint.countryCode)}`
            );
            if (devRes.ok && devRes.data) nextData = devRes.data;
          }
        }
      }
      setCatalog(nextData);
      setActiveCountry(nextData.active_country.country_code);
      setCatalogErr("");
    } catch {
      setCatalogErr("Unable to load live pricing catalog. Refresh to retry.");
    }
  }, []);

  const loadQualityScores = useCallback(async () => {
    try {
      const res = await apiRequest("/api/v1/public/quality-scores");
      if (!res.ok || !res.data) throw new Error(`HTTP ${res.status}`);
      setQualityScores(res.data);
      setQualityScoresErr("");
    } catch {
      setQualityScoresErr("Unable to load live nightly quality scores right now.");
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
    } finally {
      setAuthChecked(true);
    }
  }, []);

  useEffect(() => {
    const params = new URLSearchParams(window.location.search);
    const errCode = params.get("auth_error");
    const okProv = params.get("auth_ok");
    const authPrompt = params.get("auth");
    if (errCode || okProv || authPrompt === "signin") {
      if (authPrompt === "signin" && !errCode && !okProv) {
        setAuthModalMode("login");
        setAuthReason("Please sign in with your subscribed CodeClap account to use the service.");
        setAuthModalOpen(true);
      }
      const provMap = { github: "GitHub", google: "Google / Gmail", apple: "Apple" };
      const provName = provMap[params.get("provider") || ""] || "social provider";
      const retMode = params.get("auth_mode") === "signup" ? "register" : "login";
      if (errCode) {
        const msgMap = {
          account_not_found: `No CodeClap account exists for that ${provName} account. Switch to Create Account to sign up first.`,
          account_exists: `An account linked to this ${provName} login already exists. Please sign in instead.`,
          email_exists: `An account with this email already exists. Please sign in instead.`,
          provider_linked_other: `This email is already linked to a different ${provName} account.`,
          email_unverified: `A verified email address is required from ${provName}.`,
          invalid_state: "Your sign-in session expired or did not match this tab. Please retry.",
          oauth_denied: `${provName} sign-in was canceled.`,
          provider_not_configured: `${provName} sign-in is not configured on this server yet.`,
          oauth_failed: `Unable to complete ${provName} authentication. Please try again.`,
        };
        setAuthModalMode(retMode);
        setAuthError(msgMap[errCode] || `Unable to complete ${provName} authentication.`);
        setAuthModalOpen(true);
      }
      ["auth_error", "auth_ok", "provider", "auth_mode", "auth"].forEach((k) => params.delete(k));
      const cleanQs = params.toString();
      const nextUrl = `${window.location.pathname}${cleanQs ? `?${cleanQs}` : ""}${window.location.hash}`;
      window.history.replaceState({}, "", nextUrl);
    }
    // Omit country query param on initial load so server detects geographical country.
    loadCatalog();
    loadQualityScores();
    refreshAccount();
  }, [loadCatalog, loadQualityScores, refreshAccount]);

  useEffect(() => {
    let rafId = null;
    const sectionIds = ["capabilities", "compare", "workflow", "pricing", "security"];

    const updateScrollUI = () => {
      rafId = null;
      const y = window.scrollY || 0;
      setScrolled(y > 12);
      const maxScroll = Math.max(
        1,
        document.documentElement.scrollHeight - window.innerHeight
      );
      const ratio = Math.min(1, Math.max(0, y / maxScroll));
      if (progressRef.current) {
        progressRef.current.style.transform = `scaleX(${ratio.toFixed(4)})`;
      }
      let current = sectionIds[0];
      for (const id of sectionIds) {
        const el = document.getElementById(id);
        if (el && el.getBoundingClientRect().top <= 180) {
          current = id;
        }
      }
      setActiveSection(current);
    };

    const onScroll = () => {
      if (rafId === null) rafId = window.requestAnimationFrame(updateScrollUI);
    };
    updateScrollUI();
    window.addEventListener("scroll", onScroll, { passive: true });
    window.addEventListener("resize", onScroll, { passive: true });
    return () => {
      window.removeEventListener("scroll", onScroll);
      window.removeEventListener("resize", onScroll);
      if (rafId !== null) window.cancelAnimationFrame(rafId);
    };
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
      { threshold: 0.1, rootMargin: "0px 0px -32px 0px" }
    );
    nodes.forEach((n) => obs.observe(n));
    return () => obs.disconnect();
  }, [catalog, user]);

  useEffect(() => {
    const syncHash = () => {
      if (window.location.hash !== "#account" || !authChecked) return;
      if (user) {
        setAccountOpen(true);
      } else {
        pendingAccountRef.current = true;
        setAuthModalMode("login");
        setAuthReason("Please sign in to access My Account.");
        setAuthModalOpen(true);
      }
    };
    syncHash();
    window.addEventListener("hashchange", syncHash);
    return () => window.removeEventListener("hashchange", syncHash);
  }, [authChecked, user]);
  const openAccount = (triggerEl) => {
    accountTriggerRef.current = triggerEl || document.activeElement;
    setAccountOpen(true);
  };

  const closeAccount = () => {
    setAccountOpen(false);
    if (window.location.hash === "#account") {
      window.history.replaceState({}, "", `${window.location.pathname}${window.location.search}`);
    }
    if (accountTriggerRef.current && typeof accountTriggerRef.current.focus === "function") {
      accountTriggerRef.current.focus();
    }
  };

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
      return;
    }
    if (pendingAccountRef.current) {
      pendingAccountRef.current = false;
      setAccountOpen(true);
    }
  };

  const handleSignOut = async () => {
    await apiRequest("/api/v1/public/auth/logout", { method: "POST" }).catch(() => {});
    setUserCsrfToken("");
    setUser(null);
    setEntitlement(null);
    setAccountOpen(false);
    setCheckoutPlanId(null);
    if (window.location.hash === "#account") {
      window.history.replaceState({}, "", `${window.location.pathname}${window.location.search}`);
    }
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
        <div className="scroll-progress" aria-hidden="true">
          <div ref={progressRef} className="scroll-progress-bar" />
        </div>
        <div className="container header-bar">
          <a href="/site" className="brand" aria-label="CodeClap Home">
            <CodeClapMark className="brand-svg" />
            <CodeClapWordmark className="brand-name" />
          </a>
          <nav className="site-nav" aria-label="Primary navigation">
            {[
              ["capabilities", "Capabilities"],
              ["compare", "Compare"],
              ["workflow", "Workflow"],
              ["pricing", "Pricing"],
              ["security", "Security"],
            ].map(([id, label]) => (
              <a
                key={id}
                href={`#${id}`}
                className={activeSection === id ? "is-active" : undefined}
              >
                {label}
              </a>
            ))}
          </nav>
          <div className="header-cta">
            {user ? (
              <UserAccountMenu
                user={user}
                entitlement={entitlement}
                onOpenAccount={openAccount}
                onSignOut={handleSignOut}
              />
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
        {user && entitlement?.notification_message ? (
          <div className="container sub-top-banner-wrap">
            <div
              className={`inline-alert ${
                entitlement.notification_severity === "error"
                  ? "inline-danger"
                  : "inline-warn"
              }`}
              role="alert"
            >
              <div className="members-head">
                <span>{entitlement.notification_message}</span>
                {!entitlement.has_active_subscription ? (
                  <button
                    type="button"
                    className="btn btn-primary btn-sm"
                    onClick={() => {
                      document.getElementById("pricing")?.scrollIntoView({ behavior: "smooth" });
                    }}
                  >
                    {entitlement.subscription_ended ? "Subscribe Again" : "Subscribe Now"}
                  </button>
                ) : (
                  <button
                    type="button"
                    className="btn btn-outline btn-sm"
                    onClick={(e) => openAccount(e.currentTarget)}
                  >
                    Manage Plan
                  </button>
                )}
              </div>
            </div>
          </div>
        ) : null}
        <section className="hero">
          <div className="hero-grid-bg" aria-hidden="true" />
          <div className="container hero-layout">
            <div className="hero-copy hero-enter">
              <div className="eyebrow-line mono hero-seq-1">
                <span className="accent-dot" aria-hidden="true" />
                Cross-model review · Pre-push redaction
              </div>
              <h1 className="hero-title hero-seq-2">
                Code review built for{" "}
                <span className="hero-title-accent">agent-written code.</span>
              </h1>
              <p className="hero-lead hero-seq-3">
                Route reviews to a different model family than the one that wrote your diff, redact
                secrets locally before any prompt leaves your machine, and keep PR feedback anchored
                to verifiable evidence.
              </p>
              <div className="hero-actions hero-seq-4">
                <button
                  type="button"
                  className="btn btn-primary btn-lg"
                  disabled={heroDlBusy}
                  onClick={handleHeroDownload}
                >
                  {heroDlBusy ? "Preparing…" : `Download for ${detectedOsLabel}`}
                </button>
                <a href="#pricing" className="btn btn-outline btn-lg">
                  View Pricing
                </a>
              </div>
              {heroDlNotice ? (
                <p className="geo-status hero-seq-5" role="status" aria-live="polite">
                  {heroDlNotice}
                </p>
              ) : null}
              <div className="hero-notes mono hero-seq-5">
                <span>{device.hint}</span>
                <span>Free download · Subscription required to run</span>
                <span>Self-hosted VPC ready</span>
              </div>
            </div>
            <HeroDemo />
          </div>
        </section>

        <MetricsStrip />

        <FeaturesSection />

        <CompareSection />

        <PlatformSwitcher
          platforms={catalog?.platforms || []}
          activePlatform={activePlatform}
          device={device}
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

        <QualityScoresSection scores={qualityScores} error={qualityScoresErr} />

        <section id="security" className="section">
          <div className="container">
            <div className="section-head left reveal">
              <span className="eyebrow-mono">Security &amp; Compliance</span>
              <h2>Built for teams with strict data boundaries.</h2>
            </div>
            <div className="trust-grid reveal reveal-delay-1">
              <div className="trust-cell">
                <span className="trust-icon" aria-hidden="true">
                  <svg viewBox="0 0 24 24" className="trust-icon-svg">
                    <path d="M12 3l7 3v5c0 4.5-3 8.2-7 10-4-1.8-7-5.5-7-10V6l7-3z" />
                    <path d="M9.5 12l1.8 1.8L15 10" />
                  </svg>
                </span>
                <h3>Local Secret Redaction</h3>
                <p>
                  21 named credential classes and custom <code>PROPRIETARY_BEGIN..END</code> sections are
                  redacted before generating outbound LLM context.
                </p>
              </div>
              <div className="trust-cell">
                <span className="trust-icon" aria-hidden="true">
                  <svg viewBox="0 0 24 24" className="trust-icon-svg">
                    <rect x="3" y="4" width="18" height="12" rx="2" />
                    <path d="M8 20h8" />
                    <path d="M12 16v4" />
                  </svg>
                </span>
                <h3>Free Downloads, Verified Access</h3>
                <p>
                  Download SHA-256 verified bootstrap archives for macOS and Windows anytime. To
                  run full CodeClap services, sign in or sign up with a valid, payment-confirmed
                  subscription.
                </p>
              </div>
              <div className="trust-cell">
                <span className="trust-icon" aria-hidden="true">
                  <svg viewBox="0 0 24 24" className="trust-icon-svg">
                    <rect x="3" y="10" width="18" height="11" rx="2" />
                    <path d="M7 10V7a5 5 0 0 1 10 0v3" />
                    <circle cx="12" cy="15.5" r="1.2" />
                  </svg>
                </span>
                <h3>PCI-Safe &amp; Privacy Ready</h3>
                <p>
                  Leading global credit cards supported via tokenized checkout (Visa, Mastercard,
                  Amex, JCB, Diners Club). Zero raw card numbers stored,
                  PBKDF2-SHA256 auth, strict zero-CDN CSP, and GDPR Art. 15/17/20 endpoints.
                </p>
              </div>
            </div>
          </div>
        </section>

        <section className="cta-band">
          <div className="container">
            <div className="cta-inner reveal">
              <div>
                <h2>7-day free trial. Cancel anytime before day 7.</h2>
                <p className="muted">
                  Every plan includes macOS, Windows, and CI coverage. Auto-billing starts on day 8
                  only if you do not cancel before day 7.
                </p>
              </div>
              <div className="hero-actions">
                <button
                  type="button"
                  className="btn btn-primary btn-lg"
                  onClick={() => requestSubscribe("business")}
                >
                  Start 7-Day Free Trial
                </button>
                <a href="#pricing" className="btn btn-outline btn-lg">
                  Compare Plans
                </a>
              </div>
            </div>
          </div>
        </section>
      </main>

      <footer className="site-footer">
        <div className="container">
          <div className="footer-grid">
            <div className="footer-brand">
              <div className="brand">
                <CodeClapMark className="brand-svg" />
                <CodeClapWordmark className="brand-name" />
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
                onChange={(e) => loadCatalog(e.target.value, { userInitiated: true })}
              >
                {(catalog?.countries || []).map((c) => (
                  <option key={c.country_code} value={c.country_code}>
                    {c.country_name} — {c.currency}
                  </option>
                ))}
              </select>
              <span className="geo-status">
                {catalog?.detected_country?.detected
                  ? `Detected: ${catalog.detected_country.country_name} (${catalog.detected_country.country_code})`
                  : deviceCountryMeta
                    ? `Detected from device: ${deviceCountryMeta.country_name} (${deviceCountryMeta.country_code})`
                    : "Default region shown — verified at checkout"}
              </span>
            </div>
          </div>
          <div className="footer-bottom">
            <span>© 2026 CodeClap</span>
            <span className="footer-bottom-meta mono">
              Zero raw card data stored · Privacy-first architecture · Local DLP redaction
            </span>
          </div>
        </div>
      </footer>

      <AccountDownloadsPanel
        open={accountOpen}
        user={user}
        entitlement={entitlement}
        device={device}
        onRefresh={refreshAccount}
        onClose={closeAccount}
        onChoosePlan={() => {
          document.getElementById("pricing")?.scrollIntoView({ behavior: "smooth" });
        }}
      />

      <UserAuthModal
        open={authModalOpen}
        initialMode={authModalMode}
        reasonText={authReason}
        initialError={authError}
        onClose={() => {
          setAuthModalOpen(false);
          setAuthError("");
          setPendingPlanId(null);
          pendingAccountRef.current = false;
        }}
        onAuthenticated={handleAuthenticated}
      />

      <CheckoutModal
        open={Boolean(selectedPlan)}
        plan={selectedPlan}
        user={user}
        entitlement={entitlement}
        countries={catalog?.countries || []}
        cardBrands={catalog?.supported_card_brands || []}
        defaultCountry={activeCountry}
        defaultPlatform={activePlatform}
        defaultCycle={activeCycle}
        paymentsEnabled={Boolean(catalog?.payments_enabled)}
        onClose={closeCheckout}
        onOpenAccount={() => openAccount(lastTriggerRef.current)}
        onSubscribed={() => {
          refreshAccount();
        }}
      />
    </>
  );
}
