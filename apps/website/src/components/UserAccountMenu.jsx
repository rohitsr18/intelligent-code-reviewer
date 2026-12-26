import { useEffect, useRef, useState } from "react";

function getStatusMeta(entitlement) {
  if (!entitlement) return { label: "No plan", tone: "dim" };
  if (entitlement.access_code === "PAYMENT_PENDING") {
    return { label: "Awaiting payment", tone: "warn" };
  }
  if (entitlement.subscription_ended) return { label: "Ended", tone: "error" };
  const subs = entitlement.subscriptions || [];
  const active = subs.find((s) => s.status === "active" || s.status === "trialing");
  if (active?.status === "trialing") return { label: "7-day trial", tone: "warn" };
  if (active?.status === "active" && active.cancel_at_period_end) {
    return { label: "Ending", tone: "warn" };
  }
  if (entitlement.has_active_subscription) return { label: "Active", tone: "active" };
  if (entitlement.notification_message) {
    return {
      label: "Action needed",
      tone: entitlement.notification_severity === "error" ? "error" : "warn",
    };
  }
  return { label: "No plan", tone: "dim" };
}

export default function UserAccountMenu({
  user,
  entitlement,
  onOpenAccount,
  onSignOut,
}) {
  const [open, setOpen] = useState(false);
  const rootRef = useRef(null);
  const triggerRef = useRef(null);
  const itemRefs = useRef([]);

  useEffect(() => {
    if (!open) return undefined;
    const onPointerDown = (e) => {
      if (rootRef.current && !rootRef.current.contains(e.target)) {
        setOpen(false);
      }
    };
    const onKeyDown = (e) => {
      if (e.key === "Escape") {
        e.preventDefault();
        setOpen(false);
        triggerRef.current?.focus();
      } else if (e.key === "ArrowDown" || e.key === "ArrowUp") {
        const items = itemRefs.current.filter(Boolean);
        if (!items.length) return;
        e.preventDefault();
        const cur = items.indexOf(document.activeElement);
        const next =
          e.key === "ArrowDown"
            ? (cur + 1) % items.length
            : (cur - 1 + items.length) % items.length;
        items[next]?.focus();
      }
    };
    document.addEventListener("mousedown", onPointerDown);
    document.addEventListener("keydown", onKeyDown);
    return () => {
      document.removeEventListener("mousedown", onPointerDown);
      document.removeEventListener("keydown", onKeyDown);
    };
  }, [open]);

  if (!user) return null;

  const status = getStatusMeta(entitlement);
  const subText = [user.email, user.phone_masked].filter(Boolean).join(" • ") || "Signed in";
  const badgeClass =
    status.tone === "active"
      ? "status-active"
      : status.tone === "warn"
        ? "status-trialing"
        : status.tone === "error"
          ? "status-expired"
          : "";
  const dotClass =
    status.tone === "active"
      ? "is-active"
      : status.tone === "warn"
        ? "is-warn"
        : status.tone === "error"
          ? "is-error"
          : "";

  return (
    <div ref={rootRef} className="user-menu">
      <button
        ref={triggerRef}
        type="button"
        className={`user-menu-trigger${open ? " is-open" : ""}`}
        aria-haspopup="menu"
        aria-expanded={open}
        aria-controls="user-account-menu"
        aria-label={`Account menu for ${user.display_name}`}
        onClick={() => setOpen((v) => !v)}
        onKeyDown={(e) => {
          if (e.key === "ArrowDown" && !open) {
            e.preventDefault();
            setOpen(true);
            requestAnimationFrame(() => itemRefs.current[0]?.focus());
          }
        }}
      >
        <svg viewBox="0 0 24 24" className="user-menu-bars" aria-hidden="true">
          <path d="M4 7h16" />
          <path d="M4 12h16" />
          <path d="M4 17h16" />
        </svg>
        <span className="user-menu-avatar" aria-hidden="true">
          <svg viewBox="0 0 24 24" className="user-menu-user-svg">
            <circle cx="12" cy="8.5" r="3.6" />
            <path d="M5.2 19.2a6.8 6.8 0 0 1 13.6 0" />
          </svg>
          {dotClass ? <span className={`user-menu-dot ${dotClass}`} /> : null}
        </span>
      </button>

      {open ? (
        <div
          id="user-account-menu"
          className="user-menu-dropdown"
          role="menu"
          aria-label="Account options"
        >
          <div className="user-menu-head">
            <div className="user-menu-identity">
              <strong className="user-menu-name">{user.display_name}</strong>
              <span className="user-menu-sub">{subText}</span>
            </div>
            <span className={`status-badge ${badgeClass}`}>{status.label}</span>
          </div>

          <div className="user-menu-divider" role="separator" />

          <button
            ref={(el) => {
              itemRefs.current[0] = el;
            }}
            type="button"
            role="menuitem"
            className="user-menu-item"
            onClick={() => {
              setOpen(false);
              onOpenAccount(triggerRef.current);
            }}
          >
            <svg viewBox="0 0 24 24" className="user-menu-item-icon" aria-hidden="true">
              <path d="M12 3v11" />
              <path d="M7.5 9.5L12 14l4.5-4.5" />
              <path d="M4 18.5h16" />
            </svg>
            <span>My Account &amp; Software Downloads</span>
          </button>

          <div className="user-menu-divider" role="separator" />

          <button
            ref={(el) => {
              itemRefs.current[1] = el;
            }}
            type="button"
            role="menuitem"
            className="user-menu-item user-menu-item-danger"
            onClick={() => {
              setOpen(false);
              onSignOut();
            }}
          >
            <svg viewBox="0 0 24 24" className="user-menu-item-icon" aria-hidden="true">
              <path d="M9 21H5a2 2 0 0 1-2-2V5a2 2 0 0 1 2-2h4" />
              <path d="M16 17l5-5-5-5" />
              <path d="M21 12H9" />
            </svg>
            <span>Sign Out</span>
          </button>
        </div>
      ) : null}
    </div>
  );
}
