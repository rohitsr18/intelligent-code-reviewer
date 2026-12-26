import assert from "node:assert/strict";
import fs from "node:fs";
import path from "node:path";
import test from "node:test";
import { detectDeviceCountry } from "../../apps/website/src/shared/device.js";
import {
  fmtMoney,
  makeIdemKey,
  parseMajorToMinor,
  parseOverrideBps,
} from "../../apps/website/src/shared/format.js";

const ROOT = path.resolve(import.meta.dirname, "..", "..");

function walkFiles(dir) {
  const out = [];
  for (const entry of fs.readdirSync(dir, { withFileTypes: true })) {
    const full = path.join(dir, entry.name);
    if (entry.isDirectory()) out.push(...walkFiles(full));
    else out.push(full);
  }
  return out;
}

test("separate website & admin format helpers handle USD, INR, and zero-decimal JPY", () => {
  assert.match(fmtMoney(1900, "USD", 2), /19\.00/);
  assert.match(fmtMoney(159600, "INR", 2), /1,596\.00/);
  const jpy = fmtMoney(2907, "JPY", 0);
  assert.match(jpy, /2,907/);
  assert.equal(jpy.includes(".00"), false);
  assert.equal(parseMajorToMinor("299.50", 2), 29950);
  assert.equal(parseMajorToMinor("abc", 2), null);
  assert.deepEqual(parseOverrideBps("8.25"), { valid: true, bps: 825 });
  assert.equal(parseOverrideBps("75").valid, false);
  assert.match(makeIdemKey(), /^sub-/);
});

test("apps/website and apps/admin are strictly isolated with zero unsafe DOM APIs or CDNs", () => {
  assert.ok(fs.existsSync(path.join(ROOT, "apps", "website", "package.json")));
  assert.ok(fs.existsSync(path.join(ROOT, "apps", "admin", "package.json")));
  assert.equal(fs.existsSync(path.join(ROOT, "frontend")), false);

  for (const appDir of [
    path.join(ROOT, "apps", "website", "src"),
    path.join(ROOT, "apps", "admin", "src"),
  ]) {
    const files = walkFiles(appDir);
    assert.ok(files.length >= 6);
    for (const file of files) {
      const stripped = fs.readFileSync(file, "utf8").replace(/\/\*[\s\S]*?\*\//g, "");
      assert.equal(
        /\b(?:dangerouslySetInnerHTML|innerHTML|outerHTML|document\.write|eval\(|new Function)\b/.test(
          stripped
        ),
        false,
        `Unsafe DOM API found in ${file}`
      );
      assert.equal(/https?:\/\//.test(stripped), false, `External URL found in ${file}`);
    }
  }

  // Zero admin console code, admin routes, or Launch Studio links inside public website bundle
  const webBundle = fs.readFileSync(
    path.join(ROOT, "services", "public_site", "static", "assets", "website.js"),
    "utf8"
  );
  assert.equal(webBundle.includes("/api/v1/admin/"), false, "Admin API leaked into public bundle!");
  assert.equal(webBundle.includes('href:"/admin"'), false, "Admin link leaked into public website!");
  assert.equal(webBundle.includes("Launch Studio"), false, "Launch Studio link must be removed!");
  assert.equal(webBundle.includes("Verify in Admin Console"), false, "Admin console link leaked!");
  assert.equal(webBundle.includes("pricing-country"), false, "Country selector moved to footer!");
  assert.equal(webBundle.includes("footer-country"), true, "Footer country selector must exist!");
  assert.equal(webBundle.includes("co-country"), true, "Checkout billing country selector must exist!");
  assert.equal(webBundle.includes("My Account & Software Downloads"), false, "Use concise 'My Account' label!");
  assert.equal(webBundle.includes("My Account"), true, "My Account label must exist!");
  assert.equal(webBundle.includes("Cross-Platform Teams"), false, "Cross-Platform Teams tab must be removed!");
  assert.equal(webBundle.includes("Also for "), false, "Show only detected OS download button!");
});

test("device country auto-detection resolves timezone then locale offline without external URLs", () => {
  assert.deepEqual(detectDeviceCountry({ timeZone: "Asia/Kolkata", locales: ["en-US"] }), {
    countryCode: "IN",
    source: "device_timezone",
    detected: true,
  });
  assert.equal(detectDeviceCountry({ timeZone: "Asia/Calcutta" }).countryCode, "IN");
  assert.equal(detectDeviceCountry({ timeZone: "Asia/Singapore" }).countryCode, "SG");
  assert.equal(detectDeviceCountry({ timeZone: "Asia/Dubai" }).countryCode, "AE");
  assert.equal(detectDeviceCountry({ timeZone: "Europe/Paris" }).countryCode, "FR");
  assert.equal(detectDeviceCountry({ timeZone: "Australia/Sydney" }).countryCode, "AU");
  assert.deepEqual(detectDeviceCountry({ timeZone: "UTC", locales: ["en-GB"] }), {
    countryCode: "GB",
    source: "device_locale",
    detected: true,
  });
  assert.equal(detectDeviceCountry({ timeZone: "UTC", locales: [] }).detected, false);
});

test("both isolated React Vite bundles are CSP-strict and reference only local assets", () => {
  const checks = [
    {
      dir: path.join(ROOT, "services", "public_site", "static"),
      prefix: "/static/website/",
    },
    {
      dir: path.join(ROOT, "services", "admin_portal", "static"),
      prefix: "/static/admin-console/",
    },
  ];
  for (const { dir, prefix } of checks) {
    const htmlPath = path.join(dir, "index.html");
    assert.ok(fs.existsSync(htmlPath), `Missing built HTML: ${htmlPath}`);
    const html = fs.readFileSync(htmlPath, "utf8");
    const cleaned = html.replace("http://www.w3.org/2000/svg", "");
    assert.ok(html.includes('id="root"'));
    assert.equal(/<script(?![^>]*\bsrc=)/i.test(cleaned), false);
    assert.equal(/\bon[a-z]+\s*=/i.test(cleaned), false);
    assert.equal(/\bstyle\s*=/i.test(cleaned), false);
    assert.equal(/https?:\/\//.test(cleaned), false);
    const refs = [...html.matchAll(new RegExp(`(?:src|href)="(${prefix}[^"]+)"`, "g"))].map(
      (m) => m[1]
    );
    assert.ok(refs.length >= 2);
    for (const ref of refs) {
      const target = path.join(dir, ref.slice(prefix.length));
      assert.ok(fs.existsSync(target) && fs.statSync(target).size > 0, `Missing asset: ${ref}`);
    }
  }
});
