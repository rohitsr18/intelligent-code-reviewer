import assert from "node:assert/strict";
import fs from "node:fs";
import path from "node:path";
import test from "node:test";
import {
  fmtMoney,
  makeIdemKey,
  parseMajorToMinor,
  parseOverrideBps,
} from "../../frontend/src/shared/format.js";

const ROOT = path.resolve(import.meta.dirname, "..", "..");
const SRC_ROOT = path.join(ROOT, "frontend", "src");
const DIST_ROOT = path.join(ROOT, "app", "static", "react-app");

function walkFiles(dir) {
  const out = [];
  for (const entry of fs.readdirSync(dir, { withFileTypes: true })) {
    const full = path.join(dir, entry.name);
    if (entry.isDirectory()) out.push(...walkFiles(full));
    else out.push(full);
  }
  return out;
}

test("shared format helpers handle USD, INR, zero-decimal JPY, and strict numeric parsing", () => {
  assert.match(fmtMoney(1900, "USD", 2), /19\.00/);
  assert.match(fmtMoney(159600, "INR", 2), /1,596\.00/);
  const jpy = fmtMoney(2907, "JPY", 0);
  assert.match(jpy, /2,907/);
  assert.equal(jpy.includes(".00"), false);

  assert.equal(parseMajorToMinor("299.50", 2), 29950);
  assert.equal(parseMajorToMinor("2907", 0), 2907);
  assert.equal(parseMajorToMinor("abc", 2), null);
  assert.equal(parseMajorToMinor("-5", 2), null);

  assert.deepEqual(parseOverrideBps(""), { valid: true, bps: null });
  assert.deepEqual(parseOverrideBps("8.25"), { valid: true, bps: 825 });
  assert.equal(parseOverrideBps("75").valid, false);
  assert.match(makeIdemKey(), /^sub-/);
});

test("React source code has zero dangerouslySetInnerHTML, innerHTML, eval, or external CDNs", () => {
  const files = walkFiles(SRC_ROOT);
  assert.ok(files.length >= 15);
  for (const file of files) {
    const raw = fs.readFileSync(file, "utf8");
    const stripped = raw.replace(/\/\*[\s\S]*?\*\//g, "");
    assert.equal(
      /\b(?:dangerouslySetInnerHTML|innerHTML|outerHTML|document\.write|eval\(|new Function)\b/.test(
        stripped
      ),
      false,
      `Unsafe DOM API found in ${file}`
    );
    assert.equal(
      /https?:\/\//.test(stripped),
      false,
      `External URL found in ${file}`
    );
  }
});

test("compiled React Vite bundles exist, are CSP-strict, and reference only local assets", () => {
  for (const page of ["site.html", "admin.html"]) {
    const htmlPath = path.join(DIST_ROOT, page);
    assert.ok(fs.existsSync(htmlPath), `Missing built file ${page}`);
    const html = fs.readFileSync(htmlPath, "utf8");
    const cleaned = html.replace("http://www.w3.org/2000/svg", "");
    assert.ok(html.includes('id="root"'), `${page} missing React #root mount`);
    assert.equal(/<script(?![^>]*\bsrc=)/i.test(cleaned), false, `${page} has inline script`);
    assert.equal(/\bon[a-z]+\s*=/i.test(cleaned), false, `${page} has inline handler`);
    assert.equal(/\bstyle\s*=/i.test(cleaned), false, `${page} has inline style`);
    assert.equal(/https?:\/\//.test(cleaned), false, `${page} has external URL`);

    const refs = [...html.matchAll(/(?:src|href)="(\/static\/react-app\/[^"]+)"/g)].map((m) => m[1]);
    assert.ok(refs.length >= 2, `${page} expected JS + CSS refs`);
    for (const ref of refs) {
      const rel = ref.replace("/static/react-app/", "");
      const target = path.join(DIST_ROOT, rel);
      assert.ok(fs.existsSync(target) && fs.statSync(target).size > 0, `Missing asset: ${ref}`);
    }
  }
});
