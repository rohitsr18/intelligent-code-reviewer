import test from "node:test";
import assert from "node:assert/strict";
import fs from "node:fs";
import path from "node:path";

const ROOT = path.resolve(import.meta.dirname, "../..");
const DESKTOP_DIR = path.join(ROOT, "apps/desktop");

function collectFiles(dir, exts) {
  const out = [];
  for (const entry of fs.readdirSync(dir, { withFileTypes: true })) {
    const full = path.join(dir, entry.name);
    if (entry.isDirectory()) out.push(...collectFiles(full, exts));
    else if (exts.some((e) => entry.name.endsWith(e))) out.push(full);
  }
  return out;
}

test("apps/desktop enforces strict Electron security baseline and safe IPC", () => {
  const mainSrc = fs.readFileSync(path.join(DESKTOP_DIR, "electron/main.cjs"), "utf8");
  const preloadSrc = fs.readFileSync(path.join(DESKTOP_DIR, "electron/preload.cjs"), "utf8");
  const builderCfg = fs.readFileSync(path.join(DESKTOP_DIR, "electron-builder.yml"), "utf8");

  assert.match(mainSrc, /contextIsolation:\s*true/);
  assert.match(mainSrc, /nodeIntegration:\s*false/);
  assert.match(mainSrc, /sandbox:\s*true/);
  assert.match(mainSrc, /webSecurity:\s*true/);
  assert.match(mainSrc, /safeStorage\.encryptString/);
  assert.match(mainSrc, /realpathSync/);
  assert.match(mainSrc, /execFileAsync\("git"/);
  assert.doesNotMatch(mainSrc, /\bchild_process\)\.exec\(/);
  assert.doesNotMatch(preloadSrc, /ipcRenderer\.invoke\([^"']/);
  assert.match(preloadSrc, /ALLOWED_MENU_COMMANDS/);
  assert.match(builderCfg, /target:\s*dmg/);
  assert.match(builderCfg, /target:\s*nsis/);
  assert.match(builderCfg, /hardenedRuntime:\s*true/);
});

test("apps/desktop renderer is CSP-strict, zero-CDN, zero-inline-style, zero-competitor", () => {
  const files = collectFiles(path.join(DESKTOP_DIR, "src"), [".js", ".jsx", ".css"]);
  assert.ok(files.length >= 10, `Expected >=10 desktop source files, got ${files.length}`);

  for (const file of files) {
    const src = fs.readFileSync(file, "utf8");
    const rel = path.relative(ROOT, file);
    assert.doesNotMatch(src, /dangerouslySetInnerHTML|\.innerHTML\s*=/, `Unsafe DOM in ${rel}`);
    assert.doesNotMatch(src, /\bstyle=\{\{/, `Inline style prop in ${rel}`);
    assert.doesNotMatch(
      src,
      /https?:\/\/(?!127\.0\.0\.1|localhost)[A-Za-z0-9]/i,
      `External URL found in ${rel}`
    );
    assert.doesNotMatch(src, /\b(codex|codeant|coderabbit)\b/i, `Competitor ref in ${rel}`);
  }

  const indexHtml = fs.readFileSync(path.join(DESKTOP_DIR, "index.html"), "utf8");
  assert.match(indexHtml, /Content-Security-Policy/);
  assert.match(indexHtml, /default-src 'self'/);
});

test("compiled desktop renderer bundle exists and references only local assets", () => {
  const htmlPath = path.join(ROOT, "services/desktop_ui/static/index.html");
  const jsPath = path.join(ROOT, "services/desktop_ui/static/assets/desktop.js");
  const cssPath = path.join(ROOT, "services/desktop_ui/static/assets/desktop.css");
  assert.ok(fs.existsSync(htmlPath), "desktop index.html missing");
  assert.ok(fs.existsSync(jsPath), "desktop.js missing");
  assert.ok(fs.existsSync(cssPath), "desktop.css missing");
  const html = fs.readFileSync(htmlPath, "utf8");
  assert.match(html, /\.\/assets\/desktop\.js/);
  assert.match(html, /\.\/assets\/desktop\.css/);
  const withoutCsp = html.replace(/content="default-src[^"]*"/i, "");
  assert.doesNotMatch(withoutCsp, /https?:\/\//i);
});
