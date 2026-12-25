// Real-pixel Playwright visual golden test harness for CI environments.
// Requires `@playwright/test` + Chromium (`npx playwright install chromium`).
// Run in CI: `npx playwright test tests/golden/playwright_golden.spec.mjs`

import { test, expect } from "@playwright/test";

const VIEWPORTS = [
  { name: "mobile-320", width: 320, height: 568 },
  { name: "tablet-768", width: 768, height: 1024 },
  { name: "desktop-1440", width: 1440, height: 900 },
];

for (const vp of VIEWPORTS) {
  test(`golden screenshot studio ${vp.name}`, async ({ page }) => {
    await page.setViewportSize({ width: vp.width, height: vp.height });
    await page.goto(process.env.GOLDEN_BASE_URL || "http://127.0.0.1:8080");
    await page.waitForSelector("#code-input");
    await expect(page).toHaveScreenshot(`studio-${vp.name}.png`, {
      fullPage: true,
      maxDiffPixelRatio: 0.01,
    });
  });
}

test("golden screenshot print layout", async ({ page }) => {
  await page.emulateMedia({ media: "print", reducedMotion: "reduce" });
  await page.setViewportSize({ width: 1280, height: 800 });
  await page.goto(process.env.GOLDEN_BASE_URL || "http://127.0.0.1:8080");
  await expect(page).toHaveScreenshot("studio-print.png", {
    fullPage: true,
    maxDiffPixelRatio: 0.02,
  });
});
