import { defineConfig, devices } from "@playwright/test";

// With PBX_TOKEN and the lab up, the controller serves the dashboard at :7777 and drives a real match.
// Without it, Playwright serves the built dist with `vite preview` and specs mock /api. M9.5: three
// engines at two widths.
const REAL = (process.env.PBX_TOKEN ?? "").length > 0;
const MOCK_URL = "http://127.0.0.1:4173";
const engines = { chromium: devices["Desktop Chrome"], firefox: devices["Desktop Firefox"], webkit: devices["Desktop Safari"] };
const widths = [1280, 800];

export default defineConfig({
  testDir: "tests/e2e",
  timeout: 60_000,
  expect: { timeout: REAL ? 90_000 : 15_000 },
  use: { baseURL: process.env.PBX_BASE_URL ?? (REAL ? "http://127.0.0.1:7777" : MOCK_URL), trace: "off" },
  webServer: REAL
    ? undefined
    : { command: "npm run preview -- --port 4173 --strictPort --host 127.0.0.1", url: MOCK_URL, reuseExistingServer: false, timeout: 60_000 },
  projects: Object.entries(engines).flatMap(([name, dev]) =>
    widths.map((w) => ({ name: `${name}-${w}`, use: { ...dev, viewport: { width: w, height: 800 } } })),
  ),
});
