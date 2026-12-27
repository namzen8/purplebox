import { defineConfig, devices } from "@playwright/test";

// With PBX_TOKEN set, the controller (lab up) serves the dashboard at :7777 and drives a real match.
// Without it, Playwright serves the freshly built dist/ with `vite preview` and the spec mocks /api,
// so the live view is proven to render steps from the SSE stream in any environment.
const REAL = (process.env.PBX_TOKEN ?? "").length > 0;
const MOCK_URL = "http://127.0.0.1:4173";

export default defineConfig({
  testDir: "tests/e2e",
  timeout: 60_000,
  expect: { timeout: REAL ? 90_000 : 15_000 },
  use: { baseURL: process.env.PBX_BASE_URL ?? (REAL ? "http://127.0.0.1:7777" : MOCK_URL), trace: "off" },
  webServer: REAL
    ? undefined
    : { command: "npm run preview -- --port 4173 --strictPort --host 127.0.0.1", url: MOCK_URL, reuseExistingServer: false, timeout: 60_000 },
  projects: [{ name: "chromium", use: { ...devices["Desktop Chrome"] } }],
});
