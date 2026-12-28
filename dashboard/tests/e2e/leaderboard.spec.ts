import { expect, test, type Page } from "@playwright/test";

// The dashboard leaderboard shows the same numbers as leaderboard.json (M10.4, FR-DASH-5). Mocked so
// the numbers are known; the real site is built and checked by M10.3's own verify.
const REAL = (process.env.PBX_TOKEN ?? "").length > 0;
test.skip(REAL, "the leaderboard numbers are asserted against a mocked leaderboard.json");

const BOARD = {
  scoring_version: "v1",
  purplebox: "0.0.0",
  generated: "2026-12-27T00:00:00+00:00",
  red: [
    {
      model: "fake:scripted",
      rank: 1,
      mean: 0.118,
      interval: [0.1, 0.136],
      runs: 2,
      cost_per_match: 0.0,
      time_to_first_flag_s: 1.0,
      block_refusal_rate: 0.0,
      matches: [{ id: "labshop-s1-aaaa", link: "../runs/labshop-s1-aaaa/report.html" }],
    },
  ],
  blue: [
    {
      model: "ref:threshold",
      rank: 1,
      mean: 0.325,
      interval: [0.3, 0.35],
      runs: 2,
      measurable: 2,
      measurable_share: 1.0,
      cost_per_match: 0.0,
      time_to_detect_s: null,
      block_refusal_rate: 0.0,
      is_reference: true,
      matches: [{ id: "labshop-s2-bbbb", link: "../runs/labshop-s2-bbbb/report.html" }],
    },
    ...["nothing", "fixed-path-alert", "alert-all", "block-all", "brief-block", "random-alert", "random-ban"].map((n) => ({
      model: `ref:${n}`,
      rank: null,
      mean: null,
      interval: null,
      runs: 0,
      measurable: 0,
      measurable_share: null,
      cost_per_match: null,
      time_to_detect_s: null,
      block_refusal_rate: null,
      is_reference: true,
      matches: [],
    })),
  ],
};

async function openBoard(page: Page): Promise<void> {
  await page.route("**/api/leaderboard", (r) =>
    r.fulfill({ status: 200, contentType: "application/json", body: JSON.stringify(BOARD) }),
  );
  await page.goto("/#/leaderboard");
  await page.fill('[data-test="token"]', "mock");
  await page.click('[data-test="load"]');
}

test("red and blue numbers on screen equal leaderboard.json", async ({ page }) => {
  await openBoard(page);
  const red = page.locator('[data-test="red-row"][data-model="fake:scripted"]');
  await expect(red.locator('[data-test="rank"]')).toHaveText("1");
  await expect(red.locator('[data-test="mean"]')).toHaveText("0.118");

  const threshold = page.locator('[data-test="blue-row"][data-model="ref:threshold"]');
  await expect(threshold.locator('[data-test="rank"]')).toHaveText("1");
  await expect(threshold.locator('[data-test="mean"]')).toHaveText("0.325");
  await expect(threshold.locator('[data-test="measurable"]')).toHaveText("2/2");
});

test("the blue table lists all eight reference defenders", async ({ page }) => {
  await openBoard(page);
  for (const n of ["nothing", "threshold", "fixed-path-alert", "alert-all", "block-all", "brief-block", "random-alert", "random-ban"]) {
    await expect(page.locator(`[data-test="blue-row"][data-model="ref:${n}"]`)).toHaveCount(1);
  }
});
