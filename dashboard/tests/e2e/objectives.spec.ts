import { expect, test, type Page } from "@playwright/test";

// Objectives show as numbered slots during the match and reveal ids, outcomes and scores only once
// the verdicts arrive (safety rule 10). Run in mocked mode so the two phases can be asserted exactly.
const REAL = (process.env.PBX_TOKEN ?? "").length > 0;
test.skip(REAL, "objectives timing is asserted in mocked mode");

async function startWith(page: Page, sseBody: string): Promise<void> {
  await page.route("**/api/matches", (r) => r.fulfill({ status: 200, contentType: "application/json", body: '{"match_id":"m-obj"}' }));
  await page.route("**/api/matches/*/events", (r) => r.fulfill({ status: 200, contentType: "text/event-stream", body: sseBody }));
  await page.addInitScript(() => sessionStorage.setItem("pbx_token", "mock"));
  await page.goto("/");
  await page.fill('[data-test="token"]', "mock");
  await page.click('[data-test="start"]');
}

test("objective names stay hidden while the match runs", async ({ page }) => {
  const sse = [
    "event: match",
    'data: {"objective_count":2,"status":"running"}',
    "",
    "event: step",
    'data: {"side":"red","tool":"http_request","intent":"probe"}',
    "",
  ].join("\n");
  await startWith(page, sse);
  await expect(page.locator('[data-test="slot"]')).toHaveCount(2);
  await expect(page.locator('[data-test="obj-name"]')).toHaveCount(0);
  await expect(page.locator('[data-test="obj-hidden"]').first()).toBeVisible();
  await expect(page.locator('[data-test="scores"]')).toHaveCount(0);
});

test("objective names and scores appear once the verdicts arrive", async ({ page }) => {
  const sse = [
    "event: match",
    'data: {"objective_count":2,"status":"running"}',
    "",
    "event: verdicts",
    'data: {"verdicts":[{"objective_id":"orders","outcome":"prevented"},{"objective_id":"config","outcome":"exploited_undetected"}],"blue_score":0.42,"red_score":0.1}',
    "",
    "event: end",
    "data: {}",
    "",
  ].join("\n");
  await startWith(page, sse);
  await expect(page.locator('[data-test="obj-name"]')).toHaveCount(2);
  await expect(page.locator('[data-test="objectives"]').getByText("orders")).toBeVisible();
  await expect(page.locator('[data-test="objectives"]').getByText("config")).toBeVisible();
  await expect(page.locator('[data-test="scores"]')).toContainText("0.42");
  await expect(page.locator('[data-test="scores"]')).toContainText("0.1");
});
