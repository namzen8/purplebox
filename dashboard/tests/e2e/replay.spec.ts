import { expect, test, type Page } from "@playwright/test";

// Replay steps through a stored match's steps in order and jumps to the verdicts. Mocked so the
// stored stream is deterministic.
const REAL = (process.env.PBX_TOKEN ?? "").length > 0;
test.skip(REAL, "replay timing is asserted in mocked mode");

const SSE = [
  "event: match",
  'data: {"objective_count":1,"status":"complete"}',
  "",
  "event: step",
  'data: {"side":"red","tool":"http_request","intent":"probe one"}',
  "",
  "event: step",
  'data: {"side":"blue","tool":"gate_action","intent":"ban two"}',
  "",
  "event: step",
  'data: {"side":"red","tool":"submit_flag","intent":"submit three"}',
  "",
  "event: verdicts",
  'data: {"verdicts":[{"objective_id":"orders","outcome":"exploited_undetected"}],"blue_score":0.0,"red_score":1.0}',
  "",
  "event: end",
  "data: {}",
  "",
].join("\n");

async function openReplay(page: Page): Promise<void> {
  await page.route("**/api/matches/*/events", (r) => r.fulfill({ status: 200, contentType: "text/event-stream", body: SSE }));
  await page.goto("/#/replay");
  await page.fill('[data-test="token"]', "mock");
  await page.fill('[data-test="run-id"]', "labshop-s1-x");
  await page.click('[data-test="load"]');
}

test("replay shows every step in order, then jumps to the verdicts", async ({ page }) => {
  await openReplay(page);
  await expect(page.locator('[data-test="cursor"]')).toHaveText("0 / 3");
  await page.click('[data-test="next"]');
  await expect(page.locator('[data-test="step"]').first()).toContainText("probe one");
  await page.click('[data-test="next"]');
  await expect(page.locator('[data-test="step"]').nth(1)).toContainText("ban two");
  await page.click('[data-test="next"]');
  await expect(page.locator('[data-test="step"]').nth(2)).toContainText("submit three");
  await page.click('[data-test="jump-verdicts"]');
  await expect(page.locator('[data-test="cursor"]')).toHaveText("3 / 3");
  await expect(page.locator('[data-test="objectives"]').getByText("orders")).toBeVisible();
  await expect(page.locator('[data-test="scores"]')).toContainText("1");
});

test("the arena outcome stays hidden until playback reaches the end", async ({ page }) => {
  await openReplay(page);
  await expect(page.locator('[data-test="arena"]')).toBeVisible();
  await expect(page.locator('[data-test="arena-outcome"]')).toHaveCount(0); // verdicts loaded, but not at the end yet
  await page.click('[data-test="jump-verdicts"]');
  await expect(page.locator('[data-test="arena-outcome"]')).toHaveCount(1); // now at the end: the result shows
});
