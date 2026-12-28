import { expect, test } from "@playwright/test";

// A step whose text contains HTML must render as text, never as markup (M9.5, NFR). The payload is a
// step intent; Vue text interpolation escapes it, so no <img> element is ever created.
const REAL = (process.env.PBX_TOKEN ?? "").length > 0;
test.skip(REAL, "the XSS payload is injected via a mocked step");

const PAYLOAD = "<img src=x onerror=alert(1)>";
// Each SSE frame ends with a blank line, exactly as the controller writes them.
const SSE =
  'event: match\ndata: {"objective_count":1,"status":"running"}\n\n' +
  `event: step\ndata: {"side":"red","tool":"http_request","intent":${JSON.stringify(PAYLOAD)}}\n\n`;

test("a step containing HTML shows as text, not markup", async ({ page }) => {
  await page.route("**/api/matches", (r) => r.fulfill({ status: 200, contentType: "application/json", body: '{"match_id":"m-xss"}' }));
  await page.route("**/api/matches/*/events", (r) => r.fulfill({ status: 200, contentType: "text/event-stream", body: SSE }));
  await page.goto("/");
  await page.fill('[data-test="token"]', "mock");
  await page.click('[data-test="start"]');
  const step = page.locator('[data-test="red-step"]').first();
  await expect(step).toContainText(PAYLOAD); // the literal markup is shown as text
  await expect(step.locator("img")).toHaveCount(0); // and no element was created from it
});
