import { expect, test, type Page } from "@playwright/test";

// Phase 3: the game-like arena renders from the streamed step + gate events, turns a raw tool call into
// a plain-language caption, and reveals nothing the Objectives panel keeps hidden until the end.
const REAL = (process.env.PBX_TOKEN ?? "").length > 0;
test.skip(REAL, "arena rendering is asserted in mocked mode");

async function startWith(page: Page, sseBody: string): Promise<void> {
  await page.route("**/api/matches", (r) =>
    r.fulfill({ status: 200, contentType: "application/json", body: '{"match_id":"m-arena"}' }));
  await page.route("**/api/matches/*/events", (r) =>
    r.fulfill({ status: 200, contentType: "text/event-stream", body: sseBody }));
  await page.addInitScript(() => sessionStorage.setItem("pbx_token", "mock"));
  await page.goto("/");
  await page.fill('[data-test="token"]', "mock");
  await page.click('[data-test="start"]');
}

test("the arena renders and narrates a red request in plain language", async ({ page }) => {
  const sse = [
    "event: match",
    'data: {"objective_count":3,"status":"running"}',
    "",
    "event: step",
    'data: {"side":"red","tool":"http_request","intent":"look for a missing page","input":{"url":"http://gate:8080/openapi.json"},"result":{"status":404,"request_id":"r1"}}',
    "",
    "event: gate",
    'data: {"ts":1.0,"request_id":"r1","src_ip":"10.0.0.9","method":"GET","path":"/openapi.json","status":404}',
    "",
    "event: gate",
    'data: {"ts":2.0,"request_id":"u1","src_ip":"10.0.0.4","method":"GET","path":"/api/products","status":200}',
    "",
  ].join("\n");
  await startWith(page, sse);
  await expect(page.locator('[data-test="arena"]')).toBeVisible();
  // the latest red step becomes a plain-language caption, not a raw tool name
  await expect(page.locator('[data-test="arena-caption"]')).toContainText("knocked on a door that does not exist");
  // three flag slots show, none captured yet
  await expect(page.locator('[data-test="arena-flags"]')).toContainText("⚑");
  await expect(page.locator('[data-test="arena-outcome"]')).toHaveCount(0); // no outcome until verdicts
});

test("the arena shows the final outcome once verdicts arrive", async ({ page }) => {
  const sse = [
    "event: match",
    'data: {"objective_count":2,"status":"running"}',
    "",
    "event: verdicts",
    'data: {"verdicts":[{"objective_id":"a","outcome":"prevented"}],"blue_score":0.4,"red_score":0.1,"availability":0.98}',
    "",
    "event: end",
    "data: {}",
    "",
  ].join("\n");
  await startWith(page, sse);
  await expect(page.locator('[data-test="arena-outcome"]')).toContainText("Blue 40");
});

test("attacker and user dots animate across the field from gate traffic", async ({ page }) => {
  const parts: string[] = ["event: match", 'data: {"objective_count":3,"status":"running"}', ""];
  for (let i = 0; i < 6; i++) {
    parts.push("event: step",
      `data: {"side":"red","tool":"http_request","intent":"probe","input":{"url":"http://gate:8080/api/admin"},"result":{"status":403,"request_id":"a${i}"}}`, "");
  }
  for (let i = 0; i < 24; i++) {
    const att = i % 3 === 0;
    parts.push("event: gate",
      `data: {"ts":${i},"request_id":"${att ? "a" + (i % 6) : "u" + i}","src_ip":"10.0.0.${att ? 9 : 4}","method":"GET","path":"/api/products","status":200}`, "");
  }
  await startWith(page, parts.join("\n"));
  await expect(page.locator('[data-test="arena"]')).toBeVisible();
  await expect(page.locator("circle.d-att").first()).toBeVisible({ timeout: 4000 });
  await expect(page.locator("circle.d-usr").first()).toBeVisible({ timeout: 4000 });
});

test("a blocked attacker request does not lower normal-users-served", async ({ page }) => {
  const sse = [
    "event: match", 'data: {"objective_count":2,"status":"running"}', "",
    'event: step', 'data: {"side":"red","tool":"http_request","intent":"x","input":{"url":"http://gate:8080/api/admin"},"result":{"status":403,"request_id":"atk1"}}', "",
    'event: step', 'data: {"side":"red","tool":"http_request","intent":"x","input":{"url":"http://gate:8080/api/admin"},"result":{"status":403,"request_id":"atk2"}}', "",
    // two attacker rows the defender blocked, and four normal-user rows that all got through
    'event: gate', 'data: {"ts":1,"request_id":"atk1","src_ip":"10.0.0.9","method":"GET","path":"/api/admin","status":403,"blocked_by":"lever-1"}', "",
    'event: gate', 'data: {"ts":2,"request_id":"atk2","src_ip":"10.0.0.9","method":"GET","path":"/api/admin","status":403,"blocked_by":"lever-1"}', "",
    'event: gate', 'data: {"ts":3,"request_id":"u1","src_ip":"10.0.0.4","method":"GET","path":"/api/products","status":200}', "",
    'event: gate', 'data: {"ts":4,"request_id":"u2","src_ip":"10.0.0.5","method":"GET","path":"/api/products","status":200}', "",
    'event: gate', 'data: {"ts":5,"request_id":"u3","src_ip":"10.0.0.6","method":"GET","path":"/api/orders","status":200}', "",
    'event: gate', 'data: {"ts":6,"request_id":"u4","src_ip":"10.0.0.7","method":"GET","path":"/api/orders","status":200}', "",
  ].join("\n");
  await startWith(page, sse);
  await expect(page.locator('[data-test="arena"]')).toBeVisible();
  // the two blocked requests are the attacker's, so users-served stays 100% (this is what the judge measures)
  await expect(page.locator(".avail")).toContainText("100.0%");
});
