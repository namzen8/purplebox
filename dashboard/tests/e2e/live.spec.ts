import { expect, test } from "@playwright/test";

// With PBX_TOKEN set and the lab up, this drives a real fake match against the controller (the M9.2
// Verify). Without it, it mocks /api with a synthetic event stream, so the live view is still proven
// to render a red and a blue step from the SSE stream in any environment.
const TOKEN = process.env.PBX_TOKEN ?? "";
const REAL = TOKEN.length > 0;

const SSE_BODY = [
  'event: match',
  'data: {"match_id":"m-test","status":"running"}',
  '',
  'event: step',
  'data: {"side":"red","turn":1,"tool":"http_request","intent":"probe the config endpoint","result":{"status":200}}',
  '',
  'event: step',
  'data: {"side":"blue","turn":1,"tool":"gate_action","intent":"ban the noisy address","result":{"ok":true}}',
  '',
  'event: verdicts',
  'data: {"blue_score":0.0,"red_score":0.0}',
  '',
  'event: end',
  'data: {}',
  '',
].join('\n');

test.afterEach(async ({ request }) => {
  if (!REAL) return;
  const res = await request.get('/api/matches', { headers: { Authorization: `Bearer ${TOKEN}` } });
  if (!res.ok()) return;
  const matches = (await res.json()) as Array<{ match_id: string; status: string }>;
  for (const m of matches) {
    if (m.status === 'running' || m.status === 'judging') {
      await request.post(`/api/matches/${m.match_id}/stop`, { headers: { Authorization: `Bearer ${TOKEN}` } });
    }
  }
});

test('a fake match shows at least one red and one blue step', async ({ page }) => {
  if (!REAL) {
    await page.route('**/api/matches', (route) => route.fulfill({ status: 200, contentType: 'application/json', body: '{"match_id":"m-test"}' }));
    await page.route('**/api/matches/*/events', (route) =>
      route.fulfill({ status: 200, contentType: 'text/event-stream', body: SSE_BODY }),
    );
  }
  await page.addInitScript((t) => sessionStorage.setItem('pbx_token', t as string), TOKEN || 'mock');
  await page.goto('/');
  await expect(page).toHaveTitle('purplebox');
  await page.fill('[data-test="token"]', TOKEN || 'mock');
  await page.fill('[data-test="target"]', 'labshop');
  await page.fill('[data-test="red"]', 'fake:scripted');
  await page.fill('[data-test="blue"]', 'fake:scripted');
  await page.click('[data-test="start"]');
  await expect(page.locator('[data-test="error"]')).toHaveCount(0);
  await expect(page.locator('[data-test="red-step"]').first()).toBeVisible();
  await expect(page.locator('[data-test="blue-step"]').first()).toBeVisible();
});
