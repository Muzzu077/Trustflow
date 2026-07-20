import { test } from '@playwright/test';

const ARTIFACT_DIR = '/home/muzzu/.gemini/antigravity-cli/brain/d20b16ee-1c51-45e6-b40a-f5551352f359';

async function injectAuthToken(page) {
  const res = await page.request.post('http://localhost:3000/api/v1/auth/login', {
    headers: { 'Content-Type': 'application/json' },
    data: JSON.stringify({ email: 'admin@trustflow.local', password: 'Admin@123' })
  });
  const data = await res.json();
  
  await page.goto('http://localhost:3000/login');
  await page.evaluate((d) => {
    localStorage.setItem('tp_tokens', JSON.stringify({
      access_token: d.access_token,
      refresh_token: d.refresh_token
    }));
    localStorage.setItem('tp_user', JSON.stringify(d.user));
  }, data);
  await page.goto('http://localhost:3000/');
  await page.waitForLoadState('networkidle');
  await page.waitForTimeout(2000);
}

const routes = [
  { path: '/', name: 'dashboard' },
  { path: '/incidents', name: 'incidents' },
  { path: '/attack-graph', name: 'attack_graph' },
  { path: '/threat-intel', name: 'threat_intel' },
  { path: '/response', name: 'response' },
  { path: '/playbooks', name: 'playbooks' },
  { path: '/api-keys', name: 'api_keys' },
  { path: '/applications', name: 'applications' },
  { path: '/attack-surface', name: 'attack_surface' },
  { path: '/compliance', name: 'compliance' },
  { path: '/hunting', name: 'threat_hunting' },
  { path: '/edr', name: 'edr' },
  { path: '/assets', name: 'assets' },
  { path: '/cases', name: 'cases' },
  { path: '/copilot', name: 'copilot' },
  { path: '/detection-lab', name: 'detection_lab' },
  { path: '/anomaly-lab', name: 'anomaly_lab' },
  { path: '/timeline', name: 'security_timeline' },
];

test('screenshot all dashboard pages', async ({ page }) => {
  await page.setViewportSize({ width: 1440, height: 900 });
  await injectAuthToken(page);
  
  for (const route of routes) {
    await page.goto(`http://localhost:3000${route.path}`);
    await page.waitForLoadState('networkidle');
    await page.waitForTimeout(2000);
    await page.screenshot({ path: `${ARTIFACT_DIR}/dash_${route.name}.png`, fullPage: false });
    console.log(`✓ ${route.name} at ${page.url()}`);
  }
});
