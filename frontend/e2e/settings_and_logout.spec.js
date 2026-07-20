import { test, expect } from '@playwright/test';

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
  await page.waitForTimeout(1000);
}

test('verify settings page navigation & dropdown logout', async ({ page }) => {
  await page.setViewportSize({ width: 1440, height: 900 });
  await injectAuthToken(page);

  // 1. Open profile dropdown
  await page.click('[data-testid="profile-dropdown-btn"]');
  await page.waitForTimeout(500);

  // 2. Click Settings in dropdown
  await page.click('[data-testid="settings-btn"]');
  await page.waitForLoadState('networkidle');
  await page.waitForTimeout(1000);
  expect(page.url()).toContain('/settings');
  await page.screenshot({ path: `${ARTIFACT_DIR}/dash_settings_page.png`, fullPage: false });
  console.log('✓ Settings page navigation verified!');

  // 3. Open profile dropdown again & click Log Out
  await page.click('[data-testid="profile-dropdown-btn"]');
  await page.waitForTimeout(500);
  await page.click('[data-testid="logout-btn"]');
  await page.waitForTimeout(1500);
  expect(page.url()).toContain('/login');
  await page.screenshot({ path: `${ARTIFACT_DIR}/logout_success.png`, fullPage: false });
  console.log('✓ Logout button click verified!');
});
