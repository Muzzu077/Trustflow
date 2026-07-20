import { test } from '@playwright/test';

test('take screenshot of dashboard with logout buttons', async ({ page }) => {
  await page.setViewportSize({ width: 1440, height: 900 });
  await page.goto('/login');
  await page.waitForLoadState('networkidle');

  await page.fill('input[type="email"]', 'admin@trustflow.com');
  await page.fill('input[type="password"]', 'TrustFlow2026!');
  await page.click('button[type="submit"]');

  await page.waitForSelector('#mfa', { timeout: 5000 });
  await page.fill('#mfa', '123456');
  await page.click('button[type="submit"]');

  await page.waitForURL('http://localhost:3000/', { timeout: 10000 });
  await page.waitForTimeout(1000);

  await page.screenshot({ 
    path: `/home/muzzu/.gemini/antigravity-cli/brain/d20b16ee-1c51-45e6-b40a-f5551352f359/shot_dashboard_logout.png`, 
    fullPage: false 
  });
});
