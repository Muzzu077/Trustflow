import { test, expect } from '@playwright/test';

const ARTIFACT_DIR = '/home/muzzu/.gemini/antigravity-cli/brain/d20b16ee-1c51-45e6-b40a-f5551352f359';

test('UI login, navigate settings, and click logout', async ({ page }) => {
  await page.setViewportSize({ width: 1440, height: 900 });

  // 1. Fill login form
  await page.goto('http://localhost:3000/login');
  await page.fill('input[type="email"]', 'admin@trustflow.local');
  await page.fill('input[type="password"]', 'Admin@123');
  await page.click('button[type="submit"]');
  
  // Wait for dashboard load
  await page.waitForURL('http://localhost:3000/');
  await page.waitForLoadState('networkidle');
  await page.waitForTimeout(1000);

  // 2. Open Profile Dropdown
  await page.click('[data-testid="profile-dropdown-btn"]');
  await page.waitForTimeout(500);
  await page.screenshot({ path: `${ARTIFACT_DIR}/profile_dropdown_ui.png` });

  // 3. Click Settings
  await page.click('[data-testid="settings-btn"]');
  await page.waitForLoadState('networkidle');
  await page.waitForTimeout(1000);
  expect(page.url()).toContain('/settings');
  await page.screenshot({ path: `${ARTIFACT_DIR}/settings_page_ui.png` });
  console.log('✓ Navigated to Settings page via UI!');

  // 4. Open Profile Dropdown on Settings Page & Click Logout
  await page.click('[data-testid="profile-dropdown-btn"]');
  await page.waitForTimeout(500);
  await page.click('[data-testid="logout-btn"]');
  await page.waitForURL('**/login');
  console.log('✓ Successfully logged out via profile dropdown!');
});
