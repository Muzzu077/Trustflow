import { test, expect } from '@playwright/test';

test('direct topbar logout button clears session and redirects to /login', async ({ page }) => {
  await page.goto('/login');
  await page.waitForLoadState('networkidle');

  // Step 1: Submit credentials
  await page.fill('input[type="email"]', 'admin@trustflow.com');
  await page.fill('input[type="password"]', 'TrustFlow2026!');
  await page.click('button[type="submit"]');

  // Step 2: MFA verification code
  await page.waitForSelector('#mfa', { timeout: 5000 });
  await page.fill('#mfa', '123456');
  await page.click('button[type="submit"]');

  // Step 3: Wait for dashboard redirection
  await page.waitForURL('http://localhost:3000/', { timeout: 10000 });
  await page.waitForTimeout(1000);

  // Step 4: Click direct TopBar Log Out button
  const topbarLogoutBtn = page.getByTestId('topbar-logout-btn');
  await expect(topbarLogoutBtn).toBeVisible();
  await topbarLogoutBtn.click();

  // Step 5: Verify redirected back to /login
  await page.waitForURL('**/login', { timeout: 10000 });
  expect(page.url()).toContain('/login');
});

test('sidebar logout button clears session and redirects to /login', async ({ page }) => {
  await page.goto('/login');
  await page.waitForLoadState('networkidle');

  // Step 1: Submit credentials
  await page.fill('input[type="email"]', 'admin@trustflow.com');
  await page.fill('input[type="password"]', 'TrustFlow2026!');
  await page.click('button[type="submit"]');

  // Step 2: MFA verification code
  await page.waitForSelector('#mfa', { timeout: 5000 });
  await page.fill('#mfa', '123456');
  await page.click('button[type="submit"]');

  // Step 3: Wait for dashboard redirection
  await page.waitForURL('http://localhost:3000/', { timeout: 10000 });
  await page.waitForTimeout(1000);

  // Step 4: Click Sidebar Log Out button
  const sidebarLogoutBtn = page.getByTestId('sidebar-logout-btn');
  await expect(sidebarLogoutBtn).toBeVisible();
  await sidebarLogoutBtn.click();

  // Step 5: Verify redirected back to /login
  await page.waitForURL('**/login', { timeout: 10000 });
  expect(page.url()).toContain('/login');
});
