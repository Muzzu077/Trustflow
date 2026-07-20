import { test, expect } from '@playwright/test';

const API_BASE = 'http://localhost:8000';
const PASSWORD = 'TestPass123!';

function uniqueEmail(prefix) {
  return `${prefix}-${Date.now()}-${Math.floor(Math.random() * 9999)}@trustflow.test`;
}

async function register(request, email) {
  const r = await request.post(`${API_BASE}/api/auth/register`, {
    data: { email, password: PASSWORD, display_name: email.split('@')[0] },
  });
  expect(r.ok()).toBeTruthy();
  return r.json();
}

async function loginViaUI(page, email) {
  await page.goto('/login');
  await page.waitForLoadState('networkidle');
  await page.locator('input[type="email"]').first().fill(email);
  await page.locator('input[type="password"]').first().fill(PASSWORD);
  await page.locator('button[type="submit"]').first().click();

  const mfaInput = page.locator('input#mfa');
  await expect(mfaInput).toBeVisible({ timeout: 5_000 });
  await mfaInput.fill('123456');

  const verifyBtn = page.locator('form:has(input#mfa) button[type="submit"]');
  await expect(verifyBtn).toBeEnabled({ timeout: 5_000 });
  await verifyBtn.click();

  await page.waitForLoadState('networkidle');
}

test('Check attack surface page', async ({ page, request }) => {
  const email = uniqueEmail('test-asm');
  await register(request, email);

  page.on('console', msg => {
    console.log(`CONSOLE [${msg.type()}]: ${msg.text()}`);
  });

  page.on('pageerror', err => {
    console.log(`PAGE EXCEPTION: ${err.message}`);
    console.log(err.stack);
  });

  page.on('requestfailed', request => {
    console.log(`REQUEST FAILED: ${request.url()} - ${request.failure()?.errorText}`);
  });

  page.on('response', response => {
    const status = response.status();
    if (status >= 400) {
      console.log(`RESPONSE ERROR: ${response.url()} status ${status}`);
    }
  });

  await loginViaUI(page, email);
  console.log('Logged in successfully, navigating to /attack-surface');
  await page.goto('/attack-surface');
  console.log('Navigated, waiting for network idle...');
  await page.waitForTimeout(5000);
  console.log('Done waiting 5s');
  
  const bodyText = await page.locator('body').innerText();
  console.log(`PAGE BODY TEXT SUMMARY:\n${bodyText.substring(0, 1000)}`);
});
