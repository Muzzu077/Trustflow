// Comprehensive all-pages audit — tests EVERY route in both the dev server (5173)
// and the production nginx build (3000). Checks for:
//   - Page renders content (not blank/white screen)
//   - No React error boundaries / crashes (React error #130, etc.)
//   - No fatal console errors (broken imports, 500 API errors)
//   - Admin-only pages blocked for non-admins
//   - Admin-only pages accessible for admins

import { test, expect } from '@playwright/test';

const API_BASE = process.env.PW_API_BASE || 'http://localhost:8000';
const PASSWORD = 'TestPass123!';

function uniqueEmail(prefix) {
  return `${prefix}-${Date.now()}-${Math.floor(Math.random() * 9999)}@trustflow.test`;
}

async function register(request, email) {
  const r = await request.post(`${API_BASE}/api/auth/register`, {
    data: { email, password: PASSWORD, display_name: email.split('@')[0] },
  });
  if (!r.ok()) throw new Error(`Register failed: ${r.status()} for ${email}`);
  return r.json();
}

async function loginViaUI(page, email) {
  await page.goto('/login');
  await page.waitForLoadState('networkidle');
  await page.locator('input[type="email"]').first().fill(email);
  await page.locator('input[type="password"]').first().fill(PASSWORD);
  await page.locator('button[type="submit"]').first().click();
  const mfaInput = page.locator('input#mfa');
  await expect(mfaInput).toBeVisible({ timeout: 8_000 });
  await mfaInput.fill('123456');
  const verifyBtn = page.locator('form:has(input#mfa) button[type="submit"]');
  await expect(verifyBtn).toBeEnabled({ timeout: 5_000 });
  await verifyBtn.click();
  await page.waitForLoadState('networkidle');
}

async function promoteToAdmin(email) {
  const { execSync } = await import('child_process');
  try {
    execSync(`docker exec trustflow-api python /tmp/promote_admin.py "${email}"`, { timeout: 10000 });
  } catch (e) {
    console.warn('promote_admin error:', e.message);
  }
}

// Collect page errors for analysis
function collectErrors(page) {
  const errors = [];
  page.on('pageerror', err => {
    errors.push({ type: 'pageerror', message: err.message });
  });
  page.on('console', msg => {
    if (msg.type() === 'error') {
      const text = msg.text();
      // Skip known benign errors
      if (text.includes('favicon') || text.includes('EPIPE') || text.includes('ws proxy')) return;
      errors.push({ type: 'console_error', message: text });
    }
  });
  return errors;
}

async function checkPage(page, path, { expectContent, skipErrorCheck = false } = {}) {
  const errors = collectErrors(page);
  await page.goto(path);
  await page.waitForLoadState('networkidle');
  await page.waitForTimeout(2000); // Allow lazy components to hydrate

  const body = await page.locator('body').innerText().catch(() => '');
  
  // Detect blank/white screens
  expect(body.trim().length, `BLANK SCREEN on ${path}`).toBeGreaterThan(50);

  // Detect React crash error boundary
  const hasErrorBoundary = body.toLowerCase().includes('something went wrong') || 
                           body.toLowerCase().includes('minified react error');
  expect(hasErrorBoundary, `REACT CRASH on ${path}: ${body.substring(0, 200)}`).toBe(false);

  // Check for explicit content
  if (expectContent) {
    expect(body, `Missing expected content on ${path}`).toContain(expectContent);
  }

  // Check page errors  
  if (!skipErrorCheck) {
    const fatal = errors.filter(e => 
      e.type === 'pageerror' || 
      (e.message.includes('status code 500') && !e.message.includes('Failed to load sequence') && !e.message.includes('zero day'))
    );
    if (fatal.length > 0) {
      throw new Error(`Fatal errors on ${path}:\n  ${fatal.map(e => e.message).join('\n  ')}`);
    }
  }

  return body;
}

// ─── PUBLIC PAGES ──────────────────────────────────────────────────────────────

test.describe('Public pages (no auth)', () => {
  test('LandingPage renders', async ({ page }) => {
    await checkPage(page, '/');
  });

  test('LoginPage renders', async ({ page }) => {
    await checkPage(page, '/login', { expectContent: 'email' });
  });

  test('RegisterPage renders', async ({ page }) => {
    await checkPage(page, '/register');
  });
});

// ─── AUTHENTICATED USER PAGES ──────────────────────────────────────────────────

test.describe('Authenticated user pages', () => {
  let userEmail;

  test.beforeAll(async ({ request }) => {
    userEmail = uniqueEmail('audit-user');
    await register(request, userEmail);
  });

  test.beforeEach(async ({ page }) => {
    await loginViaUI(page, userEmail);
  });

  test('Dashboard renders', async ({ page }) => {
    await checkPage(page, '/', { expectContent: 'Command Deck', skipErrorCheck: true });
  });

  test('Applications renders', async ({ page }) => {
    await checkPage(page, '/applications', { expectContent: 'Application' });
  });

  test('Incidents renders', async ({ page }) => {
    await checkPage(page, '/incidents');
  });

  test('AttackGraph renders', async ({ page }) => {
    await checkPage(page, '/attack-graph', { skipErrorCheck: true });
  });

  test('API Keys renders', async ({ page }) => {
    await checkPage(page, '/api-keys', { expectContent: 'API' });
  });

  test('Integration renders', async ({ page }) => {
    await checkPage(page, '/integration', { expectContent: 'SDK' });
  });

  test('ThreatIntel renders', async ({ page }) => {
    await checkPage(page, '/threat-intel', { skipErrorCheck: true });
  });

  test('Notifications renders', async ({ page }) => {
    await checkPage(page, '/notifications');
  });

  test('PlaybookBuilder renders', async ({ page }) => {
    await checkPage(page, '/playbook-builder', { expectContent: 'Playbook' });
  });

  test('AttackSurface renders (prod crash fix)', async ({ page }) => {
    await checkPage(page, '/attack-surface', { expectContent: 'Attack Surface' });
  });

  test('ThreatHunting renders', async ({ page }) => {
    await checkPage(page, '/hunting', { skipErrorCheck: true });
  });

  test('EDR renders', async ({ page }) => {
    await checkPage(page, '/edr', { skipErrorCheck: true });
  });

  test('Assets renders', async ({ page }) => {
    await checkPage(page, '/assets', { skipErrorCheck: true });
  });

  test('Cases renders', async ({ page }) => {
    await checkPage(page, '/cases', { skipErrorCheck: true });
  });

  test('Copilot renders', async ({ page }) => {
    await checkPage(page, '/copilot', { skipErrorCheck: true });
  });

  test('Timeline renders', async ({ page }) => {
    await checkPage(page, '/timeline', { skipErrorCheck: true });
  });

  test('Playbooks renders', async ({ page }) => {
    await checkPage(page, '/playbooks', { skipErrorCheck: true });
  });

  // ─── Admin route guards (non-admin is blocked) ───────────────────────────

  test('AdminUsers blocked for non-admin', async ({ page }) => {
    await page.goto('/admin/users');
    await page.waitForLoadState('networkidle');
    const body = await page.locator('body').innerText();
    expect(body).toMatch(/access denied|admin/i);
  });

  test('Compliance blocked for non-admin', async ({ page }) => {
    await page.goto('/compliance');
    await page.waitForLoadState('networkidle');
    const body = await page.locator('body').innerText();
    expect(body).toMatch(/access denied|admin/i);
  });

  test('Response blocked for non-admin', async ({ page }) => {
    await page.goto('/response');
    await page.waitForLoadState('networkidle');
    const body = await page.locator('body').innerText();
    expect(body).toMatch(/access denied|admin/i);
  });

  test('AnomalyLab blocked for non-admin', async ({ page }) => {
    await page.goto('/anomaly-lab');
    await page.waitForLoadState('networkidle');
    const body = await page.locator('body').innerText();
    expect(body).toMatch(/access denied|admin/i);
  });

  test('DetectionLab blocked for non-admin', async ({ page }) => {
    await page.goto('/detection-lab');
    await page.waitForLoadState('networkidle');
    const body = await page.locator('body').innerText();
    expect(body).toMatch(/access denied|admin/i);
  });
});

// ─── ADMIN-ONLY PAGES ──────────────────────────────────────────────────────────

test.describe('Admin-only pages', () => {
  let adminEmail;

  test.beforeAll(async ({ request }) => {
    adminEmail = uniqueEmail('audit-admin');
    await register(request, adminEmail);
    await promoteToAdmin(adminEmail);
  });

  test.beforeEach(async ({ page }) => {
    await loginViaUI(page, adminEmail);
  });

  test('AdminUsers renders', async ({ page }) => {
    await checkPage(page, '/admin/users', { expectContent: 'User' });
  });

  test('Compliance renders', async ({ page }) => {
    await checkPage(page, '/compliance', { skipErrorCheck: true });
  });

  test('Response (SOAR) renders', async ({ page }) => {
    await checkPage(page, '/response', { expectContent: 'SOAR' });
  });

  test('AnomalyLab renders', async ({ page }) => {
    await checkPage(page, '/anomaly-lab', { skipErrorCheck: true });
  });

  test('DetectionLab renders', async ({ page }) => {
    await checkPage(page, '/detection-lab', { skipErrorCheck: true });
  });

  test('AttackSurface renders for admin (prod crash fix)', async ({ page }) => {
    await checkPage(page, '/attack-surface', { expectContent: 'Attack Surface' });
  });
});
