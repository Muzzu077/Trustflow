import { test } from '@playwright/test';

test('take screenshots of docs, benchmarks, and security', async ({ page }) => {
  await page.setViewportSize({ width: 1440, height: 900 });
  const paths = ['/docs', '/benchmarks', '/security'];
  for (const path of paths) {
    await page.goto(path);
    await page.waitForLoadState('networkidle');
    await page.waitForTimeout(1000);
    await page.screenshot({ 
      path: `/home/muzzu/.gemini/antigravity-cli/brain/d20b16ee-1c51-45e6-b40a-f5551352f359/shot${path.replace(/\//g, '_')}.png`, 
      fullPage: true 
    });
  }
});
