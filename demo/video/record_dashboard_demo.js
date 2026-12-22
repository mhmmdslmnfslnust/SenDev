const { chromium } = require('playwright');
const path = require('path');

const OUT_DIR = path.join(__dirname, 'out');
const BASE_URL = 'http://localhost:8743/index.html';

async function clickAndPause(page, selector, { pause = 1200, scrollIntoView = true } = {}) {
  const loc = page.locator(selector).first();
  await loc.waitFor({ state: 'visible' });
  if (scrollIntoView) await loc.scrollIntoViewIfNeeded();
  const box = await loc.boundingBox();
  if (box) {
    await page.mouse.move(box.x + box.width / 2, box.y + box.height / 2, { steps: 15 });
    await page.waitForTimeout(250);
  }
  await loc.click();
  await page.waitForTimeout(pause);
}

(async () => {
  const browser = await chromium.launch({ headless: true });
  const context = await browser.newContext({
    viewport: { width: 1600, height: 1000 },
    recordVideo: { dir: OUT_DIR, size: { width: 1600, height: 1000 } },
  });

  const page = await context.newPage();

  // Visual click indicator so the recording shows where the mouse acts.
  await page.addInitScript(() => {
    document.addEventListener('click', (e) => {
      const dot = document.createElement('div');
      dot.style.cssText = `
        position:fixed; left:${e.clientX - 14}px; top:${e.clientY - 14}px;
        width:28px; height:28px; border-radius:50%;
        border:3px solid #f59e0b; background:rgba(245,158,11,0.25);
        pointer-events:none; z-index:999999; transition:all .5s ease-out;`;
      document.body.appendChild(dot);
      requestAnimationFrame(() => {
        dot.style.transform = 'scale(2.2)';
        dot.style.opacity = '0';
      });
      setTimeout(() => dot.remove(), 550);
    });
  });

  await page.goto(BASE_URL);
  await page.waitForTimeout(2200);

  // Walk through the filters.
  for (const label of ['Blocked', 'Quarantined', 'Auto-remediated', 'Accepted (clean)', 'All']) {
    await clickAndPause(page, `button.filter-btn:has-text("${label}")`, { pause: 1100 });
  }

  // Open a BLOCK run's detail panel and let it sit.
  await clickAndPause(page, 'tr.run-row:has(.badge-BLOCK)', { pause: 1400 });
  await page.waitForTimeout(1600);
  await page.mouse.wheel(0, 500);
  await page.waitForTimeout(1800);
  await clickAndPause(page, '#close-detail', { pause: 600 });

  // Open an AUTO_REMEDIATE run's detail panel.
  await clickAndPause(page, 'tr.run-row:has(.badge-AUTO_REMEDIATE)', { pause: 2600 });
  await clickAndPause(page, '#close-detail', { pause: 600 });

  // Open an ACCEPT_CLEAN run too, briefly.
  await clickAndPause(page, 'tr.run-row:has(.badge-ACCEPT_CLEAN)', { pause: 1800 });
  await page.waitForTimeout(600);

  await context.close();
  await browser.close();

  console.log('DONE');
})().catch((err) => {
  console.error(err);
  process.exit(1);
});
