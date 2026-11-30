// Screenshot the public ATT&CK Navigator with a layer from layers/ uploaded through its UI.
// Usage: NODE_PATH=<dir containing playwright> node scripts/navigator_screenshot.js layers/coverage.json layers/img/coverage.png
// Declines the 'upgrade layer to the latest ATT&CK' prompt: the project uses v18 IDs (PREREG section 3).
const { chromium } = require('playwright');
const [layer, out] = process.argv.slice(2);
(async () => {
  const browser = await chromium.launch();
  const page = await browser.newPage({ viewport: { width: 2200, height: 1300 } });
  page.on('dialog', d => { console.log('dialog:', d.message()); d.accept(); });
  await page.goto('https://mitre-attack.github.io/attack-navigator/', { waitUntil: 'networkidle', timeout: 120000 });
  await page.getByText('Open Existing Layer').first().click();
  const input = page.locator('input[type=file]').first();
  await input.setInputFiles(layer);
  await page.getByRole('button', { name: 'No' }).click({ timeout: 30000 });  // keep ATT&CK v18 (PREREG section 3)
  await page.waitForTimeout(10000);
  await page.evaluate(() => { document.body.style.zoom = '0.55'; });
  await page.waitForTimeout(3000);
  const body = await page.locator('body').innerText();
  console.log(body.slice(0, 600).replace(/\n+/g, ' | '));
  await page.screenshot({ path: out, clip: { x: 0, y: 0, width: 2200, height: 730 } });
  await browser.close();
})().catch(e => { console.error(e); process.exit(1); });
