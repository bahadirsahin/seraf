import { expect, test } from '@playwright/test';
import { expectNoViolations } from './a11y';
import { checkErrorLinks, checkKeyboard } from './keyboard';
import { screens } from './screens';

// Every screen is prepared once per project (viewport and colour scheme), then checked three
// ways: axe, a screenshot against the baseline, and the keyboard. The order matters: the
// screenshot may empty a region, and the keyboard moves the focus.
for (const s of screens) {
  test(s.id, async ({ page }, info) => {
    await s.prepare(page);
    await page.waitForLoadState('networkidle');
    const masks = (s.mask ?? []).map((m) => page.locator(m));

    await test.step('axe', async () => {
      await expectNoViolations(page);
    });
    await test.step('screenshot', async () => {
      for (const sel of s.empty ?? []) await page.locator(sel).evaluate((e) => e.replaceChildren());
      await expect.soft(page).toHaveScreenshot(`${s.id}-${info.project.name}.png`, {
        fullPage: true,
        mask: masks,
      });
    });
    // The keyboard does not depend on the viewport width: check it once per colour scheme.
    if (info.project.name.startsWith('desktop') && !s.noKeyboard) {
      await test.step('keyboard', async () => {
        await checkKeyboard(page);
        if (s.errors) await checkErrorLinks(page);
      });
    }
  });
}
