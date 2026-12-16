import { test } from '@playwright/test';
import { writeFileSync } from 'node:fs';
import { CREDS_FILE, confirmKey, setPassword, startSetup, type Creds, type Role } from './lib';

// Makes one onboarded user per role through the real first sign-in, and keeps the random
// credentials for the screens. They exist only in the fixture's memory and in this file.
// The names show in the sidebar of every signed-in screen, so they are fixed.
const NAMES: Record<Role, string> = { admin: 'ada', editor: 'eddie', viewer: 'vera' };

test('onboard one user per role', async ({ page }) => {
  const out: Partial<Creds> = {};
  for (const role of ['admin', 'editor', 'viewer'] as Role[]) {
    const username = await startSetup(page, role, NAMES[role]);
    const password = await setPassword(page);
    const key = await confirmKey(page);
    await page.check('#s');
    await page.click('button[type=submit]');
    await page.waitForURL('**/variables*');
    out[role] = { username, password, key };
    await page.context().clearCookies();
  }
  writeFileSync(CREDS_FILE, JSON.stringify(out), { mode: 0o600 });
});
