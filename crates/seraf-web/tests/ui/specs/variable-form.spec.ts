import { expect, test } from '@playwright/test';
import { addForm, editForm, openLifetime, removeVariable } from './vf';

// The one-page variable form: what is shown follows what is chosen.

test('repository and environment appear only for a scope that needs them', async ({ page }) => {
  await addForm(page);
  for (const [scope, repo, env] of [
    ['global', false, false],
    ['repository', true, false],
    ['environment', true, true],
  ] as const) {
    await page.selectOption('#sc', scope);
    await expect(page.locator('#r')).toBeVisible({ visible: repo });
    await expect(page.locator('#e')).toBeVisible({ visible: env });
  }
  // The list and the fields next to it are the same height.
  const height = (s: string) => page.locator(s).evaluate((e) => e.getBoundingClientRect().height);
  expect(await height('#sc')).toBe(await height('#r'));
});

test('one help line follows the format', async ({ page }) => {
  await addForm(page);
  for (const [format, text] of [
    ['multiline', 'Several lines'],
    ['file', 'A file of any type'],
    ['text', 'A single line'],
  ]) {
    await page.check(`#f-${format}`);
    await expect(page.locator('#fh span:visible')).toHaveCount(1);
    await expect(page.locator('#fh span:visible')).toContainText(text);
  }
});

test('the lifetime is folded, opens with the keyboard, and its line follows it', async ({ page }) => {
  await addForm(page);
  const line = page.locator('#life-sum');
  await expect(line).toHaveText('Enabled · No expiry');
  await expect(page.locator('#en')).toBeHidden();
  await page.locator('#life > summary').focus();
  await page.keyboard.press('Enter');
  await expect(page.locator('#en')).toBeVisible();
  await expect(page.locator('#x-remind')).toBeHidden();
  await expect(page.locator('#xd')).toBeHidden();
  await page.check('#x-90');
  await expect(page.locator('#x-remind')).toBeVisible();
  await page.uncheck('#en');
  await expect(line).toHaveText('Disabled · Expires in 90 days');
  await page.check('#x-custom');
  await page.fill('#xd', '2027-01-31');
  await page.fill('#xt', '09:00');
  await expect(line).toHaveText('Disabled · Expires 2027-01-31 09:00 UTC');
});

test('a date typed in part does not block another choice', async ({ page }) => {
  await addForm(page);
  await page.fill('#k', 'PARTIAL_DATE');
  await page.fill('#v', 'value');
  await openLifetime(page);
  await page.check('#x-custom');
  await page.locator('#xd').focus();
  await page.keyboard.type('12');
  await page.check('#x-none');
  await page.locator('form[action="/variables/set"] button[type=submit]').click();
  await expect(page).toHaveURL(/done=saved&name=PARTIAL_DATE/);
  await removeVariable(page, 'PARTIAL_DATE');
});

test('adding a name that exists is refused, with a link to that variable', async ({ page }) => {
  await addForm(page);
  await page.fill('#k', 'REGION');
  await page.fill('#v', 'typed');
  await page.locator('form[action="/variables/set"] button[type=submit]').click();
  await expect(page.locator('#k-error')).toContainText('already exists in this scope. Nothing was saved.');
  await expect(page.locator('h1')).toHaveText('Add variable');
  await expect(page.locator('#v')).toHaveValue('');
  await page.getByRole('link', { name: 'Edit REGION' }).click();
  await expect(page.locator('h1')).toHaveText('Edit variable');
  await expect(page.locator('#k')).toHaveText('REGION · Global');
});

test('an edit shows its name and place as text, and an expiry opens the lifetime', async ({ page }) => {
  await editForm(page, 'REGISTRY_TOKEN');
  await expect(page.locator('#k')).toHaveText('REGISTRY_TOKEN · Global');
  await expect(page.locator('#sc')).toHaveCount(0);
  await expect(page.locator('#en')).toBeVisible();
});

test.describe('without the script', () => {
  test('a lifetime error comes back open', async ({ page }) => {
    // Only the markup the server sends decides this: the script is never loaded.
    await page.route('**/static/value-field.js', (route) => route.abort());
    await addForm(page);
    await page.fill('#k', 'NO_SCRIPT');
    await page.fill('#v', 'value');
    await openLifetime(page);
    await page.check('#x-custom');
    await page.fill('#xd', '2020-12-10');
    await page.fill('#xt', '09:00');
    await page.locator('form[action="/variables/set"] button[type=submit]').click();
    await expect(page.locator('#xd-error')).toBeVisible();
    await expect(page.locator('#life')).toHaveAttribute('open', '');
  });
});
