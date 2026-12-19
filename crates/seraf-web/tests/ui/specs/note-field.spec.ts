import { expect, test } from '@playwright/test';
import { readFileSync } from 'node:fs';
import { join } from 'node:path';
import { addForm, removeVariable } from './vf';

// The note of a variable (ADR 0028, assets/note-field.js). The screens (screens.ts) show how it
// looks; this file is what it does. It runs once, in the desktop project, against the fixture:
// the variable it saves has a name of its own and is deleted again.

interface Case {
  name: string;
  text: string;
  stored: string;
  chars: number;
  result: 'ok' | 'too-long' | 'hidden';
}

/** The fixture shared with the Rust tests (fixtures/note-checks.json). */
const cases = (JSON.parse(readFileSync(join(process.cwd(), 'fixtures', 'note-checks.json'), 'utf8')) as { cases: Case[] }).cases;

const count = (chars: number) => `${chars} of 500 characters`;

test('the count in the browser is the count of the server for every accepted or too long text', async ({ page }) => {
  await addForm(page);
  const field = page.locator('#nt');
  const line = page.locator('#nt-count');
  // What the server shows for an empty note, before anything is typed.
  await expect(line).toHaveText(count(0));
  const counted = cases.filter((c) => c.result !== 'hidden');
  expect(counted.length).toBeGreaterThan(40);
  for (const c of counted) {
    // Typed into the field as a person would: the textarea turns a line break into LF.
    await field.fill(c.text);
    await expect(line, c.name).toHaveText(count(c.chars));
    // Nothing is blocked, cut or changed while typing.
    await expect(field, c.name).toHaveValue(c.text.replace(/\r\n?/g, '\n'));
    expect(await field.evaluate((e: HTMLTextAreaElement) => e.validity.valid), c.name).toBe(true);
  }
});

test('a text over the limit is counted in full and is never cut', async ({ page }) => {
  await addForm(page);
  const long = 'x'.repeat(600);
  await page.locator('#nt').fill(long);
  await expect(page.locator('#nt-count')).toHaveText(count(600));
  await expect(page.locator('#nt')).toHaveValue(long);
  await expect(page.locator('#nt')).not.toHaveAttribute('maxlength', /.*/);
});

test('without the script the count of the server is shown', async ({ page }) => {
  await page.route('**/static/note-field.js', (route) => route.abort());
  await addForm(page);
  await expect(page.locator('#nt-count')).toHaveText(count(0));
  await page.locator('#nt').fill('abc');
  await expect(page.locator('#nt-count')).toHaveText(count(0));
});

test('a note is saved with a variable, shown on its page and removed by emptying the field', async ({ page }) => {
  const key = 'NOTE_SPEC';
  await addForm(page);
  await page.fill('#k', key);
  await page.fill('#v', 'value');
  await page.fill('#nt', 'Who to ask:\n<b>the platform team</b>');
  await page.locator('form[action="/variables/set"] button[type=submit]').click();
  await expect(page).toHaveURL(/done=saved&name=NOTE_SPEC/);
  try {
    await page.goto(`/variables/view?scope=global&name=${key}`);
    const note = page.locator('dl.detail .note-text');
    await expect(note).toHaveText('Who to ask:\n<b>the platform team</b>');
    await expect(note).toHaveAttribute('dir', 'auto');
    // The edit form shows it with its count, and saving it as shown changes nothing.
    await page.goto(`/variables/edit?scope=global&name=${key}`);
    await expect(page.locator('#nt')).toHaveValue('Who to ask:\n<b>the platform team</b>');
    await expect(page.locator('#nt-count')).toHaveText(count(36));
    // Emptied, it is removed, and only the note is saved: no new version of the value.
    await page.fill('#nt', '');
    await page.locator('form[action="/variables/set"] button[type=submit]').click();
    await expect(page).toHaveURL(/done=saved&name=NOTE_SPEC&kind=note/);
    await expect(page.locator('.notice.ok')).not.toContainText('Runners get it');
    await page.goto(`/variables/view?scope=global&name=${key}`);
    await expect(page.locator('dl.detail')).toContainText('No note');
  } finally {
    await removeVariable(page, key).catch(() => undefined);
  }
});
