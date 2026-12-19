import { expect, test, type Page } from '@playwright/test';
import {
  addForm,
  binary,
  counterLine,
  editForm,
  expand,
  expectOneMainControl,
  expectState,
  fakePem,
  keystore,
  loadChecks,
  openLifetime,
  removeVariable,
  sentFields,
  serverAnswers,
  stateOf,
} from './vf';

// How the form of a Multiline or File value behaves (ADR 0026, assets/value-field.js). The
// screens (screens.ts) show how it looks; this file is what it does. It runs once, in the
// desktop project, against the fixture: the variables it saves have names of their own and are
// deleted again, so that the screens never see them.

const created: string[] = [];
const MARK = 'marker-value-for-the-dom-check';

test.afterEach(async ({ page }) => {
  for (const key of created.splice(0)) await removeVariable(page, key).catch(() => undefined);
});

const ml = (page: Page) => page.locator('[data-for="multiline"]');
const requests = (page: Page) => {
  const seen: string[] = [];
  page.on('request', (r) => {
    if (r.method() === 'POST' && r.url().endsWith('/variables/set')) seen.push(r.postData() ?? '');
  });
  return seen;
};
/** The text of an element, empty if it is not shown. */
const shown = async (page: Page, sel: string) => ((await page.locator(sel).isVisible()) ? ((await page.locator(sel).textContent()) ?? '').trim() : '');
const inline = (page: Page, group: string) => shown(page, `[data-for="${group}"] [data-slot="error-text"]`);

test('the format choice shows one group, and only that group is sent', async ({ page }) => {
  await addForm(page);
  await page.fill('#k', 'ONLY_ONE');
  await expectOneMainControl(page);
  const text = await sentFields(page);
  expect(text).toContain('value');
  expect(text).not.toContain('file_b64');
  await page.check('#f-multiline');
  await expectOneMainControl(page);
  await expect(page.locator('#v')).toHaveAttribute('data-control', 'multiline');
  await expect(page.locator('#v-text')).toHaveAttribute('data-control', 'text');
  const multi = await sentFields(page);
  expect(multi.filter((n) => n === 'value')).toHaveLength(1);
  expect(multi).not.toContain('file_b64');
  await page.check('#f-file');
  await expectOneMainControl(page);
  await expect(page.locator('#v')).toHaveAttribute('data-control', 'file');
  const file = await sentFields(page);
  expect(file).toContain('file_b64');
  expect(file).toContain('file_name');
  expect(file).not.toContain('value');
  // The label and the error slot follow the control.
  await expect(page.locator('[data-for="file"] > label')).toHaveAttribute('for', 'v');
  await expect(page.locator('[data-for="text"] > label')).toHaveAttribute('for', 'v-text');
  await page.check('#f-text');
  await expectOneMainControl(page);
  expect((await sentFields(page)).filter((n) => n === 'value')).toHaveLength(1);
});

test('the counter and the warnings follow the shared fixture', async ({ page }) => {
  await addForm(page);
  await page.check('#f-multiline');
  await page.uncheck('#s');
  for (const c of loadChecks().texts) {
    await page.fill('#v', expand(c.text));
    expect(await page.locator('#vc-multiline').textContent(), `${c.name}: counter`).toBe(counterLine(c.lines, c.bytes));
    const codes = await page.locator('#vw-multiline [data-warning]:not([hidden])').evaluateAll((l) => l.map((e) => e.getAttribute('data-warning')));
    expect(codes, `${c.name}: warnings`).toEqual(c.warnings);
    // The notice is shown exactly when a warning applies.
    expect(await page.locator('#vw-multiline').isVisible(), `${c.name}: notice`).toBe(c.warnings.length > 0);
  }
});

test('the runner hint quotes the file name like the shared fixture', async ({ page }) => {
  await addForm(page);
  await page.fill('#k', 'FILE_KEY');
  await page.check('#f-file');
  for (const c of loadChecks().fileNames) {
    await page.setInputFiles('#v', { name: c.name, mimeType: 'application/octet-stream', buffer: Buffer.from('x') });
    await expect(page.locator('[data-for="file"] [data-slot="runner-command"]'), c.name).toHaveText(`seraf get FILE_KEY --to-file ${c.word}`);
    // The name is only ever text: no element was made from it.
    expect(await page.locator('[data-for="file"] [data-slot="runner"] *').count()).toBe(1);
  }
});

test('sizes are written like the server writes them', async ({ page }) => {
  await addForm(page);
  await page.fill('#k', 'SIZES');
  await page.check('#f-file');
  for (const c of loadChecks().kib) {
    if (c.bytes === 0 || c.bytes > 49152) continue;
    await page.setInputFiles('#v', { name: 'f.bin', mimeType: 'application/octet-stream', buffer: binary(c.bytes) });
    // A few bytes of the pattern may read as text, so the kind is not part of this check.
    await expect(page.locator('#fs-file')).toHaveText(new RegExp(`^f\\.bin · ${c.text.replace('.', '\\.')} KiB · (binary|text)$`));
  }
  // Over the limit: the size of the file is in the refusal.
  for (const c of loadChecks().kib.filter((k) => k.bytes > 49152 && k.bytes <= 131073)) {
    await page.setInputFiles('#v', { name: 'big.bin', mimeType: 'application/octet-stream', buffer: binary(c.bytes) });
    await expect(page.locator('#v-error [data-slot="error-text"], [data-for="file"] [data-slot="error-text"]').first()).toHaveText(
      `The file must be 48 KiB or smaller, which is 64 KiB as base64. big.bin is ${c.text} KiB.`,
    );
  }
});

test('a secured box hides when the focus leaves it, and a button press does not hide it', async ({ page }) => {
  await addForm(page);
  await page.fill('#k', 'HIDES');
  await page.check('#f-multiline');
  await expect(page.locator('#s')).toBeChecked();
  await page.fill('#v', `${MARK}\nsecond line\n`);
  expect(await stateOf(page, 'multiline')).toBe('open');
  // Focus moves to the key field: hidden, with the counter, Show and Replace; still sent.
  await page.locator('#k').focus();
  expect(await stateOf(page, 'multiline')).toBe('hidden');
  await expect(page.locator('#v')).toBeHidden();
  await expect(page.locator('#v')).toBeEnabled();
  await expect(page.locator('#vcb-multiline')).toHaveText(counterLine(2, MARK.length + 1 + 'second line'.length + 1));
  await expect(page.getByRole('button', { name: 'Show value' })).toBeVisible();
  await expect(page.getByRole('button', { name: 'Replace value' })).toBeVisible();
  expect(await page.evaluate(() => new FormData(document.querySelector('form[action="/variables/set"]') as HTMLFormElement).get('value'))).toBe(`${MARK}\nsecond line\n`);
  // Show opens it and focuses it.
  await page.getByRole('button', { name: 'Show value' }).click();
  expect(await stateOf(page, 'multiline')).toBe('shown');
  await expect(page.locator('#v')).toBeFocused();
  await expect(page.getByRole('button', { name: 'Hide value' })).toBeVisible();
  // Safari does not focus a pressed button: mousedown on it, then the box blurs.
  await page.evaluate(() => {
    const hide = document.querySelector('[data-action="hide"]') as HTMLElement;
    hide.dispatchEvent(new MouseEvent('mousedown', { bubbles: true, cancelable: true }));
    (document.querySelector('#v') as HTMLTextAreaElement).blur();
  });
  expect(await stateOf(page, 'multiline')).toBe('shown');
  // The press ends somewhere else, with the focus gone: now it is hidden.
  await page.evaluate(() => document.dispatchEvent(new MouseEvent('mouseup', { bubbles: true })));
  await expect(page.locator('[data-for="multiline"]')).toHaveAttribute('data-state', 'hidden');
  await page.getByRole('button', { name: 'Show value' }).click();
  // Hide closes it and keeps the focus on something that is still there.
  await page.getByRole('button', { name: 'Hide value' }).click();
  expect(await stateOf(page, 'multiline')).toBe('hidden');
  await expect(page.getByRole('button', { name: 'Show value' })).toBeFocused();
  // Tab from the open box to its own buttons does not hide it; leaving the group does.
  await page.getByRole('button', { name: 'Show value' }).click();
  await page.keyboard.press('Tab');
  expect(await stateOf(page, 'multiline')).toBe('shown');
  await page.locator('#k').focus();
  expect(await stateOf(page, 'multiline')).toBe('hidden');
  // A window blur hides it as well.
  await page.getByRole('button', { name: 'Show value' }).click();
  await page.evaluate(() => window.dispatchEvent(new Event('blur')));
  expect(await stateOf(page, 'multiline')).toBe('hidden');
  // An empty box is not hidden.
  await page.getByRole('button', { name: 'Replace value' }).click();
  await expect(page.locator('#v')).toHaveValue('');
  await page.locator('#k').focus();
  expect(await stateOf(page, 'multiline')).toBe('open');
});

test('a press on Save or Secured right after typing in a secured box is not lost', async ({ page }) => {
  // Hiding the box moves everything below it. Done on the press, the release would land on
  // another element and the browser would send no click.
  const press = async (selector: string) => {
    const at = page.locator(selector);
    await at.scrollIntoViewIfNeeded();
    const box = (await at.boundingBox())!;
    await page.mouse.move(box.x + box.width / 2, box.y + box.height / 2);
    await page.mouse.down();
    await page.waitForTimeout(100);
    await page.mouse.up();
  };
  await addForm(page);
  await page.fill('#k', '1BAD');
  await page.check('#f-multiline');
  await page.fill('#v', `${MARK}\n`);
  await press('#s');
  await expect(page.locator('#s')).not.toBeChecked();
  await page.locator('#v').focus();
  await press('#s');
  await expect(page.locator('#s')).toBeChecked();
  // The press is over and the focus is outside the group: now the box is hidden.
  await expect(page.locator('[data-for="multiline"]')).toHaveAttribute('data-state', 'hidden');
  await page.getByRole('button', { name: 'Show value' }).click();
  await page.evaluate(() => ((document.querySelector('form[action="/variables/set"]') as HTMLFormElement).noValidate = true));
  await press('form[action="/variables/set"] button[type=submit]');
  await page.waitForSelector('.error-summary');
});

test('unticking Secured opens a hidden box', async ({ page }) => {
  await addForm(page);
  await page.fill('#k', 'UNTICK');
  await page.check('#f-multiline');
  await page.fill('#v', 'text\n');
  await page.locator('#k').focus();
  expect(await stateOf(page, 'multiline')).toBe('hidden');
  await page.uncheck('#s');
  expect(await stateOf(page, 'multiline')).toBe('open');
  await expect(page.locator('#v')).toBeVisible();
  // Not secured: leaving the box does not hide it.
  await page.locator('#k').focus();
  expect(await stateOf(page, 'multiline')).toBe('open');
});

test('Secured is ticked for Multiline and File unless the admin touched the box', async ({ page }) => {
  await addForm(page);
  const secured = page.locator('#s');
  await expect(secured).not.toBeChecked();
  await page.check('#f-multiline');
  await expect(secured).toBeChecked();
  await page.check('#f-text');
  await expect(secured).not.toBeChecked();
  await page.check('#f-file');
  await expect(secured).toBeChecked();
  await page.check('#f-multiline');
  await expect(secured).toBeChecked();
  await page.check('#f-text');
  await expect(secured).not.toBeChecked();
  // The admin ticks it for Text: going to Multiline and back leaves it as chosen.
  await page.check('#s');
  await page.check('#f-multiline');
  await page.check('#f-text');
  await expect(secured).toBeChecked();
  // The admin unticks it for Multiline: File does not tick it again.
  await page.check('#f-multiline');
  await page.uncheck('#s');
  await page.check('#f-file');
  await expect(secured).not.toBeChecked();
  // A form shown again after a refusal counts as touched.
  await page.check('#f-text');
  await page.fill('#k', '1BAD');
  await page.fill('#v', 'x');
  await page.evaluate(() => ((document.querySelector('form[action="/variables/set"]') as HTMLFormElement).noValidate = true));
  await page.locator('form[action="/variables/set"] button[type=submit]').click();
  await page.waitForSelector('.error-summary');
  await expect(secured).not.toBeChecked();
  await page.check('#f-multiline');
  await expect(secured).not.toBeChecked();
});

test('an existing secured value: Replace, the hints, and back to the stored value', async ({ page }) => {
  await editForm(page, 'SIGNING_KEY');
  expect(await stateOf(page, 'multiline')).toBe('existing');
  await expect(page.locator('#v')).toBeHidden();
  await expect(page.locator('#v')).toBeDisabled();
  expect(await sentFields(page)).not.toContain('value');
  await expect(page.locator('#vh-multiline [data-hint]:not([hidden])')).toHaveText('The current value is kept unless you replace it. Secured values are never shown.');
  await expect(page.locator('#vcb-multiline')).toHaveText(/^\d+ lines? · \d+ bytes?$/);
  // Replace: enabled, empty, focused, the stored value is still what is kept.
  await page.getByRole('button', { name: 'Replace value' }).click();
  expect(await stateOf(page, 'multiline')).toBe('open');
  await expect(page.locator('#v')).toBeEnabled();
  await expect(page.locator('#v')).toHaveValue('');
  await expect(page.locator('#v')).toBeFocused();
  const hints = await page.locator('#vh-multiline [data-hint]:not([hidden])').evaluateAll((l) => l.map((e) => e.getAttribute('data-hint')));
  expect(hints).toEqual(['secured', 'existing']);
  expect(await sentFields(page)).toContain('value');
  // Typed: the "keeps" hint goes. Cleared and away and back: the stored value is shown again.
  await page.fill('#v', 'new');
  expect(await page.locator('#vh-multiline [data-hint="existing"]').isVisible()).toBe(false);
  await page.fill('#v', '');
  await page.check('#f-file');
  await page.check('#f-multiline');
  expect(await stateOf(page, 'multiline')).toBe('existing');
  // Typed over: switching away and back keeps what was typed.
  await page.getByRole('button', { name: 'Replace value' }).click();
  await page.fill('#v', 'typed');
  await page.check('#f-file');
  await page.check('#f-multiline');
  expect(await stateOf(page, 'multiline')).not.toBe('existing');
  await expect(page.locator('#v')).toHaveValue('typed');
});

test('an existing file: Replace, and the format hints of the other groups', async ({ page }) => {
  await editForm(page, 'KEYSTORE');
  expect(await stateOf(page, 'file')).toBe('existing');
  await expect(page.locator('#fsb-file')).toHaveText('release.jks · 2.7 KiB · binary');
  await expect(page.locator('#fr-file')).toBeVisible();
  await expect(page.locator('#v')).toBeDisabled();
  await page.getByRole('button', { name: 'Replace file' }).click();
  expect(await stateOf(page, 'file')).toBe('none');
  await expect(page.locator('#v')).toBeEnabled();
  await expect(page.locator('#v')).toBeFocused();
  await expect(page.locator('#fs-file')).toHaveText('No file chosen.');
  await expect(page.locator('#fr-file')).toBeHidden();
  await page.setInputFiles('#v', { name: 'other.p12', mimeType: 'application/octet-stream', buffer: binary(100) });
  await expectState(page, 'file', 'chosen');
  await expect(page.locator('#fs-file')).toHaveText('other.p12 · 0.1 KiB · binary');
  await expect(page.locator('[data-for="file"] [data-slot="runner-command"]')).toHaveText('seraf get KEYSTORE --to-file other.p12');
  // Away and back: the chosen file stays, it is not the stored one again.
  await page.check('#f-multiline');
  await expect(page.locator('#vh-multiline [data-hint]:not([hidden])')).toHaveText('Changing the format from File needs a new value. Enter it, or load it from a file.');
  await page.check('#f-file');
  expect(await stateOf(page, 'file')).toBe('chosen');
  // The Multiline group is open and empty for a stored File, and Text says the same.
  await page.check('#f-text');
  await expect(page.locator('#vh-text [data-hint]:not([hidden])')).toHaveText('Changing the format from File needs a new value. Enter it, or load it from a file.');
});

test('Load from file: text goes into the box, other files are refused with the approved texts', async ({ page }) => {
  await addForm(page);
  await page.fill('#k', 'LOADS');
  await page.check('#f-multiline');
  const input = page.locator('#vl-multiline');
  // Not text: bytes that are not UTF-8, and a NUL.
  await input.setInputFiles({ name: 'bin.dat', mimeType: 'application/octet-stream', buffer: Buffer.from([0xff, 0xfe, 0x41]) });
  await expect(page.locator('#v-error')).toHaveText(/This file is not text\. Choose File as the format\./);
  await expect(page.locator('#v')).toHaveAttribute('aria-invalid', 'true');
  await expect(page.locator('#v')).toHaveValue('');
  await input.setInputFiles({ name: 'nul.txt', mimeType: 'text/plain', buffer: Buffer.from('a\0b') });
  await expect(page.locator('#v-error')).toHaveText(/This file is not text/);
  // Too large: over 128 KiB at once.
  await input.setInputFiles({ name: 'big.txt', mimeType: 'text/plain', buffer: Buffer.alloc(131_073, 0x61) });
  await expect(page.locator('#v-error')).toHaveText(/The value must be 64 KiB or smaller\. It is 128\.1 KiB\./);
  // A text file: loaded, the error is gone, and a secured box goes straight to hidden.
  const text = fakePem(5);
  await input.setInputFiles({ name: 'key.pem', mimeType: 'text/plain', buffer: Buffer.from(text.replace(/\n/g, '\r\n')) });
  await expect(page.locator('#v-error')).toBeHidden();
  await expect(page.locator('#v')).not.toHaveAttribute('aria-invalid', 'true');
  await expectState(page, 'multiline', 'hidden');
  await expect(page.locator('#vcb-multiline')).toHaveText(counterLine(5, text.length));
  await expect(page.locator('#vw-multiline [data-warning="private-key"]')).toBeVisible();
  await expect(page.getByRole('button', { name: 'Show value' })).toBeFocused();
  // The same into an open box (not secured): it stays open and keeps the focus.
  await page.uncheck('#s');
  await page.getByRole('button', { name: 'Load from file…' }).click({ trial: true }).catch(() => undefined);
  await input.setInputFiles({ name: 'plain.txt', mimeType: 'text/plain', buffer: Buffer.from('one\ntwo\n') });
  await expect(page.locator('#v')).toHaveValue('one\ntwo\n');
  await expectState(page, 'multiline', 'open');
  await expect(page.locator('#v')).toBeFocused();
  // The file input is empty again, so the same file can be chosen twice.
  expect(await input.evaluate((e: HTMLInputElement) => e.files?.length)).toBe(0);
});

test('Choose file: refused sizes are shown inline, nothing is kept, nothing is sent', async ({ page }) => {
  const sent = requests(page);
  await addForm(page);
  await page.fill('#k', 'FILES');
  await page.check('#f-file');
  // Empty.
  await page.setInputFiles('#v', { name: 'empty.bin', mimeType: 'application/octet-stream', buffer: Buffer.alloc(0) });
  await expect(page.locator('#v-error')).toHaveText(/The file is empty\. Choose a file that has content\./);
  await expect(page.locator('#v')).toHaveAttribute('aria-invalid', 'true');
  await expect(page.locator('#fs-file')).toHaveText('No file chosen. Choose the file again.');
  await expect(page.locator('[name=file_b64]')).toHaveValue('');
  // Over 48 KiB: the name and the size of this file.
  await page.setInputFiles('#v', { name: 'release.jks', mimeType: 'application/octet-stream', buffer: binary(53_350) });
  await expect(page.locator('#v-error')).toHaveText(/The file must be 48 KiB or smaller, which is 64 KiB as base64\. release\.jks is 52\.1 KiB\./);
  await expect(page.locator('[name=file_b64]')).toHaveValue('');
  await expect(page.locator('[name=file_name]')).toHaveValue('');
  // Exactly 48 KiB is fine, and the error goes.
  await page.setInputFiles('#v', { name: 'edge.bin', mimeType: 'application/octet-stream', buffer: binary(49_152) });
  await expect(page.locator('#v-error')).toBeHidden();
  await expect(page.locator('#v')).not.toHaveAttribute('aria-invalid', 'true');
  await expect(page.locator('#fs-file')).toHaveText('edge.bin · 48.0 KiB · binary');
  // Cancelling the dialog clears the choice.
  await page.setInputFiles('#v', []);
  await expect(page.locator('#fs-file')).toHaveText('No file chosen.');
  await expect(page.locator('[name=file_b64]')).toHaveValue('');
  expect(sent).toEqual([]);
});

test('a value over 64 KiB shows the error and is not sent', async ({ page }) => {
  const sent = requests(page);
  await addForm(page);
  await page.fill('#k', 'TOO_BIG');
  await page.check('#f-multiline');
  await page.fill('#v', 'x'.repeat(73_012));
  await page.locator('#k').focus();
  expect(await stateOf(page, 'multiline')).toBe('hidden');
  await page.locator('form[action="/variables/set"] button[type=submit]').click();
  await expect(page.locator('#v-error')).toHaveText(/The value must be 64 KiB or smaller\. It is 71\.4 KiB\./);
  await expect(page.locator('#v')).toBeFocused();
  expect(await stateOf(page, 'multiline')).toBe('shown');
  expect(sent).toEqual([]);
  // Typing clears the error, and a value of 64 KiB is sent.
  await page.fill('#v', 'y'.repeat(65_536));
  await expect(page.locator('#v-error')).toBeHidden();
  await page.locator('form[action="/variables/set"] button[type=submit]').click();
  await page.waitForURL('**/variables?*done=saved*');
  created.push('TOO_BIG');
  expect(sent).toHaveLength(1);
});

test('a pasted line break in a Text value is refused with the approved text', async ({ page }) => {
  await addForm(page);
  const prevented = await page.evaluate(() => {
    const field = document.querySelector('#v') as HTMLInputElement;
    const paste = (text: string) => {
      const data = new DataTransfer();
      data.setData('text', text);
      return field.dispatchEvent(new ClipboardEvent('paste', { clipboardData: data, bubbles: true, cancelable: true }));
    };
    // Line breaks at the ends are dropped by the browser, so this one is allowed; the one inside is not.
    return [paste('one\n'), paste('\r\none two'), paste('one\ntwo')].map((ok) => !ok);
  });
  expect(prevented).toEqual([false, false, true]);
  await expect(page.locator('#v-error')).toHaveText(/A Text value cannot contain a line break\. Choose Multiline text for values with line breaks\./);
  await expect(page.locator('#v')).toHaveAttribute('aria-invalid', 'true');
  await expect(page.locator('#v')).toHaveValue('');
  await page.fill('#v', 'typed');
  await expect(page.locator('#v-error')).toBeHidden();
});

test('a submit waits for a file that is still being read', async ({ page }) => {
  await page.addInitScript(() => {
    const read = File.prototype.arrayBuffer;
    File.prototype.arrayBuffer = function (this: File) {
      return new Promise((resolve) => setTimeout(() => resolve(read.call(this)), 600));
    };
  });
  const sent = requests(page);
  await addForm(page);
  await page.fill('#k', 'SLOW_FILE');
  await page.check('#f-file');
  await page.setInputFiles('#v', keystore());
  const t0 = Date.now();
  await page.locator('form[action="/variables/set"] button[type=submit]').click();
  await page.waitForURL('**/variables?*done=saved*');
  created.push('SLOW_FILE');
  expect(Date.now() - t0).toBeGreaterThan(300);
  expect(sent).toHaveLength(1);
  expect(sent[0]).toContain('file_name=release.jks');
  expect(sent[0]).toMatch(/file_b64=[A-Za-z0-9%]{3000,}/);
  expect(sent[0]).not.toContain('value=');
});

// For a stored variable an empty value means "keep it": after a refusal, a save would say
// "saved" while runners still get the old value.
const save = (page: Page) => page.locator('form[action="/variables/set"] button[type=submit]').click();

test('a refused new file or value stops the save of a stored variable', async ({ page }) => {
  const sent = requests(page);
  await editForm(page, 'KEYSTORE');
  await page.getByRole('button', { name: 'Replace file' }).click();
  await page.setInputFiles('#v', { name: 'big.jks', mimeType: 'application/octet-stream', buffer: binary(60_000) });
  await expect(page.locator('#v-error')).toBeVisible();
  await save(page);
  await expect(page.locator('#v')).toBeFocused();
  await expect(page.locator('#v-error')).toBeVisible();

  await page.goto('/variables/edit?scope=global&name=SIGNING_KEY');
  await page.getByRole('button', { name: 'Replace value' }).click();
  await page.locator('#vl-multiline').setInputFiles({ name: 'key.der', mimeType: 'application/octet-stream', buffer: Buffer.from([0x30, 0x82, 0xff, 0x00]) });
  await expect(page.locator('#v-error')).toBeVisible();
  await save(page);
  await expect(page.locator('#v')).toBeFocused();
  await expect(page.locator('#v-error')).toBeVisible();

  await page.goto('/variables/edit?scope=global&name=REGISTRY_TOKEN');
  await page.evaluate(() => {
    const data = new DataTransfer();
    data.setData('text', 'one\ntwo');
    document.querySelector('#v')!.dispatchEvent(new ClipboardEvent('paste', { clipboardData: data, bubbles: true, cancelable: true }));
  });
  await expect(page.locator('#v-error')).toBeVisible();
  await save(page);
  await expect(page.locator('#v')).toBeFocused();
  // Nothing of the three was sent. Another format and back gives the refusal up.
  await page.waitForTimeout(200);
  expect(sent).toEqual([]);
  await page.check('#f-multiline');
  await page.check('#f-text');
  await expect(page.locator('#v-error')).toBeHidden();
});

test('a refusal by the server stops a second save with nothing new', async ({ page }) => {
  await editForm(page, 'SIGNING_KEY');
  await page.getByRole('button', { name: 'Replace value' }).click();
  await serverAnswers(page, { value: 'a\0b' });
  await expect(page.locator('#v-error')).toBeVisible();
  const sent = requests(page);
  await save(page);
  await expect(page.locator('#v')).toBeFocused();
  await page.waitForTimeout(200);
  expect(sent).toEqual([]);
});

for (const key of ['LOG_LEVEL', 'REGISTRY_TOKEN', 'SIGNING_KEY']) {
  test(`an outdated form stops a second save until the value is entered again: ${key}`, async ({ page }) => {
    await editForm(page, key);
    await serverAnswers(page, { version_was: '999', value: 'typed' });
    await expect(page.locator('#v-error')).toContainText('was changed after you opened this form');
    const sent = requests(page);
    await save(page);
    await expect(page.locator('#v')).toBeFocused();
    await page.waitForTimeout(200);
    expect(sent).toEqual([]);
    await page.fill('#v', 'typed again');
    await expect(page.locator('#v-error')).toBeHidden();
    // Nothing is stored, so that the other tests find the fixture as it was.
    await page.route('**/variables/set', (route) => route.abort());
    await save(page);
    await expect.poll(() => sent.length).toBe(1);
  });
}

test('a new value lost to an error of another field stops the next save', async ({ page }) => {
  await editForm(page, 'REGISTRY_TOKEN');
  await page.fill('#v', 'rotated');
  await openLifetime(page);
  await page.check('#x-custom');
  await page.fill('#xd', '2020-12-10');
  await page.fill('#xt', '09:00');
  await page.locator('form[action="/variables/set"]').evaluate((f) => ((f as HTMLFormElement).noValidate = true));
  await save(page);
  await expect(page.locator('#xd-error')).toBeVisible();
  await expect(page.locator('#v-error')).toContainText('Enter it again');
  const sent = requests(page);
  await page.check('#x-none');
  await save(page);
  await expect(page.locator('#v')).toBeFocused();
  await page.waitForTimeout(200);
  expect(sent).toEqual([]);
});

test('a file still being read is given up when the format changes', async ({ page }) => {
  await page.addInitScript(() => {
    const read = File.prototype.arrayBuffer;
    File.prototype.arrayBuffer = function (this: File) {
      return new Promise((resolve) => setTimeout(() => resolve(read.call(this)), 600));
    };
  });
  await editForm(page, 'KEYSTORE');
  await page.getByRole('button', { name: 'Replace file' }).click();
  await page.setInputFiles('#v', { name: 'other.bin', mimeType: 'application/octet-stream', buffer: binary(100) });
  await page.check('#f-text');
  await page.check('#f-file');
  expect(await stateOf(page, 'file')).toBe('existing');
  await page.waitForTimeout(900);
  expect(await stateOf(page, 'file')).toBe('existing');
  await expect(page.locator('[name=file_b64]')).toHaveValue('');
});

test('a press whose end is never seen does not keep a secured box open', async ({ page }) => {
  await addForm(page);
  await page.check('#f-multiline');
  await page.fill('#v', `${MARK}\n`);
  await page.evaluate(() => {
    document.querySelector('#k')!.dispatchEvent(new MouseEvent('mousedown', { bubbles: true, cancelable: true }));
    (document.querySelector('#v') as HTMLTextAreaElement).blur();
  });
  expect(await stateOf(page, 'multiline')).toBe('open');
  await page.keyboard.press('Shift');
  expect(await stateOf(page, 'multiline')).toBe('hidden');
});

test('a save waits for a text file that is still loading, and stops if it is refused', async ({ page }) => {
  await page.addInitScript(() => {
    const read = File.prototype.arrayBuffer;
    File.prototype.arrayBuffer = function (this: File) {
      return new Promise((resolve) => setTimeout(() => resolve(read.call(this)), 600));
    };
  });
  const sent = requests(page);
  await editForm(page, 'SIGNING_KEY');
  await page.getByRole('button', { name: 'Replace value' }).click();
  await page.locator('#vl-multiline').setInputFiles({ name: 'bin', mimeType: 'application/octet-stream', buffer: Buffer.from([0xff]) });
  await save(page);
  await expect(page.locator('#v-error')).toBeVisible();
  await page.waitForTimeout(200);
  expect(sent).toEqual([]);

  await page.goto('/variables/edit?scope=global');
  await page.fill('#k', 'SLOW_TEXT');
  await page.check('#f-multiline');
  await page.locator('#vl-multiline').setInputFiles({ name: 'a.txt', mimeType: 'text/plain', buffer: Buffer.from('one\ntwo\n') });
  await save(page);
  await page.waitForURL('**/variables?*done=saved*');
  created.push('SLOW_TEXT');
  expect(sent).toHaveLength(1);
  expect(sent[0]).toMatch(/value=one(%0D)?%0Atwo(%0D)?%0A&/);
});

test('after a refusal the form works again, with no second set of listeners', async ({ page }) => {
  await page.addInitScript(() => {
    const counts: Record<string, number> = {};
    const add = EventTarget.prototype.addEventListener;
    EventTarget.prototype.addEventListener = function (this: EventTarget, type: string, ...rest: [EventListenerOrEventListenerObject, (boolean | AddEventListenerOptions)?]) {
      if (this === document && (type === 'htmx:confirm' || type === 'htmx:load')) counts[type] = (counts[type] ?? 0) + 1;
      return add.call(this, type, ...rest);
    };
    (window as unknown as { listenerCounts: Record<string, number> }).listenerCounts = counts;
  });
  await addForm(page);
  const before = await page.evaluate(() => ({ ...(window as unknown as { listenerCounts: Record<string, number> }).listenerCounts }));
  await page.fill('#k', '1BAD');
  await page.check('#f-multiline');
  await page.fill('#v', `${MARK}\n`);
  await page.evaluate(() => ((document.querySelector('form[action="/variables/set"]') as HTMLFormElement).noValidate = true));
  await page.locator('form[action="/variables/set"] button[type=submit]').click();
  await page.waitForSelector('.error-summary');
  // The refusal did not echo the value, the format stays, and the new form is live.
  await expect(page.locator('#f-multiline')).toBeChecked();
  await expect(page.locator('#v')).toHaveValue('');
  expect(await page.evaluate((m) => document.documentElement.outerHTML.includes(m), MARK)).toBe(false);
  await expectOneMainControl(page);
  await page.fill('#v', 'line one\nline two');
  await expect(page.locator('#vc-multiline')).toHaveText('2 lines · 17 bytes');
  await page.locator('#k').focus();
  expect(await stateOf(page, 'multiline')).toBe('hidden');
  await page.check('#f-file');
  await expectOneMainControl(page);
  await page.setInputFiles('#v', { name: 'a.bin', mimeType: 'application/octet-stream', buffer: binary(10) });
  await expectState(page, 'file', 'chosen');
  const after = await page.evaluate(() => ({ ...(window as unknown as { listenerCounts: Record<string, number> }).listenerCounts }));
  expect(after).toEqual(before);
  // A second refusal in a row, from the new form.
  await page.fill('#k', '2BAD');
  await page.evaluate(() => ((document.querySelector('form[action="/variables/set"]') as HTMLFormElement).noValidate = true));
  await page.locator('form[action="/variables/set"] button[type=submit]').click();
  await page.waitForFunction(() => document.querySelector('#k')?.getAttribute('value') === '2BAD');
  await page.check('#f-multiline');
  await expect(page.locator('#v')).toHaveAttribute('data-control', 'multiline');
});

test('the value is in its own control only', async ({ page }) => {
  await addForm(page);
  await page.fill('#k', 'DOM_CHECK');
  await page.check('#f-multiline');
  await page.fill('#v', `${MARK}\nmore\n`);
  await page.locator('#k').focus();
  await page.getByRole('button', { name: 'Show value' }).click();
  await page.check('#f-file');
  await page.setInputFiles('#v', { name: 'f.bin', mimeType: 'application/octet-stream', buffer: binary(300) });
  // The page reads the file first: only then is it in the form.
  await expect(page.locator('#fs-file')).toHaveText(/^f\.bin · 0\.3 KiB · /);
  await expectState(page, 'file', 'chosen');
  const b64 = binary(300).toString('base64');
  const where = await page.evaluate(
    ([marker, content]) => {
      const hits: string[] = [];
      const check = (what: string, text: string | null) => {
        if (text && (text.includes(marker) || text.includes(content))) hits.push(what);
      };
      for (const e of document.querySelectorAll('*')) {
        const id = `${e.tagName.toLowerCase()}#${e.id}[${e.getAttribute('name') ?? ''}]`;
        for (const a of e.getAttributeNames()) check(`${id}@${a}`, e.getAttribute(a));
        if (e.children.length === 0 && !(e instanceof HTMLTextAreaElement)) check(`${id} text`, e.textContent);
        if (e instanceof HTMLInputElement || e instanceof HTMLTextAreaElement) check(`${id} value`, e.value);
      }
      check('title', document.title);
      check('storage', JSON.stringify({ ...localStorage, ...sessionStorage }));
      return hits;
    },
    [MARK, b64],
  );
  // The text only in the Multiline box (its default value is empty, its value is the text), the file only in file_b64.
  expect(where.sort()).toEqual(['input#[file_b64] value', 'input#[file_b64]@value', 'textarea#v-multiline[value] value'].sort());
});

test('each format is saved and read back as the page shows it', async ({ page }) => {
  await addForm(page);
  const keys = { text: 'RB_TEXT', plain: 'RB_PLAIN', secured: 'RB_SECURED', file: 'RB_FILE' };
  created.push(...Object.values(keys));

  // Text.
  await page.fill('#k', keys.text);
  await page.fill('#v', 'eu-central-1');
  await page.uncheck('#s').catch(() => undefined);
  await page.locator('form[action="/variables/set"] button[type=submit]').click();
  await page.waitForURL('**/variables?*done=saved*');
  await expect(page.locator('main')).toContainText('Variable RB_TEXT saved');

  // Multiline, not secured: the box shows what was saved, with the CRLF of a browser as LF.
  await page.goto('/variables/edit?scope=global');
  await page.fill('#k', keys.plain);
  await page.check('#f-multiline');
  await page.uncheck('#s');
  await page.fill('#v', 'first\r\nsecond\r\n');
  await page.locator('form[action="/variables/set"] button[type=submit]').click();
  await page.waitForURL('**/variables?*done=saved*');
  await page.goto(`/variables/view?scope=global&name=${keys.plain}`);
  await expect(page.locator('pre.value')).toHaveText('first\nsecond\n');
  await expect(page.locator('main')).toContainText('2 lines · 13 bytes');
  await page.goto(`/variables/edit?scope=global&name=${keys.plain}`);
  await expect(page.locator('#v')).toHaveValue('first\nsecond\n');
  await expect(page.locator('#vc-multiline')).toHaveText('2 lines · 13 bytes');

  // Multiline, secured, with a key: the notice names the warning, the page never shows it.
  await page.goto('/variables/edit?scope=global');
  await page.fill('#k', keys.secured);
  await page.check('#f-multiline');
  await expect(page.locator('#s')).toBeChecked();
  const pem = fakePem(4);
  await page.fill('#v', pem);
  await page.locator('form[action="/variables/set"] button[type=submit]').click();
  await page.waitForURL('**/variables?*done=saved*');
  await expect(page.locator('.notice.ok')).toContainText('Looks like a private key: kept with its final newline.');
  await page.goto(`/variables/view?scope=global&name=${keys.secured}`);
  await expect(page.locator('main')).toContainText('4 lines');
  expect(await page.content()).not.toContain('ZXhhbXBsZS1ub3Q');
  await page.goto(`/variables/edit?scope=global&name=${keys.secured}`);
  expect(await stateOf(page, 'multiline')).toBe('existing');
  expect(await page.content()).not.toContain('ZXhhbXBsZS1ub3Q');
  // Saved as shown: no new version, the lifetime alone.
  const versions = async () => ((await page.locator('main').innerText()).match(/Value changed/g) ?? []).length;
  await page.goto(`/variables/view?scope=global&name=${keys.secured}`);
  const before = await versions();
  await page.goto(`/variables/edit?scope=global&name=${keys.secured}`);
  await page.locator('form[action="/variables/set"] button[type=submit]').click();
  await page.waitForURL('**/variables?*done=saved*');
  await page.goto(`/variables/view?scope=global&name=${keys.secured}`);
  expect(await versions()).toBe(before);

  // File.
  await page.goto('/variables/edit?scope=global');
  await page.fill('#k', keys.file);
  await page.check('#f-file');
  await page.setInputFiles('#v', keystore());
  await page.locator('form[action="/variables/set"] button[type=submit]').click();
  await page.waitForURL('**/variables?*done=saved*');
  await page.goto(`/variables/view?scope=global&name=${keys.file}`);
  await expect(page.locator('main')).toContainText('The content of a file is never shown.');
  await expect(page.locator('main')).toContainText('release.jks');
  await expect(page.locator('main')).toContainText('2.7 KiB · binary');
  await expect(page.locator('code')).toHaveText(`seraf get ${keys.file} --to-file release.jks`);
  await page.goto(`/variables/edit?scope=global&name=${keys.file}`);
  expect(await stateOf(page, 'file')).toBe('existing');
  await expect(page.locator('#fsb-file')).toHaveText('release.jks · 2.7 KiB · binary');
  expect(await page.content()).not.toContain(binary(2700).toString('base64').slice(0, 40));

  // Switching Multiline to Text needs no value when it is one line; a break is refused.
  await page.goto(`/variables/edit?scope=global&name=${keys.plain}`);
  await page.check('#f-text');
  await page.evaluate(() => ((document.querySelector('form[action="/variables/set"]') as HTMLFormElement).noValidate = true));
  await page.locator('form[action="/variables/set"] button[type=submit]').click();
  await page.waitForSelector('.error-summary');
  await expect(page.locator('.error-summary')).toContainText('A Text value cannot contain a line break. Choose Multiline text for values with line breaks.');
  // To File without a file, from File without a value: refused with the approved texts.
  await page.goto(`/variables/edit?scope=global&name=${keys.text}`);
  await page.check('#f-file');
  await page.locator('form[action="/variables/set"] button[type=submit]').click();
  await expect(page.locator('.error-summary')).toContainText('Choose a file. Changing the format to File needs a new value.');
  await expect(page.locator('#fs-file')).toHaveText('No file chosen. Choose the file again.');
  await page.goto(`/variables/edit?scope=global&name=${keys.file}`);
  await page.check('#f-multiline');
  await page.locator('form[action="/variables/set"] button[type=submit]').click();
  await expect(page.locator('.error-summary')).toContainText('Enter a value. Changing the format from File needs a new value.');
});

test('the Tab key walks through the box in each state, and leaving it hides a secured box', async ({ page }) => {
  await addForm(page);
  await page.fill('#k', 'TABS');
  await page.check('#f-multiline');
  await page.fill('#v', fakePem(5));
  const who = () =>
    page.evaluate(() => {
      const a = document.activeElement as HTMLElement;
      return a.getAttribute('data-action') ?? a.id;
    });
  // Open (typed, not left yet): the box, then Hide is not there, Load and Secured follow.
  await page.locator('#sc').focus();
  expect(await stateOf(page, 'multiline')).toBe('hidden');
  await page.keyboard.press('Tab');
  expect(await who()).toBe('f-multiline');
  await page.keyboard.press('Tab');
  expect(await who()).toBe('show');
  await page.keyboard.press('Tab');
  expect(await who()).toBe('replace');
  await page.keyboard.press('Tab');
  expect(await who()).toBe('s');
  // Shown: textarea, Hide, Load, and then out of the box, which hides it again.
  await page.getByRole('button', { name: 'Show value' }).click();
  expect(await who()).toBe('v');
  await page.keyboard.press('Tab');
  expect(await who()).toBe('hide');
  await page.keyboard.press('Tab');
  expect(await who()).toBe('load');
  expect(await stateOf(page, 'multiline')).toBe('shown');
  await page.keyboard.press('Tab');
  expect(await who()).toBe('s');
  expect(await stateOf(page, 'multiline')).toBe('hidden');
  // Back from there: the hidden box's own buttons.
  await page.keyboard.press('Shift+Tab');
  expect(await who()).toBe('replace');
  await page.keyboard.press('Shift+Tab');
  expect(await who()).toBe('show');
});
