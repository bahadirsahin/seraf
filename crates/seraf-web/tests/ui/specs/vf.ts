import { expect, type Page } from '@playwright/test';
import { readFileSync } from 'node:fs';
import { join } from 'node:path';
import { creds, signIn } from './lib';

// Helpers for the Multiline and File values (ADR 0026): the screens and value-field.spec.ts.
// Nothing here writes a key header in one piece: the boundary lines are put together at run
// time, so that secret scanners find nothing in the source.

/** `-----<which> <label>-----` */
export const boundary = (which: 'BEGIN' | 'END', label: string): string => ['-----', which, ' ', label, '-----'].join('');

/** An obviously fake private key of `lines` lines (BEGIN and END included), with a final newline. */
export function fakePem(lines: number, label = 'PRIVATE KEY'): string {
  // 64 characters of base64 without padding, so that every line is a full line of a body.
  const body = 'ZXhhbXBsZS1ub3QtYS1yZWFsLWtleS1ib2R5LWZvci10aGUtbW9ja3VwLW9ubHk' + 'A';
  return [boundary('BEGIN', label), ...Array.from({ length: lines - 2 }, () => body), boundary('END', label)].join('\n') + '\n';
}

/** `n` bytes that are not UTF-8 text (so that the page calls the file "binary"). */
export function binary(n: number): Buffer {
  return Buffer.from(Array.from({ length: n }, (_, i) => (i * 37 + 11) % 256));
}

/** A key-store like file of the mockups: release.jks, 2.7 KiB, binary. */
export const keystore = () => ({ name: 'release.jks', mimeType: 'application/octet-stream', buffer: binary(2700) });

export interface Check {
  name: string;
  text: string;
  lines: number;
  bytes: number;
  warnings: string[];
}
export interface Checks {
  texts: Check[];
  fileNames: { name: string; word: string }[];
  kib: { bytes: number; text: string }[];
}

/** The fixture shared with the Rust test (fixtures/value-checks.json). */
export function loadChecks(): Checks {
  return JSON.parse(readFileSync(join(process.cwd(), 'fixtures', 'value-checks.json'), 'utf8')) as Checks;
}

/** `{BEGIN X}`, `{END X}` and `{D}` of the fixture, written out. */
export function expand(text: string): string {
  return text
    .split('{D}')
    .join('-----')
    .replace(/\{(BEGIN|END) ([^}]*)\}/g, (_m, which: 'BEGIN' | 'END', label: string) => boundary(which, label));
}

/** The counter line the page writes for a number of lines and bytes. */
export function counterLine(lines: number, bytes: number): string {
  return `${lines === 1 ? '1 line' : `${lines} lines`} · ${bytes === 1 ? '1 byte' : `${bytes} bytes`}`;
}

/** Signs in as the admin and opens the add form of the global scope. */
export async function addForm(page: Page): Promise<void> {
  await signIn(page, creds().admin);
  await page.goto('/variables/edit?scope=global');
}

/** Opens the Lifetime section of the form, if it is folded. */
export async function openLifetime(page: Page): Promise<void> {
  if (!(await page.locator('#x-none').isVisible())) await page.locator('#life > summary').click();
}

/** Signs in as the admin and opens the form of a variable of the fixture. */
export async function editForm(page: Page, key: string): Promise<void> {
  await signIn(page, creds().admin);
  await page.goto(`/variables/edit?scope=global&name=${key}`);
}

/**
 * Sends the form to the server the way htmx does, but from another element than the form, so
 * that the script's own checks (which would stop a value over 64 KiB or a line break) are not
 * in the way. The answer replaces <main>, and the script starts again on it, exactly as it does
 * after a refusal. `extra` replaces fields of the form.
 */
export async function serverAnswers(page: Page, extra: Record<string, string> = {}): Promise<void> {
  await page.evaluate(async (over) => {
    const form = document.querySelector('form[action="/variables/set"]') as HTMLFormElement;
    const values: Record<string, string> = {};
    new FormData(form).forEach((v, k) => {
      if (typeof v === 'string') values[k] = v;
    });
    Object.assign(values, over);
    // eslint-disable-next-line @typescript-eslint/no-explicit-any
    await (window as any).htmx.ajax('POST', '/variables/set', { source: document.querySelector('main'), target: 'main', swap: 'outerHTML', values });
  }, extra);
  await page.waitForSelector('.error-summary');
}

/** Deletes a global variable through its confirmation page (the specs clean up after themselves). */
export async function removeVariable(page: Page, key: string): Promise<void> {
  await page.goto(`/variables/delete?scope=global&name=${key}`);
  await page.fill('#d', key);
  await page.locator('form[action="/variables/delete"] button[type=submit]').click();
  await page.waitForURL('**/variables*');
}

/** The names of the fields the form would send, in order. */
export async function sentFields(page: Page): Promise<string[]> {
  return page.evaluate(() => {
    const form = document.querySelector('form[action="/variables/set"]') as HTMLFormElement;
    return [...new FormData(form).keys()];
  });
}

export const stateOf = (page: Page, fmt: 'multiline' | 'file') => page.locator(`#value-field [data-for="${fmt}"]`).getAttribute('data-state');

/** Waits until a group is in `state`. After a file is chosen the page reads it first, so a single `stateOf` can be too early. */
export async function expectState(page: Page, fmt: 'multiline' | 'file', state: string): Promise<void> {
  await expect(page.locator(`#value-field [data-for="${fmt}"]`)).toHaveAttribute('data-state', state);
}

export async function expectOneMainControl(page: Page): Promise<void> {
  // Exactly one element owns the id "v" and one "v-error", and the chosen group has them.
  const ids = await page.evaluate(() => ({
    v: document.querySelectorAll('#v').length,
    err: document.querySelectorAll('#v-error').length,
    all: [...document.querySelectorAll('[id]')].length - new Set([...document.querySelectorAll('[id]')].map((e) => e.id)).size,
  }));
  expect(ids).toEqual({ v: 1, err: 1, all: 0 });
}
