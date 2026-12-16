import { createHmac, randomBytes } from 'node:crypto';
import { readFileSync } from 'node:fs';
import type { Page } from '@playwright/test';

export const CONTROL = 'http://127.0.0.1:18091';
export const CREDS_FILE = '/tmp/ui-creds.json';

export type Role = 'admin' | 'editor' | 'viewer';
export interface Cred {
  username: string;
  password: string;
  /** The TOTP key, base32 without spaces. */
  key: string;
}
export type Creds = Record<Role, Cred>;

export function creds(): Creds {
  return JSON.parse(readFileSync(CREDS_FILE, 'utf8')) as Creds;
}

/** A call to the fixture's control port. */
export async function control(path: string, method = 'POST'): Promise<string> {
  const r = await fetch(`${CONTROL}${path}`, { method });
  if (!r.ok) throw new Error(`control ${path}: ${r.status}`);
  return r.text();
}

/** Moves the fixture's manual clock: a fresh TOTP step, and rate-limit waits that have passed. */
export async function tick(secs = 30): Promise<number> {
  await control(`/advance?secs=${secs}`);
  return Number(await control('/clock', 'GET'));
}

const B32 = 'ABCDEFGHIJKLMNOPQRSTUVWXYZ234567';
export function base32(s: string): Buffer {
  let bits = 0;
  let value = 0;
  const out: number[] = [];
  for (const c of s.replace(/[\s=]/g, '').toUpperCase()) {
    value = (value << 5) | B32.indexOf(c);
    bits += 5;
    if (bits >= 8) {
      bits -= 8;
      out.push((value >> bits) & 0xff);
    }
  }
  return Buffer.from(out);
}

/** RFC 6238, SHA-1, 6 digits, 30 s. */
export function totp(key: string, now: number): string {
  const counter = Buffer.alloc(8);
  counter.writeBigUInt64BE(BigInt(Math.floor(now / 30)));
  const h = createHmac('sha1', base32(key)).update(counter).digest();
  const o = h[h.length - 1] & 0xf;
  const n = ((h[o] & 0x7f) << 24) | (h[o + 1] << 16) | (h[o + 2] << 8) | h[o + 3];
  return String(n % 1_000_000).padStart(6, '0');
}

/** A code that the fixture has not accepted for this user yet. */
export async function freshCode(key: string): Promise<string> {
  return totp(key, await tick());
}

export function randomPassword(): string {
  return `pw-${randomBytes(12).toString('hex')}`;
}
export function randomName(prefix: string): string {
  return `${prefix}${randomBytes(4).toString('hex')}`;
}

/** Sets `novalidate` so that the server's own checks run, not the browser's. */
export async function noValidate(page: Page): Promise<void> {
  await page.evaluate(() => {
    for (const f of document.querySelectorAll('form')) f.noValidate = true;
  });
}

export async function signIn(page: Page, who: Cred): Promise<void> {
  await tick();
  await page.goto('/login');
  await page.fill('#u', who.username);
  await page.fill('#p', who.password);
  await page.fill('#c', await freshCode(who.key));
  await page.click('button[type=submit]');
  await page.waitForURL('**/variables*');
}

/** A new user at the first sign-in (a fixed name when it shows on screen): signed in with the temporary password at the password step. */
export async function startSetup(page: Page, role: Role = 'viewer', fixedName?: string): Promise<string> {
  const name = fixedName ?? randomName('new');
  const temp = await control(`/user?name=${name}&role=${role}`);
  await tick();
  await page.goto('/login');
  await page.fill('#u', name);
  await page.fill('#p', temp);
  await page.click('button[type=submit]');
  await page.waitForURL('**/setup/password');
  return name;
}

/** Sets a password at the password step; ends at the two-factor step. Returns the password. */
export async function setPassword(page: Page): Promise<string> {
  const pw = randomPassword();
  await page.fill('#b', pw);
  await page.fill('#c', pw);
  await page.click('button[type=submit]');
  await page.waitForURL('**/setup/totp');
  return pw;
}

/** The key on the two-factor page. */
export async function shownKey(page: Page): Promise<string> {
  return ((await page.locator('code.secret').textContent()) ?? '').replace(/\s/g, '');
}

/** Confirms the key; ends at the recovery-codes page with the codes shown. */
export async function confirmKey(page: Page): Promise<string> {
  const key = await shownKey(page);
  await page.fill('#c', await freshCode(key));
  await page.click('button[type=submit]');
  await page.waitForSelector('ul.codes');
  return key;
}
