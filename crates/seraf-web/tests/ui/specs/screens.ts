import type { Page } from '@playwright/test';
import {
  confirmKey,
  control,
  creds,
  freshCode,
  noValidate,
  randomName,
  setPassword,
  signIn,
  startSetup,
  tick,
  type Role,
} from './lib';

export interface Screen {
  id: string;
  /** Takes the page to the screen: signs in, fills a form, and so on. */
  prepare: (page: Page) => Promise<void>;
  /** The screen shows an error summary whose links are checked. */
  errors?: boolean;
  /** Content that differs from run to run (keys, codes, audit times), covered by a mask. */
  mask?: string[];
  /**
   * Content that is emptied before the screenshot, because its size changes the page width
   * (the audit log lists session ids and times). axe and the keyboard see it in full.
   */
  empty?: string[];
}

const SECRETS = ['.qr', 'code.secret', '.otpauth', 'ul.codes'];

/** Signs in as a role and opens a path. */
const as = (role: Role, path: string) => async (page: Page) => {
  await signIn(page, creds()[role]);
  await page.goto(path);
};

/** Submits the form of a page with the browser's own checks off, so the server answers. */
async function submitBad(page: Page, form: string) {
  await noValidate(page);
  await page.locator(`${form} button[type=submit]`).click();
  await page.waitForSelector('.error-summary');
}

const wrongLogin = (path: string, extra: Record<string, string>) => async (page: Page) => {
  await tick(1000); // earlier failures are forgotten
  await page.goto(path);
  await page.fill('#u', randomName('nobody'));
  await page.fill('#p', 'not the password');
  for (const [id, v] of Object.entries(extra)) await page.fill(id, v);
  await submitBad(page, 'form');
  await tick(1000);
};

const sealedAs = (status: string) => async (page: Page) => {
  await control(`/store?status=${status}`);
  try {
    await page.goto('/login');
  } finally {
    await control('/store?status=unsealed');
  }
};

/** A setup user at the two-factor step. */
async function atTotp(page: Page) {
  await startSetup(page);
  await setPassword(page);
}

/** A setup user at the recovery-codes step, with the codes shown. */
async function atCodes(page: Page) {
  await atTotp(page);
  await confirmKey(page);
}

async function accountError(page: Page, form: string, fields: Record<string, string>) {
  await signIn(page, creds().editor);
  await page.goto('/account');
  for (const [id, v] of Object.entries(fields)) await page.fill(id, v);
  await submitBad(page, form);
  await tick(1000); // the failed step-up is forgotten before the next sign-in
}

export const screens: Screen[] = [
  // Signed out.
  { id: 'login', prepare: async (p) => void (await p.goto('/login')) },
  { id: 'login-session-ended', prepare: async (p) => void (await p.goto('/login?ended=idle')) },
  { id: 'login-error', errors: true, prepare: wrongLogin('/login', { '#c': '123456' }) },
  { id: 'login-recovery', prepare: async (p) => void (await p.goto('/login/recovery')) },
  { id: 'login-recovery-error', errors: true, prepare: wrongLogin('/login/recovery', { '#r': 'AAAA-BBBB-CCCC-DDDD' }) },
  { id: 'sealed', prepare: sealedAs('sealed') },
  { id: 'uninitialized', prepare: sealedAs('uninitialized') },
  { id: 'not-found-signed-out', prepare: async (p) => void (await p.goto('/no-such-page')) },

  // First sign-in.
  { id: 'setup-password', prepare: async (p) => void (await startSetup(p)) },
  {
    id: 'setup-password-error',
    errors: true,
    prepare: async (p) => {
      await startSetup(p);
      await p.fill('#b', 'short');
      await p.fill('#c', 'other');
      await submitBad(p, 'form');
    },
  },
  { id: 'setup-totp', mask: SECRETS, prepare: atTotp },
  {
    id: 'setup-totp-error',
    errors: true,
    mask: SECRETS,
    prepare: async (p) => {
      await atTotp(p);
      await p.fill('#c', '000000');
      await submitBad(p, 'form[action="/setup/totp"]');
    },
  },
  { id: 'setup-codes', mask: SECRETS, prepare: atCodes },
  {
    id: 'setup-codes-error',
    errors: true,
    mask: SECRETS,
    prepare: async (p) => {
      await atCodes(p);
      await submitBad(p, 'form[action="/setup/recovery-codes/confirm"]');
    },
  },

  // Variables.
  { id: 'variables-global', prepare: as('editor', '/variables') },
  { id: 'variables-repository', prepare: as('editor', '/variables?scope=repository&repo=payments') },
  { id: 'variables-environment', prepare: as('editor', '/variables?scope=environment&repo=payments&env=prod') },
  { id: 'variables-empty', prepare: as('editor', '/variables?scope=repository&repo=website') },
  { id: 'variables-viewer', prepare: as('viewer', '/variables') },
  { id: 'variables-saved', prepare: as('editor', '/variables?scope=global&done=saved&name=REGION') },
  { id: 'variables-deleted', prepare: as('editor', '/variables?scope=global&done=deleted&name=REGION') },
  { id: 'variable-new', prepare: as('editor', '/variables/edit?scope=global') },
  { id: 'variable-edit-plain', prepare: as('editor', '/variables/edit?scope=global&name=REGION') },
  { id: 'variable-edit-secured', prepare: as('editor', '/variables/edit?scope=global&name=REGISTRY_TOKEN') },
  {
    id: 'variable-new-error',
    errors: true,
    prepare: async (p) => {
      await as('editor', '/variables/edit?scope=repository')(p);
      await p.fill('#k', '1BAD');
      await p.fill('#v', 'x');
      await p.fill('#r', '!!');
      await submitBad(p, 'form[action="/variables/set"]');
    },
  },
  { id: 'delete-confirm', prepare: as('editor', '/variables/delete?scope=global&name=LOG_LEVEL') },
  {
    id: 'delete-confirm-error',
    errors: true,
    prepare: async (p) => {
      await as('editor', '/variables/delete?scope=global&name=LOG_LEVEL')(p);
      await p.fill('#d', 'nope');
      await submitBad(p, 'form[action="/variables/delete"]');
    },
  },

  // Account.
  { id: 'account', prepare: as('editor', '/account') },
  { id: 'account-password-changed', prepare: as('editor', '/account?done=password') },
  {
    id: 'account-password-error',
    errors: true,
    prepare: (p) =>
      accountError(p, 'form[action="/account/password"]', {
        '#cp': 'wrong password',
        '#cc': '000000',
        '#np': 'a new password long enough',
        '#nc': 'a new password long enough',
      }),
  },
  {
    id: 'account-codes-error',
    errors: true,
    prepare: (p) => accountError(p, 'form[action="/account/recovery-codes"]', { '#rp': 'wrong password', '#rc': '000000' }),
  },
  {
    id: 'account-totp-error',
    errors: true,
    prepare: (p) => accountError(p, 'form[action="/account/totp"]', { '#tp': 'wrong password', '#tc': '000000' }),
  },
  {
    id: 'account-new-codes',
    mask: SECRETS,
    prepare: async (p) => {
      const c = creds().viewer;
      await signIn(p, c);
      await p.goto('/account');
      await p.fill('#rp', c.password);
      await p.fill('#rc', await freshCode(c.key));
      await p.locator('form[action="/account/recovery-codes"] button[type=submit]').click();
      await p.waitForSelector('ul.codes');
    },
  },
  {
    id: 'account-new-key',
    mask: SECRETS,
    prepare: async (p) => {
      const c = creds().viewer;
      await signIn(p, c);
      await p.goto('/account');
      await p.fill('#tp', c.password);
      await p.fill('#tc', await freshCode(c.key));
      await p.locator('form[action="/account/totp"] button[type=submit]').click();
      await p.waitForURL('**/setup/totp');
      // Keep the old key: the screens that follow sign in with it.
      await p.getByRole('button', { name: 'Cancel and keep the old key' }).click();
      await p.waitForURL('**/account');
      await p.goto('/account');
    },
  },

  // Admin pages and refusals.
  { id: 'audit', empty: ['#log'], prepare: as('admin', '/audit') },
  { id: 'runners', prepare: as('admin', '/runners') },
  { id: 'runners-revoked', prepare: as('admin', '/runners?done=revoked&name=build-eu-02') },
  { id: 'runner-token-new', prepare: as('admin', '/runners/tokens/new?name=ci-runner-02') },
  {
    id: 'runner-token-shown',
    prepare: async (p) => {
      await as('admin', '/runners/tokens/new?name=ci-runner-02')(p);
      await p.locator('form[action="/runners/tokens"] button[type=submit]').click();
      await p.waitForSelector('code.token');
    },
  },
  {
    id: 'runner-token-error',
    errors: true,
    prepare: async (p) => {
      await as('admin', '/runners/tokens/new')(p);
      await p.check('#fn');
      await p.fill('#n2', 'bad name!');
      await submitBad(p, 'form[action="/runners/tokens"]');
    },
  },
  { id: 'runner-revoke-confirm', prepare: as('admin', '/runners/revoke?name=legacy-box') },
  { id: 'forbidden', prepare: as('viewer', '/audit') },
  { id: 'not-found', prepare: as('editor', '/no-such-page') },
];
