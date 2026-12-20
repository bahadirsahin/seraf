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
import { addForm, binary, fakePem, keystore, serverAnswers, openLifetime } from './vf';

export interface Screen {
  id: string;
  /** Takes the page to the screen: signs in, fills a form, and so on. */
  prepare: (page: Page) => Promise<void>;
  /** The screen shows an error summary whose links are checked. */
  errors?: boolean;
  /** Content that differs from run to run (keys, codes, audit times), covered by a mask. */
  mask?: string[];
  /**
   * The keyboard walk is not run: the screen shows a secured box that hides when the focus
   * leaves it, so a Tab changes the page under the walk. value-field.spec.ts walks it.
   */
  noKeyboard?: boolean;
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

/**
 * Opens a page while the value of the global variable REGION is damaged, then repairs it: the
 * page stays as it was served, and no other screen sees the damage.
 */
const damaged = (role: Role, path: string, then?: (page: Page) => Promise<void>, how = '') => async (page: Page) => {
  await signIn(page, creds()[role]);
  await control(`/damage?name=REGION${how}`);
  try {
    await page.goto(path);
    if (then) await then(page);
  } finally {
    await control('/damage');
  }
};

// The note of a variable (ADR 0028): the texts of the approved mockups of v0.5.0. The fixture
// holds the first one (state=text) and an older one (state=old).
const NOTE =
  'Region of the build runners.\n\nAsk the platform team before you change it. The deploy job reads it too, so run that job once after a change.';
const TYPED = 'Region of the build runners. Owner: platform team.';

/**
 * Opens a page while the note of the global variable REGION is in a state (none, old, text or
 * damaged), then puts it back to none: no other screen sees it. `event` adds the history entry
 * of a first note.
 */
const noted =
  (role: Role, state: string, path: string, then?: (page: Page) => Promise<void>, event = false) =>
  async (page: Page) => {
    await signIn(page, creds()[role]);
    await control(`/note?name=REGION&state=${state}${event ? '&event=added' : ''}`);
    try {
      await page.goto(path);
      if (then) await then(page);
    } finally {
      await control('/note?name=REGION&state=none');
    }
  };

const REGION_EDIT = '/variables/edit?scope=global&name=REGION';
const REGION_VIEW = '/variables/view?scope=global&name=REGION';

/** The edit form of REGION with a note typed in, sent to the server. */
const refused = (state: string, typed: string, between?: () => Promise<unknown>) =>
  noted('admin', state, REGION_EDIT, async (p) => {
    await p.fill('#nt', typed);
    if (between) await between();
    await submitBad(p, 'form[action="/variables/set"]');
  });

/** The add form with a fake key typed into a Multiline box, after the focus has left it. */
async function typedKey(page: Page) {
  await addForm(page);
  await page.fill('#k', 'SIGNING_KEY');
  await page.check('#f-multiline');
  await page.fill('#v', fakePem(26));
  // The focus goes to nothing, as when the pointer is clicked on the page: no ring on a field.
  await page.evaluate(() => (document.activeElement as HTMLElement).blur());
}

/** The add form with release.jks chosen (a buffer made at run time). */
const chosenKeystore = (secured: boolean) => async (page: Page) => {
  await addForm(page);
  await page.fill('#k', 'KEYSTORE');
  await page.check('#f-file');
  if (!secured) await page.uncheck('#s');
  await page.setInputFiles('#v', keystore());
  await page.waitForSelector('[data-for="file"][data-state="chosen"]');
};

/** The Settings page in one of the fixture's webhook states: none, ok or failed. */
const settingsAs = (state: 'none' | 'ok' | 'failed') => async (page: Page) => {
  await control(`/webhook?state=${state}`);
  await as('admin', '/settings')(page);
};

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
  await signIn(page, creds().admin);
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
  { id: 'variables-global', prepare: as('admin', '/variables') },
  { id: 'variables-repository', prepare: as('admin', '/variables?scope=repository&repo=payments') },
  { id: 'variables-environment', prepare: as('admin', '/variables?scope=environment&repo=payments&env=prod') },
  { id: 'variables-empty', prepare: as('admin', '/variables?scope=repository&repo=website') },
  { id: 'variables-user', prepare: as('user', '/variables') },
  { id: 'variables-saved', prepare: as('admin', '/variables?scope=global&done=saved&name=REGION') },
  { id: 'variables-deleted', prepare: as('admin', '/variables?scope=global&done=deleted&name=REGION') },
  { id: 'variable-new', prepare: as('admin', '/variables/edit?scope=global') },
  {
    id: 'variable-new-environment-expiry',
    prepare: async (p) => {
      await as('admin', '/variables/edit?scope=environment&repo=payments&env=prod')(p);
      await p.fill('#k', 'API_KEY');
      await openLifetime(p);
      await p.check('#x-90');
    },
  },
  { id: 'variable-edit-plain', prepare: as('admin', '/variables/edit?scope=global&name=REGION') },
  { id: 'variable-edit-secured', prepare: as('admin', '/variables/edit?scope=global&name=REGISTRY_TOKEN') },
  {
    id: 'variable-new-error',
    errors: true,
    prepare: async (p) => {
      await as('admin', '/variables/edit?scope=repository')(p);
      await p.fill('#k', '1BAD');
      await p.fill('#v', 'x');
      await p.fill('#r', '!!');
      await submitBad(p, 'form[action="/variables/set"]');
    },
  },
  {
    id: 'variable-new-taken',
    errors: true,
    prepare: async (p) => {
      await as('admin', '/variables/edit?scope=global')(p);
      await p.fill('#k', 'REGION');
      await p.fill('#v', 'x');
      await submitBad(p, 'form[action="/variables/set"]');
    },
  },
  // Variable lifetime (ADR 0024): states, the variable page, the lifetime form, disabling.
  { id: 'variables-expiring', prepare: as('admin', '/variables?state=expiring') },
  { id: 'variables-expired', prepare: as('admin', '/variables?state=expired') },
  { id: 'variables-disabled', prepare: as('admin', '/variables?state=disabled') },
  { id: 'variables-user-expiring', prepare: as('user', '/variables?state=expiring') },
  { id: 'variables-enabled-expired-note', prepare: as('admin', '/variables?scope=environment&repo=payments&env=prod&done=enabled&name=API_KEY') },
  { id: 'variables-disabled-done', prepare: as('admin', '/variables?scope=repository&repo=payments&done=disabled&name=DB_HOST') },
  { id: 'variable-detail', prepare: as('admin', '/variables/view?scope=repository&repo=payments&name=DB_PASSWORD') },
  { id: 'variable-detail-expired', prepare: as('admin', '/variables/view?scope=environment&repo=payments&env=prod&name=API_KEY') },
  { id: 'variable-detail-disabled', prepare: as('admin', '/variables/view?scope=repository&repo=payments&name=DB_HOST') },
  { id: 'variable-detail-user', prepare: as('user', '/variables/view?scope=repository&repo=payments&name=DB_PASSWORD') },
  { id: 'variable-edit-lifetime', prepare: as('admin', '/variables/edit?scope=repository&repo=payments&name=DB_PASSWORD') },
  {
    id: 'variable-edit-past-error',
    errors: true,
    prepare: async (p) => {
      await as('admin', '/variables/edit?scope=global&name=REGION')(p);
      await openLifetime(p);
      await p.check('#x-custom');
      await p.fill('#xd', '2020-12-10');
      await p.fill('#xt', '09:00');
      await submitBad(p, 'form[action="/variables/set"]');
    },
  },
  {
    id: 'fv-10-edit-value-again',
    errors: true,
    prepare: async (p) => {
      await as('admin', '/variables/edit?scope=global&name=REGISTRY_TOKEN')(p);
      await p.fill('#v', 'changed');
      await openLifetime(p);
      await p.check('#x-custom');
      await p.fill('#xd', '2020-12-10');
      await p.fill('#xt', '09:00');
      await submitBad(p, 'form[action="/variables/set"]');
    },
  },
  { id: 'damaged-list', prepare: damaged('admin', '/variables') },
  { id: 'damaged-detail', prepare: damaged('admin', '/variables/view?scope=global&name=REGION') },
  { id: 'damaged-detail-user', prepare: damaged('user', '/variables/view?scope=global&name=REGION') },
  { id: 'damaged-edit', prepare: damaged('admin', '/variables/edit?scope=global&name=REGION') },
  {
    id: 'damaged-edit-switch',
    errors: true,
    prepare: damaged('admin', '/variables/edit?scope=global&name=REGION', async (p) => {
      await p.check('#f-multiline');
      await submitBad(p, 'form[action="/variables/set"]');
    }),
  },
  {
    id: 'damaged-edit-secured',
    errors: true,
    prepare: damaged('admin', '/variables/edit?scope=global&name=REGION', async (p) => {
      await p.check('#s');
      await submitBad(p, 'form[action="/variables/set"]');
    }),
  },
  // No version of it is intact.
  { id: 'damaged-all-detail', prepare: damaged('admin', '/variables/view?scope=global&name=REGION', undefined, '&all=1') },
  { id: 'damaged-all-edit', prepare: damaged('admin', '/variables/edit?scope=global&name=REGION', undefined, '&all=1') },
  {
    id: 'damaged-all-edit-refused',
    errors: true,
    // A request made by hand: the form has no field for a value.
    prepare: damaged(
      'admin',
      '/variables/edit?scope=global&name=REGION',
      async (p) => {
        await p.locator('form[action="/variables/set"]').evaluate((f) => {
          f.insertAdjacentHTML('beforeend', '<input type="hidden" name="value" value="new">');
        });
        await submitBad(p, 'form[action="/variables/set"]');
      },
      '&all=1',
    ),
  },
  // The note of a variable (ADR 0028): one screen per mockup of v0.5.0, made with the real pages.
  { id: 'note-01-add', prepare: async (p) => { await addForm(p); } },
  { id: 'note-02-edit-with-note', prepare: noted('admin', 'text', REGION_EDIT) },
  { id: 'note-03-edit-without-note', prepare: as('admin', REGION_EDIT) },
  { id: 'note-04-page-with-note', prepare: noted('admin', 'text', REGION_VIEW, undefined, true) },
  { id: 'note-05-page-without-note', prepare: as('admin', REGION_VIEW) },
  { id: 'note-06-page-with-note-user', prepare: noted('user', 'text', REGION_VIEW) },
  {
    id: 'note-07-edit-too-long',
    errors: true,
    prepare: refused('none', (NOTE + ' ').repeat(4).slice(0, 512)),
  },
  {
    id: 'note-08-edit-hidden-character',
    errors: true,
    prepare: refused('none', NOTE.replace('Ask ', 'Ask\u200b ')),
  },
  {
    id: 'note-09-edit-outdated',
    errors: true,
    // Another admin changes the note after the form was opened and the admin typed theirs.
    prepare: refused('old', TYPED, () => control('/note?name=REGION&state=text')),
  },
  { id: 'note-10-page-damaged-note', prepare: noted('admin', 'damaged', REGION_VIEW) },
  { id: 'note-11-page-damaged-note-user', prepare: noted('user', 'damaged', REGION_VIEW) },
  { id: 'note-12-edit-damaged-note', prepare: noted('admin', 'damaged', REGION_EDIT) },
  { id: 'disable-confirm', prepare: as('admin', '/variables/disable?scope=global&name=LOG_LEVEL') },
  { id: 'delete-confirm', prepare: as('admin', '/variables/delete?scope=global&name=LOG_LEVEL') },
  {
    id: 'delete-confirm-error',
    errors: true,
    prepare: async (p) => {
      await as('admin', '/variables/delete?scope=global&name=LOG_LEVEL')(p);
      await p.fill('#d', 'nope');
      await submitBad(p, 'form[action="/variables/delete"]');
    },
  },

  // Multiline and File values (ADR 0026): one screen per mockup of v0.4.0, driven through the form.
  { id: 'fv-01-format-selector', prepare: async (p) => { await addForm(p); await p.fill('#k', 'DB_HOST'); } },
  {
    id: 'fv-02a-multiline-empty',
    prepare: async (p) => {
      await addForm(p);
      await p.fill('#k', 'SIGNING_KEY');
      await p.check('#f-multiline');
    },
  },
  { id: 'fv-02b-multiline-hidden', prepare: typedKey },
  {
    id: 'fv-02c-multiline-shown',
    noKeyboard: true,
    prepare: async (p) => {
      await typedKey(p);
      await p.getByRole('button', { name: 'Show value' }).click();
    },
  },
  {
    id: 'fv-03a-warning-private-key',
    noKeyboard: true,
    prepare: async (p) => {
      await typedKey(p);
      await p.getByRole('button', { name: 'Show value' }).click();
      await p.waitForSelector('#vw-multiline:not([hidden])');
    },
  },
  {
    id: 'fv-03b-warning-pem-unparsed',
    prepare: async (p) => {
      await addForm(p);
      await p.fill('#k', 'CA_BUNDLE');
      await p.check('#f-multiline');
      await p.uncheck('#s');
      await p.fill('#v', ['-----BEGIN ', 'CERTIFICATE-----\nMIIBszCCAVmgAwIBAgIUexample\nthis block is cut off\n'].join(''));
      await p.waitForSelector('#vw-multiline:not([hidden])');
    },
  },
  {
    id: 'fv-04a-file-none',
    prepare: async (p) => {
      await addForm(p);
      await p.fill('#k', 'KEYSTORE');
      await p.check('#f-file');
    },
  },
  { id: 'fv-04b-file-chosen', prepare: chosenKeystore(true) },
  { id: 'fv-04c-file-chosen-not-secured', prepare: chosenKeystore(false) },
  { id: 'fv-05-variables-list', prepare: as('admin', '/variables?scope=global') },
  { id: 'fv-06a-detail-multiline', prepare: as('admin', '/variables/view?scope=global&name=SIGNING_KEY') },
  { id: 'fv-06b-detail-file', prepare: as('admin', '/variables/view?scope=global&name=KEYSTORE') },
  { id: 'fv-06c-detail-multiline-plain', prepare: as('admin', '/variables/view?scope=global&name=KNOWN_HOSTS') },
  {
    id: 'fv-07a-error-too-large',
    errors: true,
    prepare: async (p) => {
      await addForm(p);
      await p.fill('#k', 'DEPLOY_KEY');
      await p.check('#f-multiline');
      await p.fill('#v', 'x'.repeat(73_012));
      // The script would stop this on the page; the server's answer is what is shown here.
      await serverAnswers(p);
    },
  },
  {
    id: 'fv-07b-error-file-too-large',
    errors: true,
    prepare: async (p) => {
      await addForm(p);
      await p.fill('#k', 'APP_KEYSTORE');
      await p.check('#f-file');
      await p.evaluate((b64) => {
        (document.querySelector('[name=file_b64]') as HTMLInputElement).value = b64;
        (document.querySelector('[name=file_name]') as HTMLInputElement).value = 'release.jks';
      }, binary(53_350).toString('base64'));
      await submitBad(p, 'form[action="/variables/set"]');
    },
  },
  {
    id: 'fv-07c-error-file-empty',
    errors: true,
    prepare: async (p) => {
      await addForm(p);
      await p.fill('#k', 'APP_KEYSTORE');
      await p.check('#f-file');
      await p.evaluate(() => {
        (document.querySelector('[name=file_name]') as HTMLInputElement).value = 'release.jks';
      });
      await submitBad(p, 'form[action="/variables/set"]');
    },
  },
  {
    id: 'fv-07d-error-text-line-break',
    errors: true,
    prepare: async (p) => {
      await addForm(p);
      await p.fill('#k', 'DB_HOST');
      await serverAnswers(p, { value: 'one\r\ntwo' });
    },
  },
  { id: 'fv-08a-edit-multiline-secured', prepare: as('admin', '/variables/edit?scope=global&name=SIGNING_KEY') },
  { id: 'fv-08b-edit-file-secured', prepare: as('admin', '/variables/edit?scope=global&name=KEYSTORE') },
  {
    id: 'fv-08c-edit-text-to-multiline',
    prepare: async (p) => {
      await as('admin', '/variables/edit?scope=global&name=REGISTRY_TOKEN')(p);
      await p.check('#f-multiline');
    },
  },
  {
    id: 'fv-08d-edit-multiline-to-file',
    prepare: async (p) => {
      await as('admin', '/variables/edit?scope=global&name=SIGNING_KEY')(p);
      await p.check('#f-file');
    },
  },
  {
    id: 'fv-08e-edit-file-to-multiline',
    prepare: async (p) => {
      await as('admin', '/variables/edit?scope=global&name=KEYSTORE')(p);
      await p.check('#f-multiline');
    },
  },
  // A form opened at another version than the stored one; version 999 stands for it.
  ...(
    [
      ['plain', 'LOG_LEVEL'],
      ['secured', 'REGISTRY_TOKEN'],
    ] as const
  ).map(([kind, key]) => ({
    id: `fv-10-edit-outdated-${kind}`,
    errors: true,
    prepare: async (p: Page) => {
      await as('admin', `/variables/edit?scope=global&name=${key}`)(p);
      await p.fill('#v', 'changed');
      await p.locator('[name=version_was]').evaluate((e) => ((e as HTMLInputElement).value = '999'));
      await submitBad(p, 'form[action="/variables/set"]');
    },
  })),
  // The variable is gone: the form was opened for one that is not stored.
  {
    id: 'fv-10-edit-deleted',
    errors: true,
    prepare: async (p) => {
      await addForm(p);
      await serverAnswers(p, { key: 'GONE', version_was: '1', created_was: '1', variable_was: 'scope=global&name=GONE' });
    },
  },
  {
    id: 'fv-08f-edit-error-to-file',
    errors: true,
    prepare: async (p) => {
      await as('admin', '/variables/edit?scope=global&name=SIGNING_KEY')(p);
      await p.check('#f-file');
      await submitBad(p, 'form[action="/variables/set"]');
    },
  },
  {
    id: 'fv-08g-edit-error-from-file',
    errors: true,
    prepare: async (p) => {
      await as('admin', '/variables/edit?scope=global&name=KEYSTORE')(p);
      await p.check('#f-multiline');
      await submitBad(p, 'form[action="/variables/set"]');
    },
  },
  { id: 'fv-09-saved-with-warning', prepare: as('admin', '/variables?scope=global&done=saved&name=SIGNING_KEY&warn=private-key') },

  // Account.
  { id: 'account', prepare: as('admin', '/account') },
  { id: 'account-password-changed', prepare: as('admin', '/account?done=password') },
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
      const c = creds().user;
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
      const c = creds().user;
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

  // Settings: the expiry webhook. The fixture is told which state to show (/webhook).
  { id: 'settings', prepare: settingsAs('ok') },
  { id: 'settings-failed', prepare: settingsAs('failed') },
  {
    id: 'settings-secret-first',
    prepare: async (p) => {
      await settingsAs('none')(p);
      await p.fill('#u', 'https://hooks.example.com/seraf');
      await p.locator('form[action="/settings/webhook"] button[type=submit]').click();
      await p.waitForSelector('code.token');
    },
  },
  {
    id: 'settings-secret-shown',
    prepare: async (p) => {
      await settingsAs('ok')(p);
      await p.locator('form[action="/settings/webhook/rotate"] button[type=submit]').click();
      await p.waitForSelector('code.token');
    },
  },
  {
    id: 'settings-error',
    errors: true,
    prepare: async (p) => {
      await settingsAs('ok')(p);
      await p.fill('#u', 'http://hooks.example.com/seraf');
      await submitBad(p, 'form[action="/settings/webhook"]');
    },
  },
  { id: 'settings-forbidden', prepare: as('user', '/settings') },
  { id: 'forbidden', prepare: as('user', '/audit') },
  { id: 'not-found', prepare: as('admin', '/no-such-page') },
];
