import { defineConfig } from '@playwright/test';

// One fixture server (tests/ui/README.md), one worker: the fixture has one manual clock, and the
// TOTP codes and rate limits depend on it. Every project is a viewport and a colour scheme.
const APP = 'http://127.0.0.1:18090';
const desktop = { width: 1280, height: 800 };
const mobile = { width: 375, height: 812 };

export default defineConfig({
  testDir: './specs',
  snapshotDir: './baselines',
  snapshotPathTemplate: '{snapshotDir}/{arg}{ext}',
  outputDir: process.env.UI_OUT ? `${process.env.UI_OUT}/test-results` : './test-results',
  reporter: [
    ['list'],
    ['html', { outputFolder: process.env.UI_OUT ? `${process.env.UI_OUT}/report` : './report', open: 'never' }],
  ],
  workers: 1,
  fullyParallel: false,
  retries: 0,
  forbidOnly: true,
  timeout: 60_000,
  expect: {
    toHaveScreenshot: { maxDiffPixelRatio: 0.001, animations: 'disabled', caret: 'hide' },
  },
  use: {
    baseURL: APP,
    locale: 'en-US',
    timezoneId: 'UTC',
    reducedMotion: 'reduce',
    deviceScaleFactor: 1,
    trace: 'retain-on-failure',
  },
  projects: [
    { name: 'setup', testMatch: /setup\.spec\.ts/, use: { viewport: desktop } },
    {
      name: 'desktop-light',
      testMatch: /screens\.spec\.ts/,
      dependencies: ['setup'],
      use: { viewport: desktop, colorScheme: 'light' },
    },
    {
      name: 'desktop-dark',
      testMatch: /screens\.spec\.ts/,
      dependencies: ['setup'],
      use: { viewport: desktop, colorScheme: 'dark' },
    },
    {
      name: 'mobile-light',
      testMatch: /screens\.spec\.ts/,
      dependencies: ['setup'],
      use: { viewport: mobile, colorScheme: 'light' },
    },
    {
      name: 'mobile-dark',
      testMatch: /screens\.spec\.ts/,
      dependencies: ['setup'],
      use: { viewport: mobile, colorScheme: 'dark' },
    },
    // How the variable form behaves (variable-form.spec.ts, value-field.spec.ts, note-field.spec.ts). Once is enough: the viewport and
    // the colour scheme change nothing here. It runs last and deletes what it saves.
    {
      name: 'behaviour',
      testMatch: /(variable-form|value-field|note-field)\.spec\.ts/,
      dependencies: ['setup'],
      use: { viewport: desktop, colorScheme: 'light' },
    },
  ],
  webServer: {
    command: 'ui_fixture 18090 18091',
    url: `${APP}/login`,
    reuseExistingServer: false,
    timeout: 30_000,
  },
});
