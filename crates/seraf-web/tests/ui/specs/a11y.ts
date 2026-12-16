import AxeBuilder from '@axe-core/playwright';
import { expect, type Page } from '@playwright/test';

export const AXE_TAGS = ['wcag2a', 'wcag2aa', 'wcag21a', 'wcag21aa', 'wcag22aa', 'best-practice'];

/** Rules that are switched off, each with the reason. Keep this empty if you can. */
export const ALLOWLIST: { rule: string; reason: string }[] = [];

export async function expectNoViolations(page: Page): Promise<void> {
  const r = await new AxeBuilder({ page })
    .withTags(AXE_TAGS)
    .disableRules(ALLOWLIST.map((a) => a.rule))
    .analyze();
  const lines = r.violations.map(
    (v) =>
      `${v.id} (${v.impact}): ${v.help}\n` +
      v.nodes.map((n) => `    ${n.target.join(' ')}\n      ${n.failureSummary?.replace(/\n/g, '\n      ')}`).join('\n'),
  );
  expect(lines, `axe violations:\n${lines.join('\n')}`).toEqual([]);
}
