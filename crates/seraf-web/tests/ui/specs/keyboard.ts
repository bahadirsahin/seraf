import { expect, type Page } from '@playwright/test';

const FOCUSABLE =
  'a[href], button:not([disabled]), input:not([type=hidden]):not([disabled]), select:not([disabled]), textarea:not([disabled]), summary, [tabindex]:not([tabindex="-1"])';

/** What the page's focusable elements are, in DOM order, as short descriptions. */
async function domOrder(page: Page): Promise<string[]> {
  return page.evaluate((sel) => {
    const d = (e: Element) =>
      `${e.tagName.toLowerCase()}#${e.id}|${e.getAttribute('name') ?? ''}|${(e.textContent ?? '').trim().slice(0, 30)}|${e.getAttribute('href') ?? ''}`;
    return [...document.querySelectorAll(sel)]
      // What a closed <details> holds has boxes but is not shown; checkVisibility knows.
      .filter((e) => e.getClientRects().length > 0 && e.checkVisibility({ visibilityProperty: true }))
      // A radio group is one Tab stop (its checked button); the arrow keys move inside it.
      .filter((e) => {
        const r = e as HTMLInputElement;
        return !(r.type === 'radio' && !r.checked && r.form?.querySelector(`input[type=radio][name="${r.name}"]:checked`));
      })
      .map(d);
  }, FOCUSABLE);
}

interface Stop {
  who: string;
  outlineStyle: string;
  outlineWidth: number;
  outlineColor: string;
  expected: string;
  box: { top: number; left: number; bottom: number; right: number };
  vw: number;
  vh: number;
  tabindex: number | null;
  type: string;
}

async function stop(page: Page): Promise<Stop> {
  return page.evaluate(() => {
    const e = document.activeElement as HTMLElement;
    const cs = getComputedStyle(e);
    const probe = document.createElement('span');
    probe.style.color = 'var(--focus)';
    document.body.append(probe);
    const expected = getComputedStyle(probe).color;
    probe.remove();
    const r = e.getBoundingClientRect();
    return {
      who: `${e.tagName.toLowerCase()}#${e.id}|${e.getAttribute('name') ?? ''}|${(e.textContent ?? '').trim().slice(0, 30)}|${e.getAttribute('href') ?? ''}`,
      outlineStyle: cs.outlineStyle,
      outlineWidth: parseFloat(cs.outlineWidth),
      outlineColor: cs.outlineColor,
      expected,
      box: { top: r.top, left: r.left, bottom: r.bottom, right: r.right },
      vw: document.documentElement.clientWidth,
      vh: window.innerHeight,
      tabindex: e.hasAttribute('tabindex') ? Number(e.getAttribute('tabindex')) : null,
      type: (e as HTMLInputElement).type ?? '',
    };
  });
}

/**
 * One step of the keyboard walk. A date or time input is one element but several Tab stops (its
 * fields, then the browser's own picker button), so the walk keeps going while the focus stays
 * inside the input it left. Everything else is one stop, so a trap still shows.
 */
async function step(page: Page, key: 'Tab' | 'Shift+Tab', from: string | null): Promise<Stop> {
  for (let n = 0; n < 8; n++) {
    await page.keyboard.press(key);
    const next = await stop(page);
    const inside = (next.type === 'date' || next.type === 'time') && next.who === from;
    if (!inside) return next;
  }
  throw new Error(`${from}: stuck inside a date or time input`);
}

/**
 * Tab order follows the page, every stop shows the focus ring of the tokens, and focus never
 * gets stuck: tabbing forward visits every focusable element once, in document order (a trap
 * would stop the walk early); Shift+Tab visits them again backwards.
 */
export async function checkKeyboard(page: Page): Promise<void> {
  const order = await domOrder(page);
  expect(order.length, 'the page has focusable elements').toBeGreaterThan(0);
  expect(order[0], 'the skip link is first').toContain('a#|');
  expect(order[0]).toContain('#main');
  // Start from the top of the document, not from where an earlier click left the focus point.
  await page.evaluate(() => {
    (document.activeElement as HTMLElement | null)?.blur();
    document.body.setAttribute('tabindex', '-1');
    document.body.focus();
    document.body.removeAttribute('tabindex');
    window.getSelection()?.removeAllRanges();
  });
  const seen: string[] = [];
  for (let i = 0; i < order.length; i++) {
    const s = await step(page, 'Tab', seen[seen.length - 1] ?? null);
    seen.push(s.who);
    expect(s.tabindex === null || s.tabindex <= 0, `${s.who}: no positive tabindex`).toBe(true);
    expect(s.outlineStyle, `${s.who}: focus ring`).not.toBe('none');
    expect(s.outlineWidth, `${s.who}: focus ring width`).toBeGreaterThanOrEqual(2);
    expect(s.outlineColor, `${s.who}: focus ring colour is --focus`).toBe(s.expected);
    // The ring is not cut off by the window edge (the page may scroll vertically).
    expect(s.box.left, `${s.who}: inside on the left`).toBeGreaterThanOrEqual(0);
    expect(s.box.right, `${s.who}: inside on the right`).toBeLessThanOrEqual(s.vw + 1);
  }
  expect(seen, 'tab order is document order and reaches everything').toEqual(order);
  // Backwards from the last stop.
  const back: string[] = [seen[seen.length - 1]];
  for (let i = 1; i < order.length; i++) {
    back.push((await step(page, 'Shift+Tab', back[back.length - 1])).who);
  }
  expect(back.reverse(), 'Shift+Tab reverses the order').toEqual(order);
}

/** Each link of the error summary moves focus to its field. */
export async function checkErrorLinks(page: Page): Promise<void> {
  const links = page.locator('.error-summary a');
  const n = await links.count();
  expect(n, 'the error summary has links').toBeGreaterThan(0);
  for (let i = 0; i < n; i++) {
    const href = (await links.nth(i).getAttribute('href')) ?? '';
    expect(href).toMatch(/^#.+/);
    await links.nth(i).click();
    const active = await page.evaluate(() => document.activeElement?.id ?? '');
    expect(active, `link ${href} focuses its field`).toBe(href.slice(1));
  }
}
