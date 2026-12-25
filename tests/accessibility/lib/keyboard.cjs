"use strict";

// Keyboard and focus assertions. Every step uses real key presses: calling
// focus() from a script would not prove that a person can get there.

const { setTimeout: delay } = require("node:timers/promises");

/** The page broke a keyboard requirement, as opposed to the test failing. */
class KeyboardFailure extends Error {}

const MAX_STOPS = 250;
const MAX_SEGMENTS = 8;

function requirement(condition, message) {
  if (!condition) throw new KeyboardFailure(message);
}

const active = (page) => page.evaluate(() => window.__a11yGate.active());

/** Waits until the page has been quiet for a few consecutive samples. */
async function settle(page, { timeout = 15000 } = {}) {
  const end = Date.now() + timeout;
  let previous;
  let quiet = 0;
  while (Date.now() < end) {
    const now = await page.evaluate(() => window.__a11yGate.activity());
    const still =
      now.animations === 0 && now.loading === 0 && now.size === previous?.size;
    quiet = still ? quiet + 1 : 0;
    if (quiet >= 3) return;
    previous = now;
    await delay(60);
  }
  throw new Error(
    `the page did not settle: ${previous?.loading} loading indicators, ${previous?.animations} animations`,
  );
}

async function press(page, key) {
  await page.keyboard.press(key);
  // Focus traps correct the focus in a later task.
  await page.evaluate(
    () =>
      new Promise((resolve) =>
        requestAnimationFrame(() => setTimeout(resolve, 0)),
      ),
  );
}

/** Tab, going through all the parts of a date or time field at once. */
async function nextStop(page) {
  const before = await active(page);
  let stop;
  let presses = 0;
  do {
    await press(page, "Tab");
    stop = await active(page);
    presses += 1;
  } while (stop?.segmented && stop.id === before?.id && presses < MAX_SEGMENTS);
  return stop;
}

async function isFocused(locator) {
  return locator.evaluate((element) => element === document.activeElement);
}

/** Tab (or Shift+Tab) until the element has the focus. */
async function tabTo(
  page,
  locator,
  name,
  { key = "Tab", limit = MAX_STOPS } = {},
) {
  await locator.waitFor({ state: "visible" });
  for (let step = 0; step < limit; step += 1) {
    if (await isFocused(locator)) return step;
    await press(page, key);
  }
  throw new KeyboardFailure(
    `${name} cannot be reached with ${key} (${limit} presses)`,
  );
}

/**
 * Goes through the whole page with Tab. A page without a trap always lets the
 * focus leave the last element and start again.
 */
async function walk(page) {
  const stops = [];
  const seen = new Set();
  for (let step = 0; step < MAX_STOPS; step += 1) {
    const stop = await nextStop(page);
    if (!stop) {
      if (stops.length) return stops;
      continue;
    }
    const last = stops.at(-1);
    requirement(
      stop.id !== last?.id,
      `the focus is stuck on ${stop.signature}: Tab does not leave it`,
    );
    if (stop.id === stops[0]?.id) return stops;
    requirement(
      !seen.has(stop.id),
      `the focus is trapped: Tab goes back to ${stop.signature} before the end of the page`,
    );
    seen.add(stop.id);
    stops.push(stop);
  }
  throw new KeyboardFailure(
    `Tab did not reach the end of the page in ${MAX_STOPS} presses`,
  );
}

/** The expected stops exist, in this order. */
function requireOrder(stops, expected) {
  let from = 0;
  for (const text of expected) {
    const index = stops.findIndex(
      (s, i) => i >= from && s.signature.includes(text),
    );
    requirement(index >= 0, `Tab does not reach ${text} in the expected order`);
    from = index + 1;
  }
}

const MARGIN = 6;

async function differentPixels(page, before, after) {
  return page.evaluate(
    async ([a, b]) => {
      const read = async (data) => {
        const bytes = Uint8Array.from(atob(data), (c) => c.charCodeAt(0));
        const bitmap = await createImageBitmap(
          new Blob([bytes], { type: "image/png" }),
        );
        const canvas = new OffscreenCanvas(bitmap.width, bitmap.height);
        const context = canvas.getContext("2d");
        context.drawImage(bitmap, 0, 0);
        return context.getImageData(0, 0, bitmap.width, bitmap.height).data;
      };
      const [x, y] = [await read(a), await read(b)];
      let count = 0;
      for (let i = 0; i < x.length; i += 4) {
        const change =
          Math.abs(x[i] - y[i]) +
          Math.abs(x[i + 1] - y[i + 1]) +
          Math.abs(x[i + 2] - y[i + 2]);
        if (change > 24) count += 1;
      }
      return count;
    },
    [before.toString("base64"), after.toString("base64")],
  );
}

/**
 * The element that has the focus looks different from the same element without
 * it. Both the style and the rendered pixels must change: a style can be
 * covered by another element, and a tooltip can change pixels next to an
 * element that has no indicator.
 */
async function requireVisibleFocus(page, name) {
  await settle(page);
  const focused = await page.evaluate(() =>
    window.__a11yGate.focusAppearance(),
  );
  const viewport = page.viewportSize();
  const x = Math.max(0, focused.box.x - MARGIN);
  const y = Math.max(0, focused.box.y - MARGIN);
  const clip = {
    x,
    y,
    width:
      Math.min(viewport.width, focused.box.x + focused.box.width + MARGIN) - x,
    height:
      Math.min(viewport.height, focused.box.y + focused.box.height + MARGIN) -
      y,
  };
  requirement(
    clip.width > 0 && clip.height > 0,
    `${name} takes the focus outside the visible page`,
  );
  const withFocus = await page.screenshot({ clip });
  const [leave, back] = ["Tab", "Shift+Tab"];
  await press(page, leave);
  await settle(page);
  const elsewhere = await active(page);
  requirement(elsewhere?.id !== focused.id, `the focus cannot leave ${name}`);
  const plain = await page.evaluate(
    (id) => window.__a11yGate.appearanceOf(id),
    focused.id,
  );
  const withoutFocus = await page.screenshot({ clip });
  await press(page, back);
  await settle(page);
  const returned = await active(page);
  requirement(
    returned?.id === focused.id,
    `Shift+Tab does not go back to ${name}`,
  );

  const changed = Object.keys(plain.indicator).filter(
    (key) => plain.indicator[key] !== focused.indicator[key],
  );
  requirement(
    changed.length > 0,
    `${name} has no visible focus indicator: its style does not change`,
  );
  const pixels = await differentPixels(page, withFocus, withoutFocus);
  // As many pixels as a one-pixel line along two sides of the element.
  const minimum = Math.round(focused.box.width + focused.box.height);
  requirement(
    pixels >= minimum,
    `${name} has no visible focus indicator: ${pixels} pixels change, at least ${minimum} expected`,
  );
  return { changed, pixels, minimum };
}

/**
 * Tab and Shift+Tab stay in the open dialog and go through all its controls.
 */
async function requireDialogKeepsFocus(page, name) {
  const first = await active(page);
  requirement(
    first?.inDialog,
    `opening ${name} does not move the focus into it`,
  );
  const seen = [];
  let stop = first;
  for (let step = 0; step < MAX_STOPS; step += 1) {
    requirement(
      stop?.inDialog || stop?.guard,
      `Tab leaves ${name} while it is open`,
    );
    if (!stop.guard) {
      if (seen.length > 1 && stop.id === seen[0]) break;
      requirement(
        stop.id !== seen.at(-1),
        `the focus is stuck on ${stop.signature} in ${name}`,
      );
      seen.push(stop.id);
    }
    stop = await nextStop(page);
  }
  requirement(
    seen.length > 1 && seen.length < MAX_STOPS,
    `Tab does not go round ${name}`,
  );
  await press(page, "Shift+Tab");
  const previous = await active(page);
  requirement(previous?.inDialog, `Shift+Tab leaves ${name} while it is open`);
  requirement(
    previous.id === seen.at(-1),
    `Shift+Tab does not go from the first to the last control of ${name}`,
  );
  return { controls: seen.length };
}

/** The dialog closes and the focus is back on the control that opened it. */
async function requireFocusReturns(page, { closed, opener, name }) {
  await closed.waitFor({ state: "hidden", timeout: 5000 }).catch(() => {
    throw new KeyboardFailure(`${name} does not close with the keyboard`);
  });
  await settle(page);
  requirement(
    await isFocused(opener),
    `closing ${name} does not return the focus to its button`,
  );
}

module.exports = {
  KeyboardFailure,
  active,
  isFocused,
  press,
  requireDialogKeepsFocus,
  requireFocusReturns,
  requireOrder,
  requireVisibleFocus,
  requirement,
  settle,
  tabTo,
  walk,
};
