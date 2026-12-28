"use strict";

// Runs inside the page, installed with addInitScript. It must not depend on
// anything outside this function.
module.exports = function installAccessibilityHelpers() {
  if (window.__a11yGate) return;

  const NAMING_ATTRIBUTES = [
    "role",
    "type",
    "name",
    "data-testid",
    "aria-label",
  ];
  const LANDMARKS =
    "main, nav, header, footer, aside, form, table, thead, tbody, tr, th, td, ul, ol, li, section, [role], [data-testid], [aria-label]";
  const FOCUSABLE =
    'a[href], button, input:not([type="hidden"]), select, textarea, summary, iframe, [contenteditable="true"], [tabindex]:not([tabindex="-1"])';

  // Counts and dates change between runs, and digits never identify an element.
  const stableText = (value) =>
    value.replace(/\s+/g, " ").replace(/\d+/g, "#").trim().slice(0, 60);

  function part(element) {
    const attributes = NAMING_ATTRIBUTES.filter((name) =>
      element.getAttribute(name),
    ).map((name) => `[${name}="${stableText(element.getAttribute(name))}"]`);
    return element.tagName.toLowerCase() + attributes.join("");
  }

  /** Words that tell an element from its neighbours, when it has any. */
  function label(element) {
    const own = element.matches("select")
      ? element.options[0]?.textContent
      : element.textContent || element.getAttribute("placeholder");
    const image = element.querySelector("img[alt]");
    return stableText(own || image?.alt || "");
  }

  /**
   * Identity of an element that survives a rebuild: generated class names and
   * ids are left out, and so are containers that carry no meaning. Elements
   * with the same signature are told apart by their number.
   */
  function signature(element) {
    const words = label(element);
    const parts = [part(element) + (words ? ` "${words}"` : "")];
    for (let node = element.parentElement; node; node = node.parentElement) {
      if (node.matches(LANDMARKS)) parts.unshift(part(node));
    }
    return parts.join(" > ");
  }

  /** Opening tag without values that a person could have typed. */
  function openingTag(element) {
    const clone = element.cloneNode(false);
    for (const name of ["value", "class", "style", "href", "src", "title"]) {
      clone.removeAttribute(name);
    }
    return clone.outerHTML.replace(/<\/[^>]+>$/, "").slice(0, 240);
  }

  function visible(element) {
    const box = element.getBoundingClientRect();
    return (
      box.width > 1 &&
      box.height > 1 &&
      element.checkVisibility({
        opacityProperty: true,
        visibilityProperty: true,
      })
    );
  }

  /**
   * Controls that react to a pointer but that the Tab key cannot reach. The
   * page shows them as clickable (pointer cursor) and neither the element, a
   * parent nor a child can take the focus. axe-core has no such rule.
   */
  function pointerOnlyControls(root) {
    return [...root.querySelectorAll("*")].filter((element) => {
      if (!(element instanceof HTMLElement)) return false;
      if (getComputedStyle(element).cursor !== "pointer") return false;
      const parent = element.parentElement;
      if (parent && getComputedStyle(parent).cursor === "pointer") return false;
      if (element.closest(`label, [aria-hidden="true"], [inert], ${FOCUSABLE}`))
        return false;
      // A roving menu item takes the focus with the arrow keys.
      if (element.closest('[role^="menuitem"], [role="option"], [role="tab"]'))
        return false;
      return !element.querySelector(FOCUSABLE) && visible(element);
    });
  }

  function describe(element, target) {
    return { signature: signature(element), target, html: openingTag(element) };
  }

  async function scan(selector) {
    const root = selector ? document.querySelector(selector) : document;
    if (!root) throw new Error(`nothing matches ${selector}`);
    const result = await window.axe.run(root, {
      elementRef: true,
      resultTypes: ["violations", "incomplete", "passes"],
    });
    const violations = result.violations.flatMap((rule) =>
      rule.nodes.map((node) => ({
        rule: rule.id,
        impact: node.impact || rule.impact,
        help: rule.help,
        helpUrl: rule.helpUrl,
        detail: [...node.any, ...node.all, ...node.none][0]?.message ?? "",
        ...describe(node.element, node.target.flat().join(" ")),
      })),
    );
    for (const element of pointerOnlyControls(root)) {
      violations.push({
        rule: "pointer-only-control",
        impact: "serious",
        help: "Clickable elements must be reachable with the keyboard",
        helpUrl: "https://www.w3.org/WAI/WCAG22/Understanding/keyboard.html",
        detail: "Neither the element, a parent nor a child can take the focus",
        ...describe(element, signature(element)),
      });
    }
    const ruleErrors = result.incomplete
      .filter((rule) =>
        rule.nodes.some((node) =>
          [...node.any, ...node.all, ...node.none].some(
            (check) => check.id === "error-occurred",
          ),
        ),
      )
      .map((rule) => rule.id);
    return {
      engine: result.testEngine,
      elementsChecked: result.passes.reduce(
        (n, rule) => n + rule.nodes.length,
        0,
      ),
      rulesPassed: result.passes.length,
      violations,
      needsReview: result.incomplete.map((rule) => ({
        rule: rule.id,
        count: rule.nodes.length,
      })),
      ruleErrors,
    };
  }

  const ids = new WeakMap();
  let nextId = 1;

  function active() {
    const element = document.activeElement;
    if (
      !element ||
      element === document.body ||
      element === document.documentElement
    ) {
      return null;
    }
    if (!ids.has(element)) ids.set(element, nextId++);
    const dialog = element.closest('[role="dialog"], [role="alertdialog"]');
    return {
      id: ids.get(element),
      signature: signature(element),
      guard: element.hasAttribute("data-focus-guard"),
      // Day, month, year and the calendar button share one element.
      segmented: element.matches(
        "input[type=date], input[type=time], input[type=month], input[type=week], input[type=datetime-local]",
      ),
      inDialog: Boolean(dialog),
    };
  }

  function focusAppearance() {
    const element = document.activeElement;
    if (!ids.has(element)) ids.set(element, nextId++);
    return { id: ids.get(element), ...appearance(element) };
  }

  function appearance(element) {
    const style = getComputedStyle(element);
    const box = element.getBoundingClientRect();
    return {
      box: { x: box.x, y: box.y, width: box.width, height: box.height },
      indicator: {
        outline:
          style.outlineStyle === "none" || parseFloat(style.outlineWidth) === 0
            ? "none"
            : `${style.outlineStyle} ${style.outlineWidth} ${style.outlineColor} ${style.outlineOffset}`,
        boxShadow: style.boxShadow,
        border: `${style.borderColor} ${style.borderWidth}`,
        background: style.backgroundColor,
      },
    };
  }

  function appearanceOf(id) {
    const element = [...document.querySelectorAll("*")].find(
      (e) => ids.get(e) === id,
    );
    if (!element) throw new Error("the element left the page");
    return appearance(element);
  }

  /** Nothing is loading, moving or still being added to the page. */
  function activity() {
    const running = document
      .getAnimations()
      .filter(
        (a) =>
          a.playState === "running" &&
          a.effect?.getComputedTiming().iterations !== Infinity,
      );
    const loading = [
      ...document.querySelectorAll(
        '[aria-busy="true"], .chakra-spinner, [role="progressbar"]',
      ),
    ].filter(visible);
    return {
      animations: running.length,
      loading: loading.length,
      size: document.body.innerHTML.length,
    };
  }

  window.__a11yGate = {
    active,
    activity,
    appearanceOf,
    focusAppearance,
    scan,
  };
};
