"use strict";

// Deliberate defects for `--self-test`. They exist only in the browser page of
// a disposable run and show that the gate turns red for the right reason.
// `expected` describes what the report must contain.

const style = (css) => (page) => page.addStyleTag({ content: css });

const faults = [
  {
    id: "control-without-name",
    scenario: "inventory-manager",
    exitCode: 1,
    expected: { list: "introduced", rule: "button-name", element: "main" },
    inject: (page) =>
      page.evaluate(() => {
        const control = document.createElement("button");
        control.style.cssText = "width:32px;height:32px";
        document.querySelector("main").append(control);
      }),
  },
  {
    id: "one-more-known-defect",
    scenario: "inventory-manager",
    exitCode: 1,
    expected: { list: "increased", rule: "label", element: "tbody" },
    // The same defect as an accepted one, on one more row of the same table.
    inject: (page) =>
      page.evaluate(() => {
        const last = [...document.querySelectorAll("tbody tr")].at(-1);
        const row = last.cloneNode(false);
        row.append(last.querySelector("td").cloneNode(true));
        last.after(row);
      }),
  },
  {
    id: "clickable-text",
    scenario: "inventory-manager",
    exitCode: 1,
    expected: {
      list: "introduced",
      rule: "pointer-only-control",
      element: "main",
    },
    inject: (page) =>
      page.evaluate(() => {
        const control = document.createElement("div");
        control.textContent = "Open";
        control.style.cursor = "pointer";
        document.querySelector("main").append(control);
      }),
  },
  {
    id: "focus-indicator-removed",
    scenario: "inventory-manager-dark",
    exitCode: 1,
    expected: {
      list: "keyboardFailures",
      check: "controls-show-focus",
      message: "no visible focus indicator",
    },
    inject: style(
      "button:focus, button:focus-visible { outline: none !important; box-shadow: none !important; }",
    ),
  },
  {
    id: "dialog-without-focus-trap",
    scenario: "delete-asset-dialog",
    exitCode: 1,
    expected: {
      list: "keyboardFailures",
      check: "dialog-keeps-focus",
      message: "leaves the deletion confirmation",
    },
    // Takes the Tab key before the dialog does and sends the focus behind it.
    inject: (page) =>
      page.evaluate(() => {
        const outside = document.createElement("button");
        outside.textContent = "Outside";
        document.body.append(outside);
        // The dialog library pulls the focus back; keep it from noticing.
        for (const type of ["focusin", "focusout"]) {
          window.addEventListener(
            type,
            (event) => event.stopImmediatePropagation(),
            true,
          );
        }
        window.addEventListener(
          "keydown",
          (event) => {
            if (event.key !== "Tab") return;
            event.preventDefault();
            event.stopImmediatePropagation();
            outside.focus();
          },
          true,
        );
      }),
  },
  {
    id: "focus-lost-after-dialog",
    scenario: "create-asset-dialog",
    exitCode: 1,
    expected: {
      list: "keyboardFailures",
      check: "escape-returns-focus",
      message: "does not return the focus",
    },
    inject: (page) =>
      page.evaluate(() => {
        new MutationObserver(() => {
          if (!document.querySelector('[role="dialog"]')) {
            setTimeout(() => document.activeElement?.blur(), 50);
          }
        }).observe(document.body, { childList: true, subtree: true });
      }),
  },
  {
    id: "keyboard-trap",
    scenario: "inventory-viewer",
    exitCode: 1,
    expected: {
      list: "keyboardFailures",
      check: "page-without-trap",
      message: "stuck",
    },
    inject: (page) =>
      page.evaluate(() => {
        window.addEventListener(
          "keydown",
          (event) => {
            if (event.key === "Tab" && document.activeElement?.matches("input"))
              event.preventDefault();
          },
          true,
        );
      }),
  },
  {
    id: "inventory-never-loads",
    scenario: "inventory-viewer",
    exitCode: 2,
    expected: { list: "problems", message: "waiting for" },
    // The page keeps its loading indicator: there is nothing to approve.
    beforeOpen: (page) => page.route(/\/api\/tokens\b/, () => {}),
  },
  {
    id: "unexpected-login-page",
    scenario: "workspaces-manager",
    exitCode: 2,
    expected: { list: "problems", message: "expected /workspaces" },
    beforeOpen: (page) => page.context().clearCookies(),
  },
];

module.exports = { faults };
