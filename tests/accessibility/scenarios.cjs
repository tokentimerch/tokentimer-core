"use strict";

// The dashboard surface that the accessibility gate covers. Each scenario is
// one route in one state for one role, and runs in its own browser context, so
// any subset can run alone. `sources` lists the paths whose changes make the
// scenario worth running, for a future selection by changed files.
//
// open()     brings the real page into the state, with the keyboard only
// ready()    proves that the intended state is on screen before the scan
// scan       limits the scan to an open dialog or menu; the page behind it has
//            its own scenario
// keyboard   checks that run after the scan, in order, on the same page

const {
  isFocused,
  press,
  requireDialogKeepsFocus,
  requireFocusReturns,
  requireOrder,
  requireVisibleFocus,
  requirement,
  tabTo,
  walk,
} = require("./lib/keyboard.cjs");

const DESKTOP = { width: 1440, height: 1000 };
const PHONE = { width: 390, height: 844 };

const SHELL_SOURCES = [
  "apps/dashboard/index.html",
  "apps/dashboard/src/App.jsx",
  "apps/dashboard/src/components/DashboardShell.jsx",
  "apps/dashboard/src/components/DashboardPrimitives.jsx",
  "apps/dashboard/src/hooks/**",
  "apps/dashboard/src/styles/**",
];
const INVENTORY_SOURCES = [
  ...SHELL_SOURCES,
  "apps/dashboard/src/components/AssetFilters.jsx",
  "apps/dashboard/src/components/AssetInventoryTable.jsx",
  "apps/dashboard/src/components/DashboardPagination.jsx",
];
const MODAL_SOURCES = [
  ...SHELL_SOURCES,
  "apps/dashboard/src/components/DashboardModalFrame.jsx",
];
const LOGIN_SOURCES = [
  "apps/dashboard/index.html",
  "apps/dashboard/src/App.jsx",
  "apps/dashboard/src/pages/Login.jsx",
  "apps/dashboard/src/styles/**",
];

const button = (page, name) => page.getByRole("button", { name, exact: true });
const table = (page) => page.getByRole("table");
const assetRow = (page, name) =>
  table(page).getByRole("row").filter({ hasText: name });
const search = (page) =>
  page.getByPlaceholder("Search assets, domains, owners...");
const inventory = ({ data }) =>
  `/dashboard?workspace=${data.workspaces.inventory}`;
const heading = (page, name) =>
  page.getByRole("heading", { name, exact: true });

async function shown(...locators) {
  for (const locator of locators) await locator.waitFor({ state: "visible" });
}

async function absent(locator, message) {
  if ((await locator.count()) !== 0) throw new Error(message);
}

async function inventoryLoaded({ page, data }) {
  await shown(heading(page, "Asset Inventory"));
  for (const name of data.assets) await shown(assetRow(page, name));
}

async function searchInventory(t, query) {
  const { page } = t;
  await t.goto(inventory(t));
  await inventoryLoaded(t);
  await tabTo(page, search(page), "the search field");
  // The local filter runs before the debounced API search. A scan between
  // them can measure the table while it fades out for the refresh.
  const [response] = await Promise.all([
    page.waitForResponse((res) => {
      const url = new URL(res.url());
      return (
        url.pathname === "/api/tokens" && url.searchParams.get("q") === query
      );
    }),
    page.keyboard.type(query),
  ]);
  if (!response.ok())
    throw new Error(`inventory search failed: ${response.status()}`);
  await page.waitForFunction(() => {
    const panel = document.querySelector('[data-tour="token-list"]');
    return panel && getComputedStyle(panel).opacity === "1";
  });
}

const managerNavigation = [
  "Go to dashboard",
  "Expand menu",
  "Tokens",
  "Control center",
  "Certificate Management",
  "Docs",
  "Audit",
  "Workspaces",
  "Workspace preferences",
].map((name) => `[aria-label="${name}"]`);

async function openDialog({ page }, opener, name) {
  await tabTo(page, opener, name);
  await press(page, "Enter");
  await shown(page.getByRole("dialog"));
}

const scenarios = [
  {
    id: "login",
    route: "/login",
    state: "empty form",
    role: "anonymous",
    theme: "light",
    viewport: DESKTOP,
    sources: LOGIN_SOURCES,
    open: ({ goto }) => goto("/login"),
    ready: ({ page }) =>
      shown(
        heading(page, "Welcome Back"),
        page.getByLabel("Email"),
        page.getByLabel("Password"),
        button(page, "Sign In"),
      ),
    keyboard: [
      {
        id: "page-without-trap",
        run: async ({ page }) =>
          requireOrder(await walk(page), [
            '[type="email"]',
            '[type="password"]',
            "Sign In",
          ]),
      },
      {
        id: "fields-and-button-show-focus",
        run: async ({ page, goto }) => {
          await goto("/login");
          await tabTo(page, page.getByLabel("Email"), "the email field");
          await requireVisibleFocus(page, "the email field");
          await tabTo(page, button(page, "Sign In"), "the Sign In button");
          await requireVisibleFocus(page, "the Sign In button");
        },
      },
      {
        id: "sign-in-with-keyboard",
        run: async ({ page, goto, data }) => {
          await goto("/login");
          await tabTo(page, page.getByLabel("Email"), "the email field");
          await page.keyboard.type(data.accounts.viewer.email);
          await press(page, "Tab");
          requirement(
            await isFocused(page.getByLabel("Password")),
            "Tab does not go from Email to Password",
          );
          await page.keyboard.type(data.accounts.viewer.password);
          await press(page, "Enter");
          await page.waitForURL((url) => url.pathname === "/dashboard");
          await shown(heading(page, "Asset Inventory"));
        },
      },
    ],
  },
  {
    id: "login-rejected",
    route: "/login",
    state: "rejected credentials",
    role: "anonymous",
    theme: "light",
    viewport: DESKTOP,
    sources: LOGIN_SOURCES,
    open: async ({ page, goto }) => {
      await goto("/login");
      await tabTo(page, page.getByLabel("Email"), "the email field");
      await page.keyboard.type("nobody@accessibility.test");
      await press(page, "Tab");
      await page.keyboard.type("not-the-password");
      await press(page, "Enter");
    },
    ready: ({ page }) =>
      shown(
        page.getByRole("alert").filter({ hasText: /\S/ }),
        button(page, "Sign In"),
      ),
    keyboard: [
      {
        id: "form-still-usable",
        run: async ({ page }) => {
          await tabTo(page, page.getByLabel("Email"), "the email field", {
            key: "Shift+Tab",
          });
          await tabTo(page, button(page, "Sign In"), "the Sign In button");
        },
      },
    ],
  },
  {
    id: "inventory-manager",
    route: "/dashboard",
    state: "assets listed",
    role: "manager",
    theme: "light",
    viewport: DESKTOP,
    sources: INVENTORY_SOURCES,
    open: (t) => t.goto(inventory(t)),
    ready: async (t) => {
      await inventoryLoaded(t);
      await shown(
        button(t.page, "Create New Token"),
        t.page
          .getByRole("navigation")
          .getByRole("link", { name: "Workspaces", exact: true }),
        button(t.page, `Delete token ${t.data.assets[0]}`),
      );
    },
    keyboard: [
      {
        id: "page-without-trap",
        run: async ({ page, data }) =>
          requireOrder(await walk(page), [
            ...managerNavigation,
            "Create New Token",
            "input",
            `Show full details for token`,
            `Delete token`,
            ...(data.assets.length > 1 ? ["Show full details for token"] : []),
          ]),
      },
      {
        id: "navigation-shows-focus",
        run: async ({ page }) => {
          const link = page
            .getByRole("navigation")
            .getByRole("link", { name: "Workspaces", exact: true });
          await tabTo(page, link, "the Workspaces link");
          await requireVisibleFocus(page, "the Workspaces link");
        },
      },
      {
        id: "row-action-shows-focus",
        run: async ({ page, data }) => {
          const action = button(
            page,
            `Show full details for token ${data.assets[0]}`,
          );
          await tabTo(page, action, "the details button of an asset");
          await requireVisibleFocus(page, "the details button of an asset");
        },
      },
      {
        id: "navigation-link-opens-page",
        run: async ({ page }) => {
          const link = page
            .getByRole("navigation")
            .getByRole("link", { name: "Workspaces", exact: true });
          await tabTo(page, link, "the Workspaces link");
          await press(page, "Enter");
          await page.waitForURL((url) => url.pathname === "/workspaces");
        },
      },
    ],
  },
  {
    id: "inventory-manager-dark",
    route: "/dashboard",
    state: "assets listed",
    role: "manager",
    theme: "dark",
    viewport: DESKTOP,
    sources: INVENTORY_SOURCES,
    open: (t) => t.goto(inventory(t)),
    ready: async (t) => {
      await inventoryLoaded(t);
      await shown(button(t.page, "Switch to light mode"));
    },
    keyboard: [
      {
        id: "controls-show-focus",
        run: async ({ page, data }) => {
          await tabTo(
            page,
            button(page, "Create New Token"),
            "the Create New Token button",
          );
          await requireVisibleFocus(page, "the Create New Token button");
          await tabTo(page, search(page), "the search field");
          await requireVisibleFocus(page, "the search field");
          const action = button(
            page,
            `Show full details for token ${data.assets[0]}`,
          );
          await tabTo(page, action, "the details button of an asset");
          await requireVisibleFocus(page, "the details button of an asset");
        },
      },
    ],
  },
  {
    id: "inventory-viewer",
    route: "/dashboard",
    state: "assets listed, read only",
    role: "viewer",
    theme: "light",
    viewport: DESKTOP,
    sources: INVENTORY_SOURCES,
    open: (t) => t.goto(inventory(t)),
    ready: async (t) => {
      await inventoryLoaded(t);
      await absent(
        button(t.page, "Create New Token"),
        "a viewer must not see Create New Token",
      );
      await absent(
        t.page.getByRole("button", { name: /^(Delete|Renew) token/ }),
        "a viewer must not see row changes",
      );
      await absent(
        t.page
          .getByRole("navigation")
          .getByRole("link", { name: "Workspaces", exact: true }),
        "a viewer must not see the manager navigation",
      );
    },
    keyboard: [
      {
        id: "page-without-trap",
        run: async ({ page }) =>
          requireOrder(await walk(page), [
            '[aria-label="Tokens"]',
            '[aria-label="Docs"]',
            "input",
            "Show full details for token",
          ]),
      },
      {
        id: "details-dialog",
        run: async ({ page, data }) => {
          const opener = button(
            page,
            `Show full details for token ${data.assets[0]}`,
          );
          await openDialog({ page }, opener, "the details button of an asset");
          await requireDialogKeepsFocus(page, "the asset details");
          await press(page, "Escape");
          await requireFocusReturns(page, {
            closed: page.getByRole("dialog"),
            opener,
            name: "the asset details",
          });
        },
      },
      {
        id: "manager-route-not-opened",
        run: async ({ page, goto }) => {
          await goto("/workspaces");
          await page.waitForURL((url) => url.pathname === "/dashboard");
        },
      },
    ],
  },
  {
    id: "inventory-filtered",
    route: "/dashboard",
    state: "search and status filter",
    role: "manager",
    theme: "light",
    viewport: DESKTOP,
    sources: INVENTORY_SOURCES,
    open: (t) => searchInventory(t, "a11y-valid"),
    ready: async ({ page, data }) => {
      await shown(assetRow(page, "a11y-valid-api-key"));
      await assetRow(page, data.assets[0]).waitFor({ state: "detached" });
    },
    keyboard: [
      {
        id: "clear-search-with-keyboard",
        run: async ({ page, data }) => {
          await tabTo(page, search(page), "the search field", {
            key: "Shift+Tab",
          });
          await press(page, "Control+A");
          await press(page, "Delete");
          for (const name of data.assets) await shown(assetRow(page, name));
        },
      },
      {
        id: "status-filter-with-keyboard",
        run: async ({ page, data }) => {
          const chip = page.getByRole("button", { name: /^Expired/ });
          await tabTo(page, chip, "the Expired filter");
          await requireVisibleFocus(page, "the Expired filter");
          await press(page, "Space");
          await assetRow(page, data.assets[1]).waitFor({ state: "detached" });
          await shown(assetRow(page, data.assets[0]));
          requirement(
            await isFocused(chip),
            "using the Expired filter loses the focus",
          );
        },
      },
    ],
  },
  {
    id: "inventory-no-match",
    route: "/dashboard",
    state: "no matching asset",
    role: "manager",
    theme: "light",
    viewport: DESKTOP,
    sources: INVENTORY_SOURCES,
    open: (t) => searchInventory(t, "nothing-has-this-name"),
    ready: ({ page }) =>
      shown(
        page.getByText("No matching assets", { exact: true }),
        button(page, "Clear filters").last(),
      ),
    keyboard: [
      {
        id: "clear-filters-with-keyboard",
        run: async ({ page, data }) => {
          await tabTo(
            page,
            button(page, "Clear filters").last(),
            "the Clear filters button",
          );
          await press(page, "Enter");
          for (const name of data.assets) await shown(assetRow(page, name));
        },
      },
    ],
  },
  {
    id: "inventory-empty",
    route: "/dashboard",
    state: "workspace without assets",
    role: "viewer",
    theme: "light",
    viewport: DESKTOP,
    sources: INVENTORY_SOURCES,
    open: ({ goto, data }) =>
      goto(`/dashboard?workspace=${data.workspaces.empty}`),
    ready: async ({ page }) => {
      await shown(
        heading(page, "Asset Inventory"),
        page.getByText("No assets yet", { exact: true }),
      );
      await absent(table(page), "the empty workspace must not list assets");
    },
    keyboard: [
      {
        id: "page-without-trap",
        run: async ({ page }) =>
          requireOrder(await walk(page), ['[aria-label="Tokens"]', "input"]),
      },
    ],
  },
  {
    id: "account-menu",
    route: "/dashboard",
    state: "account menu open",
    role: "manager",
    theme: "light",
    viewport: DESKTOP,
    sources: SHELL_SOURCES,
    scan: '[role="menu"][data-a11y-open]',
    open: async (t) => {
      await t.goto(inventory(t));
      await inventoryLoaded(t);
      await tabTo(
        t.page,
        t.page.getByRole("button", { name: /Synthetic manager/ }),
        "the account menu button",
      );
      await press(t.page, "Enter");
    },
    ready: async ({ page }) => {
      const menu = page.getByRole("menu").filter({ hasText: "Sign Out" });
      await shown(
        menu,
        menu.getByRole("menuitem", { name: "Account Settings" }),
      );
      // Closed menus stay in the page: mark the one to scan.
      await menu.evaluate((element) =>
        element.setAttribute("data-a11y-open", ""),
      );
    },
    keyboard: [
      {
        id: "arrow-keys-and-escape",
        run: async ({ page }) => {
          const opener = page.getByRole("button", {
            name: /Synthetic manager/,
          });
          const item = (name) => page.getByRole("menuitem", { name });
          requirement(
            await isFocused(item("Account Settings")),
            "opening the account menu does not move the focus to its first item",
          );
          await press(page, "ArrowDown");
          requirement(
            await isFocused(item("Preferences")),
            "ArrowDown does not reach the next item of the account menu",
          );
          await press(page, "ArrowDown");
          requirement(
            await isFocused(item("Sign Out")),
            "ArrowDown does not reach the last item of the account menu",
          );
          await press(page, "Escape");
          await requireFocusReturns(page, {
            closed: item("Sign Out"),
            opener,
            name: "the account menu",
          });
          await requireVisibleFocus(page, "the account menu button");
        },
      },
    ],
  },
  {
    id: "create-asset-dialog",
    route: "/dashboard",
    state: "creation form open",
    role: "manager",
    theme: "light",
    viewport: DESKTOP,
    sources: MODAL_SOURCES,
    scan: '[role="dialog"]',
    open: async (t) => {
      await t.goto(inventory(t));
      await inventoryLoaded(t);
      await openDialog(
        t,
        button(t.page, "Create New Token"),
        "the Create New Token button",
      );
    },
    ready: async ({ page }) => {
      const dialog = page.getByRole("dialog");
      await shown(
        dialog.getByText("Create New Token", { exact: true }),
        dialog.getByLabel("Name *"),
        dialog.getByLabel("Category *"),
        button(dialog, "Cancel"),
      );
    },
    keyboard: [
      {
        id: "dialog-keeps-focus",
        run: ({ page }) => requireDialogKeepsFocus(page, "the creation form"),
      },
      {
        id: "form-field-shows-focus",
        run: async ({ page }) => {
          await tabTo(
            page,
            page.getByRole("dialog").getByLabel("Name *"),
            "the name field",
          );
          await requireVisibleFocus(page, "the name field");
        },
      },
      {
        id: "escape-returns-focus",
        run: async ({ page }) => {
          await press(page, "Escape");
          await requireFocusReturns(page, {
            closed: page.getByRole("dialog"),
            opener: button(page, "Create New Token"),
            name: "the creation form",
          });
        },
      },
    ],
  },
  {
    id: "delete-asset-dialog",
    route: "/dashboard",
    state: "deletion confirmation open",
    role: "manager",
    theme: "light",
    viewport: DESKTOP,
    sources: [
      ...MODAL_SOURCES,
      "apps/dashboard/src/components/TokenActionModals.jsx",
    ],
    scan: '[role="dialog"]',
    open: async (t) => {
      await t.goto(inventory(t));
      await inventoryLoaded(t);
      await openDialog(
        t,
        button(t.page, `Delete token ${t.data.assets[0]}`),
        "the delete button of an asset",
      );
    },
    ready: async ({ page }) => {
      const dialog = page.getByRole("dialog");
      await shown(
        dialog.getByText("This action cannot be undone.", { exact: false }),
        button(dialog, "Cancel"),
        button(dialog, "Delete Token"),
      );
    },
    keyboard: [
      {
        id: "dialog-keeps-focus",
        run: ({ page }) =>
          requireDialogKeepsFocus(page, "the deletion confirmation"),
      },
      {
        id: "cancel-returns-focus",
        run: async ({ page, data }) => {
          const dialog = page.getByRole("dialog");
          await tabTo(page, button(dialog, "Cancel"), "the Cancel button");
          await requireVisibleFocus(page, "the Cancel button");
          await press(page, "Enter");
          const opener = button(page, `Delete token ${data.assets[0]}`);
          await requireFocusReturns(page, {
            closed: dialog,
            opener,
            name: "the deletion confirmation",
          });
          await shown(assetRow(page, data.assets[0]));
        },
      },
    ],
  },
  {
    id: "phone-navigation",
    route: "/dashboard",
    state: "navigation drawer open, 390 px wide",
    role: "manager",
    theme: "light",
    viewport: PHONE,
    sources: SHELL_SOURCES,
    scan: '[role="dialog"]',
    open: async (t) => {
      await t.goto(inventory(t));
      await shown(
        heading(t.page, "Asset Inventory"),
        t.page.getByText(t.data.assets[0], { exact: true }).first(),
      );
      await openDialog(
        t,
        button(t.page, "Open navigation menu"),
        "the navigation button",
      );
    },
    ready: async ({ page }) => {
      const drawer = page.getByRole("dialog");
      await shown(
        drawer.getByRole("link", { name: "Tokens", exact: true }),
        drawer.getByRole("link", { name: "Workspaces", exact: true }),
        button(drawer, "Sign out"),
      );
    },
    keyboard: [
      {
        id: "drawer-keeps-focus",
        run: ({ page }) =>
          requireDialogKeepsFocus(page, "the navigation drawer"),
      },
      {
        id: "escape-returns-focus",
        run: async ({ page }) => {
          await press(page, "Escape");
          await requireFocusReturns(page, {
            closed: page.getByRole("dialog"),
            opener: button(page, "Open navigation menu"),
            name: "the navigation drawer",
          });
        },
      },
    ],
  },
  {
    id: "workspaces-manager",
    route: "/workspaces",
    state: "workspace settings and members",
    role: "manager",
    theme: "light",
    viewport: DESKTOP,
    sources: [...SHELL_SOURCES, "apps/dashboard/src/pages/Workspaces.jsx"],
    open: ({ goto, data }) =>
      goto(`/workspaces?workspace=${data.workspaces.inventory}`),
    ready: ({ page }) =>
      shown(
        page.getByPlaceholder("Workspace name"),
        page.getByText("viewer@accessibility.test").first(),
      ),
    keyboard: [
      {
        id: "page-without-trap",
        run: async ({ page }) =>
          requireOrder(await walk(page), [...managerNavigation, "input"]),
      },
      {
        id: "form-field-shows-focus",
        run: async ({ page }) => {
          await tabTo(
            page,
            page.getByPlaceholder("Workspace name"),
            "the workspace name field",
          );
          await requireVisibleFocus(page, "the workspace name field");
        },
      },
    ],
  },
];

module.exports = { scenarios };
