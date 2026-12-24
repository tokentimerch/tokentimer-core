"use strict";

const family = require("../services/credentials/automationTokenFamily");

const SCAN_ROUTES = Object.freeze(Object.fromEntries(
  ["vault", "gitlab", "github", "aws", "azure", "gcp", "azure-ad"]
    .map((provider) => [provider, `/api/v1/integrations/${provider}/scan`]),
));
const IMPORT_ROUTES = Object.freeze({
  vault: "/api/v1/integrations/vault/import",
  general: "/api/v1/integrations/import",
});
const ROUTES = new Set([...Object.values(SCAN_ROUTES), ...Object.values(IMPORT_ROUTES)]);
const WORKSPACE_RENEWALS = "/api/v1/workspaces/:workspaceId/automation-renewals";
const UUID_SEGMENT = "[0-9a-fA-F]{8}(?:-[0-9a-fA-F]{4}){3}-[0-9a-fA-F]{12}";
const renewBase = WORKSPACE_RENEWALS.replace(":workspaceId", UUID_SEGMENT);
const renewPost = new RegExp(`^${renewBase}/(?:preview|requests)$`);
const renewGet = new RegExp(`^${renewBase}/requests/${UUID_SEGMENT}$`);

function automationBearer(req) {
  const header = req.headers?.authorization;
  if (typeof header !== "string") return null;
  const value = header.trimStart();
  const scheme = /^Bearer[ \t]/i.exec(value);
  if (!scheme) return null;
  const raw = value.slice(scheme[0].length).trim();
  return !/[\r\n\u2028\u2029]/.test(raw) &&
    raw.slice(0, family.prefix.length).toLowerCase() === family.prefix ? raw : null;
}

function hasCookies(req) {
  return Object.hasOwn(req.headers || {}, "cookie") ||
    Object.keys(req.cookies || {}).length > 0 ||
    Object.keys(req.signedCookies || {}).length > 0;
}

function isAutomationRoute(path, req) {
  return (req.method === "POST" && (ROUTES.has(path) || renewPost.test(path))) ||
    (req.method === "GET" && renewGet.test(path));
}

function isAutomationTokenCsrfExemptRequest(path, req) {
  if (req.baseUrl === "/api") path = `/api${path}`;
  return isAutomationRoute(path, req) && !hasCookies(req) && Boolean(automationBearer(req));
}

function guardAutomationTokenRoutes(req, res, next) {
  if (automationBearer(req) && !isAutomationRoute(req.originalUrl.split("?")[0], req)) {
    return res.status(401).json({ error: "Automation token is not accepted on this route" });
  }
  return next();
}

module.exports = {
  SCAN_ROUTES, IMPORT_ROUTES, WORKSPACE_RENEWALS, automationBearer, hasCookies,
  isAutomationRoute, isAutomationTokenCsrfExemptRequest, guardAutomationTokenRoutes,
};
