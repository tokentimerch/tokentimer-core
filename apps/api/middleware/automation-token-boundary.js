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

function automationBearer(req) {
  const match = /^\s*Bearer[ \t]+(.*)$/i.exec(req.headers?.authorization || "");
  const raw = match?.[1].trim();
  return raw?.toLowerCase().startsWith(family.prefix) ? raw : null;
}

function hasCookies(req) {
  return Object.hasOwn(req.headers || {}, "cookie") ||
    Object.keys(req.cookies || {}).length > 0 ||
    Object.keys(req.signedCookies || {}).length > 0;
}

function isAutomationRoute(path, req) {
  return req.method === "POST" && ROUTES.has(path);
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
  SCAN_ROUTES, IMPORT_ROUTES, automationBearer, hasCookies,
  isAutomationRoute, isAutomationTokenCsrfExemptRequest, guardAutomationTokenRoutes,
};
