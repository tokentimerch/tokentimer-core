"use strict";

/**
 * Per-provider SAML/OIDC callback and metadata URLs.
 * Derived from API_URL; manual overrides live in provider.config.callback_url.
 */

function normalizeBaseUrl(url) {
  if (!url || typeof url !== "string") return "";
  return url.trim().replace(/\/+$/, "");
}

function apiBase() {
  // Older Helm examples pointed API_URL at the REST prefix. Auth routes
  // are siblings of /api, including when both sit under a reverse-proxy mount.
  const configured = normalizeBaseUrl(process.env.API_URL).replace(
    /^(https?:\/\/[^/?#]+(?:\/[^/?#]+)*)\/api$/,
    "$1",
  );
  return (
    configured ||
    normalizeBaseUrl(process.env.APP_URL) ||
    "http://localhost:4000"
  );
}

function getOidcCallbackUrl(providerSlug) {
  return `${apiBase()}/auth/oidc/${encodeURIComponent(providerSlug)}/callback`;
}

function getSamlCallbackUrl(providerSlug) {
  return `${apiBase()}/auth/saml/${encodeURIComponent(providerSlug)}/callback`;
}

function getSamlMetadataUrl(providerSlug) {
  return `${apiBase()}/auth/saml/${encodeURIComponent(providerSlug)}/metadata`;
}

module.exports = {
  getOidcCallbackUrl,
  getSamlCallbackUrl,
  getSamlMetadataUrl,
  normalizeBaseUrl,
  apiBase,
};
