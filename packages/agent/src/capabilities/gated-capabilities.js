"use strict";

/**
 * Capability strings that depend on independent real-host evidence under
 * ADR-0012 decision 14. AD CS and material distribution are named in the
 * manifest only for builds whose release campaign passed on real hosts, while
 * the original Windows/IIS/trust capabilities retain their qualification.
 * These strings are gated
 * real-host evidence, gated at ADVERTISEMENT time, not only at claim time:
 * windows-cert-store-v1 and iis-binding-v1 depend on the real Windows
 * store/site/binding execution path, and trust-anchor-deploy-v1 depends on
 * the real trust-store install/removal execution path.
 *
 * windows-cert-store-v1 and iis-binding-v1's executors exist and have been
 * real-host verified (Windows Server 2019/2022/2025; see
 * docs/certops/agent.md and the real-host verification runbook), so
 * ./qualified-capabilities.json now names both. trust-anchor-deploy-v1's
 * executor (../trust-store) has since passed real-host verification too,
 * against a real Windows Server host, a Debian/Ubuntu host, and a
 * RHEL/AlmaLinux host (docs/certops/agent.md), so it is now also named in
 * ./qualified-capabilities.json.
 * This list itself never changes based on evidence -- it is the fixed set
 * of strings the build-time manifest is allowed to name at all; whether a
 * given build's manifest actually qualifies one is a release decision made
 * per-tag, described in ./qualified-capabilities.json's own history and the
 * release process's exit-criteria documentation, not here.
 *
 * Split into its own module (no other dependencies) so that both the
 * runtime gate (./index.js) and the build-time manifest generator
 * (../../scripts/build-qualified-capabilities.js) can require it without
 * either one having to require the other: the generator needs this list to
 * validate qualified-capabilities.json BEFORE the generated module it
 * produces (./qualified-capabilities.generated.js) exists, so it cannot
 * depend on anything that itself requires that generated file.
 */
// adcs-enroll-v1 is qualified in qualified-capabilities.json as of 0.18.0.
// It stays in this list because the list is the set of strings a manifest
// may name; a build whose manifest omits it still refuses AD CS jobs.
const GATED_CAPABILITIES = Object.freeze([
  "windows-cert-store-v1",
  "iis-binding-v1",
  "iis-explicit-ip-v1",
  "trust-anchor-deploy-v1",
  "adcs-enroll-v1",
  "windows-store-only-adcs-v1",
  "windows-store-only-acme-v1",
  "windows-store-iis-consumers-v1",
  "adcs-store-proof-only-v1",
  "material-store-vault-kv2-v1",
  "certificate-publication-v1",
  "windows-openbao-publication-v1",
  "deploy-from-store-v1",
  "material-store-openbao-kv2-v1",
  "material-store-azure-key-vault-v1",
  "windows-material-iis-v1",
  "windows-material-store-only-v1",
  "material-cleanup-vault-kv2-v1",
  "material-cleanup-openbao-kv2-v1",
  "material-consumer-staging-v1",
  "certbot-account-evidence-v1",
  "issuer-acme-revocation-v1",
  "acme-http01-webroot-v1",
]);

module.exports = { GATED_CAPABILITIES };
