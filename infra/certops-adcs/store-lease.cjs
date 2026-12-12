"use strict";

const assert = require("node:assert/strict");

const LEGACY_STORE_LEASE_MS = 4 * 60 * 60 * 1000;
const STORE_CALIBRATION_LEASE_MS = 8 * 60 * 60 * 1000;

function storeLeaseCreatedAt({ expiresAt, leaseCreatedAt }) {
  const expiry = Date.parse(expiresAt);
  if (leaseCreatedAt === undefined) return expiry - LEGACY_STORE_LEASE_MS;
  assert.match(leaseCreatedAt, /^\d{4}-\d\d-\d\dT\d\d:\d\d:\d\d(?:\.\d{1,7})?(?:Z|\+00:00)$/);
  const created = Date.parse(leaseCreatedAt);
  assert.equal(expiry - created, STORE_CALIBRATION_LEASE_MS, "Invalid Store calibration lease origin");
  return created;
}

function storeOperationDeadline(expiresUnixMs, now = Date.now()) {
  const remaining = expiresUnixMs - now;
  assert.ok(Number.isSafeInteger(expiresUnixMs) && remaining > 0 && remaining <= STORE_CALIBRATION_LEASE_MS,
    "Original Store lease required for the native operation");
  return now + Math.min(remaining, LEGACY_STORE_LEASE_MS);
}

module.exports = { LEGACY_STORE_LEASE_MS, STORE_CALIBRATION_LEASE_MS, storeLeaseCreatedAt, storeOperationDeadline };
