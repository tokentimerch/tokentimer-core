"use strict";

const assert = require("node:assert/strict");

function machineCngOpenProbe(startupNonce, cutNonce) {
  assert.match(startupNonce, /^[a-f0-9]{32}$/);
  assert.match(cutNonce, /^[a-f0-9]{64}$/);
  return Object.freeze({
    startupNonce,
    keyName: "tokentimer-audit-calibration-" + startupNonce + "-" + cutNonce,
    subjectSid: "S-1-5-18",
    provider: "Microsoft Software Key Storage Provider",
    keyType: "%%2499",
    operation: "%%2480",
    status: "0x80090016",
    keywords: "0x8010000000000000",
  });
}

module.exports = { machineCngOpenProbe };
