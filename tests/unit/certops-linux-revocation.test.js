"use strict";

const assert = require("node:assert/strict");
const { test } = require("node:test");
const { configWithRevocationSetting } = require("../../scripts/certops-linux-revocation");

test("the Linux qualification applies the dashboard fragment without changing trust files", async () => {
  const { planRevocationChange } = await import("../../apps/dashboard/src/components/certops/revocationOriginsPlan.js");
  const origin = "https://pki.example.test";
  const agent = { monitoring: "enabled", approvedOriginCount: 0, origins: [] };
  const trustAnchorFiles = ["/etc/agent-test/ca.pem"];
  let config = { serverUrl: "https://api.example.test", observedRevocation: { trustAnchorFiles } };

  for (const [enabled, selected] of [[true, [origin]], [true, []], [false, [origin]]]) {
    const { setting } = planRevocationChange(agent, { enabled, selected });
    config = configWithRevocationSetting(config, setting);
    assert.deepEqual(config.observedRevocation, { enabled, allowedOrigins: selected, trustAnchorFiles });
    assert.equal(config.serverUrl, "https://api.example.test");
  }
  assert.throws(() => configWithRevocationSetting(config, "invalid,"));
  assert.throws(() => configWithRevocationSetting(config, '"other": {},'));
});
