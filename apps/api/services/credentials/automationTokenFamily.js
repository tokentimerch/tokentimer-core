"use strict";

const { defineCredentialFamily } = require("./primitives");

module.exports = Object.freeze({
  ...defineCredentialFamily({ prefix: "ttauto_" }),
  redactAutomationToken: (text) => text.replace(/ttauto_[a-f0-9]{16}_[a-f0-9]{64}/gi, "[REDACTED]"),
});
