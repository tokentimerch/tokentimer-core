"use strict";

const { test } = require("node:test");

test("protected restart joins a fresh SCM lifetime to the held Store, controller, CA and cumulative capture",
  { skip: "native termination contract unavailable" }, async () => {
    const { historicalProtectedRestartTest } = require("../tests/e2e/helpers/certops-acme-store-capture-join.test.js");
    await historicalProtectedRestartTest();
  });
