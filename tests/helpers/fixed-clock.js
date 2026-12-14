"use strict";

function withFixedClock(env, time) {
  const source = `import { mock } from "node:test";
mock.timers.enable({ apis: ["Date"], now: ${Date.parse(time)} });`;
  const preload = `--import=data:text/javascript;base64,${Buffer.from(source).toString("base64")}`;
  return {
    ...env,
    NODE_OPTIONS: [env.NODE_OPTIONS, preload].filter(Boolean).join(" "),
  };
}

module.exports = { withFixedClock };
