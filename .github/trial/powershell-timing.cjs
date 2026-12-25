"use strict";
// Trial only: records how long each bounded PowerShell process observation takes inside the real suite.
const childProcess = require("node:child_process");
const fs = require("node:fs");
const original = childProcess.spawnSync;
childProcess.spawnSync = function timed(file, args, options) {
  const observed = /powershell\.exe$/i.test(String(file)) && Array.isArray(args) && args.includes("-EncodedCommand") && options?.timeout > 0;
  if (!observed) return original.apply(this, arguments);
  const script = Buffer.from(args[args.indexOf("-EncodedCommand") + 1], "base64").toString("utf16le");
  const start = process.hrtime.bigint();
  const result = original.apply(this, arguments);
  const row = { ms: Math.round(Number(process.hrtime.bigint() - start) / 1e6), limit: options.timeout, process: script.includes("Win32_Process"),
    error: result.error?.code ?? null, test: String(process.argv[1] || "").split(/[\\/]/).pop() };
  try { fs.appendFileSync(process.env.TT_POWERSHELL_TIMING, JSON.stringify(row) + "\n"); } catch { /* measurement only */ }
  return result;
};
