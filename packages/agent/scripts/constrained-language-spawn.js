"use strict";

// Test helper. Runs the agent's own PowerShell command with the session set to
// Constrained Language Mode first. This reproduces the language restrictions of
// App Control and AppLocker, not a real policy: file trust is not evaluated.

const { spawnSync } = require("node:child_process");
const path = require("node:path");

const PREFIX =
  "$ExecutionContext.SessionState.LanguageMode='ConstrainedLanguage'; " +
  "if ($ExecutionContext.SessionState.LanguageMode -ne 'ConstrainedLanguage') { exit 97 }; ";

/** The arguments of `powershell.exe` with its inline command restricted. */
function restrictToConstrainedLanguage(args) {
  const restricted = [...args];
  const command = restricted.indexOf("-Command");
  const encoded = restricted.indexOf("-EncodedCommand");
  if (command !== -1) {
    restricted[command + 1] = PREFIX + restricted[command + 1];
  } else if (encoded !== -1) {
    const script = Buffer.from(restricted[encoded + 1], "base64").toString("utf16le");
    restricted[encoded + 1] = Buffer.from(PREFIX + script, "utf16le").toString("base64");
  } else {
    throw new Error("expected an inline PowerShell command");
  }
  return restricted;
}

/** `spawnSync` that restricts `powershell.exe` and runs other programs unchanged. */
function spawnInConstrainedLanguage(file, args, options) {
  const powershell = path.win32.basename(file).toLowerCase() === "powershell.exe";
  return spawnSync(file, powershell ? restrictToConstrainedLanguage(args) : args, options);
}

module.exports = { restrictToConstrainedLanguage, spawnInConstrainedLanguage };
