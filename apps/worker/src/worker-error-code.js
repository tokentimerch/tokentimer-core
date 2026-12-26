import { constants } from "node:os";

// Connection and provider errors can include a URL, response or credential.
// Keep known runtime codes and SQLSTATE codes with a numeric class.
const runtimeCodes = new Set([
  ...Object.keys(constants.errno),
  "ENOTFOUND",
  "EAI_AGAIN",
  "ERR_MODULE_NOT_FOUND",
  "MODULE_NOT_FOUND",
]);

export function workerErrorCode(error) {
  const code = error?.code;
  if (typeof code !== "string") return undefined;
  if (runtimeCodes.has(code) || /^\d{2}[A-Z0-9]{3}$/.test(code)) return code;
  return undefined;
}
