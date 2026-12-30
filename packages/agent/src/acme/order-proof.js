"use strict";

/**
 * Proof that an ACME client that failed placed no order.
 *
 * A Windows store enrollment stays open while its order is unknown, so only a
 * message that belongs to a step before the order counts. Any other failure,
 * such as a network error or an order that the CA refused, proves nothing.
 */

const fs = require("node:fs");
const path = require("node:path");

/** Certbot can append every run to one file. One failed run needs a few KB. */
const LOG_TAIL_BYTES = 256 * 1024;

/**
 * acme.sh reads the CA directory, prints "Using CA:", registers its account,
 * prints "Signing from existing CSR.", then places the order. A command profile
 * that starts it twice prints the CA for each run: the last failure then proves
 * nothing about the first run.
 */
function acmeShPlacedNoOrder(output, caEndpoint) {
  const lines = output.split(/\r?\n/).map((line) => line.replace(/^\[[^\]]*\] /, ""));
  const runs = lines.filter((line) => line.startsWith("Using CA: ")).length;
  if (runs === 0) return lines.includes(`Cannot init API for ${caEndpoint}`);
  return runs === 1 && !lines.includes("Signing from existing CSR.") &&
    lines.some((line) => /^(?:Account registration error|Error registering account): /.test(line));
}

function readTail(file) {
  let descriptor;
  try {
    descriptor = fs.openSync(file, "r");
    const { size } = fs.fstatSync(descriptor);
    const tail = Buffer.alloc(Math.min(size, LOG_TAIL_BYTES));
    const length = fs.readSync(descriptor, tail, 0, tail.length, size - tail.length);
    return tail.toString("utf8", 0, length);
  } catch {
    return "";
  } finally {
    if (descriptor !== undefined) fs.closeSync(descriptor);
  }
}

/**
 * Certbot logs its arguments when it starts, and a traceback when it fails. It
 * contacts the CA and registers its account in _init_le_client, and orders in
 * _csr_get_and_save_cert. The CSR name ties a run to this job. An earlier run
 * can be in the same file or in the rotated one.
 *
 * The logged arguments can hold an EAB key: nothing read here may leave.
 */
function certbotPlacedNoOrder(logsDir, csrPath) {
  const log = path.join(logsDir, "letsencrypt.log");
  const runs = `${readTail(`${log}.1`)}\n${readTail(log)}`.split(":certbot._internal.main:Arguments: ").slice(1);
  const own = runs.filter((run) => run.split("\n", 1)[0].includes(path.basename(csrPath)));
  if (own.length !== 1 || own[0] !== runs.at(-1)) return false;
  const traceback = own[0].split(":Exiting abnormally:")[1] ?? "";
  return /, in _init_le_client\r?\n/.test(traceback) && !own[0].includes("_csr_get_and_save_cert");
}

/**
 * @param {object} run
 * @param {"certbot"|"acme.sh"} run.kind
 * @param {number|null} run.exitCode a client that was stopped, or killed, has
 *   none or a signal-style code (128+)
 * @param {string} run.output complete stdout and stderr
 * @param {string} run.caEndpoint
 * @param {string} run.csrPath file named after the job
 * @param {string} run.certbotLogsDir
 * @returns {boolean} false when the output leaves any doubt
 */
function provesNoOrder({ kind, exitCode, output, caEndpoint, csrPath, certbotLogsDir }) {
  if (!Number.isInteger(exitCode) || exitCode < 1 || exitCode > 127) return false;
  return kind === "certbot"
    ? certbotPlacedNoOrder(certbotLogsDir, csrPath)
    : acmeShPlacedNoOrder(output, caEndpoint);
}

module.exports = { provesNoOrder };
