"use strict";

const fs = require("node:fs");
const path = require("node:path");
const { createHash } = require("node:crypto");
const { spawnSync } = require("node:child_process");

const HOLD_DIRECTORY = "deployment-destination-ownership";
const INTENT_DIRECTORY = "deployment-destination-intents";
const DIGEST = /^[a-f0-9]{64}$/;
const WORKSPACE_ID = /^[a-f0-9]{8}(?:-[a-f0-9]{4}){3}-[a-f0-9]{12}$/i;
const JOB_ID = /^[A-Za-z0-9_.:-]{1,128}$/;
const EXECUTION_INTENT_MAX_BYTES = 2048;
const CHECKPOINT_MAX_BYTES = 16 * 1024;
const CHECKPOINT_MAX_COUNT = 32;
const CHECKPOINT_REPLY_MAX_BYTES = 4096 + CHECKPOINT_MAX_COUNT * (4 * Math.ceil(CHECKPOINT_MAX_BYTES / 3) + 3);
const { O_CREAT, O_DIRECTORY, O_EXCL, O_NOFOLLOW, O_NONBLOCK, O_RDONLY, O_WRONLY } = fs.constants;
const windowsLedgers = new WeakSet();

function unavailable() {
  return Object.assign(new Error("Destination ownership storage is unavailable"), {
    code: "destination_execution_ownership_unavailable",
  });
}

function throughDirectory(fd, name) {
  return "/proc/self/fd/" + fd + "/" + name;
}

function privateDirectory(fd) {
  const stat = fs.fstatSync(fd);
  if (!stat.isDirectory() || stat.uid !== process.geteuid() || (stat.mode & 0o7777) !== 0o700) throw unavailable();
  return stat;
}

function assertSamePrivateDirectory(pinnedFd, reopenedFd) {
  const pinned = privateDirectory(pinnedFd);
  const reopened = privateDirectory(reopenedFd);
  if (pinned.dev !== reopened.dev || pinned.ino !== reopened.ino) throw unavailable();
}

function openStateRoot(stateDir) {
  let fd = fs.openSync("/", O_RDONLY | O_DIRECTORY);
  try {
    for (const part of stateDir.slice(1).split("/")) {
      const child = fs.openSync(throughDirectory(fd, part), O_RDONLY | O_DIRECTORY | O_NOFOLLOW);
      const parent = fd;
      fd = child;
      fs.closeSync(parent);
    }
    privateDirectory(fd);
    return fd;
  } catch (error) {
    fs.closeSync(fd);
    throw error;
  }
}

function isCanonicalStateRoot(stateDir, windowsLedger) {
  return (process.platform === "linux" || (process.platform === "win32" && windowsLedgers.has(windowsLedger))) &&
    typeof stateDir === "string" && path.isAbsolute(stateDir) && stateDir !== path.parse(stateDir).root &&
    (process.platform !== "win32" || /^[a-z]:\\/i.test(stateDir) && !/[\0\r\n]/.test(stateDir)) &&
    path.resolve(stateDir) === stateDir;
}

// Supply only the trusted installed host's native executable from process
// composition. No signed job, configuration document or environment path can
// opt in to this broker. Anonymous stdio confines requests to this child.
function createWindowsApplianceLedger(hostPath) {
  if (process.platform !== "win32" || typeof hostPath !== "string" ||
      !/^[a-z]:\\[^\0\r\n]+\.exe$/i.test(hostPath) || path.resolve(hostPath) !== hostPath) throw unavailable();

  function request(command, bytes, extra, maxBuffer = 4096) {
    const input = JSON.stringify({ command, ...(bytes ? { record: bytes.toString("base64") } : {}), ...extra });
    const child = spawnSync(hostPath, ["--appliance-ledger"], {
      input, encoding: "utf8", windowsHide: true, timeout: 5000, maxBuffer,
    });
    if (child.error || child.status !== 0 || child.stderr) throw unavailable();
    return child.stdout;
  }
  function exchange(command, bytes, extra) {
    const output = request(command, bytes, extra);
    const reply = /^\{"status":"(ready|created|held|verified|checkpoint-created|vendor-exclusion-owned|vendor-exclusion-acquired|owner-observed|owner-extended)"\}\r?\n$/.exec(output);
    if (!reply || reply[0] !== output) throw unavailable();
    return reply[1];
  }

  function vendorExclusion(command, stateDir, intent, identity, expectedStatus) {
    const { destinationKind, applianceSha256, originSha256 } = identity;
    if (typeof destinationKind !== "string" || destinationKind.match(/^[a-z][a-z0-9-]{0,63}$/)?.[0] !== destinationKind ||
        ![applianceSha256, originSha256].every((digest) => typeof digest === "string" &&
          digest.length === 64 && DIGEST.test(digest))) throw unavailable();
    const { contents } = executionIntentRecord(stateDir, intent, broker);
    if (exchange(command, contents, { destinationKind, applianceSha256, originSha256 }) !== expectedStatus) throw unavailable();
    return true;
  }

  const broker = Object.freeze({
    probe() { return exchange("probe") === "ready"; },
    write(bytes) {
      const status = exchange("write", bytes);
      if (status !== "created" && status !== "held") throw unavailable();
      return status === "created";
    },
    read(bytes) {
      if (exchange("read", bytes) !== "verified") throw unavailable();
      return bytes;
    },
    currentOwner(bytes) {
      const output = request("owner-current", bytes);
      const reply = JSON.parse(output);
      if (reply?.status !== "owner-current" || Object.keys(reply).length !== 2 || typeof reply.owner !== "string" ||
          ![JSON.stringify(reply) + "\n", JSON.stringify(reply) + "\r\n"].includes(output)) throw unavailable();
      return Buffer.from(reply.owner, "base64");
    },
    observeOwner(bytes, { observationSha256, fingerprintSha256 }) {
      if (exchange("owner-observe", bytes, { observationSha256, fingerprintSha256 }) !== "owner-observed") throw unavailable();
    },
    extendOwner(bytes, { previousSha256, observationSha256, fingerprintSha256 }) {
      const status = exchange("owner-extend", bytes, { previousSha256, observationSha256, fingerprintSha256 });
      if (status !== "owner-extended" && status !== "held") throw unavailable();
      return status === "owner-extended";
    },
    acquireVendorExclusion(stateDir, intent, identity) {
      return vendorExclusion("vendor-exclusion-acquire", stateDir, intent, identity, "vendor-exclusion-acquired");
    },
    assertVendorExclusion(stateDir, intent, identity) {
      return vendorExclusion("vendor-exclusion-assert", stateDir, intent, identity, "vendor-exclusion-owned");
    },
    appendCheckpoint(stateDir, intent, { sequence, previousSha256, bytes }) {
      if (!Number.isInteger(sequence) || sequence < 1 || sequence > CHECKPOINT_MAX_COUNT ||
          (sequence === 1 ? previousSha256 !== "" : typeof previousSha256 !== "string" ||
            previousSha256.length !== 64 || !DIGEST.test(previousSha256)) ||
          !Buffer.isBuffer(bytes) || bytes.length < 1 || bytes.length > CHECKPOINT_MAX_BYTES) throw unavailable();
      const { contents } = executionIntentRecord(stateDir, intent, broker);
      if (exchange("checkpoint-append", contents, {
        sequence, ...(previousSha256 ? { previousSha256 } : {}), checkpoint: bytes.toString("base64"),
      }) !== "checkpoint-created") throw unavailable();
    },
    readExecutionIntentForOwner(stateDir, ownerLocator) {
      try {
        const locator = executionOwnerLocator(stateDir, ownerLocator, broker);
        if (Object.keys(ownerLocator).length !== Object.keys(locator).length) throw unavailable();
        const encodedLocator = Buffer.from(JSON.stringify(locator) + "\n", "utf8");
        const output = request("intent-read-for-owner", encodedLocator);
        const reply = JSON.parse(output);
        if (reply?.status !== "intent-found" || Object.keys(reply).length !== 2 || typeof reply.intent !== "string" ||
            ![JSON.stringify(reply) + "\n", JSON.stringify(reply) + "\r\n"].includes(output)) throw unavailable();
        const bytes = Buffer.from(reply.intent, "base64");
        if (bytes.length < 1 || bytes.length > EXECUTION_INTENT_MAX_BYTES ||
            bytes.toString("base64") !== reply.intent) throw unavailable();
        const intent = JSON.parse(bytes.toString("utf8"));
        if (!executionIntentRecord(stateDir, intent, broker).contents.equals(bytes) ||
            !Object.keys(locator).every((field) => locator[field] === intent[field])) throw unavailable();
        return Object.freeze(intent);
      } catch {
        throw unavailable();
      }
    },
    readCheckpoints(stateDir, intent) {
      const { contents } = executionIntentRecord(stateDir, intent, broker);
      try {
        const output = request("checkpoint-read", contents, undefined, CHECKPOINT_REPLY_MAX_BYTES);
        const reply = JSON.parse(output);
        if (reply?.status !== "checkpoint-series" || Object.keys(reply).length !== 2 ||
            !Array.isArray(reply.checkpoints) || reply.checkpoints.length > CHECKPOINT_MAX_COUNT ||
            ![JSON.stringify(reply) + "\n", JSON.stringify(reply) + "\r\n"].includes(output)) throw unavailable();
        return Object.freeze(reply.checkpoints.map((entry) => {
          if (typeof entry !== "string") throw unavailable();
          const bytes = Buffer.from(entry, "base64");
          if (bytes.length < 1 || bytes.length > CHECKPOINT_MAX_BYTES || bytes.toString("base64") !== entry) throw unavailable();
          return bytes;
        }));
      } catch {
        throw unavailable();
      }
    },
  });
  windowsLedgers.add(broker);
  return broker;
}

function createInstalledWindowsApplianceLedger() {
  const architecture = { x64: "amd64", arm64: "arm64" }[process.arch];
  if (!architecture) throw unavailable();
  return createWindowsApplianceLedger(path.resolve(
    __dirname, "..", "..", "bin", `tokentimer-agent-host-${architecture}.exe`,
  ));
}

function hasProtectedDeploymentDestinationState(stateDir, windowsLedger) {
  if (!isCanonicalStateRoot(stateDir, windowsLedger)) return false;
  try {
    if (process.platform === "win32") return windowsLedger.probe();
    const fd = openStateRoot(stateDir);
    fs.closeSync(fd);
    return true;
  } catch {
    return false;
  }
}

function readConfirmedRecord({ stateDir, rootFd, directory, directoryFd, recordFd, filename, contents, maxBytes }) {
  const currentRootFd = openStateRoot(stateDir);
  try {
    assertSamePrivateDirectory(rootFd, currentRootFd);
    const currentDirectoryFd = fs.openSync(
      throughDirectory(currentRootFd, directory), O_RDONLY | O_DIRECTORY | O_NOFOLLOW,
    );
    try {
      assertSamePrivateDirectory(directoryFd, currentDirectoryFd);
      const currentRecordFd = fs.openSync(
        throughDirectory(currentDirectoryFd, filename), O_RDONLY | O_NOFOLLOW | O_NONBLOCK,
      );
      try {
        const pinned = fs.fstatSync(recordFd);
        const record = fs.fstatSync(currentRecordFd);
        if (pinned.dev !== record.dev || pinned.ino !== record.ino || !record.isFile() ||
            record.uid !== process.geteuid() || (record.mode & 0o7777) !== 0o600 ||
            record.nlink !== 1 || (contents ? record.size !== contents.length :
              !Number.isSafeInteger(maxBytes) || record.size <= 0 || record.size > maxBytes)) throw unavailable();
        const readback = Buffer.alloc(record.size + 1);
        const length = fs.readSync(currentRecordFd, readback, 0, readback.length, 0);
        if (length !== record.size || (contents && !readback.subarray(0, length).equals(contents))) throw unavailable();
        return readback.subarray(0, length);
      } finally {
        fs.closeSync(currentRecordFd);
      }
    } finally {
      fs.closeSync(currentDirectoryFd);
    }
  } finally {
    fs.closeSync(currentRootFd);
  }
}

function destinationHoldIdentity({ stateDir, workspaceId, jobId, operation, windowsLedger }) {
  if (!isCanonicalStateRoot(stateDir, windowsLedger) ||
      typeof workspaceId !== "string" || !WORKSPACE_ID.test(workspaceId) ||
      typeof jobId !== "string" || !JOB_ID.test(jobId) ||
      operation?.version !== 1 ||
      typeof operation.operationId !== "string" || !DIGEST.test(operation.operationId) ||
      typeof operation.mutationDomainSha256 !== "string" || !DIGEST.test(operation.mutationDomainSha256) ||
      typeof operation.ownerClaimId !== "string" || !JOB_ID.test(operation.ownerClaimId)) {
    throw unavailable();
  }

  const record = {
    version: 1,
    workspaceId: workspaceId.toLowerCase(),
    jobId,
    ownerClaimId: operation.ownerClaimId,
    operationId: operation.operationId,
    mutationDomainSha256: operation.mutationDomainSha256,
  };
  const domainKey = createHash("sha256").update(JSON.stringify([
    record.workspaceId, record.mutationDomainSha256,
  ])).digest("hex");
  return {
    filename: domainKey + ".json",
    contents: Buffer.from(JSON.stringify(record) + "\n", "utf8"),
  };
}

function createProtectedRecord({ stateDir, directory, filename, contents, windowsLedger }) {
  if (process.platform === "win32") return windowsLedger.write(contents);
  const rootFd = openStateRoot(stateDir);
  try {
    const directoryPath = throughDirectory(rootFd, directory);
    try {
      fs.mkdirSync(directoryPath, { mode: 0o700 });
    } catch (error) {
      if (error.code !== "EEXIST") throw error;
    }
    const directoryFd = fs.openSync(directoryPath, O_RDONLY | O_DIRECTORY | O_NOFOLLOW);
    try {
      privateDirectory(directoryFd);
      // A previous process may have died after creating the directory without
      // syncing its parent. Confirm the directory entry before each record.
      fs.fsyncSync(rootFd);

      let recordFd;
      try {
        recordFd = fs.openSync(
          throughDirectory(directoryFd, filename),
          O_CREAT | O_EXCL | O_NOFOLLOW | O_WRONLY, 0o600,
        );
      } catch (error) {
        if (error.code === "EEXIST") return false;
        throw error;
      }
      try {
        fs.fchmodSync(recordFd, 0o600);
        fs.writeFileSync(recordFd, contents);
        fs.fsyncSync(recordFd);
        fs.fsyncSync(directoryFd);
        readConfirmedRecord({ stateDir, rootFd, directory, directoryFd, recordFd, filename, contents });
        return true;
      } finally {
        // Leave even a partial record in place to refuse automatic replay.
        fs.closeSync(recordFd);
      }
    } finally {
      fs.closeSync(directoryFd);
    }
  } finally {
    fs.closeSync(rootFd);
  }
}

function readProtectedRecord({ stateDir, directory, filename, contents, windowsLedger, maxBytes, optional = false }) {
  if (process.platform === "win32") return windowsLedger.read(contents);
  const rootFd = openStateRoot(stateDir);
  try {
    const directoryFd = fs.openSync(
      throughDirectory(rootFd, directory), O_RDONLY | O_DIRECTORY | O_NOFOLLOW,
    );
    try {
      privateDirectory(directoryFd);
      let recordFd;
      try {
        recordFd = fs.openSync(throughDirectory(directoryFd, filename), O_RDONLY | O_NOFOLLOW | O_NONBLOCK);
      } catch (error) {
        if (optional && error.code === "ENOENT") return null;
        throw error;
      }
      try {
        return readConfirmedRecord({ stateDir, rootFd, directory, directoryFd, recordFd, filename, contents, maxBytes });
      } finally {
        fs.closeSync(recordFd);
      }
    } finally {
      fs.closeSync(directoryFd);
    }
  } finally {
    fs.closeSync(rootFd);
  }
}

// A renewal extends the original hold. Nothing overwrites a prior owner.
// The exclusive filename is derived from the predecessor, so even competing
// signed jobs cannot create two successors. A torn link blocks the chain.
function currentHold(stateDir, first, windowsLedger) {
  if (process.platform === "win32") {
    const contents = windowsLedger.currentOwner(first.contents);
    return { contents, row: JSON.parse(contents.toString("utf8")) };
  }
  let filename = first.filename;
  let current;
  const visited = new Set();
  while (!visited.has(filename)) {
    visited.add(filename);
    const contents = readProtectedRecord({ stateDir, directory: HOLD_DIRECTORY, filename,
      maxBytes: 1024, optional: current !== undefined });
    if (!contents) return current;
    const row = JSON.parse(contents.toString("utf8"));
    const identity = destinationHoldIdentity({ stateDir, workspaceId: row.workspaceId, jobId: row.jobId, operation: row });
    if (identity.filename !== first.filename || !identity.contents.equals(contents)) throw unavailable();
    filename = "next-" + createHash("sha256").update(contents).digest("hex") + ".json";
    current = { filename, contents, row };
  }
  throw unavailable();
}

function observationDigest(owner, agentId, id, scope, facts) {
  if (!WORKSPACE_ID.test(id) || !agentId || !DIGEST.test(facts.observedStateSha256) ||
      !Array.isArray(facts.affectedServiceRefs) || !facts.affectedServiceRefs.length) throw unavailable();
  const fields = [owner, agentId, id, scope.destinationKind, scope.destinationRef, scope.zoneRef,
    facts.observedStateSha256, [...facts.affectedServiceRefs].sort()];
  return createHash("sha256").update(JSON.stringify(fields)).digest("hex");
}

// Local evidence only. Recording an observation never grants another write.
function rememberOwnerObservation(stateDir, job, observed, windowsLedger) {
  const scope = job.deploymentDestinationObservation;
  if (!["linux", "win32"].includes(process.platform) || !scope?.destinationKind ||
      observed.state !== "observed" || !DIGEST.test(observed.verifiedFingerprintSha256) ||
      !WORKSPACE_ID.test(job.jobId)) return;
  const first = destinationHoldIdentity({ stateDir, workspaceId: job.workspaceId, jobId: scope.ownerJobId, operation: scope, windowsLedger });
  const tip = currentHold(stateDir, first, windowsLedger);
  if (!tip.contents.equals(first.contents)) throw unavailable();
  const observationSha256 = observationDigest(tip.row, job.agentId, job.jobId, scope, observed);
  if (process.platform === "win32") {
    windowsLedger.observeOwner(first.contents, { observationSha256, fingerprintSha256: observed.verifiedFingerprintSha256 });
    return;
  }
  const record = { stateDir, directory: HOLD_DIRECTORY,
    filename: "observed-" + observationSha256 + ".json",
    contents: Buffer.from(observed.verifiedFingerprintSha256, "ascii") };
  if (!createProtectedRecord(record)) readProtectedRecord(record);
}

function extendHold(input, first) {
  const { stateDir, job, windowsLedger } = input;
  const scope = job?.deploymentDestination;
  const observationId = job?.deploymentDestinationExecution?.handoffObservationJobId;
  if (!["linux", "win32"].includes(process.platform) || !observationId || !scope?.destinationKind ||
      job.jobId !== input.jobId || job.workspaceId !== input.workspaceId ||
      job.deploymentDestinationOperation?.operationId !== input.operation.operationId ||
      !DIGEST.test(scope.fingerprintSha256) || !DIGEST.test(job.deploymentDestinationApproval?.intentSha256)) return false;
  const tip = currentHold(stateDir, first, windowsLedger);
  if (tip.row.operationId !== job.deploymentDestinationExecution.renewalPredecessorOperationId ||
      tip.row.operationId === input.operation.operationId || tip.row.jobId === input.jobId ||
      tip.row.ownerClaimId === input.operation.ownerClaimId) return false;
  const observationSha256 = observationDigest(tip.row, job.agentId, observationId, scope,
    job.deploymentDestinationExecution.receipt.validation);
  if (process.platform === "win32") {
    // The native host checks the observation and fingerprint before it appends.
    return windowsLedger.extendOwner(first.contents, {
      previousSha256: createHash("sha256").update(tip.contents).digest("hex"),
      observationSha256, fingerprintSha256: scope.fingerprintSha256,
    });
  }
  const filename = "observed-" + observationSha256 + ".json";
  const previous = readProtectedRecord({ stateDir, directory: HOLD_DIRECTORY, filename, maxBytes: 64, optional: true });
  if (!previous || !DIGEST.test(previous.toString("utf8")) || previous.toString("utf8") === scope.fingerprintSha256) return false;
  return createProtectedRecord({ stateDir, directory: HOLD_DIRECTORY, filename: tip.filename, contents: first.contents });
}

/**
 * Acquires a durable hold on the actual local writer domain. Any existing
 * marker, including a partial or unreadable one, fences acquisition. A job
 * result, lease loss, process restart, or read-only operation cannot remove it.
 */
function holdDestinationOwnership(input) {
  const first = destinationHoldIdentity(input);
  // An absent or lost ledger must never turn a renewal into first use.
  if (input.job?.deploymentDestinationExecution?.renewalPredecessorOperationId !== undefined) {
    return extendHold(input, first);
  }
  return createProtectedRecord({
    stateDir: input.stateDir, directory: HOLD_DIRECTORY, windowsLedger: input.windowsLedger, ...first,
  });
}

function hasDestinationOwnership({ stateDir, workspaceId, observation, windowsLedger }) {
  try {
    const record = destinationHoldIdentity({
      stateDir, workspaceId, jobId: observation.ownerJobId, operation: observation, windowsLedger,
    });
    if (process.platform === "linux") return currentHold(stateDir, record).contents.equals(record.contents);
    readProtectedRecord({ stateDir, directory: HOLD_DIRECTORY, windowsLedger, ...record });
    return true;
  } catch {
    return false;
  }
}

function executionOwnerLocator(stateDir, locator, windowsLedger) {
  const { version, workspaceId, agentId, ownerJobId, ownerClaimId, operationId, mutationDomainSha256 } = locator;
  destinationHoldIdentity({ stateDir, workspaceId, jobId: ownerJobId, operation: locator, windowsLedger });
  if (typeof agentId !== "string" || !JOB_ID.test(agentId)) throw unavailable();
  return { version, workspaceId, agentId, ownerJobId, ownerClaimId, operationId, mutationDomainSha256 };
}

function executionIntentRecord(stateDir, intent, windowsLedger) {
  const locator = executionOwnerLocator(stateDir, intent, windowsLedger);
  const { planSha256 } = intent;
  if (typeof planSha256 !== "string" || !DIGEST.test(planSha256)) throw unavailable();
  const record = { ...locator, planSha256 };
  return {
    stateDir, directory: INTENT_DIRECTORY, filename: record.operationId + ".json", windowsLedger,
    contents: Buffer.from(JSON.stringify(record) + "\n", "utf8"),
  };
}

function persistDestinationExecutionIntent(stateDir, intent, windowsLedger) {
  return createProtectedRecord(executionIntentRecord(stateDir, intent, windowsLedger));
}

function readDestinationExecutionIntent(stateDir, intent, windowsLedger) {
  try {
    return JSON.parse(readProtectedRecord(executionIntentRecord(stateDir, intent, windowsLedger)).toString("utf8"));
  } catch {
    return null;
  }
}

module.exports = {
  createInstalledWindowsApplianceLedger,
  createWindowsApplianceLedger,
  hasProtectedDeploymentDestinationState,
  holdDestinationOwnership,
  rememberOwnerObservation,
  hasDestinationOwnership,
  persistDestinationExecutionIntent,
  readDestinationExecutionIntent,
};
