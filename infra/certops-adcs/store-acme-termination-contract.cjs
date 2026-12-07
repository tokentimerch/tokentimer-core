"use strict";

const { ChildProcess } = require("node:child_process");
const { addAbortListener } = require("node:events");

const SCOPES = new Set([
  "acme-continuation",
  "acme-held-readback",
  "acme-held-checkpoint",
  "acme-original-interruption",
  "acme-restart",
  "acme-staged-pebble",
]);

const UNPROVEN = "ACME interruption disabled: native termination and isolation are not proven";

function acmeTerminationUnproven(detail, evidence) {
  const err = new Error(detail ? UNPROVEN + ": " + detail : UNPROVEN);
  err.code = "ACME_TERMINATION_UNPROVEN";
  if (evidence !== undefined) err.evidence = evidence;
  if (evidence?.error instanceof Error) err.cause = evidence.error;
  return err;
}

// Lease abort or a timeout ends the wait only. It does not finish the actor.
function watch(lease, promise, detail, evidence) {
  if (!(lease instanceof AbortSignal)) throw acmeTerminationUnproven(detail);
  if (lease.aborted) throw acmeTerminationUnproven(detail, evidence);
  let listener;
  const aborted = new Promise((_, reject) => {
    listener = addAbortListener(lease, () => reject(acmeTerminationUnproven(detail, evidence)));
  });
  // The loser of the race must not surface later as an unhandled rejection.
  aborted.catch(() => {});
  return Promise.race([promise, aborted]).finally(() => listener[Symbol.dispose]());
}

function spawnedChild(child) {
  return !!child && Number.isInteger(child.pid) && child.pid > 0 &&
    typeof child.spawnfile === "string" && child.spawnfile.length > 0;
}

// undefined is not an exit. A close counts only with an integer code or a signal name.
function exitObservation(code, signal) {
  if (Number.isInteger(code)) return { code, signal: typeof signal === "string" && signal.length > 0 ? signal : null };
  if (typeof signal === "string" && signal.length > 0) return { code: null, signal };
  return null;
}

function observeProcessExit(child, label) {
  if (!(child instanceof ChildProcess) || !spawnedChild(child)) throw acmeTerminationUnproven(label);
  return new Promise(resolve => {
    let settled = false;
    const finish = (code, signal) => {
      const observed = exitObservation(code, signal);
      if (settled || !observed) return;
      settled = true;
      resolve(Object.freeze({ pid: child.pid, code: observed.code, signal: observed.signal }));
    };
    child.once("close", finish);
    finish(child.exitCode, child.signalCode);
  });
}

function requireProcesses(list, label) {
  if (!Array.isArray(list) || list.length === 0) throw acmeTerminationUnproven(label);
  for (const child of list) if (!(child instanceof ChildProcess)) throw acmeTerminationUnproven(label);
  return list;
}

function rejectCallerBuiltWitness(campaign) {
  const scm = campaign.scm;
  if (campaign.terminationKind !== undefined || campaign.reader?.terminationKind !== undefined ||
      scm?.stoppedAtUnixMs !== undefined || scm?.compensationAtUnixMs !== undefined ||
      campaign.terminationWitness !== undefined) {
    throw acmeTerminationUnproven("caller-built witness is not observed termination");
  }
}

function readActors(campaign) {
  if (!campaign || typeof campaign !== "object" || Array.isArray(campaign)) throw acmeTerminationUnproven();
  rejectCallerBuiltWitness(campaign);
  const { scope, lease, readers, handles, scm, compensation, readContext } = campaign;
  if (!SCOPES.has(scope)) throw acmeTerminationUnproven("unknown scope");
  if (!(lease instanceof AbortSignal)) throw acmeTerminationUnproven(scope + ": lease signal required");
  if (lease.aborted) throw acmeTerminationUnproven(scope + ": lease lost before resume");
  requireProcesses(readers, scope + ": reader exit was not observed");
  requireProcesses(handles, scope + ": native handle exit was not observed");
  if (typeof scm?.readService !== "function" || !(scm.exited instanceof Promise)) {
    throw acmeTerminationUnproven(scope + ": scm readService and exit promise required");
  }
  if (!(compensation instanceof Promise)) throw acmeTerminationUnproven(scope + ": scm compensation promise required");
  return { scope, lease, readers, handles, scm, compensation, readContext };
}

async function collectExits(lease, children, label) {
  const exits = [];
  for (const child of children) {
    if (!(child instanceof ChildProcess) || !spawnedChild(child)) {
      throw acmeTerminationUnproven(label, { pid: child?.pid, exitCode: child?.exitCode, signal: child?.signalCode });
    }
    const evidence = { pid: child.pid, exitCode: child.exitCode, signal: child.signalCode };
    // Null or undefined means the process has not closed. Wait for close.
    const exit = exitObservation(child.exitCode, child.signalCode) ?
      await observeProcessExit(child, label) :
      await watch(lease, observeProcessExit(child, label), label, evidence);
    if (!exitObservation(exit.code, exit.signal)) throw acmeTerminationUnproven(label, { ...evidence, exit });
    exits.push(exit);
  }
  return exits;
}

function rememberControllerExit(exited) {
  const state = { settled: false };
  exited.then(value => {
    state.settled = true;
    state.value = value;
  }, error => {
    state.settled = true;
    state.error = error;
  });
  return state;
}

function serviceStopped(snapshot) {
  return !!snapshot && snapshot.state === "Stopped" && snapshot.startType === "Disabled" &&
    snapshot.pid === 0 && snapshot.createdFileTime === null;
}

// Waits until this campaign's reader processes, native handles, and SCM
// compensation have actually finished, then calls readService. A resolved
// promise with no process, an AbortSignal, or a timestamp is not an actor.
async function waitForActors(campaign) {
  const { scope, lease, readers, handles, scm, compensation, readContext } = readActors(campaign);
  const controller = rememberControllerExit(scm.exited);
  const readerExits = await collectExits(lease, readers, scope + ": reader still live");
  const handleExits = await collectExits(lease, handles, scope + ": native handle still live");
  const guarded = compensation.then(value => value, error => {
    throw acmeTerminationUnproven(scope + ": scm compensation did not complete", { error });
  });
  guarded.catch(() => {});
  await watch(lease, guarded, scope + ": scm compensation still running");
  let snapshot;
  try {
    snapshot = await watch(lease, Promise.resolve().then(() => scm.readService(readContext)),
      scope + ": scm read still running");
  } catch (error) {
    if (error?.code === "ACME_TERMINATION_UNPROVEN") throw error;
    throw acmeTerminationUnproven(scope + ": scm readService did not complete", { error });
  }
  if (!snapshot || typeof snapshot !== "object") throw acmeTerminationUnproven(scope + ": scm readService did not complete");
  await Promise.resolve();
  if (controller.settled && (controller.error || controller.value?.code !== 0 || controller.value?.signal != null)) {
    throw acmeTerminationUnproven(scope + ": scm actor exit was not observed", {
      error: controller.error, exit: controller.value,
    });
  }
  return {
    scope,
    readers: readerExits,
    handles: handleExits,
    snapshot,
    controllerLive: !controller.settled,
  };
}

function freezeObservation(observed) {
  const { snapshot } = observed;
  return Object.freeze({
    scope: observed.scope,
    readers: Object.freeze(observed.readers.map(exit => Object.freeze({ ...exit }))),
    handles: Object.freeze(observed.handles.map(exit => Object.freeze({ ...exit }))),
    scm: Object.freeze({
      state: snapshot.state,
      startType: snapshot.startType,
      pid: snapshot.pid,
      createdFileTime: snapshot.createdFileTime,
      controllerLive: observed.controllerLive,
    }),
    compensation: "completed",
  });
}

// Predecessor processes and compensation have finished, and readService answered.
// The service may already be running again; that snapshot is not resume authority.
async function observeAcmePredecessorExit(campaign) {
  return freezeObservation(await waitForActors(campaign));
}

// Resume and identity reuse. The service itself must be stopped. A SQL row,
// a lost lease, or a caller-built witness does not satisfy this.
async function observeAcmeCampaignTermination(campaign) {
  const observed = await waitForActors(campaign);
  if (!serviceStopped(observed.snapshot)) {
    throw acmeTerminationUnproven(observed.scope + ": scm actor has not stopped", { snapshot: observed.snapshot });
  }
  return freezeObservation(observed);
}

// Drops the Store lock only after every listed reader process has closed.
// Giving up while one is still running leaves the lock held.
async function releaseAcmeStoreLock({ storeLock, readers, lease }) {
  if (!storeLock || typeof storeLock.release !== "function") throw acmeTerminationUnproven("store lock required");
  await collectExits(lease, requireProcesses(readers, "store reader exit was not observed"), "store reader still live");
  for (const reader of readers) {
    if (!spawnedChild(reader) || !exitObservation(reader.exitCode, reader.signalCode)) {
      throw acmeTerminationUnproven("store reader still live", {
        pid: reader?.pid, exitCode: reader?.exitCode, signal: reader?.signalCode,
      });
    }
  }
  storeLock.release();
}

module.exports = {
  acmeTerminationUnproven, observeAcmeCampaignTermination, observeAcmePredecessorExit, releaseAcmeStoreLock,
};
