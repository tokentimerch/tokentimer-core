const STARTING_POLL_MS = 1000;
const RUNNING_POLL_MS = 3000;
const FAST_POLL_FOR_MS = 30 * 1000;
// Without a request listener, the worker takes requests at its scheduled check,
// every minute by default. A new worker process then needs a few seconds to
// start. Waiting for that check is not a delay.
const DELAYED_AFTER_MS = 90 * 1000;
const TIMEOUT_MS = 10 * 60 * 1000;

const sleep = ms => new Promise(resolve => setTimeout(resolve, ms));

/**
 * Follow the run that answers one "Sync now" request until it finishes.
 *
 * The API returns the generation of that run before the worker creates it, so
 * an older or a later run can never be mistaken for the requested one.
 *
 * onProgress receives { phase, delayed, run, runs }. The phase is `queued`
 * while an earlier run is active, `starting` until the worker takes the
 * request, then `running`. `delayed` means that the request has waited longer
 * than a scheduled check normally takes.
 */
export async function followAutoSyncRun({
  request,
  fetchRuns,
  onProgress,
  isCancelled,
  wait = sleep,
  now = Date.now,
}) {
  const generation = String(request.run_generation);
  const activeRunId = request.active_run?.run_id;
  const deadline = now() + TIMEOUT_MS;
  let startingSince = activeRunId ? null : now();
  let phase = activeRunId ? 'queued' : 'starting';
  let readFailed = false;
  onProgress({ phase, delayed: false, run: null, runs: [] });

  while (now() < deadline) {
    const waitingSince = startingSince ?? now();
    await wait(
      phase === 'starting' && now() - waitingSince < FAST_POLL_FOR_MS
        ? STARTING_POLL_MS
        : RUNNING_POLL_MS
    );
    if (isCancelled()) return { outcome: 'cancelled' };
    let runs;
    try {
      runs = await fetchRuns();
      readFailed = false;
    } catch (error) {
      const status = error?.response?.status;
      if (status === 404) return { outcome: 'missing' };
      // Without access to the runs, the state of this request is unknown.
      if (status === 401 || status === 403) {
        return { outcome: 'unreadable', response: error.response };
      }
      // A failed read says nothing about the run, so keep following it.
      readFailed = true;
      continue;
    }
    if (isCancelled()) return { outcome: 'cancelled' };

    const run = runs.find(item => String(item.generation) === generation);
    if (run && run.status !== 'running') {
      return { outcome: run.status, run };
    }
    if (run) {
      phase = 'running';
    } else if (
      !runs.some(item => item.run_id === activeRunId) ||
      runs.some(
        item => item.run_id === activeRunId && item.status !== 'running'
      )
    ) {
      phase = 'starting';
      startingSince ??= now();
    }
    onProgress({
      phase,
      delayed:
        phase === 'starting' && now() - startingSince >= DELAYED_AFTER_MS,
      run: run || null,
      runs,
    });
  }
  return { outcome: 'timeout', phase, readFailed };
}

/**
 * What to show when the state of a "Sync now" request cannot be read. Pass
 * accessMissing when the API refused the read; otherwise the reads failed.
 */
export function autoSyncUnknownStateText({ accessMissing, requestReference }) {
  const cause = accessMissing
    ? 'access to sync runs is missing'
    : 'sync runs could not be read';
  const reference = requestReference
    ? ` Request reference ${requestReference}.`
    : '';
  return `Sync state is unknown: ${cause}. Check Recent runs before you start again.${reference}`;
}

/**
 * The "Sync now" request that is still waiting or running, or null. It has the
 * same shape as the answer to a new request. The next run always takes the
 * saved request and increments the generation by one.
 */
export function unfinishedAutoSyncRequest(config, runs) {
  const active = runs.find(run => run.status === 'running');
  // A disabled configuration never takes its saved request, so it is not
  // shown as starting. A run that is already active is still shown.
  if (config.pending_manual_run && config.enabled !== false) {
    return {
      run_generation: Number(config.run_generation) + 1,
      active_run: active || null,
    };
  }
  return active?.trigger === 'manual'
    ? { run_generation: active.generation, active_run: null }
    : null;
}

/**
 * Where to find a run's logs, given how it was started. A "Sync now" run runs
 * in the API process; scheduled and replacement runs run in the worker.
 */
export function autoSyncRunLogAdvice(run, isSystemAdmin) {
  const where =
    run?.trigger === 'manual' ? 'API and worker logs' : 'worker logs';
  return isSystemAdmin
    ? `Search the ${where} for the Run ID.`
    : `Share the Run ID with your administrator to find this run in the ${where}.`;
}

export function autoSyncWorkerAdvice(isSystemAdmin) {
  return isSystemAdmin
    ? 'Check that the auto-sync worker is running.'
    : 'Ask your administrator to check the auto-sync worker.';
}

export function autoSyncProgressText({ phase, delayed }, isSystemAdmin) {
  if (phase === 'running') return 'Sync running';
  if (phase === 'queued')
    return 'Sync queued. It starts when the current run finishes.';
  return delayed
    ? `This sync has not started yet. Your request is saved and starts at the worker's next check. Still waiting after that? ${autoSyncWorkerAdvice(isSystemAdmin)}`
    : 'Starting sync…';
}
