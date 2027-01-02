import { describe, expect, it, vi } from 'vitest';
import {
  autoSyncProgressText,
  autoSyncRunLogAdvice,
  autoSyncUnknownStateText,
  followAutoSyncRun,
  unfinishedAutoSyncRequest,
} from '../../src/utils/autoSyncRun.js';

const run = (generation, status, extra = {}) => ({
  run_id: `run-${generation}`,
  generation: String(generation),
  status,
  ...extra,
});

// Each poll returns the next page; the clock advances by the requested wait.
async function follow(pages, request = {}, isCancelled = () => false) {
  let time = 0;
  const waits = [];
  const progress = [];
  const fetchRuns = vi.fn(async () => {
    const page = pages.length > 1 ? pages.shift() : pages[0];
    if (page instanceof Error) throw page;
    return page;
  });
  const result = await followAutoSyncRun({
    request: { run_generation: '8', active_run: null, ...request },
    fetchRuns,
    onProgress: value => progress.push(value),
    isCancelled,
    now: () => time,
    wait: async ms => {
      waits.push(ms);
      time += ms;
    },
  });
  return { result, progress, waits, fetchRuns };
}
const phases = progress => progress.map(value => value.phase);

describe('followAutoSyncRun', () => {
  it('ignores other runs and returns the requested one', async () => {
    const { result, progress } = await follow([
      [run(7, 'failed')],
      [run(8, 'running'), run(7, 'failed')],
      [run(9, 'running'), run(8, 'success'), run(7, 'failed')],
    ]);
    expect(phases(progress)).toEqual(['starting', 'starting', 'running']);
    expect(progress.at(-1).run.run_id).toBe('run-8');
    expect(result).toMatchObject({
      outcome: 'success',
      run: { run_id: 'run-8' },
    });
  });

  it('stays queued until the active run ends', async () => {
    const { result, progress } = await follow(
      [
        [run(7, 'running')],
        [run(7, 'success')],
        [run(8, 'running'), run(7, 'success')],
        [run(8, 'partial', { error: 'Incomplete' })],
      ],
      { active_run: { run_id: 'run-7', generation: '7' } }
    );
    expect(phases(progress)).toEqual([
      'queued',
      'queued',
      'starting',
      'running',
    ]);
    expect(result).toMatchObject({
      outcome: 'partial',
      run: { error: 'Incomplete' },
    });
  });

  it.each(['failed', 'superseded'])('returns a %s run', async status => {
    const { result } = await follow([[run(8, status)]]);
    expect(result.outcome).toBe(status);
  });

  it('says when no worker takes the request, polls less often, then stops', async () => {
    const { result, progress, waits } = await follow([[]]);
    // The first progress is immediate; each later one follows a wait.
    const waitedMs = waits.map((_, index) =>
      waits.slice(0, index + 1).reduce((sum, ms) => sum + ms, 0)
    );
    const firstDelayed = progress.findIndex(value => value.delayed);
    expect(waitedMs[firstDelayed - 1]).toBe(90 * 1000);
    expect(progress.at(-1)).toMatchObject({ phase: 'starting', delayed: true });
    expect(waits[0]).toBe(1000);
    expect(waits.at(-1)).toBe(3000);
    expect(result).toEqual({
      outcome: 'timeout',
      phase: 'starting',
      readFailed: false,
    });
    expect(autoSyncProgressText(progress[firstDelayed], true)).toMatch(
      /next check.*Check that the auto-sync worker is running/
    );
    expect(autoSyncProgressText(progress[firstDelayed], false)).toMatch(
      /next check.*Ask your administrator to check the auto-sync worker/
    );
  });

  it('does not advise checking the worker when the next scheduled check takes the request', async () => {
    // 30 reads one second apart, then one every three seconds: a start after
    // 72 seconds, which is a full minute and a slow worker process.
    const waiting = Array.from({ length: 43 }, () => []);
    const { result, progress, waits } = await follow([
      ...waiting,
      [run(8, 'running')],
      [run(8, 'success')],
    ]);
    const started = progress.findIndex(value => value.phase === 'running');
    expect(waits.slice(0, started).reduce((sum, ms) => sum + ms, 0)).toBe(
      72 * 1000
    );
    expect(progress.some(value => value.delayed)).toBe(false);
    expect(result.outcome).toBe('success');
  });

  it('survives a failed read and stops when the configuration is gone', async () => {
    const missing = Object.assign(new Error('gone'), {
      response: { status: 404 },
    });
    const { result, fetchRuns } = await follow([new Error('network'), missing]);
    expect(fetchRuns).toHaveBeenCalledTimes(2);
    expect(result.outcome).toBe('missing');
  });

  it.each([401, 403])(
    'stops with an unknown state when the runs are refused (%i)',
    async status => {
      const refused = Object.assign(new Error('refused'), {
        response: { status, headers: {} },
      });
      const { result, fetchRuns } = await follow([refused]);
      expect(fetchRuns).toHaveBeenCalledTimes(1);
      expect(result).toMatchObject({
        outcome: 'unreadable',
        response: { status },
      });
    }
  );

  it('reports a failed read at the timeout instead of a sync that has not started', async () => {
    const { result } = await follow([new Error('network')]);
    expect(result).toMatchObject({ outcome: 'timeout', readFailed: true });
  });

  it('stops without reading when cancelled', async () => {
    const { result, fetchRuns } = await follow([[]], {}, () => true);
    expect(result.outcome).toBe('cancelled');
    expect(fetchRuns).not.toHaveBeenCalled();
  });
});

describe('unfinishedAutoSyncRequest', () => {
  const idle = { pending_manual_run: false, run_generation: '7' };
  const saved = { pending_manual_run: true, run_generation: '7' };

  it('finds the saved request, behind another run or not', () => {
    const scheduled = run(7, 'running', { trigger: 'scheduled' });
    expect(unfinishedAutoSyncRequest(saved, [run(7, 'success')])).toEqual({
      run_generation: 8,
      active_run: null,
    });
    expect(unfinishedAutoSyncRequest(saved, [scheduled])).toEqual({
      run_generation: 8,
      active_run: scheduled,
    });
  });

  it('finds the requested run that has started, not a scheduled one', () => {
    expect(
      unfinishedAutoSyncRequest(idle, [
        run(7, 'running', { trigger: 'manual' }),
      ])
    ).toEqual({ run_generation: '7', active_run: null });
    expect(
      unfinishedAutoSyncRequest(idle, [
        run(7, 'running', { trigger: 'scheduled' }),
      ])
    ).toBeNull();
    expect(
      unfinishedAutoSyncRequest(idle, [run(7, 'failed', { trigger: 'manual' })])
    ).toBeNull();
  });

  it('ignores a saved request of a disabled configuration but keeps its active run', () => {
    const disabled = { ...saved, enabled: false };
    expect(unfinishedAutoSyncRequest(disabled, [run(7, 'success')])).toBeNull();
    const manual = run(7, 'running', { trigger: 'manual' });
    expect(unfinishedAutoSyncRequest({ ...disabled }, [manual])).toEqual({
      run_generation: '7',
      active_run: null,
    });
    expect(
      unfinishedAutoSyncRequest({ ...saved, enabled: true }, [run(7, 'success')])
    ).toEqual({ run_generation: 8, active_run: null });
  });
});

describe('autoSyncUnknownStateText', () => {
  it('says the state is unknown and names the missing access', () => {
    const text = autoSyncUnknownStateText({ accessMissing: true });
    expect(text).toBe(
      'Sync state is unknown: access to sync runs is missing. Check Recent runs before you start again.'
    );
  });

  it('keeps the request reference when the screen has one', () => {
    const text = autoSyncUnknownStateText({
      accessMissing: true,
      requestReference: '0b8f6c2e-1d4a-4e6b-9c3a-7f2e5d1a4b60',
    });
    expect(text).toMatch(
      / Request reference 0b8f6c2e-1d4a-4e6b-9c3a-7f2e5d1a4b60\.$/
    );
  });

  it('does not claim access is missing after a failed read', () => {
    expect(autoSyncUnknownStateText({ accessMissing: false })).toBe(
      'Sync state is unknown: sync runs could not be read. Check Recent runs before you start again.'
    );
  });
});

describe('autoSyncRunLogAdvice', () => {
  it('names the API and worker logs for a Sync now run', () => {
    const text = autoSyncRunLogAdvice({ trigger: 'manual' }, true);
    expect(text).toBe('Search the API and worker logs for the Run ID.');
    expect(autoSyncRunLogAdvice({ trigger: 'manual' }, false)).toBe(
      'Share the Run ID with your administrator to find this run in the API and worker logs.'
    );
  });

  it('names only the worker logs for a scheduled or replacement run', () => {
    for (const trigger of ['schedule', 'replacement']) {
      expect(autoSyncRunLogAdvice({ trigger }, true)).toBe(
        'Search the worker logs for the Run ID.'
      );
    }
  });
});
