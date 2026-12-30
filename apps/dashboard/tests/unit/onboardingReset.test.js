import { beforeEach, describe, expect, it, vi } from 'vitest';
import apiClient from '../../src/utils/apiClient';
import {
  onboardingAPI,
  RevisionConflictError,
} from '../../src/utils/onboardingApi.js';

vi.mock('../../src/utils/apiClient', () => ({
  default: { get: vi.fn(), post: vi.fn() },
  handleApiError: err => err.message,
}));

const endpoint = '/api/v1/workspaces/workspace/onboarding/mega';
const saved = {
  exists: true,
  id: '01eacea0-885c-4a83-90a8-434704091122',
  revision: 3,
};
const condition = { expectedId: saved.id, expectedRevision: 3 };

describe('conditional setup guide reset', () => {
  beforeEach(() => {
    vi.resetAllMocks();
    apiClient.post.mockResolvedValue({ data: { reset: true } });
  });

  it('sends exactly the record and revision displayed, even if a newer one is available', async () => {
    await expect(
      onboardingAPI.resetSession('workspace', 'mega', saved)
    ).resolves.toBe(true);
    expect(apiClient.get).not.toHaveBeenCalled();
    expect(apiClient.post).toHaveBeenCalledExactlyOnceWith(
      endpoint + '/reset',
      condition,
      { _suppressToast: true }
    );
  });

  it('loads the current record for an explicit start over in preferences', async () => {
    apiClient.get.mockResolvedValue({ data: { session: saved } });
    await onboardingAPI.resetSession('workspace', 'mega');
    expect(apiClient.get).toHaveBeenCalledExactlyOnceWith(endpoint, {
      _suppressToast: true,
    });
    expect(apiClient.post).toHaveBeenCalledExactlyOnceWith(
      endpoint + '/reset',
      condition,
      { _suppressToast: true }
    );
  });

  it('leaves a single error to the initiating action and allows retry', async () => {
    apiClient.post.mockRejectedValueOnce(new Error('Unavailable'));
    await expect(
      onboardingAPI.resetSession('workspace', 'mega', saved)
    ).rejects.toThrow('Unavailable');
    expect(apiClient.post.mock.calls[0][2]).toEqual({ _suppressToast: true });
    await expect(
      onboardingAPI.resetSession('workspace', 'mega', saved)
    ).resolves.toBe(true);
  });

  it('does not issue an unconditional reset on an empty or incomplete snapshot', async () => {
    apiClient.get.mockResolvedValue({
      data: { session: { exists: false, revision: 0 } },
    });
    await expect(onboardingAPI.resetSession('workspace', 'mega')).resolves.toBe(
      false
    );
    for (const record of [null, { revision: 2 }, { id: saved.id }]) {
      await expect(
        onboardingAPI.resetSession('workspace', 'mega', record)
      ).rejects.toThrow(/Reload/);
    }
    expect(apiClient.get).toHaveBeenCalledTimes(1);
    expect(apiClient.post).not.toHaveBeenCalled();
  });

  it('passes the new copy to the guide without retrying a conflict', async () => {
    const current = { ...saved, revision: 4 };
    apiClient.post.mockRejectedValue({
      response: { status: 409, data: { current } },
    });
    const reset = onboardingAPI.resetSession('workspace', 'mega', saved);
    await expect(reset).rejects.toBeInstanceOf(RevisionConflictError);
    await expect(reset).rejects.toMatchObject({ current });
    expect(apiClient.post).toHaveBeenCalledTimes(1);
  });
});
