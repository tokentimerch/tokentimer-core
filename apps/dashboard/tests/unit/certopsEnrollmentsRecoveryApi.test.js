import { beforeEach, describe, expect, it, vi } from 'vitest';

const mocks = vi.hoisted(() => ({ post: vi.fn() }));

vi.mock('../../src/utils/apiClient', () => ({
  default: { post: mocks.post, get: vi.fn() },
}));

import {
  recoverEnrollment,
  recoverEnrollmentInstallationProof,
  retryEnrollmentInstallation,
} from '../../src/components/certops/certopsEnrollmentsApi.js';

const WS = 'ws-1';
const ENR = 'a24bf631-19c7-4257-918f-e84e22d79b41';
const JOB = '0f3c2d1e-1111-4222-8333-444455556666';
const BASE = `/api/v1/workspaces/${WS}/certops/enrollments/${ENR}`;

beforeEach(() => {
  mocks.post
    .mockReset()
    .mockResolvedValue({ data: { jobId: JOB, created: true } });
});

describe('AD CS enrollment recovery helpers', () => {
  it('retry-installation posts a literal empty JSON object', async () => {
    const data = await retryEnrollmentInstallation(WS, ENR);
    expect(mocks.post).toHaveBeenCalledWith(`${BASE}/retry-installation`, {});
    expect(data).toEqual({ jobId: JOB, created: true });
  });

  it('proof recovery sends only orphanedJobId and reason', async () => {
    await recoverEnrollmentInstallationProof(WS, ENR, {
      orphanedJobId: JOB,
      reason: 'Checked the store',
    });
    expect(mocks.post).toHaveBeenCalledWith(
      `${BASE}/recover-installation-proof`,
      {
        orphanedJobId: JOB,
        reason: 'Checked the store',
      }
    );
  });

  it('recover sends the acknowledgement with the orphaned job and reason', async () => {
    await recoverEnrollment(WS, ENR, {
      orphanedJobId: JOB,
      reason: 'Checked the CA',
      acknowledgeUnknownEffect: true,
    });
    expect(mocks.post).toHaveBeenCalledWith(`${BASE}/recover`, {
      orphanedJobId: JOB,
      reason: 'Checked the CA',
      acknowledgeUnknownEffect: true,
    });
  });

  it('encodes identifiers in the path', async () => {
    await retryEnrollmentInstallation('ws/1', 'enr 1');
    expect(mocks.post).toHaveBeenCalledWith(
      '/api/v1/workspaces/ws%2F1/certops/enrollments/enr%201/retry-installation',
      {}
    );
  });
});
