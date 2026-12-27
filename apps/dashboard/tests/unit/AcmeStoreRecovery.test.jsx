import { render, screen, fireEvent, waitFor } from '@testing-library/react';
import { ChakraProvider } from '@chakra-ui/react';
import { beforeEach, expect, it, vi } from 'vitest';
import AcmeStoreRecovery from '../../src/components/certops/AcmeStoreRecovery.jsx';
const mocks = vi.hoisted(() => ({ get: vi.fn(), post: vi.fn(), canManage: vi.fn() }));
vi.mock('../../src/utils/apiClient', () => ({ default: { get: mocks.get, post: mocks.post } }));
vi.mock('../../src/utils/WorkspaceContext.jsx', () => ({ useWorkspace: () => ({ workspaceId: 'workspace-1' }) }));
vi.mock('../../src/components/certops/useCertOps.js', () => ({ useCertOpsCanManage: mocks.canManage }));
beforeEach(() => { mocks.get.mockReset(); mocks.post.mockReset(); mocks.canManage.mockReset().mockReturnValue(true); });
it('requires explicit consent and a reason before recovering on the original agent', async () => {
  mocks.get.mockResolvedValue({ data: { enrollmentId: 'enrollment-1', outcomeUncertain: true, recoveryAvailable: true } });
  mocks.post.mockResolvedValue({ data: { jobId: 'recovery-1' } });
  render(<ChakraProvider><AcmeStoreRecovery job={{ id: 'job-1', status: 'orphaned_unknown_effect' }} /></ChakraProvider>);
  const button = await screen.findByRole('button', { name: 'Recover on original agent' });
  expect(button).toBeDisabled();
  fireEvent.change(screen.getByLabelText('Recovery reason'), { target: { value: 'Checked the host' } });
  expect(button).toBeDisabled();
  fireEvent.click(screen.getByRole('checkbox'));
  fireEvent.click(button);
  await waitFor(() => expect(mocks.post).toHaveBeenCalledWith(expect.stringContaining('/enrollment-1/recover'),
    { orphanedJobId: 'job-1', reason: 'Checked the host', acknowledgeUnknownEffect: true }));
  expect(await screen.findByText(/Recovery job recovery-1 queued/)).toBeInTheDocument();
});
it('does not expose the action to users without management access', () => {
  mocks.canManage.mockReturnValue(false);
  render(<ChakraProvider><AcmeStoreRecovery job={{ id: 'job-1', status: 'orphaned_unknown_effect' }} /></ChakraProvider>);
  expect(mocks.get).not.toHaveBeenCalled();
  expect(screen.queryByRole('button', { name: 'Recover on original agent' })).toBeNull();
});
it.each([true, false])('uses API recovery eligibility for a cancelled Windows store renewal (%s)', async recoveryAvailable => {
  mocks.get.mockResolvedValue({
    data: { enrollmentId: 'enrollment-1', outcomeUncertain: true, recoveryAvailable },
  });
  render(
    <ChakraProvider>
      <AcmeStoreRecovery
        job={{
          id: 'job-1', status: 'cancelled', operation: 'renew',
          payload: { target: { type: 'windows-cert-store' } },
        }}
      />
    </ChakraProvider>
  );
  expect(await screen.findByText(/ACME outcome is uncertain/)).toBeInTheDocument();
  const button = screen.queryByRole('button', { name: 'Recover on original agent' });
  if (recoveryAvailable) expect(button).toBeDisabled();
  else expect(button).toBeNull();
});
it('shows the verified recovery on historical jobs without making them actionable', () => {
  render(
    <ChakraProvider>
      <AcmeStoreRecovery
        job={{
          id: 'job-1',
          status: 'orphaned_unknown_effect',
          reconciliationReason: 'installation_verified_by_acme_continuation',
          resultMetadata: { reconciliationJobId: 'recovery-1' },
        }}
      />
    </ChakraProvider>
  );
  expect(screen.getByText('Recovery verified on the original agent by job recovery-1.')).toBeInTheDocument();
  expect(screen.queryByText(/outcome is uncertain/)).toBeNull();
  expect(screen.queryByRole('button', { name: 'Recover on original agent' })).toBeNull();
  expect(mocks.get).not.toHaveBeenCalled();
});
