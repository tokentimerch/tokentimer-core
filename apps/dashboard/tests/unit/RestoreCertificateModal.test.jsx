import { fireEvent, render, screen, waitFor } from '@testing-library/react';
import { ChakraProvider } from '@chakra-ui/react';
import { vi, it, expect } from 'vitest';
import RestoreCertificateModal from '../../src/components/certops/RestoreCertificateModal.jsx';

it('requires a reason and the selected full fingerprint before restoring', async () => {
  const onRestore = vi.fn().mockResolvedValue();
  const fingerprint = 'a'.repeat(64);
  render(<ChakraProvider><RestoreCertificateModal certificate={{ fingerprintSha256: fingerprint }} onClose={() => {}} onRestore={onRestore} /></ChakraProvider>);
  const submit = screen.getByRole('button', { name: 'Restore certificate' });
  expect(submit).toBeDisabled();
  fireEvent.change(screen.getByLabelText('Reason'), { target: { value: 'Retirement was mistaken' } });
  fireEvent.change(screen.getByLabelText('Confirm SHA-256 fingerprint'), { target: { value: 'b'.repeat(64) } });
  expect(submit).toBeDisabled();
  fireEvent.change(screen.getByLabelText('Confirm SHA-256 fingerprint'), { target: { value: fingerprint } });
  fireEvent.click(submit);
  await waitFor(() => expect(onRestore).toHaveBeenCalledWith('Retirement was mistaken', fingerprint));
});
