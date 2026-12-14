import { ChakraProvider } from '@chakra-ui/react';
import { fireEvent, render, screen } from '@testing-library/react';
import { expect, it, vi } from 'vitest';
import WindowsCertificateUsage from '../../src/components/certops/WindowsCertificateUsage.jsx';
const binding = {
  targetId: 'iis',
  site: 'Site',
  port: 443,
  relationship: 'observed',
  deployment: 'observed_only',
  canEnable: true,
  automaticUpdate: false,
};
const group = {
  periodId: 'period',
  managedCertificateId: 'store',
  host: 'server-01',
  store: 'LocalMachine\\My',
  profileName: 'AD CS · automatic',
  bindings: [binding],
};
const show = props =>
  render(
    <ChakraProvider>
      <WindowsCertificateUsage groups={[group]} canManage {...props} />
    </ChakraProvider>
  );
it('offers one Store renewal configuration and an explicit default-off IIS update control', () => {
  const onSelect = vi.fn(),
    onToggle = vi.fn();
  show({ onSelect, onToggle });
  expect(screen.getByText('server-01 › LocalMachine\\My')).toBeInTheDocument();
  expect(
    screen.queryByRole('button', { name: /IIS renewal/ })
  ).not.toBeInTheDocument();
  const checkbox = screen.getByRole('checkbox');
  expect(checkbox).not.toBeChecked();
  fireEvent.click(checkbox);
  expect(onToggle).toHaveBeenCalledWith(group, binding, true);
  fireEvent.click(screen.getByRole('button', { name: 'Renewal settings' }));
  expect(onSelect).toHaveBeenCalledWith('store');
});
it('keeps opt-out available while an agent is unavailable and explains qualification', () => {
  const ready = {
    ...group,
    readinessReason: 'A qualified agent is required.',
    bindings: [{ ...binding, automaticUpdate: true, canEnable: false }],
  };
  show({ groups: [ready] });
  expect(screen.getByRole('checkbox')).not.toBeDisabled();
  expect(
    screen.getByText('A qualified agent is required.')
  ).toBeInTheDocument();
});
it('locks opt-in for a conflicting profile and never offers an independent renewal selector', () => {
  show({
    groups: [
      {
        ...group,
        bindings: [{ ...binding, deployment: 'conflict', canEnable: false }],
      },
    ],
  });
  expect(screen.getByRole('checkbox')).toBeDisabled();
  expect(
    screen.getByText(/Detach the IIS renewal profile/)
  ).toBeInTheDocument();
  expect(screen.queryByRole('combobox')).not.toBeInTheDocument();
});
it('identifies the issued Store registration and locks renewal edits while a duplicate is managed', () => {
  show({
    groups: [
      { ...group, duplicateRole: 'issued', ambiguous: true, bindings: [] },
      {
        ...group,
        periodId: 'duplicate',
        duplicateRole: 'observed',
        ambiguous: true,
        bindings: [],
        readinessReason:
          'Review the duplicate in Advanced registrations and history.',
      },
    ],
  });
  expect(screen.getByText(/Issued by TokenTimer/)).toBeInTheDocument();
  expect(
    screen.getByText('Duplicate Windows Store observation')
  ).toBeInTheDocument();
  expect(
    screen.getByText(/Advanced registrations and history/)
  ).toBeInTheDocument();
  for (const button of screen.getAllByRole('button', {
    name: 'Renewal settings',
  })) {
    expect(button).toBeDisabled();
  }
});
it('keeps separate Store owners per agent even for the same wildcard certificate', () => {
  show({
    certificateName: '*.example.test',
    groups: [
      group,
      {
        ...group,
        periodId: 'other',
        managedCertificateId: 'other-store',
        host: 'server-02',
      },
    ],
  });
  expect(
    screen.getAllByRole('button', { name: 'Renewal settings' })
  ).toHaveLength(2);
  expect(screen.getByText('server-02 › LocalMachine\\My')).toBeInTheDocument();
});
it('shows the observed listener address so same-site bindings stay distinct', () => {
  const onToggle = vi.fn();
  show({
    onToggle,
    groups: [
      {
        ...group,
        bindings: [
          { ...binding, targetId: 'first', address: '192.0.2.10' },
          {
            ...binding,
            targetId: 'second',
            address: '192.0.2.11',
            sniHost: 'www.example.test',
          },
          { ...binding, targetId: 'plain' },
        ],
      },
    ],
  });
  expect(screen.getByText('Site:443 · 192.0.2.10')).toBeInTheDocument();
  expect(
    screen.getByText('Site:443 · 192.0.2.11 · www.example.test')
  ).toBeInTheDocument();
  expect(screen.getByText('Site:443')).toBeInTheDocument();
  fireEvent.click(
    screen.getByRole('checkbox', {
      name: 'Automatically update Site:443 · 192.0.2.10',
    })
  );
  expect(onToggle).toHaveBeenCalledWith(
    expect.objectContaining({ periodId: 'period' }),
    expect.objectContaining({ targetId: 'first', address: '192.0.2.10' }),
    true
  );
});

it('scopes the unconfigured status to the Windows Store profile', () => {
  show({});
  expect(screen.getByText('No Store profile assigned')).toBeInTheDocument();
  expect(
    screen.getByText(/agent issuance profile can update IIS independently/)
  ).toBeInTheDocument();
  expect(screen.queryByText('Not configured')).toBeNull();
});
