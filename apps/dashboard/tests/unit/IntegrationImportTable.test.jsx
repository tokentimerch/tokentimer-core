import { ChakraProvider } from '@chakra-ui/react';
import { render, screen } from '@testing-library/react';
import { expect, it } from 'vitest';
import IntegrationImportTable from '../../src/components/IntegrationImportTable.jsx';

it('distinguishes an unrecorded rotation from an unknown or retained deadline', () => {
  const missing = {
    name: 'New secret',
    kvDeadline: 'needed',
    kvRotation: {
      prefix: 'secret/production',
      dateSource: 'custom_metadata.last_rotated_at',
      reason: 'missing_date',
    },
  };
  const items = [
    missing,
    {
      name: 'Manual preview',
      kvDeadline: 'needed',
      kvRetainedDeadline: { date: '2030-03-15', reason: 'manual' },
    },
    {
      name: 'Other path',
      kvDeadline: 'needed',
      kvRotation: { reason: 'no_rule' },
    },
    {
      ...missing,
      name: 'Existing secret',
      kvRetainedDeadline: { date: '2030-07-15', reason: 'unavailable' },
    },
    {
      ...missing,
      name: 'Invalid timestamp',
      kvRotation: { ...missing.kvRotation, reason: 'invalid_date' },
    },
    {
      name: 'Version estimate',
      expiration: '2030-11-15',
      kvDeadline: 'rotation_policy',
      kvRotation: {
        prefix: 'secret/staging',
        dateSource: 'updated_time',
        referenceDate: '2030-05-15',
        months: 6,
      },
    },
  ];
  render(
    <ChakraProvider>
      <IntegrationImportTable items={items} />
    </ChakraProvider>
  );

  const preview = screen.getByRole('region', { name: 'Import preview' });
  expect(preview).toHaveAttribute('tabindex', '0');
  expect(preview).toContainElement(screen.getByRole('table'));
  const pending = screen.getByRole('row', { name: /New secret/ });
  const manual = screen.getByRole('row', { name: /Manual preview/ });
  expect(manual).toHaveTextContent('Manual date will be kept');
  expect(manual).toHaveTextContent('Mar 15, 2030');
  expect(manual).not.toHaveTextContent('Date needed');
  expect(screen.getByRole('row', { name: /Other path/ })).toHaveTextContent(
    'No matching rotation rule'
  );
  expect(pending).toHaveTextContent('Last recorded rotation · Not recorded');
  expect(pending).toHaveTextContent('Date needed');

  const existing = screen.getByRole('row', { name: /Existing secret/ });
  expect(existing).toHaveTextContent('Last recorded rotation · Not recorded');
  expect(existing).toHaveTextContent('Jul 15, 2030');
  expect(existing).toHaveTextContent('Existing date will be kept');
  expect(existing).not.toHaveTextContent('Date needed');

  const invalid = screen.getByRole('row', { name: /Invalid timestamp/ });
  expect(invalid).toHaveTextContent('Last recorded rotation · Invalid date');
  expect(invalid).toHaveTextContent('Date needed');
  expect(invalid).not.toHaveTextContent('Not recorded');

  const estimate = screen.getByRole('row', { name: /Version estimate/ });
  expect(estimate).toHaveTextContent('KV version created · 2030-05-15 · 6 mo');
  expect(estimate).toHaveTextContent('Nov 15, 2030');
});
