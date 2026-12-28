import React from 'react';
import { beforeEach, describe, expect, it, vi } from 'vitest';
import {
  act,
  fireEvent,
  render,
  screen,
  waitFor,
} from '@testing-library/react';
import { ChakraProvider } from '@chakra-ui/react';
import { MemoryRouter } from 'react-router';
import IntegrationImportTable from '../../src/components/IntegrationImportTable';
import ImportVaultForm from '../../src/components/imports/ImportVaultForm.jsx';
import {
  restoreVaultFilters,
  vaultFiltersForScan,
} from '../../src/components/imports/VaultImportControls.jsx';
import ImportAWSForm from '../../src/components/imports/ImportAWSForm.jsx';
import ImportAzureForm from '../../src/components/imports/ImportAzureForm.jsx';
import ImportGCPForm from '../../src/components/imports/ImportGCPForm.jsx';

const mocks = vi.hoisted(() => ({
  vaultScan: vi.fn(),
  awsScan: vi.fn(),
  azureScan: vi.fn(),
  gcpScan: vi.fn(),
  listMounts: vi.fn(),
  detectRegions: vi.fn(),
  checkDuplicates: vi.fn(),
  import: vi.fn(),
}));
vi.mock('../../src/utils/apiClient', async () => ({
  ...(await vi.importActual('../../src/utils/apiClient')),
  vaultAPI: {
    scan: mocks.vaultScan,
    import: mocks.import,
    listMounts: mocks.listMounts,
  },
  awsAPI: { scan: mocks.awsScan, detectRegions: mocks.detectRegions },
  azureAPI: { scan: mocks.azureScan },
  gcpAPI: { scan: mocks.gcpScan },
  integrationAPI: {
    checkDuplicates: mocks.checkDuplicates,
    import: mocks.import,
  },
}));
vi.mock('../../src/components/IntegrationImportTable', () => ({
  default: vi.fn(({ items, onToggleRow }) => (
    <button onClick={() => onToggleRow(0)}>select-first-{items.length}</button>
  )),
}));
vi.mock('../../src/components/BulkIntegrationAssignment', () => ({
  default: () => null,
}));
vi.mock('../../src/utils/logger', () => ({
  logger: { error: vi.fn(), warn: vi.fn(), info: vi.fn() },
}));
const preview = {
  items: [
    {
      name: 'Scoped credential',
      location: 'kv/app',
      type: 'other',
      category: 'general',
    },
  ],
  summary: [],
  scan_id: 'fresh-scan',
  filterSummary: { matchedCount: 1, excludedCount: 2 },
};
const providers = [
  ['Vault', ImportVaultForm, mocks.vaultScan, 'https://vault.your-org.com'],
  ['AWS', ImportAWSForm, mocks.awsScan, 'AKIAIOSFODNN7EXAMPLE'],
  [
    'Azure',
    ImportAzureForm,
    mocks.azureScan,
    'https://my-vault.vault.azure.net',
  ],
  ['GCP', ImportGCPForm, mocks.gcpScan, 'my-project-123'],
];
function renderForm(Form, props = {}) {
  const ref = React.createRef();
  const onError = vi.fn();
  const onSelectionChange = vi.fn();
  render(
    <ChakraProvider>
      <MemoryRouter>
        <Form
          ref={ref}
          workspaceId='ws-1'
          onError={onError}
          onSelectionChange={onSelectionChange}
          autoSyncTokenPlaceholder='scan-token'
          contactGroups={[]}
          updateQuotaFromResponse={() => true}
          {...props}
        />
      </MemoryRouter>
    </ChakraProvider>
  );
  return { ref, onError, onSelectionChange };
}
async function connect(provider, placeholder) {
  fireEvent.change(screen.getByPlaceholderText(placeholder), {
    target: { value: provider === 'AWS' ? 'key' : 'https://example.test' },
  });
  fireEvent.change(screen.getByPlaceholderText('scan-token'), {
    target: { value: 'secret' },
  });
  if (provider === 'AWS') {
    fireEvent.click(screen.getByRole('button', { name: 'Detect Regions' }));
    await screen.findByRole('button', { name: /Scan us-east-1/ });
  }
}
const scanButton = provider =>
  screen.getByRole('button', {
    name: provider === 'AWS' ? /Scan us-east-1/ : 'Scan',
  });
beforeEach(() => {
  vi.resetAllMocks();
  localStorage.clear();
  mocks.checkDuplicates.mockResolvedValue({
    duplicate_count: 0,
    duplicates: [],
  });
  mocks.detectRegions.mockResolvedValue({
    regionsWithSecrets: ['us-east-1'],
    regionsWithCertificates: [],
    iam: { keysCount: 0 },
  });
  for (const [, , scan] of providers) scan.mockResolvedValue(preview);
  mocks.vaultScan.mockImplementation(async ({ include }) => ({
    ...preview,
    ...(include.kvMetadata
      ? { kvMetadata: { mode: include.kvMetadata.mode } }
      : {}),
  }));
});

describe('Import preview freshness', () => {
  it('marks only the tracked Vault identity when name and location collide', async () => {
    const same = {
      name: 'Edge certificate',
      category: 'cert',
      type: 'ssl_cert',
      mount: 'secret/',
      location: 'vault:secret/app#edge',
    };
    const literal = {
      ...same,
      path: 'app#edge',
      secret_key: 'certificate',
      sourceObjectId: 'secret/app%23edge',
    };
    const field = {
      ...same,
      path: 'app',
      secret_key: 'edge',
      sourceObjectId: 'secret/app#edge',
    };
    const legacy = { name: 'Older item', location: 'vault:secret/old' };
    mocks.vaultScan.mockResolvedValueOnce({
      scan_id: 'fresh-scan',
      items: [
        { ...literal, alreadyTracked: false },
        { ...field, alreadyTracked: true },
        legacy,
      ],
    });
    mocks.checkDuplicates.mockResolvedValueOnce({
      duplicate_count: 1,
      duplicates: [legacy],
    });
    mocks.import.mockResolvedValueOnce({ created_count: 1, updated_count: 0 });
    const { ref } = renderForm(ImportVaultForm);
    await connect('Vault', 'https://vault.your-org.com');
    fireEvent.click(screen.getByRole('radio', { name: /Read secret values/ }));
    fireEvent.click(scanButton('Vault'));
    await waitFor(() =>
      expect(mocks.checkDuplicates).toHaveBeenCalledWith(
        expect.objectContaining({ items: [legacy] })
      )
    );
    await waitFor(() =>
      expect(IntegrationImportTable.mock.lastCall[0].duplicateIndices).toEqual(
        new Set([1, 2])
      )
    );
    const table = IntegrationImportTable.mock.lastCall[0];
    expect(table.getDetailsForItem(field)).toContainEqual({
      label: 'Field',
      value: 'edge',
      minWidth: '9rem',
    });
    expect(table.getDetailsForItem(literal)).toContainEqual({
      label: 'Path',
      value: 'secret/app#edge',
    });
    fireEvent.click(screen.getByRole('button', { name: 'select-first-3' }));
    await act(() => ref.current.importSelected());
    const { items } = mocks.import.mock.lastCall[0];
    expect(items).toEqual([expect.objectContaining(literal)]);
    expect(items[0]).not.toHaveProperty('alreadyTracked');
  });

  it('only applies asset kind filters to content scans and their scheduled settings', async () => {
    const { ref } = renderForm(ImportVaultForm);
    await connect('Vault', 'https://vault.your-org.com');
    const readValues = screen.getByRole('radio', {
      name: /Read secret values/,
    });
    const manual = screen.getByRole('radio', { name: /Set dates manually/ });
    fireEvent.click(
      screen.getByRole('button', { name: 'Advanced scan options' })
    );
    await screen.findByRole('group', { name: 'Path filters' });
    expect(manual).toBeChecked();
    expect(
      screen.queryByRole('group', { name: 'Asset kinds to scan' })
    ).not.toBeInTheDocument();

    fireEvent.click(readValues);
    const secrets = screen.getByRole('checkbox', { name: /Secrets & keys/ });
    fireEvent.click(secrets);
    fireEvent.click(scanButton('Vault'));
    await screen.findByText('1 matched');
    expect(mocks.vaultScan).toHaveBeenLastCalledWith(
      expect.objectContaining({
        include: { kv: true, pki: true },
        categories: ['cert'],
      })
    );
    expect(ref.current.getCredentials().scanParams.categories).toEqual([
      'cert',
    ]);

    fireEvent.click(manual);
    expect(
      screen.queryByRole('group', { name: 'Asset kinds to scan' })
    ).not.toBeInTheDocument();
    expect(screen.queryByText('1 matched')).toBeNull();
    fireEvent.click(scanButton('Vault'));
    await screen.findByText('1 matched');
    expect(mocks.vaultScan).toHaveBeenLastCalledWith(
      expect.objectContaining({
        include: { kv: false, pki: true, kvMetadata: { mode: 'manual' } },
        categories: ['cert', 'key_secret'],
      })
    );
    expect(ref.current.getCredentials().scanParams.categories).toEqual([
      'cert',
      'key_secret',
    ]);

    fireEvent.click(readValues);
    expect(
      screen.getByRole('checkbox', { name: /Secrets & keys/ })
    ).not.toBeChecked();
  });

  it('submits an ordered list of Vault rotation rules without reading secret values', async () => {
    const { ref } = renderForm(ImportVaultForm);
    await connect('Vault', 'https://vault.your-org.com');
    fireEvent.click(
      screen.getByRole('radio', { name: /Apply rotation rules/ })
    );
    const rules = screen.getByRole('group', { name: 'Rules by path prefix' });
    expect(rules).toBeInTheDocument();
    expect(rules).toHaveTextContent(
      /current version’s creation date.*even if the credential stays the same/
    );
    expect(rules).toHaveTextContent(
      /actual rotations.*custom_metadata\.last_rotated_at.*YYYY-MM-DD.*seconds and a time zone.*UTC/
    );
    fireEvent.click(screen.getByRole('button', { name: 'Add rule' }));
    expect(
      screen.getByLabelText('Rotation rule 1 date source')
    ).toHaveDisplayValue('Last recorded rotation');
    fireEvent.change(screen.getByLabelText('Rotation rule 1 path prefix'), {
      target: { value: 'secret/production' },
    });
    fireEvent.change(screen.getByLabelText('Rotation rule 1 months'), {
      target: { value: '6' },
    });
    fireEvent.click(screen.getByRole('button', { name: 'Add rule' }));
    fireEvent.change(screen.getByLabelText('Rotation rule 2 path prefix'), {
      target: { value: 'secret/staging' },
    });
    fireEvent.change(screen.getByLabelText('Rotation rule 2 date source'), {
      target: { value: 'updated_time' },
    });
    expect(
      screen.getByLabelText('Rotation rule 2 date source')
    ).toHaveDisplayValue('KV version created');
    const include = {
      kv: false,
      pki: true,
      kvMetadata: {
        mode: 'rotation',
        rules: [
          {
            prefix: 'secret/production',
            months: 6,
            dateSource: 'custom_metadata.last_rotated_at',
          },
          { prefix: 'secret/staging', months: 3, dateSource: 'updated_time' },
        ],
      },
    };
    fireEvent.click(scanButton('Vault'));
    await screen.findByText('1 matched');
    expect(mocks.vaultScan).toHaveBeenCalledWith(
      expect.objectContaining({ include })
    );
    expect(ref.current.getCredentials().scanParams.include).toEqual(include);
    fireEvent.change(screen.getByLabelText('Rotation rule 2 months'), {
      target: { value: '5' },
    });
    expect(screen.queryByText('1 matched')).toBeNull();
  });

  it('toggles advanced scan options without losing path filters', async () => {
    renderForm(ImportVaultForm);
    await connect('Vault', 'https://vault.your-org.com');
    const toggle = screen.getByRole('button', {
      name: 'Advanced scan options',
    });
    expect(toggle).toHaveAttribute('aria-expanded', 'false');
    fireEvent.click(toggle);
    expect(toggle).toHaveAttribute('aria-expanded', 'true');
    await screen.findByRole('group', { name: 'Path filters' });
    expect(
      screen.getByRole('button', { name: 'Load engines' })
    ).toBeInTheDocument();
    for (let index = 1; index <= 3; index++) {
      fireEvent.click(await screen.findByRole('button', { name: 'Add path' }));
    }
    fireEvent.change(screen.getByLabelText('Rule 1 value'), {
      target: { value: 'secret/prod/' },
    });
    fireEvent.change(screen.getByLabelText('Rule 2 value'), {
      target: { value: 'secret/staging' },
    });
    fireEvent.change(screen.getByLabelText('Rule 3 action'), {
      target: { value: 'exclude' },
    });
    fireEvent.change(screen.getByLabelText('Rule 3 match'), {
      target: { value: 'exact' },
    });
    fireEvent.change(screen.getByLabelText('Rule 3 value'), {
      target: { value: 'secret/prod/db' },
    });
    fireEvent.click(toggle);
    expect(toggle).toHaveAttribute('aria-expanded', 'false');
    await waitFor(() =>
      expect(
        screen.queryByRole('button', { name: 'Add path' })
      ).not.toBeInTheDocument()
    );
    fireEvent.click(scanButton('Vault'));
    await screen.findByText('1 matched');
    expect(mocks.vaultScan).toHaveBeenLastCalledWith(
      expect.objectContaining({
        filterRules: [
          {
            action: 'include',
            field: 'location',
            matchType: 'regex',
            value: '^vault:secret/prod(?:/|$)',
          },
          {
            action: 'include',
            field: 'location',
            matchType: 'regex',
            value: '^vault:secret/staging(?:/|$)',
          },
          {
            action: 'exclude',
            field: 'location',
            matchType: 'exact',
            value: 'vault:secret/prod/db',
          },
        ],
      })
    );
    fireEvent.click(toggle);
    await screen.findByRole('group', { name: 'Path filters' });
    expect(screen.getByLabelText('Rule 2 value')).toHaveValue('secret/staging');
  });

  it('requires server confirmation before enabling a metadata-only import', async () => {
    mocks.vaultScan.mockResolvedValueOnce(preview);
    const { ref, onError } = renderForm(ImportVaultForm);
    await connect('Vault', 'https://vault.your-org.com');
    fireEvent.click(scanButton('Vault'));
    await waitFor(() =>
      expect(onError).toHaveBeenCalledWith(
        expect.stringContaining('Vault metadata scan could not be confirmed')
      )
    );
    expect(screen.queryByText('1 matched')).toBeNull();
    await act(() => ref.current.importSelected());
    expect(mocks.import).not.toHaveBeenCalled();
  });

  it.each(providers)(
    '%s clears selections and provenance on a raw rule edit and permits a rescan',
    async (provider, Form, scan, placeholder) => {
      const { ref, onSelectionChange } = renderForm(Form);
      await connect(provider, placeholder);
      fireEvent.click(scanButton(provider));
      await screen.findByText('1 matched');
      fireEvent.click(screen.getByRole('button', { name: 'select-first-1' }));
      await waitFor(() => expect(ref.current.getSelectedCount()).toBe(1));
      if (provider === 'Vault') {
        fireEvent.click(
          screen.getByRole('button', { name: 'Advanced scan options' })
        );
        fireEvent.click(
          await screen.findByRole('button', { name: 'Add path' })
        );
      } else {
        fireEvent.click(screen.getByRole('button', { name: 'Add rule' }));
      }
      expect(ref.current.getSelectedCount()).toBe(0);
      expect(onSelectionChange).toHaveBeenLastCalledWith(0);
      expect(
        screen.queryByRole('status', { name: 'Filter results' })
      ).toBeNull();
      expect(
        screen.getByRole('checkbox', { name: /Remove previously imported/ })
      ).toBeDisabled();
      await act(() => ref.current.importSelected());
      expect(mocks.import).not.toHaveBeenCalled();
      fireEvent.click(scanButton(provider));
      await screen.findByText('1 matched');
      fireEvent.click(screen.getByRole('button', { name: 'select-first-1' }));
      await waitFor(() => expect(ref.current.getSelectedCount()).toBe(1));
      fireEvent.click(
        screen.getByRole('checkbox', { name: /Remove previously imported/ })
      );
      await act(() => ref.current.importSelected());
      expect(mocks.import).toHaveBeenCalledWith(
        expect.objectContaining({
          scanId: 'fresh-scan',
          cleanup: {
            enabled: true,
            provider: provider.toLowerCase(),
            scanId: 'fresh-scan',
          },
        })
      );
      expect(scan).toHaveBeenCalledTimes(2);
    }
  );

  it.each(providers)(
    '%s ignores a response after its rules change',
    async (provider, Form, scan, placeholder) => {
      let finish;
      scan.mockReturnValue(
        new Promise(resolve => {
          finish = resolve;
        })
      );
      const { ref } = renderForm(Form);
      await connect(provider, placeholder);
      fireEvent.click(scanButton(provider));
      if (provider === 'Vault') {
        fireEvent.click(
          screen.getByRole('button', { name: 'Advanced scan options' })
        );
        fireEvent.click(
          await screen.findByRole('button', { name: 'Add path' })
        );
      } else {
        fireEvent.click(screen.getByRole('button', { name: 'Add rule' }));
      }
      await act(async () => {
        finish(preview);
      });
      expect(screen.queryByText('1 matched')).toBeNull();
      expect(ref.current.getSelectedCount()).toBe(0);
      await act(() => ref.current.importSelected());
      expect(mocks.import).not.toHaveBeenCalled();
    }
  );

  it.each(providers)(
    '%s ignores duplicate checks that finish after a credential edit',
    async (provider, Form, _scan, placeholder) => {
      let finish;
      mocks.checkDuplicates.mockReturnValue(
        new Promise(resolve => {
          finish = resolve;
        })
      );
      const { ref } = renderForm(Form);
      await connect(provider, placeholder);
      fireEvent.click(scanButton(provider));
      await screen.findByText('1 matched');
      fireEvent.change(screen.getByPlaceholderText('scan-token'), {
        target: { value: 'changed' },
      });
      await act(async () => {
        finish({ duplicate_count: 0, duplicates: [] });
      });
      expect(screen.queryByText('1 matched')).toBeNull();
      expect(ref.current.getSelectedCount()).toBe(0);
      expect(
        screen.getByRole('checkbox', { name: /Remove previously imported/ })
      ).toBeDisabled();
    }
  );
});

describe('Restored Vault mount restrictions', () => {
  it.each([
    ['prod-only', ['prod/']],
    ['all', null],
    ['empty', []],
  ])(
    'preserves a %s selection made while mount refresh is pending',
    async (selection, expected) => {
      const prod = { path: 'prod/', type: 'kv', options: { version: '2' } };
      const dev = { path: 'dev/', type: 'kv', options: { version: '2' } };
      let finishRefresh;
      mocks.listMounts
        .mockResolvedValueOnce([prod, dev])
        .mockImplementationOnce(
          () =>
            new Promise(resolve => {
              finishRefresh = resolve;
            })
        );
      const { ref, onError } = renderForm(ImportVaultForm);
      await connect('Vault', 'https://vault.your-org.com');
      fireEvent.click(
        screen.getByRole('button', { name: 'Advanced scan options' })
      );
      fireEvent.click(
        await screen.findByRole('button', { name: 'Load engines' })
      );
      const devCheckbox = await screen.findByRole('checkbox', {
        name: 'dev/ (kv v2)',
      });
      const allCheckbox = screen.getByRole('checkbox', {
        name: 'Scan all secrets engines',
      });
      expect(allCheckbox).toBeChecked();
      if (selection === 'all') fireEvent.click(devCheckbox);
      fireEvent.click(screen.getByRole('button', { name: 'Refresh' }));
      expect(mocks.listMounts).toHaveBeenCalledTimes(2);
      expect(screen.getByRole('button', { name: 'Refresh' })).toBeDisabled();
      fireEvent.click(selection === 'all' ? allCheckbox : devCheckbox);
      if (selection === 'empty')
        fireEvent.click(
          screen.getByRole('checkbox', { name: 'prod/ (kv v2)' })
        );
      await act(async () => {
        finishRefresh([prod, dev]);
      });
      expect(allCheckbox.checked).toBe(selection === 'all');
      expect(devCheckbox.checked).toBe(selection === 'all');
      expect(
        screen.getByRole('checkbox', { name: 'prod/ (kv v2)' }).checked
      ).toBe(selection !== 'empty');
      expect(ref.current.getCredentials().scanParams.mounts).toEqual(expected);
      fireEvent.click(scanButton('Vault'));
      if (selection === 'empty') {
        expect(mocks.vaultScan).not.toHaveBeenCalled();
        expect(onError).toHaveBeenLastCalledWith(
          'Select at least one secrets engine to scan.'
        );
      } else {
        await screen.findByText('1 matched');
        expect(mocks.vaultScan).toHaveBeenLastCalledWith(
          expect.objectContaining({ mounts: expected })
        );
      }
    }
  );

  it('retains explicit scope after a nonempty refresh shrink until all engines are deliberately chosen', async () => {
    const prod = { path: 'prod/', type: 'kv', options: { version: '2' } };
    const dev = { path: 'dev/', type: 'kv', options: { version: '2' } };
    mocks.listMounts
      .mockResolvedValueOnce([prod, dev])
      .mockResolvedValueOnce([prod])
      .mockResolvedValueOnce([prod, dev]);
    const { ref } = renderForm(ImportVaultForm);
    await connect('Vault', 'https://vault.your-org.com');
    fireEvent.click(
      screen.getByRole('button', { name: 'Advanced scan options' })
    );
    fireEvent.click(
      await screen.findByRole('button', { name: 'Load engines' })
    );
    fireEvent.click(
      await screen.findByRole('checkbox', { name: 'dev/ (kv v2)' })
    );
    expect(ref.current.getCredentials().scanParams.mounts).toEqual(['prod/']);
    for (const count of [2, 3]) {
      fireEvent.click(screen.getByRole('button', { name: 'Refresh' }));
      await waitFor(() =>
        expect(mocks.listMounts).toHaveBeenCalledTimes(count)
      );
      await waitFor(() =>
        expect(screen.getByRole('button', { name: 'Refresh' })).toBeEnabled()
      );
      expect(ref.current.getCredentials().scanParams.mounts).toEqual(['prod/']);
    }
    expect(
      screen.getByRole('checkbox', { name: 'dev/ (kv v2)' })
    ).not.toBeChecked();
    fireEvent.click(scanButton('Vault'));
    await screen.findByText('1 matched');
    expect(mocks.vaultScan).toHaveBeenLastCalledWith(
      expect.objectContaining({ mounts: ['prod/'] })
    );
    fireEvent.click(
      screen.getByRole('checkbox', { name: 'Scan all secrets engines' })
    );
    expect(ref.current.getCredentials().scanParams.mounts).toBeNull();
    expect(ref.current.getSelectedCount()).toBe(0);
  });

  it.each(['empty', 'error'])(
    'revokes a default preview after %s discovery',
    async outcome => {
      const { ref } = renderForm(ImportVaultForm);
      await connect('Vault', 'https://vault.your-org.com');
      fireEvent.click(scanButton('Vault'));
      await screen.findByText('1 matched');
      fireEvent.click(screen.getByRole('button', { name: 'select-first-1' }));
      await waitFor(() => expect(ref.current.getSelectedCount()).toBe(1));
      fireEvent.click(
        screen.getByRole('checkbox', { name: /Remove previously imported/ })
      );
      if (outcome === 'error')
        mocks.listMounts.mockRejectedValue(new Error('Discovery failed'));
      else mocks.listMounts.mockResolvedValue([]);
      fireEvent.click(
        screen.getByRole('button', { name: 'Advanced scan options' })
      );
      fireEvent.click(
        await screen.findByRole('button', { name: 'Load engines' })
      );
      await waitFor(() =>
        expect(ref.current.getCredentials().scanParams.mounts).toEqual([])
      );
      expect(ref.current.getSelectedCount()).toBe(0);
      expect(
        screen.getByRole('checkbox', { name: /Remove previously imported/ })
      ).toBeDisabled();
      await act(() => ref.current.importSelected());
      expect(mocks.import).not.toHaveBeenCalled();
      fireEvent.click(scanButton('Vault'));
      expect(mocks.vaultScan).toHaveBeenCalledTimes(1);
    }
  );

  it.each([
    [
      ['saved/', 'removed/'],
      [
        { path: 'saved/', type: 'kv' },
        { path: 'other/', type: 'pki' },
      ],
      ['saved/'],
    ],
    [['saved/'], [{ path: 'other/', type: 'kv' }], []],
    [['saved/'], [], []],
    [[], [{ path: 'other/', type: 'kv' }], []],
    [null, [{ path: 'other/', type: 'kv' }], null],
  ])(
    'keeps saved %j restricted after loading %j',
    async (saved, live, expected) => {
      mocks.listMounts.mockResolvedValue(live);
      const { ref, onError } = renderForm(ImportVaultForm, {
        initialScanParams: {
          address: 'https://vault.example.test',
          mounts: saved,
        },
      });
      fireEvent.change(screen.getByPlaceholderText('scan-token'), {
        target: { value: 'secret' },
      });
      fireEvent.click(
        screen.getByRole('button', { name: 'Advanced scan options' })
      );
      fireEvent.click(
        await screen.findByRole('button', { name: 'Load engines' })
      );
      await waitFor(() => expect(mocks.listMounts).toHaveBeenCalledTimes(1));
      await waitFor(() =>
        expect(ref.current.getCredentials().scanParams.mounts).toEqual(expected)
      );
      if (expected?.length === 0) {
        fireEvent.click(scanButton('Vault'));
        expect(mocks.vaultScan).not.toHaveBeenCalled();
        expect(onError).toHaveBeenLastCalledWith(
          'Select at least one secrets engine to scan.'
        );
        const reload = await screen.findByRole('button', {
          name: live.length ? 'Refresh' : 'Load engines',
        });
        await waitFor(() => expect(reload).toBeEnabled());
        fireEvent.click(reload);
        await waitFor(() => expect(mocks.listMounts).toHaveBeenCalledTimes(2));
        await waitFor(() => expect(reload).toBeEnabled());
        expect(ref.current.getCredentials().scanParams.mounts).toEqual([]);
      }
    }
  );
});

it('keeps existing exact Vault locations and regex filters when a schedule is reopened', () => {
  const rules = [
    {
      action: 'exclude',
      field: 'location',
      matchType: 'exact',
      value: 'secret/prod/db',
    },
    {
      action: 'include',
      field: 'location',
      matchType: 'exact',
      value: 'vault:secret/prod/api',
    },
    {
      action: 'include',
      field: 'location',
      matchType: 'regex',
      value: '/^vault:secret\/prod/i',
    },
  ];
  const restored = restoreVaultFilters(rules);
  expect(vaultFiltersForScan(restored)).toEqual(rules);
  restored[0].value = 'secret/prod/new';
  expect(vaultFiltersForScan(restored)[0].value).toBe('vault:secret/prod/new');
});
