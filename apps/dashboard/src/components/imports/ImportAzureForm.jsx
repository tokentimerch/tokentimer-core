import React from 'react';
import { useScanVerification } from '../../hooks/useScanVerification.js';
import {
  Box,
  VStack,
  HStack,
  Text,
  Input,
  Button,
  Badge,
  Checkbox,
} from '@chakra-ui/react';
import { azureAPI, integrationAPI } from '../../utils/apiClient';
import { logger } from '../../utils/logger';
import { IMPORT_DOCS } from '../../utils/docsUrls';
import LearnMorePanel from '../LearnMorePanel';
import FilterRulesEditor, {
  sanitizeFilterRules,
  FilterRulesSummary,
} from '../FilterRulesEditor';
import IntegrationImportTable from '../IntegrationImportTable';
import BulkIntegrationAssignment from '../BulkIntegrationAssignment';
import {
  canonicalContactGroupFields,
  contactGroupFieldsForImportDefaults,
} from '../../utils/contactGroupAssignment.js';
import AzureInventoryAuthFields from './AzureInventoryAuthFields';
import {
  azureInventoryScanAuthPayload,
  azureReplacementAuthError,
  azureVaultUrlLocked,
  buildAzureInventoryCredentials,
  validateAzureInventoryAuth,
} from './azureInventoryAuth';

function getAzureItemDetails(item) {
  const details = [];
  if (item.issuer) {
    details.push({ label: 'Issuer', value: item.issuer });
  }
  if (item.subject) {
    details.push({ label: 'Subject', value: item.subject, maxLines: 2 });
  }
  if (item.location) {
    details.push({ label: 'Location', value: item.location });
  }
  return details;
}

async function checkDuplicatesForItems(items, workspaceId) {
  if (!workspaceId || !items || items.length === 0) return new Set();

  try {
    const checkItems = items.map(item => ({
      name: item.name,
      location: item.location || null,
    }));
    const duplicateCheck = await integrationAPI.checkDuplicates({
      workspaceId,
      items: checkItems,
    });

    if (duplicateCheck.duplicate_count > 0) {
      const duplicateSet = new Set();
      duplicateCheck.duplicates.forEach(dup => {
        items.forEach((item, idx) => {
          if (
            item.name === dup.name &&
            (item.location || null) === (dup.location || null)
          ) {
            duplicateSet.add(idx);
          }
        });
      });
      return duplicateSet;
    }
  } catch (e) {
    logger.error('Duplicate check failed:', e);
  }
  return new Set();
}

const ImportAzureForm = React.forwardRef(function ImportAzureForm(
  {
    workspaceId,
    onImportComplete,
    onError,
    errorContent,
    onScanSuccess,
    onScanInvalidated,
    scanContext,
    borderColor,
    helpTextColor,
    hideDocs = false,
    autoSyncTokenPlaceholder,
    autoSyncManageMode = false,
    initialVaultUrl = '',
    initialScanParams = null,
    updateQuotaFromResponse,
    refreshIntegrationQuota,
    isQuotaExceededError,
    formatQuotaError,
    extractQuotaFromError,
    contactGroups,
    onSelectionChange,
  },
  ref
) {
  const [azureVaultUrl, setAzureVaultUrl] = React.useState(() =>
    String(initialVaultUrl || '').trim()
  );
  const [persistedAzureVaultUrl, setPersistedAzureVaultUrl] = React.useState(
    () => String(initialVaultUrl || '').trim()
  );
  const [azureAuthMethod, setAzureAuthMethod] = React.useState('token');
  const [azureToken, setAzureToken] = React.useState('');
  const [azureTenantId, setAzureTenantId] = React.useState('');
  const [azureClientId, setAzureClientId] = React.useState('');
  const [azureClientSecret, setAzureClientSecret] = React.useState('');
  const [replacingCredentials, setReplacingCredentials] = React.useState(false);
  const [azureItems, setAzureItems] = React.useState([]);
  const [azureSummary, setAzureSummary] = React.useState([]);
  const [selectedRowsAzure, setSelectedRowsAzure] = React.useState(new Set());
  const [azureDuplicates, setAzureDuplicates] = React.useState(new Set());
  const [isScanning, setIsScanning] = React.useState(false);
  const [showSecret, setShowSecret] = React.useState(false);
  const [bulkSection, setBulkSection] = React.useState('');
  const [bulkContactGroupIds, setBulkContactGroupIds] = React.useState([]);
  const [cleanupObsolete, setCleanupObsolete] = React.useState(false);
  const [filterRules, setFilterRules] = React.useState([]);
  const [filterSummary, setFilterSummary] = React.useState(null);
  const [previewReady, setPreviewReady] = React.useState(false);
  React.useEffect(() => {
    if (!initialScanParams) return;
    setFilterRules(
      Array.isArray(initialScanParams.filterRules)
        ? initialScanParams.filterRules
        : []
    );
  }, [initialScanParams]);
  // The backend-authoritative scan record cleanup is driven from.
  const [lastScanId, setLastScanId] = React.useState(null);

  React.useEffect(() => {
    onSelectionChange &&
      onSelectionChange(previewReady ? selectedRowsAzure.size : 0);
  }, [selectedRowsAzure.size, previewReady, onSelectionChange]);

  React.useEffect(() => {
    const next = String(initialVaultUrl || '').trim();
    if (!next) return;
    setPersistedAzureVaultUrl(next);
    setAzureVaultUrl(current =>
      azureVaultUrlLocked(autoSyncManageMode, replacingCredentials)
        ? next
        : current || next
    );
  }, [initialVaultUrl, autoSyncManageMode, replacingCredentials]);

  const doAzureScan = async () => {
    const scanTicket = beginScanVerification();
    if (!workspaceId) {
      onError && onError('Please select a workspace first.');
      return;
    }
    const authError = validateAzureInventoryAuth({
      authMethod: azureAuthMethod,
      token: azureToken,
      tenantId: azureTenantId,
      clientId: azureClientId,
      clientSecret: azureClientSecret,
      requireVaultUrl: true,
      vaultUrl: azureVaultUrl,
    });
    if (authError) {
      onError && onError(authError);
      return;
    }

    onError && onError(null);
    setIsScanning(true);
    setAzureItems([]);
    setAzureSummary([]);
    setFilterSummary(null);
    try {
      const credentials = buildAzureInventoryCredentials({
        vaultUrl: azureVaultUrl,
        authMethod: azureAuthMethod,
        token: azureToken,
        tenantId: azureTenantId,
        clientId: azureClientId,
        clientSecret: azureClientSecret,
      });
      const res = await azureAPI.scan({
        workspaceId,
        vaultUrl: azureVaultUrl,
        maxItems: 2000,
        filterRules: sanitizeFilterRules(filterRules),
        ...azureInventoryScanAuthPayload(credentials),
      });
      if (!isScanCurrent(scanTicket)) return;
      const items = Array.isArray(res?.items) ? res.items : [];
      setAzureItems(items);
      setAzureSummary(Array.isArray(res?.summary) ? res.summary : []);
      setFilterSummary(res?.filterSummary || null);
      setLastScanId(res?.scan_id || null);

      if (updateQuotaFromResponse && !updateQuotaFromResponse(res)) {
        if (refreshIntegrationQuota) await refreshIntegrationQuota();
      }

      const dups = await checkDuplicatesForItems(items, workspaceId);
      if (!isScanCurrent(scanTicket)) return;
      setAzureDuplicates(dups);
      setPreviewReady(true);
      completeScanVerification(scanTicket);
    } catch (e) {
      if (!isScanCurrent(scanTicket)) return;
      setAzureItems([]);
      setAzureSummary([]);
      setFilterSummary(null);
      setLastScanId(null);
      if (isQuotaExceededError && isQuotaExceededError(e)) {
        onError && onError(formatQuotaError ? formatQuotaError(e) : e?.message);
      } else {
        onError && onError(e?.message || 'Azure scan failed');
      }
      if (extractQuotaFromError && !extractQuotaFromError(e)) {
        if (refreshIntegrationQuota) await refreshIntegrationQuota();
      }
    } finally {
      if (isScanCurrent(scanTicket)) setIsScanning(false);
    }
  };

  const updateAzureItem = (index, updates) => {
    setAzureItems(prev => {
      const updated = [...prev];
      updated[index] = { ...updated[index], ...updates };
      return updated;
    });
  };

  const importAzureSelected = async ({
    onComplete = onImportComplete,
    onFailure = onError,
  } = {}) => {
    if (!previewReady || isScanning) {
      onFailure?.('Run a scan with the current settings before importing.');
      return;
    }
    try {
      const selected = azureItems
        .filter((_, i) => selectedRowsAzure.has(i))
        .map(item => ({
          ...item,
          section: bulkSection || item.section || null,
          ...canonicalContactGroupFields(bulkContactGroupIds),
        }));
      if (!workspaceId) {
        onFailure?.('Please select a workspace first.');
        return;
      }

      const result = await integrationAPI.import({
        workspaceId,
        items: selected,
        filterRules: sanitizeFilterRules(filterRules),
        defaults: contactGroupFieldsForImportDefaults(bulkContactGroupIds),
        // scan_id is sent whenever this import followed a scan, regardless
        // of whether cleanup is enabled -- provenance attribution must not
        // depend on the cleanup toggle (see apiClient.js).
        scanId: lastScanId || undefined,
        cleanup:
          cleanupObsolete && lastScanId
            ? {
                enabled: true,
                provider: 'azure',
                scanId: lastScanId,
              }
            : undefined,
      });
      onComplete?.(result);
    } catch (e) {
      onFailure?.(e?.message || 'Azure import failed');
    }
  };

  const clearAzureAuthFields = () => {
    setAzureToken('');
    setAzureTenantId('');
    setAzureClientId('');
    setAzureClientSecret('');
    setAzureAuthMethod('token');
  };

  const getCredentials = () => {
    const scanParams = {
      vaultUrl: azureVaultUrl,
      include: { secrets: true, certificates: true, keys: true },
      filterRules: sanitizeFilterRules(filterRules),
    };
    if (autoSyncManageMode && !replacingCredentials) {
      return { credentials: {}, scanParams };
    }
    const credentials = buildAzureInventoryCredentials({
      vaultUrl: azureVaultUrl,
      authMethod: azureAuthMethod,
      token: azureToken,
      tenantId: azureTenantId,
      clientId: azureClientId,
      clientSecret: azureClientSecret,
    });
    return { credentials, scanParams };
  };
  const { beginScanVerification, completeScanVerification, isScanCurrent } =
    useScanVerification({
      identity: {
        workspaceId,
        scanContext,
        payload: getCredentials(),
        filterRules,
      },
      provider: 'azure',
      onScanSuccess,
      onScanInvalidated: () => {
        setPreviewReady(false);
        setIsScanning(false);
        setAzureItems([]);
        setAzureSummary([]);
        setFilterSummary(null);
        setSelectedRowsAzure(new Set());
        setAzureDuplicates(new Set());
        setLastScanId(null);
        onScanInvalidated?.();
      },
    });

  React.useImperativeHandle(ref, () => ({
    importSelected: importAzureSelected,
    getSelectedCount: () => (previewReady ? selectedRowsAzure.size : 0),
    validateReplacement: () =>
      azureReplacementAuthError({
        replacing: replacingCredentials,
        requireVaultUrl: true,
        vaultUrl: azureVaultUrl,
        authMethod: azureAuthMethod,
        token: azureToken,
        tenantId: azureTenantId,
        clientId: azureClientId,
        clientSecret: azureClientSecret,
      }),
    resetReplacement: () => {
      setReplacingCredentials(false);
      setPersistedAzureVaultUrl(azureVaultUrl);
      clearAzureAuthFields();
    },
    getCredentials,
  }));

  return (
    <VStack align='stretch' spacing={3}>
      {!autoSyncManageMode ? (
        <Box>
          <Text fontSize='sm' color={helpTextColor}>
            <strong>Scope:</strong> Scans Azure Key Vault for secrets,
            certificates, and keys. <br />
            <strong>Access:</strong> Inventory uses list metadata only, so Key
            Vault Reader is enough. <br />
            <strong>Credentials:</strong> Pasted tokens and Entra app client
            credentials are stored encrypted if auto-sync is enabled.
          </Text>
          {hideDocs ? null : (
            <LearnMorePanel
              variant='compact'
              mt={2}
              links={[
                {
                  label: 'Importing from Azure Key Vault',
                  url: IMPORT_DOCS.azureKeyVault,
                },
              ]}
            />
          )}
        </Box>
      ) : null}
      <HStack spacing={3} align='flex-end' flexWrap='wrap'>
        <Box minW={{ base: 'full', sm: '320px' }}>
          <Text fontSize='sm' mb={1}>
            Key Vault URL
          </Text>
          <Input
            placeholder='https://my-vault.vault.azure.net'
            value={azureVaultUrl}
            onChange={e => setAzureVaultUrl(e.target.value)}
            isDisabled={azureVaultUrlLocked(
              autoSyncManageMode,
              replacingCredentials
            )}
          />
        </Box>
        {!autoSyncManageMode ? (
          <Button
            colorScheme='blue'
            onClick={doAzureScan}
            isLoading={isScanning}
          >
            Scan
          </Button>
        ) : null}
      </HStack>
      <AzureInventoryAuthFields
        audienceHint={{
          prefix: 'Get a vault token from Azure CLI:',
          command:
            'az account get-access-token --resource https://vault.azure.net',
        }}
        tokenPlaceholder={autoSyncTokenPlaceholder || 'Paste token'}
        helpTextColor={helpTextColor}
        authMethod={azureAuthMethod}
        onAuthMethodChange={setAzureAuthMethod}
        token={azureToken}
        onTokenChange={setAzureToken}
        tenantId={azureTenantId}
        onTenantIdChange={setAzureTenantId}
        clientId={azureClientId}
        onClientIdChange={setAzureClientId}
        clientSecret={azureClientSecret}
        onClientSecretChange={setAzureClientSecret}
        showSecret={showSecret}
        onToggleSecret={() => setShowSecret(v => !v)}
        autoSyncManageMode={autoSyncManageMode}
        replacingCredentials={replacingCredentials}
        onStartReplace={() => setReplacingCredentials(true)}
        onCancelReplace={() => {
          setReplacingCredentials(false);
          setAzureVaultUrl(persistedAzureVaultUrl);
          clearAzureAuthFields();
        }}
      />
      <FilterRulesEditor
        rules={filterRules}
        onChange={setFilterRules}
        borderColor={borderColor}
        helpTextColor={helpTextColor}
      />
      <FilterRulesSummary summary={filterSummary} />
      {errorContent}
      <Box border='1px solid' borderColor={borderColor} borderRadius='md' p={3}>
        <VStack align='stretch' spacing={2}>
          <Checkbox
            isChecked={cleanupObsolete}
            onChange={e => setCleanupObsolete(e.target.checked)}
            size='sm'
            colorScheme='red'
            isDisabled={!lastScanId}
          >
            Remove previously imported items missing from this scan, including
            items excluded by filters
          </Checkbox>
          {!lastScanId ? (
            <Text fontSize='xs' color={helpTextColor} pl={6}>
              Run a scan first; cleanup is driven by the backend's record of
              what that scan covered.
            </Text>
          ) : azureSummary.some(s => s.complete === false) ? (
            <Text
              fontSize='sm'
              color='orange.400'
              pl={6}
              role='alert'
              p={3}
              borderWidth='1px'
              borderRadius='md'
              _light={{ color: 'orange.800', bg: 'orange.50' }}
              _dark={{ color: 'orange.100', bg: 'orange.900' }}
            >
              <strong>Incomplete scan:</strong> Some item types did not finish.
              See errors below. Cleanup affects only fully scanned secrets,
              certificates, and keys; incomplete or failed types are excluded.
            </Text>
          ) : null}
          {cleanupObsolete ? (
            <Text
              fontSize='sm'
              color='red.400'
              pl={6}
              role='alert'
              p={3}
              borderWidth='1px'
              borderRadius='md'
              _light={{ color: 'red.800', bg: 'red.50' }}
              _dark={{ color: 'red.100', bg: 'red.900' }}
            >
              <strong>Permanent deletion:</strong> Permanently deletes
              previously imported Key Vault secrets, certificates, and keys
              missing from this scan, regardless of selections below. Incomplete
              types are excluded. This cannot be undone.
            </Text>
          ) : null}
        </VStack>
      </Box>
      {!autoSyncManageMode && azureSummary.length > 0 && (
        <Box
          border='1px solid'
          borderColor={borderColor}
          borderRadius='md'
          p={3}
        >
          <VStack align='stretch' spacing={2}>
            {azureSummary.map((s, i) => (
              <HStack key={i} justify='space-between'>
                <Text fontSize='sm'>{s.type}</Text>
                {s.error ? (
                  <Badge colorScheme='red'>{s.error}</Badge>
                ) : (
                  <Badge colorScheme='green'>found {s.found}</Badge>
                )}
              </HStack>
            ))}
          </VStack>
        </Box>
      )}
      {!autoSyncManageMode && azureItems.length > 0 && (
        <>
          <IntegrationImportTable
            items={azureItems}
            selectedRows={selectedRowsAzure}
            onToggleRow={i =>
              setSelectedRowsAzure(prev => {
                const n = new Set(prev);
                n.has(i) ? n.delete(i) : n.add(i);
                return n;
              })
            }
            onToggleAll={() => {
              if (selectedRowsAzure.size === azureItems.length) {
                setSelectedRowsAzure(new Set());
              } else {
                setSelectedRowsAzure(new Set(azureItems.map((_, i) => i)));
              }
            }}
            borderColor={borderColor}
            getDetailsForItem={getAzureItemDetails}
            onUpdateItem={updateAzureItem}
            duplicateIndices={azureDuplicates}
          />
          <BulkIntegrationAssignment
            selectedCount={selectedRowsAzure.size}
            section={bulkSection}
            onSectionChange={setBulkSection}
            contactGroupIds={bulkContactGroupIds}
            onContactGroupChange={setBulkContactGroupIds}
            contactGroups={contactGroups}
            borderColor={borderColor}
          />
        </>
      )}
    </VStack>
  );
});

export default ImportAzureForm;
