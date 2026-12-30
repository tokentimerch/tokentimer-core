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
  InputGroup,
  InputRightElement,
  IconButton,
} from '@chakra-ui/react';
import { FiEye, FiEyeOff } from 'react-icons/fi';
import { githubAPI, integrationAPI, formatDate } from '../../utils/apiClient';
import { logger } from '../../utils/logger';
import { IMPORT_DOCS } from '../../utils/docsUrls';
import LearnMorePanel from '../LearnMorePanel';
import IntegrationImportTable from '../IntegrationImportTable';
import BulkIntegrationAssignment from '../BulkIntegrationAssignment';
import {
  canonicalContactGroupFields,
  contactGroupFieldsForImportDefaults,
} from '../../utils/contactGroupAssignment.js';
import FilterRulesEditor, { sanitizeFilterRules } from '../FilterRulesEditor';

function getGitHubItemDetails(item) {
  const details = [];
  if (item.repository) {
    details.push({ label: 'Repository', value: item.repository });
  } else {
    details.push({
      label: 'Level',
      value: 'User-level',
      badge: true,
      badgeColor: 'purple',
    });
  }
  if (item.scopes && item.scopes.length > 0) {
    const scopes = Array.isArray(item.scopes)
      ? item.scopes.join(', ')
      : item.scopes;
    details.push({ label: 'Scopes', value: scopes, maxLines: 2 });
  }
  if (item.last_used_at) {
    details.push({ label: 'Last Used', value: formatDate(item.last_used_at) });
  }
  if (item.created_at) {
    details.push({ label: 'Created', value: formatDate(item.created_at) });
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

const ImportGitHubForm = React.forwardRef(function ImportGitHubForm(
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
    updateQuotaFromResponse,
    refreshIntegrationQuota,
    isQuotaExceededError,
    formatQuotaError,
    extractQuotaFromError,
    contactGroups,
    onSelectionChange,
    afterFilterRules = null,
    autoSyncManageMode = false,
    initialScanParams = null,
    initialFilterRules = null,
    initialCleanupObsolete = null,
  },
  ref
) {
  const [githubBaseUrl, setGithubBaseUrl] = React.useState(() => {
    try {
      return (
        localStorage.getItem('tt_github_baseurl') || 'https://api.github.com'
      );
    } catch (_) {
      return 'https://api.github.com';
    }
  });
  const [githubToken, setGithubToken] = React.useState('');
  const [githubItems, setGithubItems] = React.useState([]);
  const [githubSummary, setGithubSummary] = React.useState([]);
  const [githubIncludeTokens, setGithubIncludeTokens] = React.useState(true);
  const [githubIncludeSSHKeys, setGithubIncludeSSHKeys] = React.useState(false);
  const [githubIncludeDeployKeys, setGithubIncludeDeployKeys] =
    React.useState(true);
  const [githubIncludeSecrets, setGithubIncludeSecrets] = React.useState(true);
  const [selectedRowsGithub, setSelectedRowsGithub] = React.useState(new Set());
  const [githubDuplicates, setGithubDuplicates] = React.useState(new Set());
  const [isScanning, setIsScanning] = React.useState(false);
  const [showSecret, setShowSecret] = React.useState(false);
  const [bulkSection, setBulkSection] = React.useState('');
  const [bulkContactGroupIds, setBulkContactGroupIds] = React.useState([]);
  const [filterRules, setFilterRules] = React.useState([]);
  const [filterSummary, setFilterSummary] = React.useState(null);
  const [cleanupObsolete, setCleanupObsolete] = React.useState(false);
  // The backend-authoritative scan record cleanup is driven from; the
  // backend (not this form) decides which sub-scopes are safe to clean.
  const [lastScanId, setLastScanId] = React.useState(null);
  const [previewReady, setPreviewReady] = React.useState(false);

  // Restore persisted rules from auto-sync scan_params
  React.useEffect(() => {
    if (Array.isArray(initialFilterRules)) {
      setFilterRules(initialFilterRules);
    }
  }, [initialFilterRules]);

  // Restore base URL and include flags saved with the auto-sync config so
  // reopening the modal shows the configured values instead of the defaults
  // (the token itself is never returned by the API and stays blank).
  React.useEffect(() => {
    if (!initialScanParams) return;
    const sp = initialScanParams;
    if (sp.baseUrl) setGithubBaseUrl(sp.baseUrl);
    const inc = sp.include;
    if (!inc) return;
    if (typeof inc.tokens === 'boolean') setGithubIncludeTokens(inc.tokens);
    if (typeof inc.sshKeys === 'boolean') setGithubIncludeSSHKeys(inc.sshKeys);
    if (typeof inc.deployKeys === 'boolean')
      setGithubIncludeDeployKeys(inc.deployKeys);
    if (typeof inc.secrets === 'boolean') setGithubIncludeSecrets(inc.secrets);
  }, [initialScanParams]);

  React.useEffect(() => {
    if (typeof initialCleanupObsolete === 'boolean') {
      setCleanupObsolete(initialCleanupObsolete);
    }
  }, [initialCleanupObsolete]);

  React.useEffect(() => {
    onSelectionChange && onSelectionChange(selectedRowsGithub.size);
  }, [selectedRowsGithub.size, onSelectionChange]);

  const doGithubScan = async () => {
    const scanTicket = beginScanVerification();
    if (!workspaceId) {
      onError && onError('Please select a workspace first.');
      return;
    }
    if (!githubBaseUrl || !githubBaseUrl.trim()) {
      onError && onError('GitHub URL is required');
      return;
    }
    if (!githubToken || !githubToken.trim()) {
      onError && onError('GitHub token is required');
      return;
    }

    onError && onError(null);
    setIsScanning(true);
    setGithubItems([]);
    setGithubSummary([]);
    setFilterSummary(null);
    try {
      const res = await githubAPI.scan({
        workspaceId,
        baseUrl: githubBaseUrl,
        token: githubToken,
        maxItems: 2000,
        include: {
          tokens: githubIncludeTokens,
          sshKeys: githubIncludeSSHKeys,
          deployKeys: githubIncludeDeployKeys,
          secrets: githubIncludeSecrets,
        },
        filterRules: sanitizeFilterRules(filterRules),
      });
      if (!isScanCurrent(scanTicket)) return;
      const items = Array.isArray(res?.items) ? res.items : [];
      setGithubItems(items);
      setGithubSummary(Array.isArray(res?.summary) ? res.summary : []);
      setFilterSummary(res?.filterSummary || null);
      setLastScanId(res?.scan_id || null);
      try {
        localStorage.setItem('tt_github_baseurl', githubBaseUrl);
      } catch (_) {}

      if (updateQuotaFromResponse && !updateQuotaFromResponse(res)) {
        if (refreshIntegrationQuota) await refreshIntegrationQuota();
      }

      const dups = await checkDuplicatesForItems(items, workspaceId);
      if (!isScanCurrent(scanTicket)) return;
      setGithubDuplicates(dups);
      completeScanVerification(scanTicket);
    } catch (e) {
      if (!isScanCurrent(scanTicket)) return;
      setGithubItems([]);
      setGithubSummary([]);
      setFilterSummary(null);
      setLastScanId(null);
      if (isQuotaExceededError && isQuotaExceededError(e)) {
        onError && onError(formatQuotaError ? formatQuotaError(e) : e?.message);
      } else {
        onError && onError(e?.message || 'GitHub scan failed');
      }
      if (extractQuotaFromError && !extractQuotaFromError(e)) {
        if (refreshIntegrationQuota) await refreshIntegrationQuota();
      }
    } finally {
      if (isScanCurrent(scanTicket)) setIsScanning(false);
    }
  };

  const updateGithubItem = (index, updates) => {
    setGithubItems(prev => {
      const updated = [...prev];
      updated[index] = { ...updated[index], ...updates };
      return updated;
    });
  };

  // One-click "exclude this token": appends an exact-match exclude rule and
  // drops the row from the current preview.
  const excludeGithubItem = index => {
    const item = githubItems[index];
    if (!item || !item.name) return;
    setFilterRules(prev => [
      ...prev,
      {
        action: 'exclude',
        matchType: 'exact',
        field: 'name',
        value: item.name,
      },
    ]);
    setGithubItems(prev => prev.filter((_, i) => i !== index));
    setSelectedRowsGithub(prev => {
      const next = new Set();
      prev.forEach(i => {
        if (i === index) return;
        next.add(i > index ? i - 1 : i);
      });
      return next;
    });
    setFilterSummary(prev =>
      prev
        ? {
            matchedCount: Math.max(0, (prev.matchedCount || 0) - 1),
            excludedCount: (prev.excludedCount || 0) + 1,
          }
        : { matchedCount: githubItems.length - 1, excludedCount: 1 }
    );
  };

  const importGithubSelected = async ({
    onComplete = onImportComplete,
    onFailure = onError,
  } = {}) => {
    if (!previewReady || isScanning) {
      onFailure?.('Run a scan with the current settings before importing.');
      return;
    }
    try {
      const selected = githubItems
        .filter((_, i) => selectedRowsGithub.has(i))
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
                provider: 'github',
                scanId: lastScanId,
              }
            : undefined,
      });
      onComplete?.(result);
    } catch (e) {
      onFailure?.(e?.message || 'GitHub import failed');
    }
  };

  const getCredentials = () => ({
    credentials: {
      baseUrl: githubBaseUrl || 'https://api.github.com',
      token: githubToken,
    },
    scanParams: {
      baseUrl: githubBaseUrl || 'https://api.github.com',
      include: {
        tokens: githubIncludeTokens,
        sshKeys: githubIncludeSSHKeys,
        deployKeys: githubIncludeDeployKeys,
        secrets: githubIncludeSecrets,
      },
      filterRules: sanitizeFilterRules(filterRules),
      cleanupObsolete,
    },
  });
  const { beginScanVerification, completeScanVerification, isScanCurrent } =
    useScanVerification({
      identity: {
        workspaceId,
        scanContext,
        filterRules,
        payload: getCredentials(),
        rawBaseUrl: githubBaseUrl,
      },
      provider: 'github',
      onScanSuccess: provider => {
        setPreviewReady(true);
        onScanSuccess?.(provider);
      },
      onScanInvalidated: () => {
        setPreviewReady(false);
        setIsScanning(false);
        setGithubItems([]);
        setGithubSummary([]);
        setFilterSummary(null);
        setSelectedRowsGithub(new Set());
        setGithubDuplicates(new Set());
        setLastScanId(null);
        onScanInvalidated?.();
      },
    });

  React.useImperativeHandle(ref, () => ({
    importSelected: importGithubSelected,
    getSelectedCount: () => selectedRowsGithub.size,
    getContactGroupIds: () => bulkContactGroupIds,
    getCredentials,
  }));

  return (
    <VStack align='stretch' spacing={3}>
      {!autoSyncManageMode ? (
        <Box>
          <Text fontSize='sm' color={helpTextColor}>
            Scans GitHub for tokens, secrets, SSH keys or deploy tokens. The
            read-only PAT is used for scanning and stored encrypted if auto-sync
            is enabled.
          </Text>
          {hideDocs ? null : (
            <LearnMorePanel
              variant='compact'
              mt={2}
              links={[
                { label: 'Importing from GitHub', url: IMPORT_DOCS.github },
              ]}
            />
          )}
        </Box>
      ) : null}
      <HStack spacing={3} align='flex-end' flexWrap='wrap'>
        <Box minW={{ base: 'full', sm: '280px' }}>
          <Text fontSize='sm' mb={1}>
            GitHub URL (leave default for GitHub.com)
          </Text>
          <Input
            placeholder='https://api.github.com'
            value={githubBaseUrl}
            onChange={e => setGithubBaseUrl(e.target.value)}
          />
        </Box>
        <Box minW={{ base: 'full', sm: '320px' }}>
          <Text fontSize='sm' mb={1}>
            Personal Access Token (repo scope)
          </Text>
          <InputGroup>
            <Input
              type={showSecret ? 'text' : 'password'}
              placeholder={autoSyncTokenPlaceholder || 'Paste token'}
              value={githubToken}
              onChange={e => setGithubToken(e.target.value)}
            />
            <InputRightElement>
              <IconButton
                size='xs'
                variant='ghost'
                icon={showSecret ? <FiEyeOff /> : <FiEye />}
                onClick={() => setShowSecret(!showSecret)}
                aria-label={showSecret ? 'Hide' : 'Show'}
              />
            </InputRightElement>
          </InputGroup>
        </Box>
        {!autoSyncManageMode ? (
          <Button
            colorScheme='blue'
            onClick={doGithubScan}
            isLoading={isScanning}
            loadingText='Scanning...'
          >
            Scan
          </Button>
        ) : null}
      </HStack>
      {errorContent}
      <Box border='1px solid' borderColor={borderColor} borderRadius='md' p={3}>
        <Text fontSize='sm' fontWeight='medium' mb={3}>
          {autoSyncManageMode ? 'Sync filters' : 'Scan Filters'}
        </Text>
        <VStack align='stretch' spacing={2}>
          <Checkbox
            isChecked={githubIncludeTokens}
            onChange={e => setGithubIncludeTokens(e.target.checked)}
            size='sm'
          >
            Personal Access Tokens
          </Checkbox>
          <Checkbox
            isChecked={githubIncludeSSHKeys}
            onChange={e => setGithubIncludeSSHKeys(e.target.checked)}
            size='sm'
          >
            SSH Authentication Keys (user only)
          </Checkbox>
          <Checkbox
            isChecked={githubIncludeDeployKeys}
            onChange={e => setGithubIncludeDeployKeys(e.target.checked)}
            size='sm'
          >
            Deploy Keys (repository)
          </Checkbox>
          <Checkbox
            isChecked={githubIncludeSecrets}
            onChange={e => setGithubIncludeSecrets(e.target.checked)}
            size='sm'
          >
            Repository Secrets
          </Checkbox>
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
          ) : githubSummary.some(s => s.complete === false) ? (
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
              <strong>Incomplete scan:</strong> Some item types or scopes did
              not finish. Cleanup excludes an item type if any required scope
              failed or was incomplete.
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
              previously imported tokens missing from this scan, regardless of
              selections below. Only fully scanned item types are eligible. This
              cannot be undone.
            </Text>
          ) : null}
        </VStack>
      </Box>
      <FilterRulesEditor
        rules={filterRules}
        onChange={setFilterRules}
        borderColor={borderColor}
        helpTextColor={helpTextColor}
      />
      {afterFilterRules}
      {!autoSyncManageMode && filterSummary ? (
        <HStack spacing={2}>
          <Badge colorScheme='green'>
            {filterSummary.matchedCount} matched
          </Badge>
          <Badge colorScheme='red'>
            {filterSummary.excludedCount} excluded by rules
          </Badge>
        </HStack>
      ) : null}
      {!autoSyncManageMode && githubSummary.length > 0 && (
        <Box
          border='1px solid'
          borderColor={borderColor}
          borderRadius='md'
          p={3}
        >
          <VStack align='stretch' spacing={2}>
            {githubSummary.map((s, i) => (
              <HStack key={i} justify='space-between'>
                <Text fontSize='sm'>{s.type}</Text>
                {s.error ? (
                  <Badge colorScheme='red'>{s.error}</Badge>
                ) : s.note ? (
                  <Badge colorScheme='yellow'>{s.note}</Badge>
                ) : (
                  <Badge colorScheme='green'>found {s.found}</Badge>
                )}
              </HStack>
            ))}
          </VStack>
        </Box>
      )}
      {!autoSyncManageMode && githubItems.length > 0 && (
        <>
          <IntegrationImportTable
            items={githubItems}
            selectedRows={selectedRowsGithub}
            onToggleRow={i =>
              setSelectedRowsGithub(prev => {
                const n = new Set(prev);
                n.has(i) ? n.delete(i) : n.add(i);
                return n;
              })
            }
            onToggleAll={() => {
              if (selectedRowsGithub.size === githubItems.length) {
                setSelectedRowsGithub(new Set());
              } else {
                setSelectedRowsGithub(new Set(githubItems.map((_, i) => i)));
              }
            }}
            borderColor={borderColor}
            getDetailsForItem={getGitHubItemDetails}
            onUpdateItem={updateGithubItem}
            duplicateIndices={githubDuplicates}
            onExcludeItem={excludeGithubItem}
          />
          <BulkIntegrationAssignment
            selectedCount={selectedRowsGithub.size}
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

export default ImportGitHubForm;
