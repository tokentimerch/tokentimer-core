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
import { gitlabAPI, integrationAPI, formatDate } from '../../utils/apiClient';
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

function getGitLabItemDetails(item) {
  const details = [];
  if (item.project_name) {
    details.push({ label: 'Project', value: item.project_name });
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

const ImportGitLabForm = React.forwardRef(function ImportGitLabForm(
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
    onCleanupOnlyChange,
    afterFilterRules = null,
    autoSyncManageMode = false,
    initialScanParams = null,
    initialFilterRules = null,
    initialCleanupObsolete = null,
  },
  ref
) {
  const [gitlabBaseUrl, setGitlabBaseUrl] = React.useState(() => {
    try {
      return localStorage.getItem('tt_gitlab_baseurl') || 'https://gitlab.com';
    } catch (_) {
      return 'https://gitlab.com';
    }
  });
  const [gitlabToken, setGitlabToken] = React.useState('');
  const [gitlabItems, setGitlabItems] = React.useState([]);
  const [gitlabSummary, setGitlabSummary] = React.useState([]);
  const [gitlabIncludePATs, setGitlabIncludePATs] = React.useState(true);
  const [gitlabIncludeProjectTokens, setGitlabIncludeProjectTokens] =
    React.useState(true);
  const [gitlabIncludeGroupTokens, setGitlabIncludeGroupTokens] =
    React.useState(true);
  const [gitlabIncludeDeployTokens, setGitlabIncludeDeployTokens] =
    React.useState(true);
  const [gitlabIncludeTriggerTokens, setGitlabIncludeTriggerTokens] =
    React.useState(false);
  const [gitlabIncludeSSHKeys, setGitlabIncludeSSHKeys] = React.useState(false);
  const [gitlabExcludeUserPATs, setGitlabExcludeUserPATs] =
    React.useState(true);
  const [gitlabIncludeExpired, setGitlabIncludeExpired] = React.useState(false);
  const [gitlabIncludeRevoked, setGitlabIncludeRevoked] = React.useState(false);
  const [selectedRowsGitlab, setSelectedRowsGitlab] = React.useState(new Set());
  const [gitlabDuplicates, setGitlabDuplicates] = React.useState(new Set());
  const [isScanning, setIsScanning] = React.useState(false);
  const [showSecret, setShowSecret] = React.useState(false);
  const [bulkSection, setBulkSection] = React.useState('');
  const [bulkContactGroupIds, setBulkContactGroupIds] = React.useState([]);
  const [filterRules, setFilterRules] = React.useState([]);
  const [filterSummary, setFilterSummary] = React.useState(null);
  const [cleanupObsolete, setCleanupObsolete] = React.useState(false);
  // The backend-authoritative scan record cleanup is driven from.
  const [lastScanId, setLastScanId] = React.useState(null);
  const [cleanupEligible, setCleanupEligible] = React.useState(false);
  const [previewReady, setPreviewReady] = React.useState(false);
  const canRunCleanupOnly =
    !autoSyncManageMode &&
    previewReady &&
    !isScanning &&
    cleanupObsolete &&
    !gitlabIncludeRevoked &&
    lastScanId !== null &&
    cleanupEligible &&
    gitlabItems.length === 0;

  // Restore persisted rules from auto-sync scan_params
  React.useEffect(() => {
    if (Array.isArray(initialFilterRules)) {
      setFilterRules(initialFilterRules);
    }
  }, [initialFilterRules]);

  // Restore base URL and scan filters saved with the auto-sync config so
  // reopening the modal shows the configured values instead of the defaults
  // (the token itself is never returned by the API and stays blank).
  React.useEffect(() => {
    if (!initialScanParams) return;
    const sp = initialScanParams;
    if (sp.baseUrl) setGitlabBaseUrl(sp.baseUrl);
    const f = sp.filters;
    if (!f) return;
    if (typeof f.includePATs === 'boolean') setGitlabIncludePATs(f.includePATs);
    if (typeof f.includeProjectTokens === 'boolean')
      setGitlabIncludeProjectTokens(f.includeProjectTokens);
    if (typeof f.includeGroupTokens === 'boolean')
      setGitlabIncludeGroupTokens(f.includeGroupTokens);
    if (typeof f.includeDeployTokens === 'boolean')
      setGitlabIncludeDeployTokens(f.includeDeployTokens);
    if (typeof f.includeTriggerTokens === 'boolean')
      setGitlabIncludeTriggerTokens(f.includeTriggerTokens);
    if (typeof f.includeSSHKeys === 'boolean')
      setGitlabIncludeSSHKeys(f.includeSSHKeys);
    if (typeof f.excludeUserPATs === 'boolean')
      setGitlabExcludeUserPATs(f.excludeUserPATs);
    if (typeof f.includeExpired === 'boolean')
      setGitlabIncludeExpired(f.includeExpired);
    if (typeof f.includeRevoked === 'boolean')
      setGitlabIncludeRevoked(f.includeRevoked);
  }, [initialScanParams]);

  React.useEffect(() => {
    if (typeof initialCleanupObsolete === 'boolean') {
      setCleanupObsolete(initialCleanupObsolete);
    }
  }, [initialCleanupObsolete]);

  React.useEffect(() => {
    if (cleanupObsolete && gitlabIncludeRevoked) {
      setGitlabIncludeRevoked(false);
    }
  }, [cleanupObsolete, gitlabIncludeRevoked]);

  React.useEffect(() => {
    onSelectionChange && onSelectionChange(selectedRowsGitlab.size);
  }, [selectedRowsGitlab.size, onSelectionChange]);

  React.useEffect(() => {
    onCleanupOnlyChange?.(canRunCleanupOnly);
  }, [canRunCleanupOnly, onCleanupOnlyChange]);

  const doGitlabScan = async () => {
    const scanTicket = beginScanVerification();
    const autoSyncTicket = beginAutoSyncVerification();
    if (!workspaceId) {
      onError && onError('Please select a workspace first.');
      return;
    }

    if (!gitlabBaseUrl || !gitlabBaseUrl.trim()) {
      onError && onError('GitLab URL is required');
      return;
    }
    if (!gitlabToken || !gitlabToken.trim()) {
      onError && onError('GitLab token is required');
      return;
    }

    onError && onError(null);
    setIsScanning(true);
    setGitlabItems([]);
    setGitlabSummary([]);
    setFilterSummary(null);
    try {
      const res = await gitlabAPI.scan({
        workspaceId,
        baseUrl: gitlabBaseUrl,
        token: gitlabToken,
        maxItems: 2000,
        filters: {
          includePATs: gitlabIncludePATs,
          includeProjectTokens: gitlabIncludeProjectTokens,
          includeGroupTokens: gitlabIncludeGroupTokens,
          includeDeployTokens: gitlabIncludeDeployTokens,
          includeTriggerTokens: gitlabIncludeTriggerTokens,
          includeSSHKeys: gitlabIncludeSSHKeys,
          excludeUserPATs: gitlabExcludeUserPATs,
          includeExpired: gitlabIncludeExpired,
          includeRevoked: gitlabIncludeRevoked,
        },
        filterRules: sanitizeFilterRules(filterRules),
      });
      if (!isScanCurrent(scanTicket)) return;
      const items = Array.isArray(res?.items) ? res.items : [];
      setGitlabItems(items);
      setGitlabSummary(Array.isArray(res?.summary) ? res.summary : []);
      setFilterSummary(res?.filterSummary || null);
      setLastScanId(res?.scan_id || null);
      setCleanupEligible(res?.cleanupEligible === true);
      try {
        localStorage.setItem('tt_gitlab_baseurl', gitlabBaseUrl);
      } catch (_) {}

      if (updateQuotaFromResponse && !updateQuotaFromResponse(res)) {
        if (refreshIntegrationQuota) await refreshIntegrationQuota();
      }

      const dups = await checkDuplicatesForItems(items, workspaceId);
      if (!isScanCurrent(scanTicket)) return;
      setGitlabDuplicates(dups);
      completeScanVerification(scanTicket);
      completeAutoSyncVerification(autoSyncTicket);
    } catch (e) {
      if (!isScanCurrent(scanTicket)) return;
      setGitlabItems([]);
      setGitlabSummary([]);
      setFilterSummary(null);
      setLastScanId(null);
      setCleanupEligible(false);
      if (isQuotaExceededError && isQuotaExceededError(e)) {
        onError && onError(formatQuotaError ? formatQuotaError(e) : e?.message);
      } else {
        onError && onError(e?.message || 'GitLab scan failed');
      }
      if (extractQuotaFromError && !extractQuotaFromError(e)) {
        if (refreshIntegrationQuota) await refreshIntegrationQuota();
      }
    } finally {
      if (isScanCurrent(scanTicket)) setIsScanning(false);
    }
  };

  const updateGitlabItem = (index, updates) => {
    setGitlabItems(prev => {
      const updated = [...prev];
      updated[index] = { ...updated[index], ...updates };
      return updated;
    });
  };

  // One-click "exclude this token": appends an exact-match exclude rule and
  // drops the row from the current preview.
  const excludeGitlabItem = index => {
    const item = gitlabItems[index];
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
    setGitlabItems(prev => prev.filter((_, i) => i !== index));
    setSelectedRowsGitlab(prev => {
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
        : { matchedCount: gitlabItems.length - 1, excludedCount: 1 }
    );
  };

  const importGitlabSelected = async ({
    onComplete = onImportComplete,
    onFailure = onError,
  } = {}) => {
    if (!previewReady || isScanning) {
      onFailure?.('Run a scan with the current settings before importing.');
      return;
    }
    try {
      const selected = gitlabItems
        .filter((_, i) => selectedRowsGitlab.has(i))
        .map(item => ({
          ...item,
          section: bulkSection || item.section || null,
          ...canonicalContactGroupFields(bulkContactGroupIds),
        }));
      if (selected.length === 0 && !canRunCleanupOnly) {
        onFailure?.(
          'Select items to import or enable cleanup for an eligible empty scan.'
        );
        return;
      }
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
                provider: 'gitlab',
                scanId: lastScanId,
              }
            : undefined,
      });
      onComplete?.(result);
    } catch (e) {
      onFailure?.(e?.message || 'GitLab import failed');
    }
  };

  const getCredentials = ({ includeCleanup = true } = {}) => ({
    credentials: {
      baseUrl: gitlabBaseUrl || 'https://gitlab.com',
      token: gitlabToken,
    },
    scanParams: {
      baseUrl: gitlabBaseUrl || 'https://gitlab.com',
      include: { tokens: true, keys: true },
      filters: {
        includePATs: gitlabIncludePATs,
        includeProjectTokens: gitlabIncludeProjectTokens,
        includeGroupTokens: gitlabIncludeGroupTokens,
        includeDeployTokens: gitlabIncludeDeployTokens,
        includeTriggerTokens: gitlabIncludeTriggerTokens,
        includeSSHKeys: gitlabIncludeSSHKeys,
        excludeUserPATs: gitlabExcludeUserPATs,
        includeExpired: gitlabIncludeExpired,
        includeRevoked: gitlabIncludeRevoked,
      },
      filterRules: sanitizeFilterRules(filterRules),
      ...(includeCleanup ? { cleanupObsolete } : {}),
    },
  });
  const { beginScanVerification, completeScanVerification, isScanCurrent } =
    useScanVerification({
      identity: {
        workspaceId,
        scanContext,
        filterRules,
        payload: getCredentials({ includeCleanup: false }),
        rawBaseUrl: gitlabBaseUrl,
      },
      provider: 'gitlab',
      onScanSuccess: () => {
        setPreviewReady(true);
      },
      onScanInvalidated: () => {
        setPreviewReady(false);
        setIsScanning(false);
        setGitlabItems([]);
        setGitlabSummary([]);
        setFilterSummary(null);
        setSelectedRowsGitlab(new Set());
        setGitlabDuplicates(new Set());
        setLastScanId(null);
        setCleanupEligible(false);
      },
    });

  // Auto-sync approval includes the cleanup choice, while manual cleanup can
  // opt in after a completed scan without discarding its eligible scope.
  const {
    beginScanVerification: beginAutoSyncVerification,
    completeScanVerification: completeAutoSyncVerification,
  } = useScanVerification({
    identity: {
      workspaceId,
      scanContext,
      filterRules,
      payload: getCredentials(),
      rawBaseUrl: gitlabBaseUrl,
    },
    provider: 'gitlab',
    onScanSuccess,
    onScanInvalidated,
  });

  React.useImperativeHandle(ref, () => ({
    importSelected: importGitlabSelected,
    getSelectedCount: () => selectedRowsGitlab.size,
    getContactGroupIds: () => bulkContactGroupIds,
    getCredentials,
  }));

  return (
    <VStack align='stretch' spacing={3}>
      {!autoSyncManageMode ? (
        <Box>
          <Text fontSize='sm' color={helpTextColor}>
            Scans GitLab for Personal Access Tokens, Project Access Tokens,
            Deploy Tokens, and SSH Keys. Token is used for scanning and stored
            encrypted if auto-sync is enabled.
          </Text>
          {hideDocs ? null : (
            <LearnMorePanel
              variant='compact'
              mt={2}
              links={[
                { label: 'Importing from GitLab', url: IMPORT_DOCS.gitlab },
              ]}
            />
          )}
        </Box>
      ) : null}
      <HStack spacing={3} align='flex-end' flexWrap='wrap'>
        <Box minW={{ base: 'full', sm: '280px' }} flex='1'>
          <Text fontSize='sm' mb={1}>
            GitLab URL
          </Text>
          <Input
            placeholder='https://gitlab.com'
            value={gitlabBaseUrl}
            onChange={e => setGitlabBaseUrl(e.target.value)}
          />
        </Box>
        <Box minW={{ base: 'full', sm: '280px' }} flex='1'>
          <Text fontSize='sm' mb={1}>
            Personal access token
          </Text>
          <InputGroup>
            <Input
              type={showSecret ? 'text' : 'password'}
              placeholder={autoSyncTokenPlaceholder || 'Paste token (read_api)'}
              value={gitlabToken}
              onChange={e => setGitlabToken(e.target.value)}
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
            onClick={doGitlabScan}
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
        <VStack align='stretch' spacing={3}>
          <Box>
            <Text
              fontSize='xs'
              fontWeight='medium'
              mb={2}
              color={helpTextColor}
            >
              Token Types
            </Text>
            <VStack align='stretch' spacing={1.5}>
              <Checkbox
                isChecked={gitlabIncludePATs}
                onChange={e => setGitlabIncludePATs(e.target.checked)}
                size='sm'
              >
                Personal Access Tokens
              </Checkbox>
              <Checkbox
                isChecked={gitlabIncludeProjectTokens}
                onChange={e => setGitlabIncludeProjectTokens(e.target.checked)}
                size='sm'
              >
                Project Access Tokens
              </Checkbox>
              <Checkbox
                isChecked={gitlabIncludeGroupTokens}
                onChange={e => setGitlabIncludeGroupTokens(e.target.checked)}
                size='sm'
              >
                Group Access Tokens
              </Checkbox>
              <Checkbox
                isChecked={gitlabIncludeDeployTokens}
                onChange={e => setGitlabIncludeDeployTokens(e.target.checked)}
                size='sm'
              >
                Deploy Tokens
              </Checkbox>
              <Checkbox
                isChecked={gitlabIncludeTriggerTokens}
                onChange={e => setGitlabIncludeTriggerTokens(e.target.checked)}
                size='sm'
              >
                Pipeline Trigger Tokens
              </Checkbox>
              <Checkbox
                isChecked={gitlabIncludeSSHKeys}
                onChange={e => setGitlabIncludeSSHKeys(e.target.checked)}
                size='sm'
              >
                SSH Keys (user only)
              </Checkbox>
            </VStack>
          </Box>

          <Box pt={2} borderTop='1px solid' borderColor={borderColor}>
            <Text
              fontSize='xs'
              fontWeight='medium'
              mb={2}
              color={helpTextColor}
            >
              Additional Filters
            </Text>
            <VStack align='stretch' spacing={1.5}>
              <Checkbox
                isChecked={gitlabExcludeUserPATs}
                onChange={e => setGitlabExcludeUserPATs(e.target.checked)}
                isDisabled={!gitlabIncludePATs}
                size='sm'
                colorScheme='purple'
              >
                Exclude regular-user PATs (keep admin and service accounts)
              </Checkbox>
              <Checkbox
                isChecked={gitlabIncludeExpired}
                onChange={e => setGitlabIncludeExpired(e.target.checked)}
                size='sm'
                colorScheme='orange'
              >
                Include expired tokens
              </Checkbox>
              <Checkbox
                isChecked={gitlabIncludeRevoked}
                onChange={e => setGitlabIncludeRevoked(e.target.checked)}
                isDisabled={cleanupObsolete}
                size='sm'
                colorScheme='red'
              >
                Include revoked tokens
              </Checkbox>
              {cleanupObsolete ? (
                <Text fontSize='xs' color={helpTextColor} pl={6}>
                  GitLab still lists revoked PATs. Cleanup turns this off so a
                  revoked token is treated as gone, not as still found.
                </Text>
              ) : null}
              <Checkbox
                isChecked={cleanupObsolete}
                onChange={e => setCleanupObsolete(e.target.checked)}
                size='sm'
                colorScheme='red'
                isDisabled={!lastScanId}
              >
                Remove previously imported items missing from this scan
              </Checkbox>
              {gitlabSummary.some(s => s.cleanupExcludedByUserPatFilter) ? (
                <Text fontSize='xs' color={helpTextColor} pl={6}>
                  This scan excluded regular-user PATs, so personal access token
                  cleanup is skipped. Turn off the filter and scan again with
                  the required GitLab permissions to clean up PATs.
                </Text>
              ) : null}
              {!lastScanId ? (
                <Text fontSize='xs' color={helpTextColor} pl={6}>
                  Run a scan first; cleanup is driven by the backend's record of
                  what that scan covered.
                </Text>
              ) : gitlabSummary.some(s => s.complete === false) ? (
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
                  <strong>Incomplete scan:</strong> Some item types or scopes
                  did not finish. Cleanup excludes an item type if any required
                  scope failed or was incomplete.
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
                  previously imported items missing from eligible scopes,
                  including items excluded by custom filter rules. Only fully
                  scanned item types are eligible. Selections below do not limit
                  cleanup. This cannot be undone.
                </Text>
              ) : null}
            </VStack>
          </Box>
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
      {!autoSyncManageMode && gitlabSummary.length > 0 && (
        <Box
          border='1px solid'
          borderColor={borderColor}
          borderRadius='md'
          p={3}
        >
          <VStack align='stretch' spacing={2}>
            {gitlabSummary.map((s, i) => (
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
      {!autoSyncManageMode && gitlabItems.length > 0 && (
        <>
          <IntegrationImportTable
            items={gitlabItems}
            selectedRows={selectedRowsGitlab}
            onToggleRow={i =>
              setSelectedRowsGitlab(prev => {
                const n = new Set(prev);
                n.has(i) ? n.delete(i) : n.add(i);
                return n;
              })
            }
            onToggleAll={() => {
              if (selectedRowsGitlab.size === gitlabItems.length) {
                setSelectedRowsGitlab(new Set());
              } else {
                setSelectedRowsGitlab(new Set(gitlabItems.map((_, i) => i)));
              }
            }}
            borderColor={borderColor}
            getDetailsForItem={getGitLabItemDetails}
            onUpdateItem={updateGitlabItem}
            duplicateIndices={gitlabDuplicates}
            onExcludeItem={excludeGitlabItem}
          />
          <BulkIntegrationAssignment
            selectedCount={selectedRowsGitlab.size}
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

export default ImportGitLabForm;
