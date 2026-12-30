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
  useColorModeValue,
} from '@chakra-ui/react';
import { FiEye, FiEyeOff } from 'react-icons/fi';
import { awsAPI, integrationAPI, formatDate } from '../../utils/apiClient';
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

function getAWSItemDetails(item) {
  const details = [];
  if (item.domains) {
    const domains = Array.isArray(item.domains)
      ? item.domains.join(', ')
      : item.domains;
    details.push({ label: 'Domains', value: domains, maxLines: 2 });
  }
  if (item.issuer) {
    details.push({ label: 'Issuer', value: item.issuer });
  }
  if (item.user_name) {
    details.push({ label: 'User', value: item.user_name });
  }
  if (item.last_used_at) {
    details.push({ label: 'Last Used', value: formatDate(item.last_used_at) });
  }
  if (item.created_at) {
    details.push({ label: 'Created', value: formatDate(item.created_at) });
  }
  if (item.description) {
    details.push({ label: 'Info', value: item.description, maxLines: 2 });
  }
  if (item.location) {
    details.push({ label: 'Location', value: item.location });
  }
  return details;
}

function aggregateAwsSummary(summary) {
  const byType = {};
  for (const s of summary || []) {
    if (!s?.type) continue;
    if (!byType[s.type]) {
      byType[s.type] = {
        type: s.type,
        found: 0,
        error: null,
        note: null,
        complete: true,
      };
    }
    if (s.found !== undefined) byType[s.type].found += s.found;
    if (s.error) byType[s.type].error = s.error;
    if (s.note) byType[s.type].note = s.note;
    if (s.complete === false) byType[s.type].complete = false;
  }
  return Object.values(byType);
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

export function buildAwsAutoSyncPayload({
  accessKeyId,
  secretAccessKey,
  awsRegion,
  awsDetectedRegions = [],
  filterRules = [],
}) {
  const scanMode =
    awsRegion === 'all-regions'
      ? 'all-regions'
      : awsRegion === 'global'
        ? 'global'
        : 'single';
  const region = scanMode === 'single' ? awsRegion || 'us-east-1' : 'us-east-1';

  return {
    credentials: {
      accessKeyId,
      secretAccessKey,
      region,
    },
    scanParams: {
      scanMode,
      region,
      detectedRegions:
        scanMode === 'all-regions' ? [...awsDetectedRegions] : [],
      maxItems: 500,
      filterRules: sanitizeFilterRules(filterRules),
    },
  };
}

const ImportAWSForm = React.forwardRef(function ImportAWSForm(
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
    initialAutoSyncScanParams = null,
  },
  ref
) {
  const isLight = useColorModeValue(true, false);

  const [awsAccessKeyId, setAwsAccessKeyId] = React.useState('');
  const [awsSecretAccessKey, setAwsSecretAccessKey] = React.useState('');
  const [awsRegion, setAwsRegion] = React.useState('us-east-1');
  const [awsDetectedRegions, setAwsDetectedRegions] = React.useState([]);
  const [awsDetectionResults, setAwsDetectionResults] = React.useState(null);
  const [awsIamInfo, setAwsIamInfo] = React.useState(null);
  const [awsDetecting, setAwsDetecting] = React.useState(false);
  const [awsItems, setAwsItems] = React.useState([]);
  const [awsSummary, setAwsSummary] = React.useState([]);
  const [selectedRowsAws, setSelectedRowsAws] = React.useState(new Set());
  const [awsDuplicates, setAwsDuplicates] = React.useState(new Set());
  const [isScanning, setIsScanning] = React.useState(false);
  const [showSecret, setShowSecret] = React.useState(false);
  const [bulkSection, setBulkSection] = React.useState('');
  const [bulkContactGroupIds, setBulkContactGroupIds] = React.useState([]);
  const [cleanupObsolete, setCleanupObsolete] = React.useState(false);
  const [filterRules, setFilterRules] = React.useState([]);
  const [filterSummary, setFilterSummary] = React.useState(null);
  const [previewReady, setPreviewReady] = React.useState(false);
  // Backend-authoritative scan record cleanup is driven from. Set after
  // any completed scan that returned a scan_id, including All Regions
  // (one persist covering IAM plus every region that actually ran).
  const [lastScanId, setLastScanId] = React.useState(null);

  React.useEffect(() => {
    onSelectionChange &&
      onSelectionChange(previewReady ? selectedRowsAws.size : 0);
  }, [selectedRowsAws.size, previewReady, onSelectionChange]);

  React.useEffect(() => {
    if (!initialAutoSyncScanParams) return;
    const sp = initialAutoSyncScanParams;
    setFilterRules(Array.isArray(sp.filterRules) ? sp.filterRules : []);
    if (sp.scanMode === 'all-regions' || sp.region === 'all-regions') {
      setAwsRegion('all-regions');
    } else if (sp.scanMode === 'global' || sp.region === 'global') {
      setAwsRegion('global');
    } else if (sp.region) {
      setAwsRegion(sp.region);
    }
    if (Array.isArray(sp.detectedRegions)) {
      setAwsDetectedRegions(sp.detectedRegions);
    }
  }, [initialAutoSyncScanParams]);

  const detectAwsRegions = async () => {
    if (!workspaceId) {
      onError && onError('Please select a workspace first.');
      return;
    }
    onError && onError(null);
    setAwsDetecting(true);
    try {
      const res = await awsAPI.detectRegions({
        workspaceId,
        accessKeyId: awsAccessKeyId,
        secretAccessKey: awsSecretAccessKey,
      });
      const secretRegions = res?.regionsWithSecrets || [];
      const certRegions = res?.regionsWithCertificates || [];
      const iamInfo = res?.iam || null;

      const allRegions = [
        ...new Set([...secretRegions, ...certRegions]),
      ].sort();

      setAwsDetectedRegions(allRegions);
      setAwsDetectionResults(res);
      setAwsIamInfo(iamInfo);

      if (
        allRegions.length > 1 ||
        (allRegions.length > 0 && iamInfo && iamInfo.keysCount > 0)
      ) {
        setAwsRegion('all-regions');
      } else if (
        allRegions.length === 1 &&
        (!iamInfo || iamInfo.keysCount === 0)
      ) {
        setAwsRegion(allRegions[0]);
      } else if (iamInfo && iamInfo.keysCount > 0) {
        setAwsRegion('global');
      } else {
        onError &&
          onError(
            'No regions with secrets/certificates found and no IAM keys detected. You may need to create resources in AWS first.'
          );
      }
    } catch (e) {
      onError && onError(e?.message || 'AWS region detection failed');
    } finally {
      setAwsDetecting(false);
    }
  };

  const doAwsScan = async () => {
    const scanTicket = beginScanVerification();
    if (!workspaceId) {
      onError && onError('Please select a workspace first.');
      return;
    }
    if (!awsAccessKeyId || !awsAccessKeyId.trim()) {
      onError && onError('AWS Access Key ID is required');
      return;
    }
    if (!awsSecretAccessKey || !awsSecretAccessKey.trim()) {
      onError && onError('AWS Secret Access Key is required');
      return;
    }
    if (!awsRegion || awsRegion.trim() === '') {
      onError && onError('AWS Region is required');
      return;
    }

    onError && onError(null);
    setIsScanning(true);
    setAwsItems([]);
    setAwsSummary([]);
    setFilterSummary(null);
    try {
      const isGlobalScan = awsRegion === 'global';
      const isAllRegionsScan = awsRegion === 'all-regions';

      if (isAllRegionsScan) {
        const res = await awsAPI.scan({
          workspaceId,
          accessKeyId: awsAccessKeyId,
          secretAccessKey: awsSecretAccessKey,
          region: 'us-east-1',
          scanMode: 'all-regions',
          filterRules: sanitizeFilterRules(filterRules),
          regions: [...awsDetectedRegions],
          maxItems: 2000,
          include: { secrets: true, iam: true, certificates: true },
        });
        if (!isScanCurrent(scanTicket)) return;
        const allItems = Array.isArray(res?.items) ? res.items : [];
        setAwsItems(allItems);
        setAwsSummary(aggregateAwsSummary(res?.summary));
        setFilterSummary(res?.filterSummary || null);
        setLastScanId(res?.scan_id || null);

        const dups = await checkDuplicatesForItems(allItems, workspaceId);
        if (!isScanCurrent(scanTicket)) return;
        setAwsDuplicates(dups);

        if (updateQuotaFromResponse && !updateQuotaFromResponse(res)) {
          if (refreshIntegrationQuota) await refreshIntegrationQuota();
        }
      } else {
        const scanRegion = isGlobalScan ? 'us-east-1' : awsRegion;
        const res = await awsAPI.scan({
          workspaceId,
          accessKeyId: awsAccessKeyId,
          secretAccessKey: awsSecretAccessKey,
          region: scanRegion,
          filterRules: sanitizeFilterRules(filterRules),
          maxItems: 2000,
          include: {
            secrets: !isGlobalScan,
            iam: isGlobalScan,
            certificates: !isGlobalScan,
          },
        });
        if (!isScanCurrent(scanTicket)) return;
        const items = Array.isArray(res?.items) ? res.items : [];
        setAwsItems(items);
        setAwsSummary(Array.isArray(res?.summary) ? res.summary : []);
        setFilterSummary(res?.filterSummary || null);
        // A single backend call (global IAM sweep, or one specific region)
        // maps to exactly one persisted scan record, so its scan_id can
        // drive cleanup scoped to whatever the backend confirms it fully
        // covered (account-wide IAM, or that one region's secrets/certs).
        setLastScanId(res?.scan_id || null);

        const dups = await checkDuplicatesForItems(items, workspaceId);
        if (!isScanCurrent(scanTicket)) return;
        setAwsDuplicates(dups);

        if (updateQuotaFromResponse && !updateQuotaFromResponse(res)) {
          if (refreshIntegrationQuota) await refreshIntegrationQuota();
        }
      }
      if (!isScanCurrent(scanTicket)) return;
      setPreviewReady(true);
      completeScanVerification(scanTicket);
    } catch (e) {
      if (!isScanCurrent(scanTicket)) return;
      setAwsItems([]);
      setAwsSummary([]);
      setFilterSummary(null);
      setLastScanId(null);
      if (isQuotaExceededError && isQuotaExceededError(e)) {
        onError && onError(formatQuotaError ? formatQuotaError(e) : e?.message);
      } else {
        onError && onError(e?.message || 'AWS scan failed');
      }
      if (extractQuotaFromError && !extractQuotaFromError(e)) {
        if (refreshIntegrationQuota) await refreshIntegrationQuota();
      }
    } finally {
      if (isScanCurrent(scanTicket)) setIsScanning(false);
    }
  };

  const updateAwsItem = (index, updates) => {
    setAwsItems(prev => {
      const updated = [...prev];
      updated[index] = { ...updated[index], ...updates };
      return updated;
    });
  };

  const importAwsSelected = async ({
    onComplete = onImportComplete,
    onFailure = onError,
  } = {}) => {
    if (!previewReady || isScanning) {
      onFailure?.('Run a scan with the current settings before importing.');
      return;
    }
    try {
      const selected = awsItems
        .filter((_, i) => selectedRowsAws.has(i))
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
                provider: 'aws',
                scanId: lastScanId,
              }
            : undefined,
      });
      onComplete?.(result);
    } catch (e) {
      onFailure?.(e?.message || 'AWS import failed');
    }
  };

  const getCredentials = () =>
    buildAwsAutoSyncPayload({
      accessKeyId: awsAccessKeyId,
      secretAccessKey: awsSecretAccessKey,
      awsRegion,
      awsDetectedRegions,
      filterRules,
    });
  const { beginScanVerification, completeScanVerification, isScanCurrent } =
    useScanVerification({
      identity: {
        workspaceId,
        scanContext,
        payload: getCredentials(),
        rawRegion: awsRegion,
        filterRules,
      },
      provider: 'aws',
      onScanSuccess,
      onScanInvalidated: () => {
        setPreviewReady(false);
        setIsScanning(false);
        setAwsItems([]);
        setAwsSummary([]);
        setFilterSummary(null);
        setSelectedRowsAws(new Set());
        setAwsDuplicates(new Set());
        setLastScanId(null);
        onScanInvalidated?.();
      },
    });

  React.useImperativeHandle(ref, () => ({
    importSelected: importAwsSelected,
    getSelectedCount: () => (previewReady ? selectedRowsAws.size : 0),
    getCredentials,
  }));

  return (
    <VStack align='stretch' spacing={3}>
      <Box>
        <Text fontSize='sm' color={helpTextColor}>
          Scans AWS Secrets Manager and IAM for secrets and access keys.
          Credentials are used for scanning and stored encrypted if auto-sync is
          enabled.
        </Text>
        {hideDocs ? null : (
          <LearnMorePanel
            variant='compact'
            mt={2}
            links={[{ label: 'Importing from AWS', url: IMPORT_DOCS.aws }]}
          />
        )}
      </Box>
      <HStack spacing={3} align='flex-end' flexWrap='wrap'>
        <Box minW={{ base: 'full', sm: '220px' }}>
          <Text fontSize='sm' mb={1}>
            Access Key ID
          </Text>
          <Input
            placeholder='AKIAIOSFODNN7EXAMPLE'
            value={awsAccessKeyId}
            onChange={e => setAwsAccessKeyId(e.target.value)}
          />
        </Box>
        <Box minW={{ base: 'full', sm: '280px' }}>
          <Text fontSize='sm' mb={1}>
            Secret Access Key
          </Text>
          <InputGroup>
            <Input
              type={showSecret ? 'text' : 'password'}
              placeholder={autoSyncTokenPlaceholder || 'Secret key'}
              value={awsSecretAccessKey}
              onChange={e => setAwsSecretAccessKey(e.target.value)}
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
        <Button
          colorScheme='purple'
          onClick={detectAwsRegions}
          isLoading={awsDetecting}
          isDisabled={!awsAccessKeyId || !awsSecretAccessKey}
        >
          Detect Regions
        </Button>
      </HStack>
      {errorContent}
      <Box border='1px solid' borderColor={borderColor} borderRadius='md' p={3}>
        <VStack align='stretch' spacing={2}>
          <Checkbox
            isChecked={cleanupObsolete}
            onChange={e => setCleanupObsolete(e.target.checked)}
            isDisabled={!lastScanId}
            size='sm'
            colorScheme='red'
          >
            Remove previously imported items missing from this scan, including
            items excluded by filters
          </Checkbox>
          <Text fontSize='xs' color={helpTextColor} pl={6}>
            <strong>Cleanup scope:</strong> Available immediately after a scan.
            All Regions covers IAM and each completed region. Failed or
            truncated regions are excluded from deletion.
          </Text>
          {lastScanId && awsSummary.some(s => s.complete === false) ? (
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
              See errors below. Cleanup affects only fully scanned types;
              incomplete or failed types are excluded.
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
              previously imported secrets, certificates, or IAM keys missing
              from this scan, regardless of selections below. Unscanned types
              are excluded. This cannot be undone.
            </Text>
          ) : null}
        </VStack>
      </Box>
      {(awsDetectedRegions.length > 0 ||
        (awsIamInfo && awsIamInfo.keysCount > 0)) && (
        <VStack align='stretch' spacing={3}>
          {awsDetectedRegions.length > 0 && awsDetectionResults && (
            <Box>
              <Text fontSize='sm' mb={2} fontWeight='semibold'>
                Select Resources to Scan:
              </Text>
              <VStack align='stretch' spacing={2}>
                {awsDetectedRegions.length > 0 &&
                  awsIamInfo &&
                  awsIamInfo.keysCount > 0 && (
                    <Box
                      p={2}
                      borderRadius='md'
                      border='2px solid'
                      borderColor='purple.400'
                      bg={
                        awsRegion === 'all-regions'
                          ? isLight
                            ? 'purple.50'
                            : 'purple.900'
                          : 'transparent'
                      }
                    >
                      <HStack spacing={2} justify='space-between'>
                        <HStack spacing={2}>
                          <Text fontSize='sm' fontWeight='bold'>
                            All Regions + Global
                          </Text>
                          <Badge colorScheme='purple'>
                            {awsDetectedRegions.length} region
                            {awsDetectedRegions.length !== 1 ? 's' : ''} + IAM
                          </Badge>
                        </HStack>
                        <Button
                          size='xs'
                          colorScheme='purple'
                          onClick={() => setAwsRegion('all-regions')}
                          isDisabled={awsRegion === 'all-regions'}
                        >
                          {awsRegion === 'all-regions' ? 'Selected' : 'Select'}
                        </Button>
                      </HStack>
                    </Box>
                  )}
                {awsIamInfo && awsIamInfo.keysCount > 0 && (
                  <Box
                    p={2}
                    borderRadius='md'
                    border='1px solid'
                    borderColor={borderColor}
                    bg={
                      awsRegion === 'global'
                        ? isLight
                          ? 'blue.50'
                          : 'blue.900'
                        : 'transparent'
                    }
                  >
                    <HStack spacing={2} justify='space-between'>
                      <HStack spacing={2}>
                        <Text fontSize='sm' fontWeight='medium'>
                          Global (IAM only)
                        </Text>
                        <Badge colorScheme='orange'>
                          {awsIamInfo.keysCount} access key
                          {awsIamInfo.keysCount !== 1 ? 's' : ''}
                        </Badge>
                      </HStack>
                      <Button
                        size='xs'
                        colorScheme='blue'
                        onClick={() => setAwsRegion('global')}
                        isDisabled={awsRegion === 'global'}
                      >
                        {awsRegion === 'global' ? 'Selected' : 'Select'}
                      </Button>
                    </HStack>
                  </Box>
                )}
                {awsDetectedRegions.map(region => {
                  const hasSecrets =
                    awsDetectionResults.regionsWithSecrets?.includes(region);
                  const hasCerts =
                    awsDetectionResults.regionsWithCertificates?.includes(
                      region
                    );
                  return (
                    <Box
                      key={region}
                      p={2}
                      borderRadius='md'
                      border='1px solid'
                      borderColor={borderColor}
                      bg={
                        awsRegion === region
                          ? isLight
                            ? 'blue.50'
                            : 'blue.900'
                          : 'transparent'
                      }
                    >
                      <HStack spacing={2} justify='space-between'>
                        <HStack spacing={2}>
                          <Text fontSize='sm' fontWeight='medium'>
                            {region}
                          </Text>
                          {hasSecrets && (
                            <Badge colorScheme='green'>Secrets</Badge>
                          )}
                          {hasCerts && (
                            <Badge colorScheme='purple'>Certificates</Badge>
                          )}
                        </HStack>
                        <Button
                          size='xs'
                          colorScheme='blue'
                          onClick={() => setAwsRegion(region)}
                          isDisabled={awsRegion === region}
                        >
                          {awsRegion === region ? 'Selected' : 'Select'}
                        </Button>
                      </HStack>
                    </Box>
                  );
                })}
              </VStack>
              <Button
                mt={3}
                colorScheme='blue'
                onClick={doAwsScan}
                isLoading={isScanning}
                width='full'
              >
                {awsRegion === 'all-regions'
                  ? `Scan All Regions + Global (${awsDetectedRegions.length + 1} scans)`
                  : awsRegion === 'global'
                    ? 'Scan IAM Keys (Global)'
                    : `Scan ${awsRegion}`}
              </Button>
            </Box>
          )}
          {awsDetectedRegions.length === 0 &&
            awsIamInfo &&
            awsIamInfo.keysCount > 0 && (
              <Box>
                <Text fontSize='sm' mb={2}>
                  Only IAM keys found (no regional resources detected):
                </Text>
                <Box
                  p={2}
                  borderRadius='md'
                  border='1px solid'
                  borderColor={borderColor}
                  bg={isLight ? 'blue.50' : 'blue.900'}
                >
                  <HStack spacing={2} justify='space-between'>
                    <HStack spacing={2}>
                      <Text fontSize='sm' fontWeight='medium'>
                        Global (IAM only)
                      </Text>
                      <Badge colorScheme='orange'>
                        {awsIamInfo.keysCount} access key
                        {awsIamInfo.keysCount !== 1 ? 's' : ''}
                      </Badge>
                    </HStack>
                  </HStack>
                </Box>
                <Button
                  mt={3}
                  colorScheme='blue'
                  onClick={doAwsScan}
                  isLoading={isScanning}
                  width='full'
                >
                  Scan IAM Keys (Global)
                </Button>
              </Box>
            )}
        </VStack>
      )}
      <FilterRulesEditor
        rules={filterRules}
        onChange={setFilterRules}
        borderColor={borderColor}
        helpTextColor={helpTextColor}
      />
      <FilterRulesSummary summary={filterSummary} />
      {awsSummary.length > 0 && (
        <Box
          border='1px solid'
          borderColor={borderColor}
          borderRadius='md'
          p={3}
        >
          <VStack align='stretch' spacing={2}>
            {awsSummary.map((s, i) => (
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
      {awsItems.length > 0 && (
        <>
          <IntegrationImportTable
            items={awsItems}
            selectedRows={selectedRowsAws}
            onToggleRow={i =>
              setSelectedRowsAws(prev => {
                const n = new Set(prev);
                n.has(i) ? n.delete(i) : n.add(i);
                return n;
              })
            }
            onToggleAll={() => {
              if (selectedRowsAws.size === awsItems.length) {
                setSelectedRowsAws(new Set());
              } else {
                setSelectedRowsAws(new Set(awsItems.map((_, i) => i)));
              }
            }}
            borderColor={borderColor}
            getDetailsForItem={getAWSItemDetails}
            onUpdateItem={updateAwsItem}
            duplicateIndices={awsDuplicates}
          />
          <BulkIntegrationAssignment
            selectedCount={selectedRowsAws.size}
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

export default ImportAWSForm;
