import React from 'react';
import { useScanVerification } from '../../hooks/useScanVerification.js';
import {
  Box,
  VStack,
  HStack,
  Text,
  Input,
  Switch,
  Checkbox,
  Button,
  Badge,
  Accordion,
  AccordionItem,
  AccordionButton,
  AccordionPanel,
  AccordionIcon,
  InputGroup,
  InputRightElement,
  IconButton,
  Tooltip,
  Spinner,
  Radio,
  RadioGroup,
  Alert,
  AlertIcon,
  AlertTitle,
  AlertDescription,
} from '@chakra-ui/react';
import { FiEye, FiEyeOff, FiHelpCircle, FiRefreshCw } from 'react-icons/fi';
import { vaultAPI, integrationAPI } from '../../utils/apiClient';
import { logger } from '../../utils/logger';
import { IMPORT_DOCS } from '../../utils/docsUrls';
import LearnMorePanel from '../LearnMorePanel';
import IntegrationImportTable from '../IntegrationImportTable';
import BulkIntegrationAssignment from '../BulkIntegrationAssignment';
import {
  canonicalContactGroupFields,
  contactGroupFieldsForImportDefaults,
} from '../../utils/contactGroupAssignment.js';
import FilterRulesEditor from '../FilterRulesEditor';
import {
  restoreVaultFilters,
  VaultAssetKinds,
  VaultRotationRules,
  useVaultRotationRules,
  vaultMetadataMode,
  vaultScanInclude,
  VaultModeCards,
  vaultFiltersForScan,
} from './VaultImportControls';

const VAULT_CATEGORY_OPTIONS = [
  {
    value: 'cert',
    label: 'Certificates',
    hint: 'PKI and certificates stored in secrets',
  },
  {
    value: 'key_secret',
    label: 'Secrets & keys',
    hint: 'KV secrets and credentials',
  },
];

function vaultMountSummaryBadge(s) {
  if (s.error) {
    return { colorScheme: 'red', label: s.error };
  }
  const extra = s.truncated ? '+' : '';
  if (s.permissionDenied) {
    return {
      colorScheme: 'orange',
      label: `found ${s.found}${extra}, permission denied on some paths`,
    };
  }
  if (s.hasErrors) {
    return {
      colorScheme: 'orange',
      label: `found ${s.found}${extra}, incomplete`,
    };
  }
  return {
    colorScheme: 'green',
    label: `found ${s.found}${extra}`,
  };
}

function getVaultItemDetails(item) {
  const details = [];
  if (item.mount || item.path) {
    details.push({
      label: 'Path',
      value: `${item.mount || ''}${item.path || ''}`,
    });
  }
  if (typeof item.secret_key === 'string' && item.secret_key) {
    details.push({ label: 'Field', value: item.secret_key, minWidth: '9rem' });
  }
  if (item.issuer) {
    details.push({ label: 'Issuer', value: item.issuer });
  }
  if (item.subject) {
    details.push({ label: 'Subject', value: item.subject, maxLines: 2 });
  }
  // Filter rules match against `item.location` (e.g. `vault:secret/prod/cert`),
  // which always carries the `vault:` scheme prefix that "Path" above omits.
  // Shown so an "Exact" location rule can be copied verbatim, same as the
  // "Location" detail on the GitLab/GitHub import forms.
  if (typeof item.location === 'string' && item.location) {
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

const ImportVaultForm = React.forwardRef(function ImportVaultForm(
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
    isOpenBao = false,
    autoSyncTokenPlaceholder,
    updateQuotaFromResponse,
    refreshIntegrationQuota,
    isQuotaExceededError,
    formatQuotaError,
    extractQuotaFromError,
    contactGroups,
    onSelectionChange,
    initialScanParams = null,
  },
  ref
) {
  const maxItemsPerMount = 1000;
  const providerLabel = isOpenBao ? 'OpenBao' : 'Vault';
  const storagePrefix = isOpenBao ? 'tt_openbao' : 'tt_vault';

  // Vault integration state
  const [vaultAddress, setVaultAddress] = React.useState(() => {
    try {
      return localStorage.getItem(`${storagePrefix}_address`) || '';
    } catch (_) {
      return '';
    }
  });
  const [vaultToken, setVaultToken] = React.useState('');
  const [authMode, setAuthMode] = React.useState('token');
  const [vaultRoleId, setVaultRoleId] = React.useState('');
  const [vaultSecretId, setVaultSecretId] = React.useState('');
  const [vaultAuthMount, setVaultAuthMount] = React.useState('approle');
  const [vaultNamespace, setVaultNamespace] = React.useState('');
  const [kvMode, setKvMode] = React.useState(() => {
    try {
      const saved = localStorage.getItem(`${storagePrefix}_kv_mode`);
      if (['manual', 'rotation', 'content', 'off'].includes(saved))
        return saved;
      const legacy = localStorage.getItem(`${storagePrefix}_include_kv`);
      if (legacy !== null) return legacy === 'true' ? 'content' : 'off';
      return localStorage.getItem(`${storagePrefix}_address`)
        ? 'content'
        : 'manual';
    } catch (_) {
      return 'manual';
    }
  });
  const [includePKI, setIncludePKI] = React.useState(() => {
    try {
      return (
        (localStorage.getItem(`${storagePrefix}_include_pki`) || 'true') ===
        'true'
      );
    } catch (_) {
      return true;
    }
  });
  const [rotationRules, setRotationRules] =
    useVaultRotationRules(storagePrefix);
  const scanInclude = vaultScanInclude(kvMode, includePKI, rotationRules);
  const [pathPrefix, setPathPrefix] = React.useState(() => {
    try {
      return localStorage.getItem(`${storagePrefix}_path_prefix`) || '';
    } catch (_) {
      return '';
    }
  });

  // Secrets-engine (mount) picker. Empty `availableMounts` means the picker
  // hasn't been engaged yet, so scans keep scanning every mount (unchanged
  // default behavior) until the user explicitly loads and narrows the list.
  const [availableMounts, setAvailableMounts] = React.useState([]);
  const [mountSelectionKnown, setMountSelectionKnown] = React.useState(false);
  const [mountSelectionExplicit, setMountSelectionExplicitState] =
    React.useState(false);
  const mountSelectionExplicitRef = React.useRef(false);
  const setMountSelectionExplicit = React.useCallback(explicit => {
    mountSelectionExplicitRef.current = explicit;
    setMountSelectionExplicitState(explicit);
  }, []);
  const [selectedMountPaths, setSelectedMountPaths] = React.useState(new Set());
  const [isLoadingMounts, setIsLoadingMounts] = React.useState(false);
  const [mountsError, setMountsError] = React.useState(null);

  // Asset-kind filter: all kinds Vault can produce are included by default.
  const [selectedCategories, setSelectedCategories] = React.useState(
    new Set(VAULT_CATEGORY_OPTIONS.map(c => c.value))
  );
  const vaultScanCategories =
    kvMode === 'content'
      ? Array.from(selectedCategories)
      : VAULT_CATEGORY_OPTIONS.map(category => category.value);

  const [filterRules, setFilterRules] = React.useState([]);
  const scanFilters = vaultFiltersForScan(filterRules);
  const lastKvMode = React.useRef('manual');
  React.useEffect(() => {
    if (kvMode !== 'off') lastKvMode.current = kvMode;
  }, [kvMode]);
  const changeKvMode = value => {
    setKvMode(value);
    try {
      localStorage.setItem(storagePrefix + '_kv_mode', value);
    } catch (_) {}
  };
  const [filterSummary, setFilterSummary] = React.useState(null);
  const [previewReady, setPreviewReady] = React.useState(false);
  const [cleanupObsolete, setCleanupObsolete] = React.useState(false);
  // The backend-authoritative scan record cleanup is driven from.
  const [lastScanId, setLastScanId] = React.useState(null);
  // The server refuses cleanup for a scan that used object filter rules or a
  // limited asset-kind selection. Changing these inputs clears lastScanId
  // (see useScanVerification), so the current values describe that scan.
  const categoriesLimited = VAULT_CATEGORY_OPTIONS.some(
    category => !vaultScanCategories.includes(category.value)
  );
  const scanLimitsCleanup = scanFilters.length > 0 || categoriesLimited;
  const cleanupAvailable =
    Boolean(lastScanId) &&
    !scanLimitsCleanup &&
    !(vaultMetadataMode(kvMode) && !includePKI);

  const [isScanning, setIsScanning] = React.useState(false);
  const [vaultItems, setVaultItems] = React.useState([]);
  const [summary, setSummary] = React.useState([]);
  const [vaultDefaults, _setVaultDefaults] = React.useState({
    category: 'general',
    type: 'other',
  });
  const [selectedRowsVault, setSelectedRowsVault] = React.useState(new Set());
  const [vaultDuplicates, setVaultDuplicates] = React.useState(new Set());
  const [showSecret, setShowSecret] = React.useState(false);

  // Shared bulk assignment state
  const [bulkSection, setBulkSection] = React.useState('');
  const [bulkContactGroupIds, setBulkContactGroupIds] = React.useState([]);
  React.useEffect(() => {
    if (!initialScanParams) return;
    const sp = initialScanParams;
    setVaultAddress(sp.address || '');
    setVaultNamespace(sp.namespace || '');
    const savedMode = sp.include?.kvMetadata?.mode;
    setKvMode(
      vaultMetadataMode(savedMode)
        ? savedMode
        : sp.include?.kv === false
          ? 'off'
          : 'content'
    );
    if (savedMode === 'rotation')
      setRotationRules(sp.include.kvMetadata.rules || []);
    setIncludePKI(sp.include?.pki ?? true);
    setPathPrefix(sp.pathPrefix || '');
    setFilterRules(restoreVaultFilters(sp.filterRules));
    setSelectedCategories(
      new Set(sp.categories || VAULT_CATEGORY_OPTIONS.map(c => c.value))
    );
    setMountSelectionExplicit(Array.isArray(sp.mounts));
    setSelectedMountPaths(new Set(sp.mounts || []));
    setAvailableMounts([]);
    setMountSelectionKnown(false);
    setMountsError(null);
  }, [initialScanParams]);

  React.useEffect(() => {
    onSelectionChange &&
      onSelectionChange(previewReady ? selectedRowsVault.size : 0);
  }, [selectedRowsVault.size, previewReady, onSelectionChange]);

  const vaultAuthPayload = () => {
    const namespace = vaultNamespace.trim();
    const shared = namespace ? { namespace } : {};
    if (authMode === 'approle') {
      return {
        ...shared,
        roleId: vaultRoleId,
        secretId: vaultSecretId,
        ...(vaultAuthMount.trim() ? { authMount: vaultAuthMount.trim() } : {}),
      };
    }
    return { ...shared, token: vaultToken };
  };

  const vaultAuthReady = () => {
    if (!vaultAddress || !vaultAddress.trim())
      return `${providerLabel} address is required`;
    if (authMode === 'approle') {
      if (!vaultRoleId.trim() || !vaultSecretId.trim()) {
        return 'AppRole role ID and secret ID are required';
      }
      return null;
    }
    if (!vaultToken || !vaultToken.trim())
      return `${providerLabel} token is required`;
    return null;
  };

  const loadMounts = async () => {
    const authError = vaultAuthReady();
    if (authError) {
      setMountsError(authError);
      return;
    }
    setIsLoadingMounts(true);
    setMountsError(null);
    try {
      const mounts = await vaultAPI.listMounts({
        workspaceId,
        address: vaultAddress,
        ...vaultAuthPayload(),
      });
      const scannable = mounts.filter(m => m.type === 'kv' || m.type === 'pki');
      setAvailableMounts(scannable);
      setMountSelectionKnown(true);
      const availablePaths = new Set(scannable.map(m => m.path));
      setSelectedMountPaths(previous =>
        mountSelectionExplicitRef.current
          ? new Set([...previous].filter(path => availablePaths.has(path)))
          : availablePaths
      );
    } catch (e) {
      setMountsError(e?.message || 'Failed to load secrets engines');
    } finally {
      setIsLoadingMounts(false);
    }
  };

  const toggleMount = path => {
    setMountSelectionExplicit(true);
    setSelectedMountPaths(prev => {
      const next = new Set(prev);
      if (next.has(path)) next.delete(path);
      else next.add(path);
      return next;
    });
  };

  const toggleCategory = value => {
    setSelectedCategories(prev => {
      const next = new Set(prev);
      if (next.has(value)) next.delete(value);
      else next.add(value);
      return next;
    });
  };

  // Discovery must not turn an explicit restriction into unrestricted scope.
  const mountsFilterForScan = () => {
    if (mountsError) return [];
    if (mountSelectionExplicit) return Array.from(selectedMountPaths);
    if (availableMounts.length === 0) return mountSelectionKnown ? [] : null;
    return null;
  };
  const validateSelection = () => {
    const mounts = mountsFilterForScan();
    return Array.isArray(mounts) && mounts.length === 0
      ? 'Select at least one secrets engine to scan.'
      : null;
  };

  const doVaultScan = async () => {
    const scanTicket = beginScanVerification();
    if (!workspaceId) {
      onError && onError('Please select a workspace first.');
      return;
    }

    const authError = vaultAuthReady();
    if (authError) {
      onError && onError(authError);
      return;
    }
    const selectionError = validateSelection();
    if (selectionError) {
      onError && onError(selectionError);
      return;
    }
    if (vaultScanCategories.length === 0) {
      onError && onError('Select at least one asset kind to scan.');
      return;
    }

    onError && onError(null);
    setIsScanning(true);
    setVaultItems([]);
    setSummary([]);
    setFilterSummary(null);
    try {
      const res = await vaultAPI.scan({
        workspaceId,
        address: vaultAddress,
        ...vaultAuthPayload(),
        include: scanInclude,
        mounts: mountsFilterForScan(),
        maxItemsPerMount,
        pathPrefix,
        categories: vaultScanCategories,
        filterRules: scanFilters,
      });
      if (!isScanCurrent(scanTicket)) return;
      if (
        vaultMetadataMode(kvMode) &&
        (res?.kvMetadata?.mode !== kvMode || !res?.scan_id)
      ) {
        throw new Error(
          'Vault metadata scan could not be confirmed. Check the server version or try again.'
        );
      }
      const scanned = Array.isArray(res?.items) ? res.items : [];
      const duplicates = new Set();
      const unresolved = [];
      const items = scanned.map(({ alreadyTracked, ...item }, index) => {
        if (alreadyTracked === true) duplicates.add(index);
        else if (alreadyTracked !== false) unresolved.push(index);
        return item;
      });
      setVaultItems(items);
      setSummary(Array.isArray(res?.summary) ? res.summary : []);
      setFilterSummary(res?.filterSummary || null);
      setLastScanId(res?.scan_id || null);

      if (updateQuotaFromResponse && !updateQuotaFromResponse(res)) {
        if (refreshIntegrationQuota) await refreshIntegrationQuota();
      }

      // Name and location can match both a literal path and a certificate field.
      const matches = await checkDuplicatesForItems(
        unresolved.map(i => items[i]),
        workspaceId
      );
      if (!isScanCurrent(scanTicket)) return;
      matches.forEach(i => duplicates.add(unresolved[i]));
      setVaultDuplicates(duplicates);
      setPreviewReady(true);
      completeScanVerification(scanTicket);
    } catch (e) {
      if (!isScanCurrent(scanTicket)) return;
      setVaultItems([]);
      setFilterSummary(null);
      setSummary([]);
      setLastScanId(null);
      if (isQuotaExceededError && isQuotaExceededError(e)) {
        onError && onError(formatQuotaError ? formatQuotaError(e) : e?.message);
      } else {
        onError && onError(e?.message || 'Vault scan failed');
      }
      if (extractQuotaFromError && !extractQuotaFromError(e)) {
        if (refreshIntegrationQuota) await refreshIntegrationQuota();
      }
    } finally {
      if (isScanCurrent(scanTicket)) setIsScanning(false);
    }
  };

  const toggleVaultRow = idx => {
    setSelectedRowsVault(prev => {
      const next = new Set(prev);
      if (next.has(idx)) next.delete(idx);
      else next.add(idx);
      return next;
    });
  };

  const updateVaultItem = (index, updates) => {
    setVaultItems(prev => {
      const updated = [...prev];
      updated[index] = { ...updated[index], ...updates };
      return updated;
    });
  };

  const importVaultSelected = async ({
    onComplete = onImportComplete,
    onFailure = onError,
  } = {}) => {
    const selectionError = validateSelection();
    if (selectionError) {
      onFailure?.(selectionError);
      return;
    }
    if (!previewReady || isScanning) {
      onFailure?.('Run a scan with the current settings before importing.');
      return;
    }
    try {
      const selected = vaultItems
        .filter((_, i) => selectedRowsVault.has(i))
        .map(item => ({
          ...item,
          section: bulkSection || item.section || null,
          ...canonicalContactGroupFields(bulkContactGroupIds),
        }));
      if (!workspaceId) {
        onFailure?.('Please select a workspace first.');
        return;
      }
      const result = await vaultAPI.import({
        workspaceId,
        items: selected,
        filterRules: scanFilters,
        defaults: {
          ...vaultDefaults,
          ...contactGroupFieldsForImportDefaults(bulkContactGroupIds),
        },
        // scan_id is sent whenever this import followed a scan, regardless
        // of whether cleanup is enabled -- provenance attribution must not
        // depend on the cleanup toggle (see apiClient.js).
        scanId: lastScanId || undefined,
        cleanup:
          cleanupObsolete && cleanupAvailable
            ? {
                enabled: true,
                provider: 'vault',
                scanId: lastScanId,
              }
            : undefined,
      });
      onComplete?.(result);
    } catch (e) {
      onFailure?.(e?.message || 'Vault import failed');
    }
  };

  const getCredentials = () => ({
    credentials: { address: vaultAddress, ...vaultAuthPayload() },
    scanParams: {
      address: vaultAddress,
      namespace: vaultNamespace.trim(),
      include: scanInclude,
      pathPrefix: pathPrefix || '',
      maxItemsPerMount,
      mounts: mountsFilterForScan(),
      categories: vaultScanCategories,
      filterRules: scanFilters,
    },
  });
  const { beginScanVerification, completeScanVerification, isScanCurrent } =
    useScanVerification({
      identity: {
        workspaceId,
        scanContext,
        payload: getCredentials(),
        filterRules,
      },
      provider: 'vault',
      onScanSuccess,
      onScanInvalidated: () => {
        setPreviewReady(false);
        setIsScanning(false);
        setVaultItems([]);
        setSummary([]);
        setFilterSummary(null);
        setSelectedRowsVault(new Set());
        setVaultDuplicates(new Set());
        setLastScanId(null);
        onScanInvalidated?.();
      },
    });

  React.useImperativeHandle(ref, () => ({
    importSelected: importVaultSelected,
    getSelectedCount: () => (previewReady ? selectedRowsVault.size : 0),
    getCredentials,
    validateSelection,
  }));

  return (
    <VStack align='stretch' spacing={3}>
      <Box>
        {hideDocs ? null : (
          <LearnMorePanel
            variant='compact'
            mt={2}
            links={[
              {
                label: isOpenBao
                  ? 'Importing from OpenBao'
                  : 'Importing from HashiCorp Vault',
                url: isOpenBao ? IMPORT_DOCS.openbao : IMPORT_DOCS.vault,
              },
            ]}
          />
        )}
      </Box>
      <VStack align='stretch' spacing={3}>
        <HStack spacing={3} align='flex-end' flexWrap='wrap'>
          <Box minW={{ base: 'full', sm: '280px' }}>
            <Text fontSize='sm' mb={1}>
              {providerLabel} Address
            </Text>
            <Input
              placeholder={
                isOpenBao
                  ? 'https://openbao.your-org.com'
                  : 'https://vault.your-org.com'
              }
              value={vaultAddress}
              onChange={e => {
                setVaultAddress(e.target.value);
                try {
                  localStorage.setItem(
                    `${storagePrefix}_address`,
                    e.target.value
                  );
                } catch (_) {}
              }}
            />
          </Box>
          <Box minW={{ base: 'full', sm: '220px' }}>
            <Text fontSize='sm' mb={1}>
              Authentication
            </Text>
            <RadioGroup value={authMode} onChange={setAuthMode}>
              <HStack spacing={4}>
                <Radio value='token'>Token</Radio>
                <Radio value='approle'>AppRole</Radio>
              </HStack>
            </RadioGroup>
          </Box>
          <Box minW={{ base: 'full', sm: '240px' }}>
            <Text fontSize='sm' mb={1}>
              Namespace (optional)
            </Text>
            <Input
              placeholder={
                isOpenBao ? 'OpenBao namespace' : 'Vault Enterprise namespace'
              }
              value={vaultNamespace}
              onChange={e => setVaultNamespace(e.target.value)}
            />
          </Box>
        </HStack>
        {authMode === 'token' ? (
          <Box minW={{ base: 'full', sm: '320px' }}>
            <Text fontSize='sm' mb={1}>
              Token
            </Text>
            <InputGroup>
              <Input
                type={showSecret ? 'text' : 'password'}
                placeholder={
                  autoSyncTokenPlaceholder || `Paste ${providerLabel} token`
                }
                value={vaultToken}
                onChange={e => setVaultToken(e.target.value)}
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
        ) : (
          <HStack spacing={3} align='flex-end' flexWrap='wrap'>
            <Box minW={{ base: 'full', sm: '240px' }}>
              <Text fontSize='sm' mb={1}>
                Role ID
              </Text>
              <Input
                placeholder='AppRole role ID'
                value={vaultRoleId}
                onChange={e => setVaultRoleId(e.target.value)}
              />
            </Box>
            <Box minW={{ base: 'full', sm: '240px' }}>
              <Text fontSize='sm' mb={1}>
                Secret ID
              </Text>
              <InputGroup>
                <Input
                  type={showSecret ? 'text' : 'password'}
                  placeholder='AppRole secret ID'
                  value={vaultSecretId}
                  onChange={e => setVaultSecretId(e.target.value)}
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
            <Box minW='180px'>
              <Text fontSize='sm' mb={1}>
                Auth mount
              </Text>
              <Input
                placeholder='approle'
                value={vaultAuthMount}
                onChange={e => setVaultAuthMount(e.target.value)}
              />
            </Box>
          </HStack>
        )}

        <VaultModeCards
          mode={kvMode}
          onChange={changeKvMode}
          borderColor={borderColor}
        />
        <HStack spacing={4} flexWrap='wrap'>
          <HStack>
            <Text fontSize='sm'>Scan PKI</Text>
            <Tooltip
              label='Scan Vault PKI to list certificates and extract expiration dates.'
              fontSize='xs'
            >
              <IconButton
                aria-label='PKI help'
                icon={<FiHelpCircle />}
                size='xs'
                variant='ghost'
              />
            </Tooltip>
            <Switch
              isChecked={includePKI}
              onChange={e => {
                setIncludePKI(e.target.checked);
                try {
                  localStorage.setItem(
                    `${storagePrefix}_include_pki`,
                    String(e.target.checked)
                  );
                } catch (_) {}
              }}
              colorScheme='blue'
            />
          </HStack>
          <HStack>
            <Switch
              aria-label='Scan KV v2'
              colorScheme='blue'
              isChecked={kvMode !== 'off'}
              onChange={e =>
                changeKvMode(e.target.checked ? lastKvMode.current : 'off')
              }
            />
            <Text fontSize='sm'>Scan KV v2</Text>
          </HStack>
          <Button
            colorScheme='blue'
            onClick={doVaultScan}
            isLoading={isScanning}
            isDisabled={Boolean(vaultAuthReady())}
          >
            Scan
          </Button>
        </HStack>
        {errorContent}
        {kvMode === 'rotation' ? (
          <VaultRotationRules
            rules={rotationRules}
            onChange={setRotationRules}
            borderColor={borderColor}
            helpTextColor={helpTextColor}
          />
        ) : null}

        <Accordion key={storagePrefix} allowToggle>
          <AccordionItem border='none'>
            <AccordionButton px={0}>
              <Box flex='1' textAlign='left'>
                <Text fontSize='sm' color={helpTextColor}>
                  Advanced scan options
                </Text>
              </Box>
              <AccordionIcon />
            </AccordionButton>
            <AccordionPanel pb={4} px={0}>
              <VStack align='stretch' spacing={4}>
                {kvMode === 'content' ? (
                  <VaultAssetKinds
                    options={VAULT_CATEGORY_OPTIONS}
                    selected={selectedCategories}
                    onToggle={toggleCategory}
                    borderColor={borderColor}
                    helpTextColor={helpTextColor}
                  />
                ) : null}
                <FilterRulesEditor
                  rules={filterRules}
                  onChange={setFilterRules}
                  borderColor={borderColor}
                  helpTextColor={helpTextColor}
                  pathRules
                />
                <Box>
                  <HStack justify='space-between' mb={1}>
                    <Text fontSize='sm'>Secrets engines (mounts)</Text>
                    <Button
                      size='xs'
                      variant='outline'
                      leftIcon={
                        isLoadingMounts ? (
                          <Spinner size='xs' />
                        ) : (
                          <FiRefreshCw />
                        )
                      }
                      onClick={loadMounts}
                      isDisabled={isLoadingMounts || Boolean(vaultAuthReady())}
                    >
                      {availableMounts.length > 0 ? 'Refresh' : 'Load engines'}
                    </Button>
                  </HStack>
                  <Checkbox
                    size='sm'
                    isChecked={!mountSelectionExplicit}
                    onChange={e => {
                      setMountSelectionExplicit(!e.target.checked);
                      setSelectedMountPaths(
                        new Set(availableMounts.map(m => m.path))
                      );
                    }}
                  >
                    Scan all secrets engines
                  </Checkbox>
                  {mountsError ? (
                    <Text fontSize='xs' color='red.400' mb={1}>
                      {mountsError}
                    </Text>
                  ) : null}
                  {availableMounts.length > 0 ? (
                    <Box
                      border='1px solid'
                      borderColor={borderColor}
                      borderRadius='md'
                      p={2}
                      maxH='180px'
                      overflowY='auto'
                    >
                      <VStack align='stretch' spacing={1}>
                        {availableMounts.map(m => {
                          const kvVersion =
                            m.type === 'kv'
                              ? String(m.options?.version || '1')
                              : null;
                          const unsupported = kvVersion === '1';
                          return (
                            <Checkbox
                              key={m.path}
                              size='sm'
                              isChecked={selectedMountPaths.has(m.path)}
                              onChange={() => toggleMount(m.path)}
                            >
                              {m.path} ({m.type}
                              {kvVersion ? ` v${kvVersion}` : ''})
                              {unsupported ? (
                                <Text
                                  as='span'
                                  fontSize='2xs'
                                  color='orange.400'
                                  ml={1}
                                >
                                  KV v1 not supported
                                </Text>
                              ) : null}
                            </Checkbox>
                          );
                        })}
                      </VStack>
                    </Box>
                  ) : (
                    <Text fontSize='xs' color={helpTextColor}>
                      All secrets engines are scanned by default. Load the list
                      to include or exclude specific ones (e.g. only the
                      &quot;staging&quot; KV engine).
                    </Text>
                  )}
                </Box>
                <Box>
                  <Text fontSize='sm' mb={1}>
                    Path prefix (KV only)
                  </Text>
                  <Input
                    placeholder='e.g., prod/api (optional)'
                    value={pathPrefix}
                    onChange={e => {
                      setPathPrefix(e.target.value);
                      try {
                        localStorage.setItem(
                          `${storagePrefix}_path_prefix`,
                          e.target.value
                        );
                      } catch (_) {}
                    }}
                    size='sm'
                  />
                  <Text fontSize='xs' color={helpTextColor} mt={1}>
                    Enter a folder such as prod/api or an exact secret path.
                    Leave blank to scan all paths. Choose the engine above; do
                    not include its name here.
                  </Text>
                </Box>
              </VStack>
            </AccordionPanel>
          </AccordionItem>
        </Accordion>

        <Box
          border='1px solid'
          borderColor={borderColor}
          borderRadius='md'
          p={3}
        >
          <VStack align='stretch' spacing={2}>
            <Checkbox
              isChecked={cleanupObsolete && cleanupAvailable}
              onChange={e => setCleanupObsolete(e.target.checked)}
              size='sm'
              colorScheme='red'
              isDisabled={!cleanupAvailable}
            >
              Remove previously imported items that this scan did not find
            </Checkbox>
            {scanLimitsCleanup ? (
              <Text fontSize='xs' color={helpTextColor} pl={6}>
                Cleanup is not available for a scan that used filter rules or a
                limited asset-kind selection. Remove the rules, select all asset
                kinds, and scan again.
              </Text>
            ) : null}
            {!lastScanId && !scanLimitsCleanup ? (
              <Text fontSize='xs' color={helpTextColor} pl={6}>
                Run a scan first; cleanup is driven by the backend's record of
                what that scan covered.
              </Text>
            ) : lastScanId && summary.some(s => s.complete === false) ? (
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
                <strong>Incomplete scan:</strong> Some mounts did not finish.
                See errors below. Cleanup affects only fully scanned mounts and
                asset kinds; incomplete, truncated, or failed results are
                excluded.
              </Text>
            ) : null}
            {cleanupObsolete && cleanupAvailable ? (
              <Alert status='warning' borderRadius='md' alignItems='start'>
                <AlertIcon mt='1' />
                <Box>
                  <AlertTitle fontSize='sm'>Items will be deleted</AlertTitle>
                  <AlertDescription fontSize='sm'>
                    Previously imported items missing from this scan will be
                    deleted, even if they are not selected below. This cannot be
                    undone. Only fully scanned mounts are affected.
                  </AlertDescription>
                </Box>
              </Alert>
            ) : null}
          </VStack>
        </Box>

        {filterSummary ? (
          <HStack spacing={2}>
            <Badge colorScheme='green'>
              {filterSummary.matchedCount} matched
            </Badge>
            <Badge colorScheme='red'>
              {filterSummary.excludedCount} excluded by rules
            </Badge>
          </HStack>
        ) : null}
      </VStack>

      {summary.length > 0 ? (
        <Box
          border='1px solid'
          borderColor={borderColor}
          borderRadius='md'
          p={3}
        >
          <VStack align='stretch' spacing={2}>
            {summary.map((s, i) => (
              <HStack key={i} justify='space-between'>
                <Text fontSize='sm'>
                  {s.mount} ({s.type})
                </Text>
                {(() => {
                  const badge = vaultMountSummaryBadge(s);
                  return (
                    <Badge colorScheme={badge.colorScheme}>{badge.label}</Badge>
                  );
                })()}
              </HStack>
            ))}
          </VStack>
        </Box>
      ) : null}

      {vaultItems.length > 0 ? (
        <>
          <IntegrationImportTable
            items={vaultItems}
            selectedRows={selectedRowsVault}
            onToggleRow={toggleVaultRow}
            onToggleAll={() => {
              if (selectedRowsVault.size === vaultItems.length) {
                setSelectedRowsVault(new Set());
              } else {
                setSelectedRowsVault(new Set(vaultItems.map((_, i) => i)));
              }
            }}
            borderColor={borderColor}
            getDetailsForItem={getVaultItemDetails}
            showCategory={true}
            onUpdateItem={updateVaultItem}
            categoryOptions={['cert', 'key_secret', 'license', 'general']}
            duplicateIndices={vaultDuplicates}
          />

          <BulkIntegrationAssignment
            selectedCount={selectedRowsVault.size}
            section={bulkSection}
            onSectionChange={setBulkSection}
            contactGroupIds={bulkContactGroupIds}
            onContactGroupChange={setBulkContactGroupIds}
            contactGroups={contactGroups}
            borderColor={borderColor}
          />
        </>
      ) : null}
    </VStack>
  );
});

export default ImportVaultForm;
