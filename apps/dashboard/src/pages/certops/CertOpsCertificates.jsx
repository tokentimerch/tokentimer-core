import CertOpsBadge, {
  CertificateLifecycleBadge,
  ObservedRevocationBadge,
  hasObservedRevocationContext,
} from '../../components/certops/CertOpsBadge.jsx';
import { useCallback, useEffect, useState } from 'react';
import { useLocation, useNavigate } from 'react-router';
import {
  Box,
  Button,
  Checkbox,
  Flex,
  HStack,
  IconButton,
  Modal,
  ModalBody,
  ModalCloseButton,
  ModalContent,
  ModalHeader,
  ModalOverlay,
  Select,
  Table,
  TableContainer,
  Tbody,
  Td,
  Text,
  Th,
  Thead,
  Tooltip,
  Tr,
  VStack,
  useColorModeValue,
} from '@chakra-ui/react';
import {
  Archive,
  CalendarClock,
  MoreVertical,
  Plus,
  Unlink,
} from 'lucide-react';
import { AssetSearchInput } from '../../components/AssetFilters.jsx';
import DeploymentBadge from '../../components/certops/DeploymentBadge.jsx';
import KeyLocalityPlaces, {
  KEY_LOCALITY_HINT,
} from '../../components/certops/KeyLocalityPlaces.jsx';
import useDistributionSummaries from '../../components/certops/useDistributionSummaries.js';
import useWorkspacePublishedVersion from '../../components/certops/useWorkspacePublishedVersion.js';
import RenewalBadge from '../../components/certops/RenewalBadge.jsx';
import RenewalScheduleFacts from '../../components/certops/RenewalScheduleFacts.jsx';
import RenewalPathBadge from '../../components/certops/RenewalPathBadge.jsx';
import RetireCertificateModal from '../../components/certops/RetireCertificateModal.jsx';
import RestoreCertificateModal from '../../components/certops/RestoreCertificateModal.jsx';
import SetupRenewalModal from '../../components/certops/SetupRenewalModal.jsx';
import DetachRenewalProfileModal from '../../components/certops/DetachRenewalProfileModal.jsx';
import CertificateIdentityDetailModal from '../../components/certops/CertificateIdentityDetailModal.jsx';
import CsrWorkflowPanel from '../../components/certops/CsrWorkflowPanel.jsx';
import {
  getCertificate,
  listCertificates,
  retireCertificate,
  restoreCertificate,
  retryRenewalSetupIntent,
  repairPublicationRenewalProfile,
} from '../../components/certops/certopsApi.js';
import {
  MANAGED_CERTIFICATE_SOURCES,
  MANAGED_CERTIFICATE_STATUSES,
  RENEWAL_SETUP_STATES,
  RENEWAL_STATES,
  expiryDescriptor,
  formatDate,
  isRetiredCertificate,
  renewalSetupDescriptor,
  sourceLabel,
  statusLabel,
} from '../../components/certops/certopsFormat.js';
import { useCertOpsCanManage } from '../../components/certops/useCertOps.js';
import { useCertOpsCertificates } from '../../components/certops/useCertOpsCertificates.js';
import {
  DashboardActionButton,
  DashboardErrorAlert,
  DashboardPanel,
  DashboardPanelHeader,
  DashboardState,
} from '../../components/DashboardPrimitives';
import DashboardPagination from '../../components/DashboardPagination.jsx';
import {
  CertOpsSortableHeader,
  CertOpsTruncatedText,
  nextCertOpsTableSort,
} from '../../components/certops/CertOpsResponsiveTable.jsx';
import {
  CERTOPS_CERTIFICATE_FILTERS,
  CERTOPS_COVERAGE_FILTERS,
  CERTOPS_PAGE_SIZE_OPTIONS,
  useCertOpsListUrlState,
} from '../../hooks/useCertOpsUrlState.js';
import { useDashboardTheme } from '../../hooks/useDashboardTheme';
import { useWorkspace } from '../../utils/WorkspaceContext.jsx';
import { showError, showSuccess } from '../../utils/toast.js';

function certificateDisplayName(certificate) {
  if (certificate?.commonName) return certificate.commonName;
  const sans = Array.isArray(certificate?.subjectAltNames)
    ? certificate.subjectAltNames
    : [];
  if (sans.length > 0) return sans[0];
  return certificate?.sourceRef || certificate?.id || 'Unnamed certificate';
}

function observedUsage(certificate) {
  const labels = (certificate.locations || [])
    .filter(location => location.presenceState === 'confirmed_present')
    .map(location => {
      const reference = location.deploymentReference || '';
      if (
        location.locationKind === 'iis_binding' &&
        reference.startsWith('iis://')
      ) {
        return `IIS · ${reference.slice(6)}`;
      }
      if (
        location.locationKind === 'windows_store' &&
        reference.startsWith('winstore://')
      ) {
        return 'Windows certificate store';
      }
      return null;
    })
    .filter(Boolean);
  return [...new Set(labels)].sort((a, b) => {
    if (a.startsWith('IIS') !== b.startsWith('IIS'))
      return a.startsWith('IIS') ? -1 : 1;
    return a.localeCompare(b);
  });
}

const DISTRIBUTION_COLUMN_HINT =
  'Agents on the assigned hosts retrieve the published certificate and install it. The control plane does not send it. This shows how many of those hosts have it.';

const CERTIFICATE_TABLE_COLUMNS = [
  { key: 'certificate', label: 'Certificate' },
  { key: 'status', label: 'Status' },
  { key: 'expiry', label: 'Expiry' },
  { key: 'renewal', label: 'Renewal' },
  {
    key: 'keyLocality',
    label: 'Key locality',
    hint: KEY_LOCALITY_HINT,
  },
  {
    key: 'deployment',
    label: 'Distribution',
    sortable: false,
    hint: DISTRIBUTION_COLUMN_HINT,
  },
  { key: 'source', label: 'Source' },
];

function MobileFieldLabel({ children, color }) {
  return (
    <Text
      display={{ base: 'block', lg: 'none' }}
      mb={1}
      fontSize='2xs'
      fontWeight='bold'
      color={color}
      textTransform='uppercase'
      letterSpacing='0.08em'
    >
      {children}
    </Text>
  );
}

/**
 * Shows the state of an in-flight or resolved "Set up automatic renewal"
 * intent underneath the steady-state renewal badge. Renders nothing for the
 * ordinary `none` state, since most certificates have never had setup
 * attempted and a permanent placeholder badge would just be noise.
 */
function RenewalSetupStatus({ renewalSetup, onRetry, retrying, canManage }) {
  const descriptor = renewalSetupDescriptor(renewalSetup);
  if (!descriptor) return null;
  return (
    <HStack spacing={1}>
      <Tooltip
        label={descriptor.message}
        hasArrow
        placement='top'
        openDelay={250}
      >
        <CertOpsBadge
          colorScheme={descriptor.scheme}
          variant='subtle'
          textTransform='none'
          fontSize='xs'
        >
          {descriptor.label}
        </CertOpsBadge>
      </Tooltip>
      {canManage && descriptor.canRetry ? (
        <Button
          size='xs'
          variant='ghost'
          isLoading={retrying}
          onClick={onRetry}
        >
          Retry
        </Button>
      ) : null}
    </HStack>
  );
}

/**
 * Counts retired (revoked/decommissioned) certificates, independent of the
 * currently selected status filter, for the empty-inventory guidance.
 *
 * Sum two lightweight grouped totals, one for each retired lifecycle state.
 * Scoped to source only, independently of status filters.
 */
function useRetiredCertificateCount({ workspaceId, enabled, source, tick }) {
  const [count, setCount] = useState(null);

  useEffect(() => {
    if (!workspaceId || enabled !== true) {
      setCount(null);
      return undefined;
    }
    let cancelled = false;
    const controller = new AbortController();
    Promise.all([
      listCertificates(workspaceId, {
        grouped: true,
        limit: 1,
        offset: 0,
        source,
        status: 'revoked',
        signal: controller.signal,
      }),
      listCertificates(workspaceId, {
        grouped: true,
        limit: 1,
        offset: 0,
        source,
        status: 'decommissioned',
        signal: controller.signal,
      }),
    ])
      .then(([revoked, decommissioned]) => {
        if (cancelled) return;
        setCount(
          Number(revoked?.pagination?.total ?? 0) +
            Number(decommissioned?.pagination?.total ?? 0)
        );
      })
      .catch(() => {
        // The count supports the empty-inventory guidance, not something the
        // list depends on, so a failed fetch leaves the general guidance rather
        // than surfacing a second error alongside the list's own.
        if (!cancelled) setCount(null);
      });
    return () => {
      cancelled = true;
      controller.abort();
    };
  }, [workspaceId, enabled, source, tick]);

  return count;
}

function useUnmanagedCertificateCount({ workspaceId, enabled, source, tick }) {
  const [count, setCount] = useState(null);

  useEffect(() => {
    if (!workspaceId || enabled !== true) {
      setCount(null);
      return undefined;
    }
    let cancelled = false;
    const controller = new AbortController();
    listCertificates(workspaceId, {
      grouped: true,
      limit: 1,
      offset: 0,
      source,
      unmanaged: true,
      excludeRetired: true,
      signal: controller.signal,
    })
      .then(page => {
        if (!cancelled) setCount(Number(page?.pagination?.total ?? 0));
      })
      .catch(() => {
        if (!cancelled) setCount(null);
      });
    return () => {
      cancelled = true;
      controller.abort();
    };
  }, [workspaceId, enabled, source, tick]);

  return count;
}

/**
 * Certificates tab: the managed certificate inventory for this workspace.
 *
 * Retired certificates are available through their specific status filters.
 * The default view excludes them, even when still observed. Unmanaged
 * certificates are included with Show unmanaged; filtering happens on the
 * server so pagination totals describe the selected population.
 */
export default function CertOpsCertificates() {
  const location = useLocation();
  const navigate = useNavigate();
  const searchParams = new URLSearchParams(location.search);
  const csrIdInUrl = searchParams.get('csrCertificateId');
  const certificateIdInUrl = searchParams.get('certificateId');
  const {
    muted,
    dashboard,
    inputBg,
    border: inputBorder,
  } = useDashboardTheme();
  const rowHoverBg = dashboard.table.rowHover;
  const tableHeadBg = useColorModeValue('gray.50', 'rgba(8, 13, 22, 0.84)');
  const tableHeadColor = useColorModeValue(
    'gray.600',
    'rgba(148, 163, 184, 0.92)'
  );
  const tableCellColor = useColorModeValue(
    'gray.800',
    'rgba(226, 232, 240, 0.94)'
  );
  const actionColor = useColorModeValue('gray.600', 'rgba(203, 213, 225, 0.9)');
  const actionHoverBg = useColorModeValue('gray.100', 'rgba(30, 41, 59, 0.72)');
  const actionFocusShadow = useColorModeValue(
    '0 0 0 2px rgba(37, 99, 235, 0.28)',
    '0 0 0 2px rgba(96, 165, 250, 0.34)'
  );
  const mobileCardBg = useColorModeValue('white', 'rgba(13, 19, 26, 0.96)');
  const mobileCardBorder = useColorModeValue(
    'gray.200',
    'rgba(148, 163, 184, 0.2)'
  );
  const mobileMetaBg = useColorModeValue(
    'rgba(248, 250, 252, 0.86)',
    'rgba(2, 6, 23, 0.22)'
  );
  const mobileActionBorder = useColorModeValue(
    'gray.100',
    'rgba(148, 163, 184, 0.14)'
  );
  const actionButtonProps = {
    size: 'sm',
    variant: 'ghost',
    color: actionColor,
    borderRadius: 'md',
    transition:
      'background 140ms ease, color 140ms ease, box-shadow 140ms ease',
    _hover: { bg: actionHoverBg },
    _active: { bg: actionHoverBg },
    _focusVisible: {
      bg: actionHoverBg,
      boxShadow: actionFocusShadow,
    },
  };
  const canManage = useCertOpsCanManage();
  const { workspaceId } = useWorkspace();
  const {
    limit,
    offset,
    filters,
    setPage,
    setFilter,
    clearFilters,
    activeFilterLabels,
    hasActiveFilters,
  } = useCertOpsListUrlState({ filters: CERTOPS_CERTIFICATE_FILTERS });

  const showUnmanaged =
    filters.showUnmanaged === 'true' || filters.management === 'unmanaged';
  // Retired fingerprints are available through their explicit status filters.
  const retiredStatusSelected = ['revoked', 'decommissioned'].includes(
    filters.status
  );
  const excludeRetired = retiredStatusSelected ? undefined : true;
  // The URL can hold anything; only a known gap becomes a request parameter.
  const coverage = Object.hasOwn(CERTOPS_COVERAGE_FILTERS, filters.coverage)
    ? filters.coverage
    : undefined;
  const [sort, setSort] = useState({ key: 'expiry', direction: 'asc' });
  const [searchResetSignal, setSearchResetSignal] = useState(0);
  const clearAllFilters = useCallback(() => {
    clearFilters();
    setSearchResetSignal(tick => tick + 1);
  }, [clearFilters]);

  const { certificates, pagination, loading, error, refresh, enabled } =
    useCertOpsCertificates({
      limit,
      offset,
      status: filters.status || undefined,
      source: filters.source || undefined,
      excludeRetired,
      includeObservedRetired: retiredStatusSelected,
      unmanaged:
        showUnmanaged || filters.status === 'revoked' ? undefined : false,
      coverage,
      q: filters.q || undefined,
      sort: sort.key,
      direction: sort.direction,
    });
  // Keep stale retired rows out of every non-retired view as well.
  const visibleCertificates = certificates.filter(item => {
    if (!retiredStatusSelected && isRetiredCertificate(item)) return false;
    if (
      !showUnmanaged &&
      filters.status !== 'revoked' &&
      item.managed === false &&
      !(isRetiredCertificate(item) && item.stillObserved)
    )
      return false;
    return true;
  });
  const exactName = filters.q?.trim().toLowerCase();
  if (exactName) {
    // Keep the server order within each group on this page.
    const exact = item => Number(item.commonName?.toLowerCase() === exactName);
    visibleCertificates.sort((a, b) => exact(b) - exact(a));
  }
  const hasPublishedVersion = useWorkspacePublishedVersion(
    enabled ? workspaceId : null
  );
  const deployments = useDistributionSummaries(
    hasPublishedVersion ? workspaceId : null,
    visibleCertificates
  );
  const tableColumns = hasPublishedVersion
    ? CERTIFICATE_TABLE_COLUMNS
    : CERTIFICATE_TABLE_COLUMNS.filter(column => column.key !== 'deployment');
  const [focusDeployments, setFocusDeployments] = useState(false);
  const searchIconColor = useColorModeValue(
    'var(--chakra-colors-gray-500)',
    'rgba(148, 163, 184, 0.86)'
  );
  const searchPlaceholderColor = muted;

  const [retireTarget, setRetireTarget] = useState(null);
  const [restoreTarget, setRestoreTarget] = useState(null);
  const [setupTarget, setSetupTarget] = useState(null);
  const [detachTarget, setDetachTarget] = useState(null);
  const [detailsSelection, setDetailsSelection] = useState(null);
  const detailsTarget =
    detailsSelection?.workspaceId === workspaceId
      ? detailsSelection.certificate
      : null;
  const setDetailsTarget = useCallback(
    certificate => {
      setDetailsSelection(certificate ? { workspaceId, certificate } : null);
    },
    [workspaceId]
  );
  // Keep the deep-link id while the details modal is open so the list row
  // can stay highlighted even after the query param is stripped.
  const [focusedCertificateId, setFocusedCertificateId] = useState(
    certificateIdInUrl || ''
  );
  const [csrCertificateId, setCsrCertificateId] = useState(csrIdInUrl);
  const [csrModalOpen, setCsrModalOpen] = useState(Boolean(csrIdInUrl));
  useEffect(() => {
    if (!csrIdInUrl) return;
    setDetailsTarget(null);
    setFocusedCertificateId('');
    setCsrCertificateId(csrIdInUrl);
    setCsrModalOpen(true);
  }, [csrIdInUrl, setDetailsTarget]);

  useEffect(() => {
    if (!certificateIdInUrl || !workspaceId) return undefined;
    let cancelled = false;
    const controller = new AbortController();
    setFocusedCertificateId(certificateIdInUrl);
    const stripCertificateId = () => {
      const params = new URLSearchParams(location.search);
      if (!params.has('certificateId')) return;
      params.delete('certificateId');
      navigate(
        {
          pathname: location.pathname,
          search: params.toString(),
          hash: location.hash,
        },
        { replace: true }
      );
    };
    (async () => {
      try {
        const data = await getCertificate(workspaceId, certificateIdInUrl, {
          signal: controller.signal,
        });
        const cert = data?.certificate || data;
        if (!cert) {
          throw Object.assign(new Error('Certificate not found'), {
            response: { status: 404 },
          });
        }
        const fingerprint = cert?.fingerprintSha256;
        const identityFromManagedCert = sourceCert => ({
          id: sourceCert.id,
          managedCertificateId: sourceCert.id,
          tokenId: sourceCert.tokenId ?? null,
          fingerprintSha256: sourceCert.fingerprintSha256 || null,
          commonName: sourceCert.commonName || null,
          subjectAltNames: sourceCert.subjectAltNames || [],
          status: sourceCert.status || null,
          source: sourceCert.source || null,
          notAfter: sourceCert.notAfter || null,
          sources: [{ id: sourceCert.id, managedCertificateId: sourceCert.id }],
        });
        let listed;
        try {
          listed = await listCertificates(workspaceId, {
            grouped: true,
            // Fingerprint when present; otherwise search by managed-certificate
            // id so provisional fingerprintless rows still resolve.
            q: fingerprint || certificateIdInUrl,
            limit: 20,
            excludeRetired: false,
            signal: controller.signal,
          });
        } catch (listErr) {
          if (cancelled || listErr?.name === 'CanceledError') return;
          // getCertificate already succeeded; grouped list is enrichment only.
          listed = { items: [] };
        }
        const items = Array.isArray(listed?.items) ? listed.items : [];
        const matchesManagedId = item =>
          String(item.id) === String(certificateIdInUrl) ||
          (Array.isArray(item.sources) &&
            item.sources.some(
              source =>
                String(source.id || source.managedCertificateId) ===
                String(certificateIdInUrl)
            ));
        let identity = null;
        if (fingerprint) {
          identity =
            items.find(
              item =>
                String(item.fingerprintSha256 || '').toLowerCase() ===
                String(fingerprint).toLowerCase()
            ) || identityFromManagedCert(cert);
        } else {
          identity =
            items.find(matchesManagedId) || identityFromManagedCert(cert);
        }
        if (cancelled) return;
        if (identity) {
          setCsrModalOpen(false);
          // Pin the URL managed-certificate id even when list enrichment
          // returns a grouped identity (open-period managed id may differ
          // from a historical job subject matched via sources).
          setDetailsTarget({
            ...identity,
            managedCertificateId: certificateIdInUrl,
            selectedManagedCertificateId: certificateIdInUrl,
            tokenId: identity.tokenId ?? cert.tokenId ?? null,
          });
          stripCertificateId();
        } else {
          setFocusedCertificateId('');
          showError(
            'Certificate not found',
            'This managed certificate is not available in the inventory view.'
          );
        }
      } catch (err) {
        if (cancelled || err?.name === 'CanceledError') return;
        setFocusedCertificateId('');
        showError(
          'Certificate not found',
          err?.response?.data?.error ||
            err?.message ||
            'This certificate may have been deleted or is inaccessible.'
        );
      }
    })();
    return () => {
      cancelled = true;
      controller.abort();
    };
  }, [
    certificateIdInUrl,
    setDetailsTarget,
    workspaceId,
    location.pathname,
    location.search,
    location.hash,
    navigate,
  ]);

  const closeCsrModal = () => {
    setCsrModalOpen(false);
    setCsrCertificateId(null);
    const params = new URLSearchParams(location.search);
    if (params.has('csrCertificateId')) {
      params.delete('csrCertificateId');
      navigate(
        {
          pathname: location.pathname,
          search: params.toString(),
          hash: location.hash,
        },
        { replace: true }
      );
    }
  };
  const [retryingId, setRetryingId] = useState(null);
  const [retiredCountTick, setRetiredCountTick] = useState(0);
  const handleSort = key => {
    setSort(current => nextCertOpsTableSort(current, key));
    setPage({ offset: 0 });
  };
  const retiredCount = useRetiredCertificateCount({
    workspaceId,
    enabled,
    source: filters.source || undefined,
    tick: retiredCountTick,
  });
  const unmanagedCount = useUnmanagedCertificateCount({
    workspaceId,
    enabled,
    source: filters.source || undefined,
    tick: retiredCountTick,
  });

  const firstPage = () => setPage({ offset: 0 });
  const pageIsPastEnd = Boolean(
    pagination && pagination.total > 0 && offset >= pagination.total
  );

  const handleRetire = async ({ status, reason, acknowledgeUncertainty }) => {
    if (!retireTarget?.id || !workspaceId) return;
    try {
      await retireCertificate(workspaceId, retireTarget.id, {
        status,
        reason,
        identityId: retireTarget.identityId,
        fingerprintSha256: retireTarget.fingerprintSha256,
        acknowledgeUncertainty,
      });
      showSuccess(
        status === 'revoked'
          ? 'Certificate marked revoked in CertOps'
          : 'Certificate decommissioned'
      );
      setRetireTarget(null);
      refresh();
      setRetiredCountTick(tick => tick + 1);
    } catch (err) {
      // The modal explains a still-serving certificate and offers to remove
      // the endpoint checker; a second toast would only repeat it.
      if (err?.response?.data?.code === 'CERTOPS_CERTIFICATE_STILL_SERVING')
        throw err;
      showError(
        'Retire failed',
        err?.response?.data?.error ||
          err?.message ||
          'Could not retire this certificate.'
      );
      throw err;
    }
  };

  const handleRestore = async (reason, expectedFingerprintSha256) => {
    try {
      await restoreCertificate(workspaceId, restoreTarget.identityId, {
        reason,
        expectedFingerprintSha256,
      });
      setRestoreTarget(null);
      refresh();
      setRetiredCountTick(tick => tick + 1);
      showSuccess('Certificate restored');
    } catch (err) {
      if ([409, 412].includes(err?.response?.status)) {
        setRestoreTarget(null);
        refresh();
        setRetiredCountTick(tick => tick + 1);
        showError(
          'Certificate changed',
          'Refresh the inventory and select the certificate again.'
        );
      }
      throw err;
    }
  };

  const visibleFilterLabels = activeFilterLabels.filter(
    entry =>
      entry.key !== 'showUnmanaged' &&
      entry.key !== 'q' &&
      entry.key !== 'management'
  );

  const handleRetryRenewalSetup = async certificate => {
    const intentId = certificate?.renewalSetup?.intentId;
    if (!intentId || !workspaceId) return;
    setRetryingId(certificate.id);
    try {
      await retryRenewalSetupIntent(workspaceId, intentId);
      showSuccess('Automatic renewal setup retried');
      refresh();
    } catch (err) {
      showError(
        'Retry failed',
        err?.response?.data?.error ||
          err?.message ||
          'Could not retry automatic renewal setup.'
      );
    } finally {
      setRetryingId(null);
    }
  };

  const handleRepairPublicationRenewal = async certificate => {
    setRetryingId(certificate.id);
    try {
      await repairPublicationRenewalProfile(workspaceId, certificate.id);
      showSuccess('Renewal profile restored from the successful publication');
      refresh();
    } catch (err) {
      showError(
        'Repair failed',
        err?.response?.data?.error || 'Could not repair renewal configuration.'
      );
    } finally {
      setRetryingId(null);
    }
  };

  return (
    <DashboardPanel>
      <DashboardPanelHeader
        title='Certificates'
        description='Managed certificate inventory for this workspace'
        action={
          <HStack spacing={2}>
            {canManage ? (
              <Button
                size='sm'
                variant='ghost'
                onClick={() => {
                  setCsrCertificateId(null);
                  setCsrModalOpen(true);
                }}
              >
                CSR workflows
              </Button>
            ) : null}
            <DashboardActionButton
              variant='outline'
              onClick={() => {
                refresh();
                deployments.refresh();
              }}
              isLoading={loading}
            >
              Refresh
            </DashboardActionButton>
          </HStack>
        }
      />

      <HStack spacing={2} mb={3} flexWrap='wrap' align='center'>
        <AssetSearchInput
          value={filters.q}
          onCommit={value => setFilter('q', value)}
          resetSignal={searchResetSignal}
          inputBg={inputBg}
          inputBorder={inputBorder}
          placeholderColor={searchPlaceholderColor}
          searchIconColor={searchIconColor}
          placeholder='Search certificate IDs, names, SANs, serials, issuers...'
        />
        <Select
          size='sm'
          maxW='200px'
          value={filters.status}
          onChange={event => setFilter('status', event.target.value)}
          aria-label='Filter by certificate status'
        >
          <option value=''>All (except retired)</option>
          {MANAGED_CERTIFICATE_STATUSES.map(value => (
            <option key={value} value={value}>
              {statusLabel(value)}
            </option>
          ))}
        </Select>
        <Select
          size='sm'
          maxW='200px'
          value={filters.source}
          onChange={event => setFilter('source', event.target.value)}
          aria-label='Filter by certificate source'
        >
          <option value=''>All sources</option>
          {MANAGED_CERTIFICATE_SOURCES.map(value => (
            <option key={value} value={value}>
              {sourceLabel(value)}
            </option>
          ))}
        </Select>
        <Select
          size='sm'
          maxW='240px'
          value={coverage || ''}
          onChange={event => setFilter('coverage', event.target.value)}
          aria-label='Filter by alert and renewal coverage'
        >
          <option value=''>All coverage</option>
          {Object.entries(CERTOPS_COVERAGE_FILTERS).map(([value, label]) => (
            <option key={value} value={value}>
              {label}
            </option>
          ))}
        </Select>
        <Checkbox
          isChecked={showUnmanaged}
          onChange={event =>
            setFilter({
              showUnmanaged: event.target.checked ? 'true' : '',
              management: '',
            })
          }
          size='sm'
        >
          Show unmanaged{unmanagedCount > 0 ? ` (${unmanagedCount})` : ''}
        </Checkbox>
      </HStack>

      {filters.q || visibleFilterLabels.length > 0 ? (
        <HStack spacing={2} mb={2} flexWrap='wrap' align='center'>
          <Text fontSize='xs' color={muted}>
            Filtered by{' '}
            {[
              ...(filters.q ? [{ label: 'Search', value: filters.q }] : []),
              ...visibleFilterLabels,
            ]
              .map(
                entry =>
                  `${entry.label}: ${
                    entry.key === 'coverage' && coverage
                      ? CERTOPS_COVERAGE_FILTERS[coverage]
                      : entry.value
                  }`
              )
              .join(', ')}
          </Text>
          <Button size='xs' variant='ghost' onClick={clearAllFilters}>
            Clear filters
          </Button>
        </HStack>
      ) : null}

      {error ? <DashboardErrorAlert>{error}</DashboardErrorAlert> : null}

      {loading && certificates.length === 0 ? (
        <DashboardState
          type='loading'
          title='Loading managed certificates...'
        />
      ) : !loading && !error && visibleCertificates.length === 0 ? (
        pageIsPastEnd ? (
          <DashboardState
            title='This page is past the end of the list'
            description='The certificates this link pointed at have moved or aged out.'
            py={6}
            action={
              <Button size='xs' variant='ghost' onClick={firstPage}>
                Back to the first page
              </Button>
            }
          />
        ) : (
          <DashboardState
            title={
              hasActiveFilters
                ? 'No certificates match these filters'
                : retiredCount > 0 || unmanagedCount > 0
                  ? 'No certificates in view'
                  : 'No managed certificates yet'
            }
            description={
              hasActiveFilters
                ? 'Clear the filters above to see the rest of the inventory.'
                : retiredCount > 0 || unmanagedCount > 0
                  ? 'Select Revoked or Decommissioned in the status filter to view retired certificates. Enable Show unmanaged to include certificates without active management.'
                  : 'Certificates appear here once TokenTimer discovers, imports, or issues one for this workspace.'
            }
            py={6}
          />
        )
      ) : (
        <Box>
          {pagination ? (
            <Flex
              align={{ base: 'stretch', md: 'center' }}
              justify='space-between'
              direction={{ base: 'column', lg: 'row' }}
              gap={3}
              mb={4}
            >
              <Text color={muted} fontSize='sm' whiteSpace='nowrap'>
                {pagination.total} visible
              </Text>
              <DashboardPagination
                limit={pagination.limit || limit}
                offset={offset}
                total={pagination.total}
                pageSizeOptions={CERTOPS_PAGE_SIZE_OPTIONS}
                noun='certificates'
                onChange={setPage}
              />
            </Flex>
          ) : null}
          <TableContainer
            overflowX={{ base: 'visible', lg: 'auto' }}
            whiteSpace={{ base: 'normal', lg: 'nowrap' }}
          >
            <Table
              size='sm'
              variant='simple'
              display={{ base: 'block', lg: 'table' }}
              sx={{
                'thead th': {
                  color: tableHeadColor,
                  background: tableHeadBg,
                  fontSize: '0.72rem',
                  fontWeight: 'bold',
                  letterSpacing: 0,
                  textTransform: 'none',
                  paddingTop: '0.55rem',
                  paddingBottom: '0.55rem',
                },
                'tbody td': {
                  color: tableCellColor,
                },
              }}
            >
              <Thead display={{ base: 'none', lg: 'table-header-group' }}>
                <Tr>
                  {tableColumns.map(column =>
                    column.sortable === false ? (
                      <Th key={column.key}>
                        {column.hint ? (
                          <Tooltip
                            label={column.hint}
                            hasArrow
                            placement='top'
                            openDelay={250}
                          >
                            <Box
                              as='span'
                              tabIndex={0}
                              cursor='help'
                              borderBottomWidth='1px'
                              borderBottomStyle='dotted'
                              borderColor='currentColor'
                            >
                              {column.label}
                            </Box>
                          </Tooltip>
                        ) : (
                          column.label
                        )}
                      </Th>
                    ) : (
                      <CertOpsSortableHeader
                        key={column.key}
                        label={column.label}
                        hint={column.hint}
                        sortKey={column.key}
                        sort={sort}
                        onSort={handleSort}
                      />
                    )
                  )}
                  <Th textAlign='right'>Actions</Th>
                </Tr>
              </Thead>
              <Tbody
                display={{ base: 'grid', lg: 'table-row-group' }}
                gap={{ base: 3, lg: 0 }}
              >
                {visibleCertificates.map(certificate => {
                  const expiry = expiryDescriptor(certificate.notAfter);
                  const sans = Array.isArray(certificate.subjectAltNames)
                    ? certificate.subjectAltNames
                    : [];
                  const extraSans = Math.max(0, sans.length - 1);
                  const retired = isRetiredCertificate(certificate);
                  const focusId = focusedCertificateId || detailsTarget?.id;
                  const isFocused =
                    Boolean(focusId) &&
                    (String(certificate.id) === String(focusId) ||
                      String(certificate.identityId) === String(focusId) ||
                      (Array.isArray(certificate.sources) &&
                        certificate.sources.some(
                          source =>
                            String(source.id || source.managedCertificateId) ===
                            String(focusId)
                        )) ||
                      (detailsTarget &&
                        String(certificate.identityId || certificate.id) ===
                          String(
                            detailsTarget.identityId || detailsTarget.id
                          )));
                  return (
                    <Tr
                      key={certificate.identityId || certificate.id}
                      data-certificate-mobile-card
                      data-certificate-id={certificate.id || undefined}
                      data-certificate-identity-id={
                        certificate.identityId || undefined
                      }
                      display={{ base: 'grid', lg: 'table-row' }}
                      gridTemplateColumns={{
                        base: 'repeat(2, minmax(0, 1fr))',
                      }}
                      bg={{
                        base: isFocused ? mobileMetaBg : mobileCardBg,
                        lg: isFocused ? mobileMetaBg : 'transparent',
                      }}
                      outline={isFocused ? '2px solid' : undefined}
                      outlineColor={isFocused ? 'blue.400' : undefined}
                      outlineOffset={isFocused ? '-2px' : undefined}
                      borderWidth={{ base: '1px', lg: 0 }}
                      borderStyle='solid'
                      borderColor={mobileCardBorder}
                      borderRadius={{ base: 'md', lg: 0 }}
                      overflow='hidden'
                      boxShadow={{
                        base: '0 14px 32px rgba(0, 0, 0, 0.18)',
                        lg: 'none',
                      }}
                      cursor='pointer'
                      _hover={{ bg: rowHoverBg }}
                      onClick={event => {
                        if (event.target.closest('button')) return;
                        if (event.target.closest('a')) return;
                        if (event.target.closest('input')) return;
                        setFocusedCertificateId('');
                        setFocusDeployments(false);
                        setDetailsTarget(certificate);
                      }}
                    >
                      <Td
                        maxW={{ base: 'none', lg: '260px' }}
                        gridColumn={{ base: '1 / -1', lg: 'auto' }}
                        px={{ base: 3.5, lg: 4 }}
                        py={{ base: 3.5, lg: '0.55rem' }}
                        borderBottomWidth={{ base: '1px', lg: '1px' }}
                        borderColor={mobileActionBorder}
                      >
                        <CertOpsTruncatedText
                          value={certificateDisplayName(certificate)}
                          fontSize='sm'
                          fontWeight='medium'
                        />
                        {certificate.fingerprintSha256 ? (
                          <Tooltip label={certificate.fingerprintSha256}>
                            <Text
                              fontSize='xs'
                              color={muted}
                              mt={1}
                              w='fit-content'
                              tabIndex={0}
                              _focusVisible={{
                                outline: '2px solid',
                                outlineColor: 'blue.400',
                                outlineOffset: '2px',
                              }}
                            >
                              {certificate.fingerprintSha256.slice(0, 12)}…
                            </Text>
                          </Tooltip>
                        ) : null}
                        {observedUsage(certificate).map(usage => (
                          <Text
                            key={usage}
                            fontSize='xs'
                            color={muted}
                            mt={1}
                            whiteSpace='normal'
                            overflowWrap='anywhere'
                          >
                            Observed: {usage}
                          </Text>
                        ))}
                        <HStack spacing={2}>
                          {extraSans > 0 ? (
                            <CertOpsBadge
                              variant='subtle'
                              textTransform='none'
                              fontSize='xs'
                            >
                              +{extraSans} SAN{extraSans === 1 ? '' : 's'}
                            </CertOpsBadge>
                          ) : null}
                        </HStack>
                      </Td>
                      <Td
                        px={{ base: 3.5, lg: 4 }}
                        py={{ base: 2.5, lg: '0.55rem' }}
                        bg={{ base: mobileMetaBg, lg: 'transparent' }}
                        borderBottomWidth={{ base: 0, lg: '1px' }}
                        whiteSpace='normal'
                      >
                        <MobileFieldLabel color={muted}>
                          Status
                        </MobileFieldLabel>
                        {certificate.stillObserved && retired ? (
                          <Tooltip label='Retired, and a recent scan still saw this certificate deployed.'>
                            <CertificateLifecycleBadge
                              certificate={certificate}
                            />
                          </Tooltip>
                        ) : (
                          <CertificateLifecycleBadge
                            certificate={certificate}
                          />
                        )}
                        {hasObservedRevocationContext(certificate) ? (
                          <ObservedRevocationBadge
                            result={certificate.observedRevocation}
                            list
                            ml={2}
                          />
                        ) : null}
                        {certificate.reconciliationReason ? (
                          <Tooltip
                            label={`Facts on this certificate may be stale: ${certificate.reconciliationReason}`}
                          >
                            <CertOpsBadge
                              ml={2}
                              colorScheme='orange'
                              variant='subtle'
                              textTransform='none'
                              fontSize='xs'
                            >
                              Unreconciled
                            </CertOpsBadge>
                          </Tooltip>
                        ) : null}
                        {certificate.failureAlertGap ? (
                          <Text color={muted} fontSize='xs' mt={1}>
                            No failure alerts:{' '}
                            {certificate.failureAlertGap.summary}
                          </Text>
                        ) : null}
                      </Td>
                      <Td
                        px={{ base: 3.5, lg: 4 }}
                        py={{ base: 2.5, lg: '0.55rem' }}
                        bg={{ base: mobileMetaBg, lg: 'transparent' }}
                        borderBottomWidth={{ base: 0, lg: '1px' }}
                      >
                        <MobileFieldLabel color={muted}>
                          Expiry
                        </MobileFieldLabel>
                        <Box>
                          <CertOpsBadge
                            colorScheme={expiry.scheme}
                            variant='subtle'
                            fontSize='xs'
                          >
                            {expiry.label}
                          </CertOpsBadge>
                          <Text fontSize='xs' color={muted} mt={1}>
                            {formatDate(certificate.notAfter)}
                          </Text>
                        </Box>
                      </Td>
                      <Td
                        px={{ base: 3.5, lg: 4 }}
                        py={{ base: 2.5, lg: '0.55rem' }}
                        bg={{ base: mobileMetaBg, lg: 'transparent' }}
                        borderBottomWidth={{ base: 0, lg: '1px' }}
                      >
                        <MobileFieldLabel color={muted}>
                          Renewal
                        </MobileFieldLabel>
                        <VStack align='flex-start' spacing={1}>
                          <RenewalBadge renewal={certificate.renewal} />
                          <RenewalScheduleFacts renewal={certificate.renewal} />
                          <RenewalPathBadge certificate={certificate} />
                          <RenewalSetupStatus
                            renewalSetup={certificate.renewalSetup}
                            onRetry={() => handleRetryRenewalSetup(certificate)}
                            retrying={retryingId === certificate.id}
                            canManage={canManage}
                          />
                        </VStack>
                      </Td>
                      <Td
                        px={{ base: 3.5, lg: 4 }}
                        py={{ base: 2.5, lg: '0.55rem' }}
                        bg={{ base: mobileMetaBg, lg: 'transparent' }}
                        borderBottomWidth={{ base: 0, lg: '1px' }}
                        whiteSpace='normal'
                      >
                        <Tooltip
                          label={KEY_LOCALITY_HINT}
                          hasArrow
                          placement='top'
                          openDelay={250}
                          shouldWrapChildren
                        >
                          <MobileFieldLabel color={muted}>
                            Key locality
                          </MobileFieldLabel>
                        </Tooltip>
                        <KeyLocalityPlaces
                          keyMode={certificate.keyMode}
                          keyReference={certificate.keyReference}
                          locations={certificate.locations}
                        />
                      </Td>
                      {hasPublishedVersion ? (
                        <Td
                          px={{ base: 3.5, lg: 4 }}
                          py={{ base: 2.5, lg: '0.55rem' }}
                          bg={{ base: mobileMetaBg, lg: 'transparent' }}
                          borderBottomWidth={{ base: 0, lg: '1px' }}
                          whiteSpace='normal'
                        >
                          <Tooltip
                            label={DISTRIBUTION_COLUMN_HINT}
                            hasArrow
                            placement='top'
                            openDelay={250}
                            shouldWrapChildren
                          >
                            <MobileFieldLabel color={muted}>
                              Distribution
                            </MobileFieldLabel>
                          </Tooltip>
                          <DeploymentBadge
                            summary={deployments.getSummary(certificate)}
                            loading={deployments.loading}
                            error={deployments.error}
                            attentionOnly
                            onClick={() => {
                              setFocusDeployments(true);
                              setDetailsTarget(certificate);
                            }}
                          />
                        </Td>
                      ) : null}
                      <Td
                        gridColumn={{ base: '1 / -1', lg: 'auto' }}
                        px={{ base: 3.5, lg: 4 }}
                        py={{ base: 2.5, lg: '0.55rem' }}
                        bg={{ base: mobileMetaBg, lg: 'transparent' }}
                        borderBottomWidth={{ base: 0, lg: '1px' }}
                      >
                        <MobileFieldLabel color={muted}>
                          Source
                        </MobileFieldLabel>
                        <Text fontSize='sm'>
                          {(certificate.activeSourceCount ??
                            certificate.sourceCount) > 1
                            ? `${certificate.activeSourceCount ?? certificate.sourceCount} sources · ${certificate.locationCount} locations`
                            : sourceLabel(certificate.source)}
                        </Text>
                      </Td>
                      {canManage ? (
                        <Td
                          gridColumn={{ base: '1 / -1', lg: 'auto' }}
                          px={{ base: 0, lg: 4 }}
                          py={{ base: 0, lg: '0.55rem' }}
                          textAlign='right'
                          borderTopWidth={{ base: '1px', lg: 0 }}
                          borderBottomWidth={{ base: 0, lg: '1px' }}
                          borderColor={mobileActionBorder}
                        >
                          <HStack
                            spacing={{ base: 0, lg: 1 }}
                            justify='flex-end'
                            align='stretch'
                            flexWrap={{ base: 'nowrap', lg: 'wrap' }}
                            sx={{
                              '@media screen and (max-width: 61.99em)': {
                                '& > .chakra-button': {
                                  flex: '1',
                                  minWidth: 0,
                                  height: '38px',
                                  borderRadius: 0,
                                },
                              },
                            }}
                          >
                            <Tooltip label='Details'>
                              <IconButton
                                {...actionButtonProps}
                                aria-label='Details'
                                icon={<MoreVertical size={16} />}
                                onClick={() => setDetailsTarget(certificate)}
                              />
                            </Tooltip>
                            {!retired ? (
                              <>
                                <Tooltip label='Add new CSR'>
                                  <IconButton
                                    {...actionButtonProps}
                                    aria-label='Add new CSR'
                                    icon={<Plus size={16} />}
                                    onClick={() => {
                                      setCsrCertificateId(certificate.id);
                                      setCsrModalOpen(true);
                                    }}
                                  />
                                </Tooltip>
                                {certificate.renewal?.profileId ? (
                                  <Tooltip label='Detach renewal profile'>
                                    <IconButton
                                      {...actionButtonProps}
                                      aria-label='Detach'
                                      icon={<Unlink size={16} />}
                                      onClick={() =>
                                        setDetachTarget(certificate)
                                      }
                                    />
                                  </Tooltip>
                                ) : certificate.keyMode === 'vault-managed' ? (
                                  certificate.keyReference ? (
                                    <Tooltip label='Repair renewal profile'>
                                      <IconButton
                                        {...actionButtonProps}
                                        aria-label='Repair renewal profile'
                                        icon={<CalendarClock size={16} />}
                                        isLoading={
                                          retryingId === certificate.id
                                        }
                                        onClick={() =>
                                          handleRepairPublicationRenewal(
                                            certificate
                                          )
                                        }
                                      />
                                    </Tooltip>
                                  ) : null
                                ) : certificate.renewal?.state ===
                                    RENEWAL_STATES.notConfigured &&
                                  certificate.renewalSetup?.state !==
                                    RENEWAL_SETUP_STATES.waiting ? (
                                  <Tooltip label='Set up renewal'>
                                    <IconButton
                                      {...actionButtonProps}
                                      aria-label='Set up renewal'
                                      icon={<CalendarClock size={16} />}
                                      onClick={() =>
                                        setSetupTarget(certificate)
                                      }
                                    />
                                  </Tooltip>
                                ) : null}
                              </>
                            ) : null}
                            {certificate.identityId &&
                            certificate.lifecycleStatus !== 'revoked' &&
                            (certificate.lifecycleStatus !== 'decommissioned' ||
                              /^[a-f0-9]{64}$/i.test(
                                String(certificate.fingerprintSha256 || '')
                                  .replace(/:/g, '')
                                  .trim()
                              )) ? (
                              <Tooltip label='Change lifecycle'>
                                <IconButton
                                  {...actionButtonProps}
                                  aria-label='Change lifecycle'
                                  icon={<Archive size={16} />}
                                  onClick={() =>
                                    certificate.lifecycleStatus ===
                                    'decommissioned'
                                      ? setRestoreTarget(certificate)
                                      : setRetireTarget(certificate)
                                  }
                                />
                              </Tooltip>
                            ) : null}
                          </HStack>
                        </Td>
                      ) : (
                        <Td
                          gridColumn={{ base: '1 / -1', lg: 'auto' }}
                          px={{ base: 0, lg: 4 }}
                          py={{ base: 0, lg: '0.55rem' }}
                          textAlign='right'
                          borderTopWidth={{ base: '1px', lg: 0 }}
                          borderBottomWidth={{ base: 0, lg: '1px' }}
                          borderColor={mobileActionBorder}
                        >
                          <Tooltip label='Details'>
                            <IconButton
                              {...actionButtonProps}
                              aria-label='Details'
                              icon={<MoreVertical size={16} />}
                              w={{ base: '100%', lg: '32px' }}
                              h={{ base: '38px', lg: '32px' }}
                              borderRadius={{ base: 0, lg: 'md' }}
                              onClick={() => setDetailsTarget(certificate)}
                            />
                          </Tooltip>
                        </Td>
                      )}
                    </Tr>
                  );
                })}
              </Tbody>
            </Table>
          </TableContainer>
        </Box>
      )}

      <RestoreCertificateModal
        certificate={restoreTarget}
        onClose={() => setRestoreTarget(null)}
        onRestore={handleRestore}
      />

      <RetireCertificateModal
        isOpen={Boolean(retireTarget)}
        onClose={() => setRetireTarget(null)}
        token={null}
        certificate={retireTarget}
        workspaceId={workspaceId}
        onRetire={handleRetire}
      />

      <SetupRenewalModal
        isOpen={Boolean(setupTarget)}
        onClose={() => setSetupTarget(null)}
        workspaceId={workspaceId}
        certificate={setupTarget}
        onSetUp={() => {
          showSuccess(
            'Renewing now',
            'Automatic renewal will be configured once this renewal job succeeds.'
          );
          refresh();
        }}
      />

      <DetachRenewalProfileModal
        isOpen={Boolean(detachTarget)}
        onClose={() => setDetachTarget(null)}
        workspaceId={workspaceId}
        certificate={detachTarget}
        onDetached={() => {
          showSuccess('Renewal profile detached');
          setDetachTarget(null);
          refresh();
        }}
      />

      <CertificateIdentityDetailModal
        key={`${workspaceId}/${detailsTarget?.identityId || detailsTarget?.id || ''}`}
        focusDeployments={focusDeployments}
        isOpen={Boolean(detailsTarget)}
        onClose={() => {
          setDetailsTarget(null);
          setFocusedCertificateId('');
        }}
        workspaceId={workspaceId}
        certificate={detailsTarget}
        onOpenCurrent={id => {
          const params = new URLSearchParams(location.search);
          params.set('certificateId', id);
          navigate(
            { pathname: location.pathname, search: params.toString() },
            { replace: true }
          );
          refresh();
        }}
        canManage={canManage}
        onChanged={refresh}
      />
      {canManage ? (
        <Modal
          isOpen={csrModalOpen}
          onClose={closeCsrModal}
          size='3xl'
          scrollBehavior='inside'
        >
          <ModalOverlay />
          <ModalContent my={0} maxH='calc(100dvh - 4rem)' overflow='hidden'>
            <ModalHeader>Public CSR workflows</ModalHeader>
            <ModalCloseButton />
            <ModalBody pb={6}>
              {csrCertificateId ? (
                <Button
                  size='sm'
                  mb={3}
                  onClick={() => setCsrCertificateId(null)}
                >
                  Start a new certificate CSR
                </Button>
              ) : null}
              <CsrWorkflowPanel
                key={csrCertificateId || 'new'}
                workspaceId={workspaceId}
                existingCertificateId={csrCertificateId}
                onChanged={refresh}
              />
            </ModalBody>
          </ModalContent>
        </Modal>
      ) : null}
    </DashboardPanel>
  );
}
