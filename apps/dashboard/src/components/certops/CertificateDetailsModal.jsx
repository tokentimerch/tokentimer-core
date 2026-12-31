import {
  CertificateLifecycleBadge,
  ObservedRevocationBadge,
  hasObservedRevocationContext,
} from './CertOpsBadge.jsx';
import { CertificateRevocationSection } from './RevocationOrigins.jsx';
import Section from '../DashboardDetailsSection.jsx';
import AutoSyncProvenance from '../AutoSyncProvenance.jsx';
import { useCallback, useEffect, useId, useMemo, useState } from 'react';
import {
  Box,
  Button,
  Grid,
  HStack,
  Input,
  Link,
  Modal,
  ModalBody,
  ModalCloseButton,
  ModalHeader,
  ModalOverlay,
  Select,
  Spinner,
  Text,
  Textarea,
  VStack,
} from '@chakra-ui/react';
import { Link as RouterLink } from 'react-router';
import { FileText, History, Info, MapPin, Settings } from 'lucide-react';
import { TOKEN_CATEGORIES } from '../../constants/tokenCategories.js';
import { tokenAPI } from '../../utils/apiClient';
import { getShortCertificateAlertThresholds } from '../../utils/alertThresholds.js';
import CopyableId from '../CopyableId.jsx';
import {
  DashboardDetailsModalFrame,
  useDashboardModalProps,
} from '../DashboardModalFrame.jsx';
import {
  DashboardDetailsModalFooter,
  DashboardDetailsModalHeader,
  DashboardDetailsSummary,
} from '../DashboardModalDetails.jsx';
import {
  createTokenEditData,
  createTokenUpdatePayload,
} from '../tokenDetailForm.js';
import AlertingDetails from '../AlertingDetails.jsx';
import ContactGroupCheckboxGroup from '../ContactGroupCheckboxGroup.jsx';
import {
  formatContactGroupNames,
  hydrateContactGroupIds,
} from '../../utils/contactGroupAssignment.js';
import CertificateDeployments from './CertificateDeployments.jsx';
import CertificateInstances from './CertificateInstances.jsx';
import CertificateTimeline from './CertificateTimeline.jsx';
import IssuerRevocationPanel from './IssuerRevocationPanel.jsx';
import CertificateObservationHistory from './CertificateObservationHistory.jsx';
import KeyLocalityPlaces from './KeyLocalityPlaces.jsx';
import RenewalBadge from './RenewalBadge.jsx';
import RenewalScheduleFacts from './RenewalScheduleFacts.jsx';
import RenewalPathBadge from './RenewalPathBadge.jsx';
import { jobSubjectHref } from './certopsResourceLinks.js';
import { useCertOpsCanManage } from './useCertOps.js';
import {
  expiryDescriptor,
  AMBIGUOUS_CERTIFICATE_LINK_MESSAGE,
  formatDate,
  keyLocalityPlaces,
  observedRevocationDescriptor,
  revocationNeedsAttention,
  renewalDescriptor,
  sourceLabel,
} from './certopsFormat.js';

function hasValue(value) {
  if (Array.isArray(value)) return value.some(hasValue);
  if (typeof value === 'string') return value.trim().length > 0;
  return value !== null && value !== undefined;
}

function hasAnyValue(...values) {
  return values.some(hasValue);
}

function listLabel(value) {
  const values = Array.isArray(value) ? value : hasValue(value) ? [value] : [];
  return values
    .flatMap(item =>
      typeof item === 'string' ? item.split(',') : [String(item)]
    )
    .map(item => item.trim())
    .filter(Boolean)
    .join(', ');
}

function DetailRow({
  label,
  htmlFor,
  children,
  value,
  muted = false,
  mono = false,
  labelWidth = '150px',
  compactValue = false,
  tableStyle = false,
  propertyValueStyle = false,
  valueTitle,
}) {
  const content = children ?? (hasValue(value) ? value : '--');
  const showLabelDivider = tableStyle && !propertyValueStyle;
  const truncateValue = compactValue && !propertyValueStyle;
  return (
    <Grid
      data-detail-row
      data-compact-value={String(compactValue)}
      data-table-style={String(tableStyle)}
      data-property-value-style={String(propertyValueStyle)}
      templateColumns={{
        base: 'minmax(0, 1fr)',
        sm: `${labelWidth} minmax(0, 1fr)`,
      }}
      gap={{ base: 1, sm: propertyValueStyle ? 2 : tableStyle ? 0 : 4 }}
      alignItems={
        propertyValueStyle ? 'start' : tableStyle ? 'center' : 'start'
      }
      py={tableStyle ? 1.75 : 2.25}
      borderBottom={propertyValueStyle ? 0 : '1px solid'}
      borderColor='dashboard.modal.border'
      minW={0}
    >
      <Text
        as={htmlFor ? 'label' : undefined}
        htmlFor={htmlFor}
        pr={{ base: 0, sm: showLabelDivider ? 3 : 0 }}
        fontSize='xs'
        fontWeight='semibold'
        lineHeight='1.45'
        color='dashboard.modal.muted'
      >
        {label}
        {propertyValueStyle ? ' :' : ''}
      </Text>
      {typeof content === 'string' || typeof content === 'number' ? (
        <Text
          pl={{ base: 0, sm: showLabelDivider ? 3 : 0 }}
          borderLeftWidth={{ base: 0, sm: showLabelDivider ? '1px' : 0 }}
          borderColor='dashboard.modal.border'
          fontSize='sm'
          color={muted ? 'dashboard.modal.muted' : 'dashboard.modal.text'}
          fontFamily={mono ? 'mono' : undefined}
          fontWeight={compactValue ? 'medium' : undefined}
          lineHeight='1.45'
          overflowWrap={truncateValue ? 'normal' : 'anywhere'}
          whiteSpace={truncateValue ? 'nowrap' : 'pre-wrap'}
          overflow={truncateValue ? 'hidden' : undefined}
          textOverflow={truncateValue ? 'ellipsis' : undefined}
          title={truncateValue ? valueTitle || String(content) : undefined}
          minW={0}
        >
          {content}
        </Text>
      ) : (
        <Box
          pl={{ base: 0, sm: showLabelDivider ? 3 : 0 }}
          borderLeftWidth={{ base: 0, sm: showLabelDivider ? '1px' : 0 }}
          borderColor='dashboard.modal.border'
          color='dashboard.modal.text'
          minW={0}
          title={truncateValue ? valueTitle : undefined}
          sx={
            truncateValue
              ? {
                  '& > .chakra-text': {
                    fontWeight: 'medium',
                    whiteSpace: 'nowrap',
                    overflow: 'hidden',
                    textOverflow: 'ellipsis',
                  },
                }
              : undefined
          }
        >
          {content}
        </Box>
      )}
    </Grid>
  );
}

// Collapsed by default; lives at the end of Certificate operations.
function CertificateDiagnostics({
  certificate,
  identityId,
  canCompare,
  uncheckedRevocation,
  workspaceId,
  tableStyle,
  propertyValueStyle,
}) {
  const rowProps = { tableStyle, propertyValueStyle };
  const certificateHref = workspaceId
    ? jobSubjectHref('managed_certificate', certificate?.id, workspaceId)
    : null;
  return (
    <Box as='details' data-testid='certificate-diagnostics'>
      <Box
        as='summary'
        py={2}
        fontSize='xs'
        fontWeight='semibold'
        cursor='pointer'
      >
        Advanced certificate diagnostics
      </Box>
      <Box sx={{ '& > [data-detail-row]:last-of-type': { borderBottom: 0 } }}>
        {uncheckedRevocation ? (
          <DetailRow label='Revocation' {...rowProps}>
            <ObservedRevocationBadge result={certificate.observedRevocation} />
          </DetailRow>
        ) : null}
        {hasValue(certificate?.fingerprintSha256) ? (
          <DetailRow label='SHA-256 fingerprint' {...rowProps}>
            <CopyableId
              id={certificate.fingerprintSha256}
              size='sm'
              color='dashboard.modal.text'
            />
            {canCompare ? (
              <FingerprintComparison
                fingerprint={certificate.fingerprintSha256}
              />
            ) : null}
          </DetailRow>
        ) : null}
        {hasValue(identityId) ? (
          <DetailRow label='Certificate identity UUID' {...rowProps}>
            <CopyableId
              id={identityId}
              size='sm'
              color='dashboard.modal.text'
            />
          </DetailRow>
        ) : null}
        {hasValue(certificate?.id) ? (
          <DetailRow label='Managed certificate ID' {...rowProps}>
            <CopyableId
              id={certificate.id}
              size='sm'
              color='dashboard.modal.text'
            />
            {certificateHref ? (
              <Link as={RouterLink} to={certificateHref} color='blue.500'>
                Open managed certificate
              </Link>
            ) : null}
          </DetailRow>
        ) : null}
      </Box>
    </Box>
  );
}

function normalizeFingerprint(value) {
  if (typeof value !== 'string') return null;
  const trimmed = value.trim();
  if (
    !/^(?:[a-f0-9]{64}|(?:[a-f0-9]{2}[:-]){31}[a-f0-9]{2}|(?:[a-f0-9]{2}\s+){31}[a-f0-9]{2})$/i.test(
      trimmed
    )
  )
    return null;
  return trimmed.replace(/[:\s-]/g, '').toLowerCase();
}

function FingerprintComparison({ fingerprint }) {
  const [expanded, setExpanded] = useState(false);
  const [input, setInput] = useState('');
  const id = useId();
  const expected = normalizeFingerprint(fingerprint);
  if (!expected) return null;
  const observed = normalizeFingerprint(input);
  const matches = observed === expected;

  return (
    <Box mt={2}>
      <Button
        type='button'
        size='sm'
        variant='outline'
        aria-expanded={expanded}
        aria-controls={expanded ? id : undefined}
        onClick={() => {
          setInput('');
          setExpanded(!expanded);
        }}
      >
        Compare SHA-256
      </Button>
      {expanded ? (
        <VStack
          id={id}
          align='stretch'
          mt={2}
          borderWidth='1px'
          borderColor='dashboard.modal.border'
          borderRadius='md'
          p={3}
          spacing={2}
        >
          <Text
            as='label'
            htmlFor={`${id}-value`}
            fontSize='sm'
            fontWeight='medium'
          >
            Observed SHA-256 fingerprint
          </Text>
          <Input
            id={`${id}-value`}
            size='sm'
            maxLength={256}
            spellCheck={false}
            autoComplete='off'
            fontFamily='mono'
            value={input}
            placeholder='Paste the full fingerprint from the other location'
            onChange={event => setInput(event.target.value)}
            onKeyDown={event => {
              if (event.key === 'Enter') event.preventDefault();
            }}
          />
          <Text
            role='status'
            fontSize='sm'
            color={
              observed
                ? matches
                  ? 'dashboard.state.success'
                  : 'dashboard.state.danger'
                : 'dashboard.modal.muted'
            }
          >
            {!input.trim()
              ? 'Compared only in this browser. This does not verify TLS.'
              : !observed
                ? 'Enter all 64 hexadecimal digits of a SHA-256 fingerprint.'
                : matches
                  ? 'Exact match'
                  : 'Fingerprints do not match'}
          </Text>
        </VStack>
      ) : null}
    </Box>
  );
}

export default function CertificateDetailsModal({
  token,
  isOpen,
  onClose,
  isViewer,
  canManageRevocation = !isViewer,
  contactGroups = [],
  workspaceContacts = [],
  onTokenUpdated,
  certOps = {},
  compactTableSections = false,
  propertyValueRows = false,
  managedCertificateId,
  workspaceId,
  identityId,
  focusDeployments = false,
  identityPanel,
  currentRegistration,
  onOpenCurrent,
  showObservedLocations = true,
  titleOverride,
}) {
  const {
    headerProps,
    bodyProps,
    footerProps,
    closeButtonProps,
    outlineButtonProps,
    primaryButtonProps,
    tokens: modalTokens,
  } = useDashboardModalProps();
  const canManage = useCertOpsCanManage();
  const editFieldId = useId();
  const [saving, setSaving] = useState(false);
  const [hasObservationHistory, setHasObservationHistory] = useState(false);
  const [saveError, setSaveError] = useState('');
  const [isEditing, setIsEditing] = useState(false);
  const [editData, setEditData] = useState(() => createTokenEditData(token));

  const {
    certificate: linkedCertificate,
    ambiguousLink = false,
    instances = [],
    instancesAvailable = true,
    instancesError = '',
    loading: certOpsLoading = false,
    error: certOpsError = '',
  } = certOps;
  const certificate = ambiguousLink ? null : linkedCertificate;

  useEffect(() => {
    setSaveError('');
    setSaving(false);
    setIsEditing(false);
    setEditData(createTokenEditData(token));
  }, [token]);

  const category = TOKEN_CATEGORIES.find(
    item => item.value === token?.category
  );
  const type = category?.types.find(item => item.value === token?.type);
  const categoryLabel = category?.label || token?.category || 'Certificate';
  const typeLabel = type?.label || token?.type || 'Unknown type';
  const renewal = renewalDescriptor(
    certificate?.renewal,
    certificate?.notAfter
  );
  // The managed certificate's parsed X.509 validity drives lifecycle state.
  // The token's manually tracked asset date remains visible in Basic
  // information and is still editable, but must not override `notAfter`.
  const expiresAt = certificate?.notAfter || token?.expiresAt;
  const expiry = expiryDescriptor(expiresAt);
  const sections = listLabel(token?.section);
  const selectedCertificateFacts = Boolean(
    certificate && (identityId || certOps.certificates?.length > 1)
  );
  const domains = listLabel(
    selectedCertificateFacts ? certificate.subjectAltNames : token?.domains
  );
  const certificateSubject = selectedCertificateFacts
    ? certificate.subject
    : token?.subject;
  const sans = listLabel(certificate?.subjectAltNames);
  const publicKey = [
    certificate?.publicKeyAlgorithm,
    certificate?.publicKeySize,
  ]
    .filter(Boolean)
    .join(' ');
  const certificateIssuer = selectedCertificateFacts
    ? certificate.issuer
    : hasValue(token?.issuer)
      ? token.issuer
      : certificate?.issuer;
  const certificateSerialNumber = selectedCertificateFacts
    ? certificate.serialNumber
    : hasValue(token?.serial_number)
      ? token.serial_number
      : certificate?.serialNumber;
  const hasRenewalData = hasAnyValue(
    certificate?.renewal?.state,
    certificate?.renewal?.detail,
    certificate?.renewal?.renewBeforeDays,
    certificate?.renewal?.renewsFrom
  );
  const keyPlaces = keyLocalityPlaces({
    keyMode: certificate?.keyMode,
    keyReference: certificate?.keyReference,
    locations: instances,
  });
  const hasKeyLocality = keyPlaces.length > 0;
  const hasCertificateDetails = hasAnyValue(
    domains,
    certificateIssuer,
    certificateSerialNumber,
    certificateSubject,
    token?.contacts,
    token?.renewal_url
  );
  const lifecycleStatus = certificate?.lifecycleStatus || certificate?.status;
  const observation = certificate?.observedRevocation;
  const hasRevocation = hasObservedRevocationContext(certificate);
  // An unconfigured agent can still report a previously verified revocation.
  const uncheckedRevocation =
    hasRevocation &&
    (!observation ||
      (observation.verdict === 'not_configured' &&
        !revocationNeedsAttention(observedRevocationDescriptor(observation))));
  const showRevocation = hasRevocation && !uncheckedRevocation;
  const certificateIdentityId = identityId || certificate?.identityId;
  const hasDiagnostics =
    uncheckedRevocation ||
    hasValue(certificateIdentityId) ||
    hasAnyValue(certificate?.fingerprintSha256, certificate?.id);
  const hasCertificateOperations =
    hasDiagnostics ||
    hasAnyValue(
      certificate?.keyMode,
      certificate?.keyReference,
      hasRenewalData ? certificate?.renewal : null,
      certificate?.source,
      certificate?.sourceRef,
      certificate?.serialNumber,
      publicKey,
      certificate?.signatureAlgorithm,
      sans
    );
  const hasObservedLocations = Array.isArray(instances) && instances.length > 0;
  const expiryColor =
    expiry.scheme === 'red'
      ? 'dashboard.state.danger'
      : expiry.scheme === 'orange'
        ? 'dashboard.callout.warningText'
        : expiry.scheme === 'green'
          ? 'status.okText'
          : undefined;
  const suggestedAlertThresholds = getShortCertificateAlertThresholds(
    certificate?.notBefore,
    certificate?.notAfter
  );
  const summaryItems = [
    hasValue(expiresAt)
      ? {
          label: 'Expires',
          value: formatDate(expiresAt),
          help: (
            <Text
              as='span'
              color={expiryColor}
              _light={{ color: expiryColor }}
              _dark={{ color: expiryColor }}
              fontWeight='semibold'
            >
              {expiry.label}
            </Text>
          ),
        }
      : null,
    hasValue(certificate?.notBefore)
      ? { label: 'Valid from', value: formatDate(certificate.notBefore) }
      : null,
    suggestedAlertThresholds.length
      ? {
          label: 'Suggested alert thresholds',
          value: suggestedAlertThresholds.join(', '),
          help: 'Days before expiry. Set thresholds in Workspace preferences.',
        }
      : null,
    hasRenewalData
      ? {
          label: 'Auto-renewal',
          value:
            renewal.state === 'auto' && !renewal.isWarning
              ? 'Enabled'
              : renewal.label,
        }
      : null,
    hasKeyLocality
      ? {
          label: 'Key locality',
          value: keyPlaces.join(', '),
        }
      : null,
  ].filter(Boolean);
  const contactGroupLabel = useMemo(
    () =>
      formatContactGroupNames(
        hydrateContactGroupIds(token),
        contactGroups,
        token.id == null &&
          token.contact_group_ids === undefined &&
          token.contact_group_id === undefined
          ? 'Not recorded for this certificate'
          : 'Use workspace default'
      ),
    [contactGroups, token]
  );

  const workspaceContactOptions = useMemo(
    () =>
      workspaceContacts.map(contact => {
        const name = [contact.first_name, contact.last_name]
          .filter(Boolean)
          .join(' ')
          .trim();
        const label = [name, (contact.phone_e164 || '').trim()]
          .filter(Boolean)
          .join(' - ');
        return <option key={contact.id} value={label} />;
      }),
    [workspaceContacts]
  );

  const commonInputProps = {
    bg: modalTokens.inputBg,
    borderColor: modalTokens.inputBorder,
    borderRadius: '8px',
    color: modalTokens.text,
    size: 'sm',
    _placeholder: { color: modalTokens.muted },
    _hover: { borderColor: modalTokens.focusBorder },
    _focusVisible: {
      borderColor: modalTokens.focusBorder,
      boxShadow: `0 0 0 1px ${modalTokens.focusBorder}`,
    },
  };

  const updateField = useCallback(
    key => event => {
      setEditData(current => ({ ...current, [key]: event.target.value }));
    },
    []
  );

  const beginEditing = useCallback(() => {
    setEditData(createTokenEditData(token));
    setIsEditing(true);
  }, [token]);

  const cancelEditing = useCallback(() => {
    setEditData(createTokenEditData(token));
    setSaveError('');
    setIsEditing(false);
  }, [token]);

  const handleSave = useCallback(async () => {
    try {
      setSaving(true);
      setSaveError('');
      const updated = await tokenAPI.updateToken(
        token.id,
        createTokenUpdatePayload(editData, token)
      );
      onTokenUpdated?.(updated);
      setIsEditing(false);
    } catch (error) {
      setSaveError(
        error?.response?.data?.error ||
          error?.message ||
          'Failed to update certificate details'
      );
    } finally {
      setSaving(false);
    }
  }, [editData, onTokenUpdated, token]);

  if (!token) return null;

  return (
    <Modal
      isOpen={isOpen}
      onClose={onClose}
      scrollBehavior='inside'
      isCentered
      motionPreset='none'
    >
      <ModalOverlay />
      <DashboardDetailsModalFrame>
        <ModalHeader {...headerProps} py={{ base: 4, md: 4 }}>
          <DashboardDetailsModalHeader
            title={titleOverride || token.name}
            subtitle={`${categoryLabel} · ${typeLabel}`}
            badgeLabel={categoryLabel}
            badgeColorScheme='blue'
            statusBadges={
              showRevocation ||
              hasAnyValue(
                lifecycleStatus,
                hasRenewalData ? certificate?.renewal : null,
                certificate?.renewalPathState &&
                  certificate.renewalPathState !== 'healthy'
                  ? certificate.renewalPathState
                  : null
              ) ? (
                <>
                  {lifecycleStatus ? (
                    <CertificateLifecycleBadge certificate={certificate} />
                  ) : null}
                  {showRevocation ? (
                    <ObservedRevocationBadge result={observation} />
                  ) : null}
                  {hasRenewalData ? (
                    <RenewalBadge
                      renewal={certificate.renewal}
                      notAfter={certificate.notAfter}
                    />
                  ) : null}
                  {hasRenewalData ? (
                    <RenewalScheduleFacts
                      renewal={certificate.renewal}
                      placement='detail'
                    />
                  ) : null}
                  {certificate?.renewalPathState &&
                  certificate.renewalPathState !== 'healthy' ? (
                    <RenewalPathBadge certificate={certificate} />
                  ) : null}
                  {certificate?.renewalPathState &&
                  certificate.renewalPathState !== 'healthy' ? (
                    <Text
                      w='100%'
                      fontSize='xs'
                      color='dashboard.state.warning'
                    >
                      {certificate.renewalPathSummary ||
                        'Renewal path health could not be fully explained.'}
                    </Text>
                  ) : null}
                </>
              ) : null
            }
          />
          {currentRegistration?.changed ? (
            <VStack
              align='stretch'
              role='status'
              mt={2}
              p={2}
              bg='dashboard.bg.nested'
              borderWidth='1px'
              borderRadius='md'
              fontSize='sm'
              fontWeight='normal'
            >
              <Text fontWeight='semibold'>
                The selected registration now uses a different certificate.
              </Text>
              <Text overflowWrap='anywhere'>
                Current SHA-256 ·{' '}
                {currentRegistration.registration.fingerprintSha256}
              </Text>
              <Text>The details below belong to the earlier certificate.</Text>
              {onOpenCurrent ? (
                <Button
                  size='sm'
                  alignSelf='start'
                  isDisabled={isEditing}
                  onClick={() =>
                    onOpenCurrent(currentRegistration.registration.id)
                  }
                >
                  Open current certificate
                </Button>
              ) : null}
            </VStack>
          ) : currentRegistration?.error ? (
            <Text role='alert' mt={2} fontSize='sm' fontWeight='normal'>
              Could not verify the current fingerprint. Retrying while this
              certificate is visible.
            </Text>
          ) : null}
        </ModalHeader>
        <ModalCloseButton {...closeButtonProps} top={{ base: 3, md: 3 }} />

        <ModalBody {...bodyProps} py={{ base: 4, md: 4 }}>
          <DashboardDetailsSummary items={summaryItems} />

          {certOpsLoading ? (
            <HStack mb={4} spacing={2} color='dashboard.modal.muted'>
              <Spinner size='xs' />
              <Text fontSize='sm'>Loading certificate operations data...</Text>
            </HStack>
          ) : null}
          {certOpsError ? (
            <Text mb={4} fontSize='sm' color='red.400'>
              {certOpsError}
            </Text>
          ) : null}
          {certOps.certificates?.length > 1 && certOps.selectCertificate ? (
            <Select
              mb={4}
              aria-label='Certificate to inspect'
              value={certificate?.id || ''}
              onChange={event => certOps.selectCertificate(event.target.value)}
            >
              <option value=''>Select a managed certificate</option>
              {certOps.certificates.map((item, index) => (
                <option key={item.id} value={item.id}>
                  {item.commonName ||
                    item.name ||
                    item.subjectAltNames?.[0] ||
                    'Certificate'}{' '}
                  · {sourceLabel(item.source)} ·{' '}
                  {item.sourceRef || `Registration ${index + 1}`} ·{' '}
                  {item.status || 'Unknown'}
                </option>
              ))}
            </Select>
          ) : null}
          {ambiguousLink ? (
            <Box mb={4} role='status'>
              <Text fontSize='sm' color='dashboard.modal.muted'>
                {canManage
                  ? AMBIGUOUS_CERTIFICATE_LINK_MESSAGE
                  : 'This asset is linked to multiple managed certificates.'}
              </Text>
              {canManage ? (
                <Link
                  as={RouterLink}
                  to={`/certops/certificates${token.workspace_id ? `?workspace=${encodeURIComponent(token.workspace_id)}` : ''}`}
                  fontSize='sm'
                  color='blue.400'
                >
                  Choose a certificate in Certificate Management
                </Link>
              ) : null}
            </Box>
          ) : null}
          {certificate?.topologyRedacted ? (
            <Text
              mb={4}
              fontSize='sm'
              color='dashboard.modal.muted'
              role='status'
            >
              Server names, paths and agent messages are visible to workspace
              managers.
            </Text>
          ) : null}

          <Box minW={0}>
            <Section
              title='Basic information'
              icon={Info}
              columns={2}
              enclosed={compactTableSections}
              compactValues={compactTableSections && !isEditing}
              propertyValueRows={propertyValueRows}
            >
              {hasValue(token.id) ? (
                <DetailRow label='Token ID'>
                  <CopyableId
                    id={token.id}
                    size='sm'
                    color='dashboard.modal.text'
                  />
                </DetailRow>
              ) : null}
              {hasValue(token.type) ? (
                <DetailRow label='Type' value={typeLabel} />
              ) : null}
              {hasValue(token.category) ? (
                <DetailRow label='Category' value={categoryLabel} />
              ) : null}
              {isEditing || hasValue(token.name) ? (
                <DetailRow
                  label='Name'
                  htmlFor={isEditing ? `${editFieldId}-name` : undefined}
                  valueTitle={token.name}
                >
                  {isEditing ? (
                    <Input
                      {...commonInputProps}
                      id={`${editFieldId}-name`}
                      value={editData.name}
                      onChange={updateField('name')}
                      maxLength={255}
                    />
                  ) : (
                    <Text fontSize='sm'>{token.name}</Text>
                  )}
                </DetailRow>
              ) : null}
              {isEditing || hasValue(sections) ? (
                <DetailRow
                  label='Section'
                  htmlFor={isEditing ? `${editFieldId}-section` : undefined}
                  valueTitle={sections}
                >
                  {isEditing ? (
                    <Input
                      {...commonInputProps}
                      id={`${editFieldId}-section`}
                      value={editData.section}
                      onChange={updateField('section')}
                      maxLength={255}
                      placeholder='e.g. prod, AWS, security team'
                    />
                  ) : (
                    <Text fontSize='sm'>{sections}</Text>
                  )}
                </DetailRow>
              ) : null}
              <DetailRow label='Contact groups' valueTitle={contactGroupLabel}>
                {isEditing ? (
                  <ContactGroupCheckboxGroup
                    contactGroups={contactGroups}
                    value={editData.contact_group_ids}
                    onChange={ids =>
                      setEditData(current => ({
                        ...current,
                        contact_group_ids: ids,
                      }))
                    }
                  />
                ) : (
                  <Text fontSize='sm'>{contactGroupLabel}</Text>
                )}
              </DetailRow>
              {isEditing ? (
                <DetailRow
                  label='Asset expiration'
                  htmlFor={isEditing ? `${editFieldId}-expiresAt` : undefined}
                >
                  {isEditing ? (
                    <Input
                      {...commonInputProps}
                      id={`${editFieldId}-expiresAt`}
                      type='date'
                      value={editData.expiresAt}
                      onChange={updateField('expiresAt')}
                    />
                  ) : (
                    <Text fontSize='sm'>{formatDate(token.expiresAt)}</Text>
                  )}
                </DetailRow>
              ) : null}
              {hasValue(token.created_at) ? (
                <DetailRow
                  label='Created'
                  value={formatDate(token.created_at)}
                />
              ) : null}
              {token.imported_at ? (
                <DetailRow
                  label='Imported'
                  value={formatDate(token.imported_at)}
                />
              ) : null}
              {hasValue(token.updated_at) ? (
                <DetailRow
                  label='Last updated'
                  value={formatDate(token.updated_at)}
                />
              ) : null}
              {hasValue(token.last_used) ? (
                <DetailRow
                  label='Last used'
                  value={formatDate(token.last_used)}
                />
              ) : null}
            </Section>

            {token.id ? (
              <AutoSyncProvenance
                tokenId={token.id}
                ownership={
                  token.auto_sync_managed
                    ? 'Managed'
                    : token.auto_sync_observed
                      ? 'Observed'
                      : 'Manual or legacy'
                }
              />
            ) : null}

            {isEditing || hasCertificateDetails ? (
              <Section
                title='Certificate details'
                icon={FileText}
                columns={2}
                enclosed={compactTableSections}
                compactValues={compactTableSections && !isEditing}
                propertyValueRows={propertyValueRows}
              >
                {isEditing || hasValue(domains) ? (
                  <DetailRow
                    label='Domains'
                    htmlFor={isEditing ? `${editFieldId}-domains` : undefined}
                    valueTitle={domains}
                  >
                    {isEditing ? (
                      <Input
                        {...commonInputProps}
                        id={`${editFieldId}-domains`}
                        value={editData.domains}
                        onChange={updateField('domains')}
                        maxLength={500}
                        placeholder='example.com, www.example.com'
                      />
                    ) : (
                      <Text fontSize='sm' overflowWrap='anywhere'>
                        {domains}
                      </Text>
                    )}
                  </DetailRow>
                ) : null}
                {isEditing || hasValue(certificateIssuer) ? (
                  <DetailRow
                    label='Issuer'
                    htmlFor={isEditing ? `${editFieldId}-issuer` : undefined}
                    valueTitle={certificateIssuer}
                  >
                    {isEditing ? (
                      <Input
                        {...commonInputProps}
                        id={`${editFieldId}-issuer`}
                        value={editData.issuer}
                        onChange={updateField('issuer')}
                        maxLength={255}
                        placeholder="Let's Encrypt, DigiCert"
                      />
                    ) : (
                      <Text fontSize='sm'>{certificateIssuer}</Text>
                    )}
                  </DetailRow>
                ) : null}
                {isEditing || hasValue(certificateSerialNumber) ? (
                  <DetailRow
                    label='Serial number'
                    htmlFor={
                      isEditing ? `${editFieldId}-serial_number` : undefined
                    }
                  >
                    {isEditing ? (
                      <Input
                        {...commonInputProps}
                        id={`${editFieldId}-serial_number`}
                        value={editData.serial_number}
                        onChange={updateField('serial_number')}
                        maxLength={255}
                        placeholder='Optional'
                      />
                    ) : (
                      <CopyableId
                        id={certificateSerialNumber}
                        size='sm'
                        color='dashboard.modal.text'
                      />
                    )}
                  </DetailRow>
                ) : null}
                {isEditing || hasValue(certificateSubject) ? (
                  <DetailRow
                    label='Subject'
                    htmlFor={isEditing ? `${editFieldId}-subject` : undefined}
                    valueTitle={certificateSubject}
                  >
                    {isEditing ? (
                      <Textarea
                        {...commonInputProps}
                        id={`${editFieldId}-subject`}
                        minH='64px'
                        value={editData.subject}
                        onChange={updateField('subject')}
                        maxLength={1000}
                        placeholder='CN=example.com, O=Example Corp, C=US'
                      />
                    ) : (
                      <Text fontSize='sm' overflowWrap='anywhere'>
                        {certificateSubject}
                      </Text>
                    )}
                  </DetailRow>
                ) : null}
                {isEditing || hasValue(token.contacts) ? (
                  <DetailRow
                    label='Contacts / key custodian'
                    htmlFor={isEditing ? `${editFieldId}-contacts` : undefined}
                    valueTitle={token.contacts}
                  >
                    {isEditing ? (
                      <Input
                        {...commonInputProps}
                        id={`${editFieldId}-contacts`}
                        value={editData.contacts}
                        onChange={updateField('contacts')}
                        list='certificate-workspace-contacts'
                        maxLength={500}
                        placeholder='Who manages this certificate?'
                      />
                    ) : (
                      <Text fontSize='sm'>{token.contacts}</Text>
                    )}
                  </DetailRow>
                ) : null}
                {isEditing || hasValue(token.renewal_url) ? (
                  <DetailRow
                    label='Renewal URL'
                    htmlFor={
                      isEditing ? `${editFieldId}-renewal_url` : undefined
                    }
                    valueTitle={token.renewal_url}
                  >
                    {isEditing ? (
                      <Input
                        {...commonInputProps}
                        id={`${editFieldId}-renewal_url`}
                        type='url'
                        value={editData.renewal_url}
                        onChange={updateField('renewal_url')}
                        maxLength={500}
                        placeholder='https://provider.com/renew'
                      />
                    ) : (
                      <Text fontSize='sm' overflowWrap='anywhere'>
                        {token.renewal_url}
                      </Text>
                    )}
                  </DetailRow>
                ) : null}
              </Section>
            ) : null}

            {hasRevocation && !isEditing ? (
              <CertificateRevocationSection
                certificate={certificate}
                workspaceId={
                  workspaceId || certOps.workspaceId || token.workspace_id
                }
                canManage={canManageRevocation}
                enclosed={compactTableSections}
                onRefresh={certOps.refresh}
              />
            ) : null}

            {hasCertificateOperations ? (
              <Section
                title='Certificate operations'
                icon={Settings}
                columns={2}
                enclosed={compactTableSections}
                compactValues={compactTableSections && !isEditing}
                propertyValueRows={propertyValueRows}
                footer={
                  hasDiagnostics ? (
                    <CertificateDiagnostics
                      key={JSON.stringify([
                        workspaceId ||
                          certOps.workspaceId ||
                          token.workspace_id,
                        certificate?.fingerprintSha256,
                      ])}
                      certificate={certificate}
                      identityId={certificateIdentityId}
                      canCompare={isOpen && !isEditing}
                      uncheckedRevocation={uncheckedRevocation}
                      workspaceId={
                        isViewer || identityPanel
                          ? null
                          : workspaceId ||
                            certOps.workspaceId ||
                            token.workspace_id
                      }
                      tableStyle={compactTableSections}
                      propertyValueStyle={propertyValueRows}
                    />
                  ) : null
                }
              >
                {hasKeyLocality ? (
                  <DetailRow label='Key locality'>
                    <KeyLocalityPlaces
                      keyMode={certificate.keyMode}
                      keyReference={certificate.keyReference}
                      locations={instances}
                    />
                  </DetailRow>
                ) : null}
                {hasRenewalData ? (
                  <DetailRow label='Automatic renewal'>
                    <Text fontSize='xs' color='dashboard.modal.muted'>
                      {renewal.help}
                    </Text>
                  </DetailRow>
                ) : null}
                {hasAnyValue(certificate?.source, certificate?.sourceRef) ? (
                  <DetailRow label='Registration source'>
                    <VStack align='start' spacing={1} minW={0}>
                      {hasValue(certificate.source) ? (
                        <Text fontSize='sm'>
                          {sourceLabel(certificate.source)}
                        </Text>
                      ) : null}
                      {certificate.sourceRef ? (
                        <CopyableId
                          id={certificate.sourceRef}
                          size='xs'
                          color='dashboard.modal.text'
                        />
                      ) : null}
                    </VStack>
                  </DetailRow>
                ) : null}
                {hasValue(certificate?.serialNumber) ? (
                  <DetailRow label='Serial number (managed)'>
                    <CopyableId
                      id={certificate.serialNumber}
                      size='sm'
                      color='dashboard.modal.text'
                    />
                  </DetailRow>
                ) : null}
                {hasValue(publicKey) ? (
                  <DetailRow label='Public key' value={publicKey} />
                ) : null}
                {hasValue(certificate?.signatureAlgorithm) ? (
                  <DetailRow
                    label='Signature algorithm'
                    value={certificate.signatureAlgorithm}
                  />
                ) : null}
                {hasValue(sans) ? (
                  <DetailRow
                    label='Subject alternative names (managed)'
                    value={sans}
                    valueTitle={sans}
                  />
                ) : null}
              </Section>
            ) : null}

            {isEditing || hasValue(token.notes) || identityPanel ? (
              <Section title='Notes' enclosed={compactTableSections}>
                <Box
                  data-detail-row
                  py={compactTableSections ? 1.75 : 3}
                  px={compactTableSections ? 0 : 3}
                >
                  {isEditing ? (
                    <Textarea
                      aria-label='Notes'
                      {...commonInputProps}
                      minH='72px'
                      value={editData.notes}
                      onChange={updateField('notes')}
                      maxLength={500}
                      placeholder='Additional information'
                    />
                  ) : (
                    <Text
                      fontSize='sm'
                      whiteSpace='pre-wrap'
                      color={
                        hasValue(token.notes)
                          ? undefined
                          : 'dashboard.modal.muted'
                      }
                    >
                      {/^Imported by CertOps agent issuance\. Fingerprint: [\da-f]{64}\./i.test(
                        token.notes
                      )
                        ? token.notes.replace(
                            'Fingerprint:',
                            'Fingerprint at import (historical):'
                          )
                        : hasValue(token.notes)
                          ? token.notes
                          : 'No notes added.'}
                    </Text>
                  )}
                </Box>
              </Section>
            ) : null}
            {canManage && (certificate?.id || identityId) ? (
              <CertificateDeployments
                workspaceId={
                  workspaceId || certOps.workspaceId || token.workspace_id
                }
                managedCertificateId={
                  identityId ? managedCertificateId : certificate?.id
                }
                identityId={certificateIdentityId}
                isOpen={isOpen}
                registration={
                  !isEditing && !currentRegistration?.changed
                    ? currentRegistration?.registration
                    : undefined
                }
                onRefresh={currentRegistration?.reload}
                focus={focusDeployments}
              />
            ) : null}
            {identityPanel || null}
            {showObservedLocations &&
            !identityPanel &&
            (hasObservedLocations || certificate?.id) ? (
              <Box
                display={
                  hasObservedLocations || hasObservationHistory
                    ? undefined
                    : 'none'
                }
              >
                <Section
                  title='Observed locations'
                  enclosed
                  icon={MapPin}
                  headerAction={
                    <CertificateObservationHistory
                      workspaceId={
                        workspaceId || certOps.workspaceId || token.workspace_id
                      }
                      certificateId={certificate?.id}
                      fingerprintSha256={certificate?.fingerprintSha256}
                      enabled={isOpen}
                      onAvailabilityChange={setHasObservationHistory}
                    />
                  }
                  description='Where this certificate has most recently been observed.'
                  contentBorder={false}
                >
                  <Box data-detail-row>
                    <CertificateInstances
                      instances={instances}
                      available={instancesAvailable}
                      error={instancesError}
                    />
                  </Box>
                </Section>
              </Box>
            ) : null}

            {certificate?.id ? (
              <IssuerRevocationPanel
                workspaceId={
                  workspaceId || certOps.workspaceId || token.workspace_id
                }
                certificateId={certificate.id}
              />
            ) : null}
            {certificate?.id ? (
              <CertificateTimeline
                compact
                hideWhenEmpty
                subjectType='managed_certificate'
                subjectId={certificate.id}
                renderContainer={content => (
                  <Section
                    title='Job history'
                    enclosed
                    icon={History}
                    description='Latest certificate operation and its activity.'
                    contentBorder={false}
                  >
                    <Box data-detail-row py={2}>
                      {content}
                    </Box>
                  </Section>
                )}
              />
            ) : null}
            {token.id ? (
              <AlertingDetails
                token={token}
                enabled={isOpen}
                showDiagnostics={isViewer === false}
              />
            ) : null}
          </Box>

          <datalist id='certificate-workspace-contacts'>
            {workspaceContactOptions}
          </datalist>
        </ModalBody>

        <DashboardDetailsModalFooter
          footerProps={footerProps}
          tokens={modalTokens}
          isViewer={isViewer}
          message={
            identityPanel && isViewer
              ? 'Certificate metadata is read-only.'
              : undefined
          }
          isEditing={isEditing}
          saveError={saveError}
          saving={saving}
          onBeginEdit={beginEditing}
          onCancelEdit={cancelEditing}
          onClose={onClose}
          onSave={handleSave}
          outlineButtonProps={outlineButtonProps}
          primaryButtonProps={primaryButtonProps}
        />
      </DashboardDetailsModalFrame>
    </Modal>
  );
}
