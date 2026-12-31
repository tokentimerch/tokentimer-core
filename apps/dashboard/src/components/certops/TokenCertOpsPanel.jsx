import CertOpsBadge, {
  CertificateLifecycleBadge,
  ObservedRevocationBadge,
  hasObservedRevocationContext,
} from './CertOpsBadge.jsx';
import {
  Box,
  Code,
  Divider,
  GridItem,
  HStack,
  Link,
  Text,
  VStack,
} from '@chakra-ui/react';
import { Link as RouterLink } from 'react-router';
import { useDashboardTheme } from '../../hooks/useDashboardTheme';
import { DashboardErrorAlert } from '../DashboardPrimitives.jsx';
import CertificateInstances from './CertificateInstances.jsx';
import CertificateTimeline from './CertificateTimeline.jsx';
import KeyLocalityPlaces from './KeyLocalityPlaces.jsx';
import RenewalBadge from './RenewalBadge.jsx';
import RenewalPathBadge from './RenewalPathBadge.jsx';
import {
  AMBIGUOUS_CERTIFICATE_LINK_MESSAGE,
  formatDate,
  isCertToken,
  renewalDescriptor,
} from './certopsFormat';
import { useCertOpsForToken } from './useCertOps.js';

function Field({ label, children, colSpan = { base: 1, md: 1 } }) {
  const { muted, border } = useDashboardTheme();
  return (
    <GridItem colSpan={colSpan}>
      <Box
        bg='transparent'
        border='1px solid'
        borderColor={border}
        borderRadius='12px'
        p={{ base: 3.5, md: 4 }}
      >
        <Text fontSize='sm' fontWeight='semibold' color={muted} mb={2}>
          {label}
        </Text>
        <Box fontSize='sm'>{children || <Text color={muted}>--</Text>}</Box>
      </Box>
    </GridItem>
  );
}

/**
 * CertOps enrichment for an existing cert token in TokenDetailModal: key
 * locality, managed status, fingerprint, and observed-location history.
 */
export default function TokenCertOpsPanel({ token, tokenId }) {
  // Cheap guard before any hooks: only certificate assets get this panel. The
  // hooks live in CertOpsPanelBody so they are never called conditionally.
  if (!isCertToken(token)) return null;
  return (
    <CertOpsPanelBody
      tokenId={token?.id ?? tokenId}
      workspaceId={token?.workspace_id}
    />
  );
}

function CertOpsPanelBody({ tokenId, workspaceId }) {
  const { muted, dashboard } = useDashboardTheme();
  const {
    enabled,
    certificate,
    certificateCount,
    ambiguousLink,
    instances,
    instancesAvailable,
    instancesError,
    loading,
    error,
  } = useCertOpsForToken(tokenId);

  if (enabled === false || enabled === null) return null;
  if (loading) {
    return (
      <GridItem colSpan={{ base: 1, md: 2 }}>
        <Text fontSize='sm' color={muted}>
          Loading certificate operations data...
        </Text>
      </GridItem>
    );
  }
  if (error) {
    return (
      <GridItem colSpan={{ base: 1, md: 2 }}>
        <DashboardErrorAlert>{error}</DashboardErrorAlert>
      </GridItem>
    );
  }
  if (ambiguousLink) {
    return (
      <GridItem colSpan={{ base: 1, md: 2 }}>
        <Text fontSize='sm' color={muted}>
          {AMBIGUOUS_CERTIFICATE_LINK_MESSAGE}
        </Text>
        <Link
          as={RouterLink}
          to={`/certops/certificates${workspaceId ? `?workspace=${encodeURIComponent(workspaceId)}` : ''}`}
          color='blue.400'
        >
          Choose a certificate in Certificate Management
        </Link>
      </GridItem>
    );
  }
  if (!certificate) return null;

  const renewal = renewalDescriptor(certificate.renewal, certificate.notAfter);
  const sans = Array.isArray(certificate.subjectAltNames)
    ? certificate.subjectAltNames
    : [];
  const publicKeyLabel = [
    certificate.publicKeyAlgorithm,
    certificate.publicKeySize,
  ]
    .filter(Boolean)
    .join(' ');
  const fingerprintLabel =
    certificate.fingerprintSha256 ||
    (certificate.source === 'cert_manager'
      ? 'Not reported (status-only observation)'
      : 'Not available');

  return (
    <>
      <GridItem colSpan={{ base: 1, md: 2 }}>
        <Divider my={2} />
        <HStack spacing={3} mb={3} flexWrap='wrap'>
          <Text
            fontSize={{ base: 'md', md: 'lg' }}
            fontWeight='bold'
            color={muted}
          >
            Certificate operations
          </Text>
          <CertificateLifecycleBadge certificate={certificate} />
          {hasObservedRevocationContext(certificate) ? (
            <ObservedRevocationBadge result={certificate.observedRevocation} />
          ) : null}
          <RenewalBadge
            renewal={certificate.renewal}
            notAfter={certificate.notAfter}
          />
          <RenewalPathBadge certificate={certificate} />
        </HStack>
        {certificateCount > 1 ? (
          <Text fontSize='xs' color={muted} mb={3}>
            {certificateCount} certificates reference this token. Showing the
            most recently updated active certificate.
          </Text>
        ) : null}
        {certificate.renewalPathState &&
        certificate.renewalPathState !== 'healthy' ? (
          <Text
            fontSize='xs'
            color={
              certificate.renewalPathState === 'unknown'
                ? muted
                : dashboard.state.warning
            }
            mb={3}
          >
            {certificate.renewalPathSummary ||
              'Renewal path health could not be fully explained.'}
          </Text>
        ) : null}
      </GridItem>

      <Field label='Key locality'>
        <KeyLocalityPlaces
          keyMode={certificate.keyMode}
          keyReference={certificate.keyReference}
          locations={instances}
          empty={
            certificate.topologyRedacted
              ? 'Details are visible to workspace managers.'
              : 'Not recorded'
          }
        />
      </Field>

      <Field label='Automatic renewal'>
        <VStack align='start' spacing={2}>
          <RenewalBadge
            renewal={certificate.renewal}
            notAfter={certificate.notAfter}
          />
          <Text
            fontSize='xs'
            color={renewal.isWarning ? dashboard.state.warning : muted}
          >
            {renewal.help}
          </Text>
        </VStack>
      </Field>

      <Field label='Registration source'>
        {[certificate.source, certificate.sourceRef]
          .filter(Boolean)
          .join(' / ')}
      </Field>

      {certificate.serialNumber ? (
        <Field label='Serial number (managed)'>
          <Code fontSize='xs'>{certificate.serialNumber}</Code>
        </Field>
      ) : null}

      {certificate.notBefore ? (
        <Field label='Valid from'>{formatDate(certificate.notBefore)}</Field>
      ) : null}

      {certificate.notAfter ? (
        <Field label='Valid to'>{formatDate(certificate.notAfter)}</Field>
      ) : null}

      {publicKeyLabel ? (
        <Field label='Public key'>{publicKeyLabel}</Field>
      ) : null}

      {certificate.signatureAlgorithm ? (
        <Field label='Signature algorithm'>
          {certificate.signatureAlgorithm}
        </Field>
      ) : null}

      {sans.length > 0 ? (
        <GridItem colSpan={{ base: 1, md: 2 }}>
          <Text fontSize='sm' fontWeight='semibold' color={muted} mb={2}>
            Subject alternative names (managed)
          </Text>
          <HStack flexWrap='wrap' spacing={2}>
            {sans.map(san => (
              <CertOpsBadge key={san}>{san}</CertOpsBadge>
            ))}
          </HStack>
        </GridItem>
      ) : null}

      <Field label='SHA-256 fingerprint' colSpan={{ base: 1, md: 2 }}>
        <Code fontSize='xs' whiteSpace='pre-wrap' wordBreak='break-all'>
          {fingerprintLabel}
        </Code>
      </Field>

      <GridItem colSpan={{ base: 1, md: 2 }}>
        <Text fontSize='sm' fontWeight='semibold' color={muted} mb={2}>
          Observed locations
        </Text>
        <CertificateInstances
          instances={instances}
          available={instancesAvailable}
          error={instancesError}
        />
      </GridItem>

      <GridItem colSpan={{ base: 1, md: 2 }}>
        <Text fontSize='sm' fontWeight='semibold' color={muted} mb={2}>
          Job history
        </Text>
        <CertificateTimeline
          subjectType='managed_certificate'
          subjectId={certificate.id}
        />
      </GridItem>
    </>
  );
}
