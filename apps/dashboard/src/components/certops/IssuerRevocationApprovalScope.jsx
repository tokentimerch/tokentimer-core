import { useEffect, useState } from 'react';
import { Alert, AlertIcon, Box, Text, VStack } from '@chakra-ui/react';
import { getIssuerRevocation } from './certopsIssuerRevocationApi.js';
import { directoryOriginOf, reasonLabel } from './issuerRevocationFormat.js';

function Row({ label, value, mono = false }) {
  return (
    <Box>
      <Text
        as='dt'
        fontSize='xs'
        fontWeight='semibold'
        color='dashboard.modal.muted'
      >
        {label}
      </Text>
      <Text
        as='dd'
        fontSize='sm'
        fontFamily={mono ? 'mono' : undefined}
        overflowWrap='anywhere'
      >
        {value || '--'}
      </Text>
    </Box>
  );
}

/**
 * Approver view of a `revoke-from-issuer` job. The payload facts come from the
 * job itself; the certificate name and known deployments come from a read.
 */
export default function IssuerRevocationApprovalScope({ job }) {
  const payload = job?.payload?.issuerRevocation;
  const [loaded, setLoaded] = useState({ status: 'loading', data: null });

  useEffect(() => {
    if (!job?.workspaceId || !job?.subjectId) {
      setLoaded({ status: 'error', data: null });
      return undefined;
    }
    let active = true;
    setLoaded({ status: 'loading', data: null });
    getIssuerRevocation(job.workspaceId, job.subjectId)
      .then(data => {
        if (active) setLoaded({ status: 'ready', data });
      })
      .catch(() => {
        if (active) setLoaded({ status: 'error', data: null });
      });
    return () => {
      active = false;
    };
  }, [job?.workspaceId, job?.subjectId]);

  const current = loaded.data?.certificate;
  const deployments = loaded.data?.deployments;
  const requested = loaded.data?.requests?.find(
    item => item.jobId === job?.id
  )?.certificate;
  const differs =
    loaded.status === 'ready' &&
    current?.fingerprintSha256 &&
    payload?.certificateSha256 &&
    current.fingerprintSha256 !== payload.certificateSha256;

  return (
    <Box
      as='section'
      aria-label='Immutable approval scope'
      border='1px solid'
      borderColor='dashboard.modal.border'
      overflowWrap='anywhere'
      borderRadius='md'
      p={3}
    >
      <Text fontWeight='semibold' mb={2}>
        Immutable approval scope
      </Text>
      <VStack align='stretch' spacing={3}>
        {payload ? (
          <Box as='dl' display='grid' gap={2}>
            <Row
              mono
              label='Certificate SHA-256'
              value={payload.certificateSha256}
            />
            <Row mono label='Issuer SHA-256' value={payload.issuerSha256} />
            <Row
              label='CA directory'
              value={directoryOriginOf(payload.directoryUrl) || 'Not shown'}
            />
            <Row label='Reason' value={reasonLabel(payload.reason)} />
            {loaded.status === 'ready' ? (
              <Row
                label='Common name'
                value={
                  requested?.commonName || (differs ? '' : current?.commonName)
                }
              />
            ) : null}
          </Box>
        ) : (
          <Alert status='error' fontSize='sm' role='alert'>
            <AlertIcon />
            The exact certificate for this request is unavailable. Refresh Jobs
            before approving.
          </Alert>
        )}

        {differs ? (
          <Alert status='warning' fontSize='sm' role='alert'>
            <AlertIcon />
            The current certificate differs from the one in this request.
          </Alert>
        ) : null}

        {loaded.status === 'ready' && deployments ? (
          <Box fontSize='sm'>
            <Text fontWeight='semibold'>
              Known deployments: {deployments.total ?? 0}
            </Text>
            {deployments.items?.length ? (
              <Box as='ul' pl={5}>
                {deployments.items.map(item => (
                  <li key={item.id}>
                    {item.label || item.id}
                    {item.status ? ` · ${item.status}` : ''}
                  </li>
                ))}
              </Box>
            ) : null}
            <Text color='dashboard.modal.muted'>
              Deployments outside the inventory can exist.
            </Text>
          </Box>
        ) : null}
        {loaded.status === 'error' ? (
          <Text fontSize='sm' color='dashboard.modal.muted'>
            Known deployments could not be loaded. Deployments outside the
            inventory can exist.
          </Text>
        ) : null}

        <Text fontSize='sm'>
          Approving asks the CA to revoke this exact certificate. Revocation can
          interrupt service and cannot be undone. Certificate files, deployments
          and renewal are not changed.
        </Text>
      </VStack>
    </Box>
  );
}
