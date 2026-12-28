import { useRef, useState } from 'react';
import {
  Alert,
  AlertIcon,
  Box,
  Button,
  Checkbox,
  FormControl,
  FormLabel,
  Modal,
  ModalBody,
  ModalCloseButton,
  ModalFooter,
  ModalHeader,
  ModalOverlay,
  Select,
  Text,
  VStack,
} from '@chakra-ui/react';
import {
  DashboardModalFrame,
  DashboardModalTitle,
  useDashboardModalProps,
} from '../DashboardModalFrame.jsx';
import DashboardDetailsSection from '../DashboardDetailsSection.jsx';
import {
  confirmIssuerRevocation,
  issuerRevocationErrorMessage,
  requestIssuerRevocation,
} from './certopsIssuerRevocationApi.js';
import {
  formatWhen,
  ISSUER_REVOCATION_REASONS,
  reasonLabel,
  shortFingerprint,
} from './issuerRevocationFormat.js';

function newIdempotencyKey() {
  return globalThis.crypto.randomUUID();
}

function Field({ label, value, mono = false }) {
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
 * Mounted only while open, so each opening gets its own idempotency key and
 * a fresh form. `mode: 'review'` confirms an existing cleared request without
 * changing its reason.
 */
export default function IssuerRevocationRequestDialog(props) {
  const { workspaceId, certificateId, overview, request } = props;
  const identity = JSON.stringify([
    workspaceId,
    certificateId,
    request?.jobId,
    overview?.certificate?.fingerprintSha256,
    request?.certificate?.fingerprintSha256,
  ]);
  return <RequestForm key={identity} {...props} />;
}

function RequestForm({
  mode,
  workspaceId,
  certificateId,
  overview,
  request,
  onClose,
  onDone,
}) {
  const { footerProps, outlineButtonProps, dangerButtonProps } =
    useDashboardModalProps();
  const review = mode === 'review';
  const certificate = review ? request?.certificate : overview?.certificate;
  const fingerprint = certificate?.fingerprintSha256 || '';
  const [idempotencyKey] = useState(newIdempotencyKey);
  const [reason, setReason] = useState(review ? (request?.reason ?? 0) : 0);
  const [confirmed, setConfirmed] = useState(false);
  const [submitting, setSubmitting] = useState(false);
  const [error, setError] = useState('');
  const submittingRef = useRef(false);

  const deployments = overview?.deployments || { items: [], total: 0 };
  const approvalRequired = overview?.eligibility?.approvalRequired === true;
  const current = overview?.certificate;
  const sameCertificate =
    fingerprint && current?.fingerprintSha256 === fingerprint;
  const canSubmit = sameCertificate && confirmed && !submitting;

  const submit = async () => {
    if (submittingRef.current || !canSubmit) return;
    submittingRef.current = true;
    setSubmitting(true);
    setError('');
    try {
      if (review) {
        await confirmIssuerRevocation(
          workspaceId,
          certificateId,
          request.jobId,
          {
            expectedFingerprintSha256: fingerprint,
          }
        );
      } else {
        await requestIssuerRevocation(workspaceId, certificateId, {
          expectedFingerprintSha256: fingerprint,
          reason: Number(reason),
          idempotencyKey,
        });
      }
      submittingRef.current = false;
      onDone();
    } catch (failure) {
      // Keep the idempotency key: a retry must not create a second request.
      setError(
        issuerRevocationErrorMessage(
          failure,
          'The request could not be sent. Check the details and try again.'
        )
      );
      submittingRef.current = false;
      setSubmitting(false);
    }
  };

  const title = review
    ? 'Confirm CA revocation again'
    : 'Request CA revocation';

  return (
    <Modal
      isOpen
      onClose={onClose}
      isCentered
      scrollBehavior='inside'
      size='lg'
    >
      <ModalOverlay />
      <DashboardModalFrame aria-labelledby='issuer-revocation-dialog-title'>
        <ModalHeader id='issuer-revocation-dialog-title'>
          <DashboardModalTitle>{title}</DashboardModalTitle>
        </ModalHeader>
        <ModalCloseButton isDisabled={submitting} />
        <ModalBody>
          <VStack align='stretch' spacing={4}>
            {review ? (
              <Alert borderRadius='md' status='info' fontSize='sm'>
                <AlertIcon />
                Review mode: the reason stays as it was requested.
                {request?.request?.clearedMessage
                  ? ` ${request.request.clearedMessage}`
                  : ''}
              </Alert>
            ) : null}

            {!sameCertificate ? (
              <Alert borderRadius='md' status='warning' fontSize='sm'>
                <AlertIcon />
                The current certificate could not be matched. Close this dialog
                and review the certificate again.
              </Alert>
            ) : null}
            <DashboardDetailsSection
              title='Certificate identity'
              enclosed
              mb={0}
            >
              <Box as='dl' display='grid' gap={2} py={2} fontSize='sm'>
                <Field label='Common name' value={certificate?.commonName} />
                <Field mono label='SHA-256 fingerprint' value={fingerprint} />
                <Field
                  mono
                  label='Serial number'
                  value={certificate?.serialNumber}
                />
                <Field label='Issuer' value={certificate?.issuer} />
                <Field
                  label='Expires'
                  value={
                    certificate?.notAfter
                      ? formatWhen(certificate.notAfter)
                      : ''
                  }
                />
                <Field
                  label='CA directory'
                  value={sameCertificate ? current.directoryOrigin : null}
                />
                <Field
                  label='Agent'
                  value={sameCertificate ? current.agentName : null}
                />
                {review ? (
                  <Field label='Reason' value={reasonLabel(request?.reason)} />
                ) : null}
              </Box>
            </DashboardDetailsSection>

            <Box fontSize='sm' overflowWrap='anywhere'>
              <Text fontWeight='semibold'>
                Known deployments: {deployments.total}
              </Text>
              {deployments.items?.length ? (
                <Box
                  as='ul'
                  pl={5}
                  maxH='10rem'
                  overflowY='auto'
                  tabIndex={0}
                  aria-label='Known deployments'
                >
                  {deployments.items.map(item => (
                    <li key={item.id}>{item.label || item.id}</li>
                  ))}
                </Box>
              ) : null}
              <Text color='dashboard.modal.muted'>
                Deployments outside the inventory can exist. This list is never
                proof that every copy is known.
              </Text>
            </Box>

            <Alert borderRadius='md' status='warning' fontSize='sm' role='note'>
              <AlertIcon />
              <Text>
                Revocation can interrupt service for clients that still use this
                certificate. It cannot be undone. Certificate files, deployments
                and renewal are not changed.
              </Text>
            </Alert>

            {review ? null : (
              <FormControl>
                <FormLabel fontSize='sm'>Reason</FormLabel>
                <Select
                  size='sm'
                  value={reason}
                  onChange={event => setReason(Number(event.target.value))}
                  isDisabled={submitting}
                >
                  {ISSUER_REVOCATION_REASONS.map(option => (
                    <option key={option.value} value={option.value}>
                      {option.label}
                    </option>
                  ))}
                </Select>
              </FormControl>
            )}

            <Checkbox
              isChecked={confirmed}
              onChange={event => setConfirmed(event.target.checked)}
              isDisabled={submitting}
              size='sm'
            >
              <Text fontSize='sm'>
                I understand that this asks the CA to revoke this exact
                certificate ({shortFingerprint(fingerprint)}…) and that it
                cannot be undone.
              </Text>
            </Checkbox>

            <Text fontSize='sm' color='dashboard.modal.muted'>
              {approvalRequired
                ? 'Another person must approve this request before it is sent.'
                : 'No second approval is required before the request is sent.'}
            </Text>

            {error ? (
              <Alert
                borderRadius='md'
                status='error'
                fontSize='sm'
                role='alert'
              >
                <AlertIcon />
                {error}
              </Alert>
            ) : null}
          </VStack>
        </ModalBody>
        <ModalFooter {...footerProps} gap={3}>
          <Button
            {...outlineButtonProps}
            onClick={onClose}
            isDisabled={submitting}
          >
            Cancel
          </Button>
          <Button
            {...dangerButtonProps}
            whiteSpace='normal'
            onClick={submit}
            isDisabled={!canSubmit}
            isLoading={submitting}
          >
            {review ? 'Confirm revocation request' : 'Request revocation'}
          </Button>
        </ModalFooter>
      </DashboardModalFrame>
    </Modal>
  );
}
