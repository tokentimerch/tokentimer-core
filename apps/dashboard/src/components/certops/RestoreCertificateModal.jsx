import { useEffect, useState } from 'react';
import {
  Button,
  Input,
  Modal,
  ModalBody,
  ModalCloseButton,
  ModalContent,
  ModalFooter,
  ModalHeader,
  ModalOverlay,
  Text,
  Textarea,
} from '@chakra-ui/react';

export default function RestoreCertificateModal({
  certificate,
  onClose,
  onRestore,
}) {
  const [reason, setReason] = useState('');
  const [fingerprint, setFingerprint] = useState('');
  const [error, setError] = useState('');
  const [busy, setBusy] = useState(false);
  useEffect(() => {
    setReason('');
    setFingerprint('');
    setError('');
  }, [certificate]);
  const expected = String(certificate?.fingerprintSha256 || '')
    .replace(/:/g, '')
    .trim()
    .toLowerCase();
  const matches =
    /^[a-f0-9]{64}$/.test(expected) &&
    fingerprint.replace(/:/g, '').trim().toLowerCase() === expected;
  const submit = async () => {
    setBusy(true);
    setError('');
    try {
      await onRestore(reason.trim(), expected);
    } catch (err) {
      setError(
        err?.response?.data?.error || 'Could not restore this certificate.'
      );
    } finally {
      setBusy(false);
    }
  };
  return (
    <Modal isOpen={Boolean(certificate)} onClose={onClose}>
      <ModalOverlay />
      <ModalContent>
        <ModalHeader>Restore certificate</ModalHeader>
        <ModalCloseButton />
        <ModalBody>
          <Text mb={3}>
            Restore this decommissioned certificate to inventory. Management
            remains stopped; start managing separately. Previously suppressed
            alerts are not replayed.
          </Text>
          <Text mb={2}>SHA-256: {certificate?.fingerprintSha256}</Text>
          <Text mb={1}>Confirm SHA-256 fingerprint</Text>
          <Input
            aria-label='Confirm SHA-256 fingerprint'
            value={fingerprint}
            onChange={e => setFingerprint(e.target.value)}
          />
          <Text mt={3} mb={1}>
            Reason
          </Text>
          <Textarea
            aria-label='Reason'
            maxLength={512}
            value={reason}
            onChange={e => setReason(e.target.value)}
          />
          {error && (
            <Text color='red.500' role='alert' mt={2}>
              {error}
            </Text>
          )}
        </ModalBody>
        <ModalFooter>
          <Button mr={3} onClick={onClose}>
            Cancel
          </Button>
          <Button
            colorScheme='blue'
            isLoading={busy}
            isDisabled={!matches || !reason.trim()}
            onClick={submit}
          >
            Restore certificate
          </Button>
        </ModalFooter>
      </ModalContent>
    </Modal>
  );
}
