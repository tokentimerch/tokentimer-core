import { useEffect, useRef, useState } from 'react';
import {
  Alert,
  AlertDescription,
  AlertIcon,
  Button,
  FormControl,
  FormHelperText,
  FormLabel,
  HStack,
  Input,
  Modal,
  ModalBody,
  ModalCloseButton,
  ModalFooter,
  ModalHeader,
  ModalOverlay,
  Select,
  Stack,
  Text,
} from '@chakra-ui/react';
import {
  DashboardModalDescription,
  DashboardModalFrame,
  DashboardModalTitle,
  useDashboardModalProps,
} from '../DashboardModalFrame.jsx';
import { findListedIssuer, formatDate } from './certopsFormat.js';
import {
  confirmIssuerKey,
  createIssuer,
  discardIssuer,
  dispatchIssuerPreflight,
  listIssuers,
} from './certopsEnrollmentsApi';
import LearnMorePanel from '../LearnMorePanel.jsx';
import { ApprovalWaitPanel } from '../onboarding/approvalPolicy.jsx';
import JobActivity from '../onboarding/JobActivity.jsx';
import { isJobFinal } from '../onboarding/jobTimeline.js';
import { Callout, FactsList } from '../onboarding/panels.jsx';
import { getJob } from './certopsJobsApi.js';
import { failedPreflightMessage } from './adcsPreflightJob.js';
import { ADCS_DOCS } from '../../utils/docsUrls.js';
import { showError, showSuccess } from '../../utils/toast.js';

const STEPS = ['Name', 'Check the CA', 'Choose a certificate'];

function errorText(err, fallback) {
  return err?.response?.data?.error || fallback;
}

function reasonsOf(check) {
  return Array.isArray(check?.reasons) ? check.reasons.filter(Boolean) : [];
}

function certTime(value) {
  const time = Date.parse(value || '');
  return Number.isFinite(time) ? time : 0;
}

function groupCaCertificates(certs) {
  const groups = [];
  const indexByKey = new Map();
  (certs || []).forEach((cert, index) => {
    const keySha256 = cert?.keySha256;
    if (!keySha256) return;
    let group = indexByKey.get(keySha256);
    if (!group) {
      group = { keySha256, certificates: [], firstIndex: index };
      indexByKey.set(keySha256, group);
      groups.push(group);
    }
    group.certificates.push(cert);
  });
  for (const group of groups) {
    group.certificates.sort(
      (a, b) => certTime(b.notBefore) - certTime(a.notBefore)
    );
    group.thumbprintSha1 = group.certificates.find(
      cert => cert.thumbprintSha1
    )?.thumbprintSha1;
  }
  groups.sort(
    (a, b) =>
      certTime(b.certificates[0]?.notBefore) -
        certTime(a.certificates[0]?.notBefore) || a.firstIndex - b.firstIndex
  );
  return groups;
}

function adviceFor(issuer, agents) {
  if (!agents.length) {
    return {
      status: 'warning',
      text: 'No Windows agent is registered. Install the agent on a domain machine that can reach the CA, then open this dialog again.',
    };
  }
  const preflight = issuer?.lastPreflight;
  if (!preflight) {
    return {
      status: 'info',
      text: 'The check runs on the agent you select. It stores the CA certificate and the template OID on that agent, and it does not issue a certificate. Run it on the agent that will enroll. If this stays waiting, confirm that agent is online, that its enrollment rule names this CA and template, and that its build advertises AD CS preflight.',
    };
  }
  const notes = [];
  if (preflight.templateCheck?.verdict !== 'safe') {
    const reasons = reasonsOf(preflight.templateCheck);
    notes.push(
      `Template check is ${preflight.templateCheck?.verdict || 'missing'}${reasons.length ? `: ${reasons.join(', ')}` : ''}. Use the template common name the CA publishes, and make sure an agent enrollment rule names that same template.`
    );
  }
  if (preflight.caCheck?.verdict !== 'safe') {
    const reasons = reasonsOf(preflight.caCheck);
    notes.push(
      `CA check is ${preflight.caCheck?.verdict || 'missing'}${reasons.length ? `: ${reasons.join(', ')}` : ''}. CA config is the CA computer's DNS name, a backslash, and the CA name from the Certification Authority console.`
    );
  }
  if (notes.length) return { status: 'error', text: notes.join(' ') };
  if (!issuer.currentVersion || issuer.revalidationRequired) {
    return {
      status: 'info',
      text: 'Both checks are safe. Choose the newest CA certificate. Enrollment accepts only the certificate you pin here.',
    };
  }
  return {
    status: 'success',
    text: 'This issuer is ready. Create a renewal profile that selects it, then attach that profile to the certificate you want renewed.',
  };
}

function preflightCameBackUnsafe(issuer) {
  const preflight = issuer?.lastPreflight;
  if (!preflight) return false;
  return (
    preflight.templateCheck?.verdict === 'unsafe' ||
    preflight.caCheck?.verdict === 'unsafe'
  );
}

export default function AdcsIssuerWizard({
  isOpen,
  onClose,
  workspaceId,
  agents,
  paused,
  onChanged,
  setupGuide = false,
  initialName = '',
  initialAgentId = '',
  initialCaConfig = '',
  initialTemplate = '',
}) {
  const modal = useDashboardModalProps();
  const seedRef = useRef({});
  seedRef.current = { initialName, initialCaConfig, initialTemplate };
  const agentSeededRef = useRef(false);
  const [step, setStep] = useState(0);
  const [name, setName] = useState('');
  const [issuer, setIssuer] = useState(null);
  const [agentId, setAgentId] = useState('');
  const [caConfig, setCaConfig] = useState('');
  const [template, setTemplate] = useState('');
  const [busy, setBusy] = useState(false);
  const [waiting, setWaiting] = useState(false);
  // The running or last check: its job, shown live here, and what it covers.
  const [check, setCheck] = useState(null);
  const [checkStatus, setCheckStatus] = useState('');
  const [checkPassed, setCheckPassed] = useState(false);
  // The job is still open after a minute: keep watching, but allow a new check.
  const [overdue, setOverdue] = useState(false);
  const [localError, setLocalError] = useState('');
  const draftIdRef = useRef(null);
  const finishedRef = useRef(false);
  const expectedPairRef = useRef(null);

  useEffect(() => {
    if (!isOpen) {
      setStep(0);
      setName('');
      setIssuer(null);
      setAgentId('');
      setCaConfig('');
      setTemplate('');
      setBusy(false);
      setWaiting(false);
      setCheck(null);
      setCheckStatus('');
      setCheckPassed(false);
      setOverdue(false);
      setLocalError('');
      agentSeededRef.current = false;
      return;
    }
    finishedRef.current = false;
    draftIdRef.current = null;
    // Callers may prefill the form; the operator can still change it.
    const seed = seedRef.current;
    setName(seed.initialName || '');
    setCaConfig(seed.initialCaConfig || '');
    setTemplate(seed.initialTemplate || '');
  }, [isOpen]);

  // The agent list can arrive after the dialog opens, so seed it once.
  useEffect(() => {
    if (!isOpen || agentSeededRef.current || !initialAgentId) return;
    if (!agents.some(agent => agent.id === initialAgentId)) return;
    agentSeededRef.current = true;
    setAgentId(initialAgentId);
  }, [isOpen, initialAgentId, agents]);

  useEffect(() => {
    if (!isOpen || !waiting || !issuer?.id) return undefined;
    let cancelled = false;
    let reading = false;
    let attempts = 0;
    const timer = setInterval(async () => {
      // A slow answer must not arrive after a newer one.
      if (reading) return;
      reading = true;
      try {
        const current = await findListedIssuer(
          listIssuers,
          workspaceId,
          issuer.id,
          { includeUnconfigured: true }
        );
        if (cancelled) return;
        if (current) setIssuer(current);
        // An agent refusal never updates the issuer, so read the job itself.
        // A job that cannot be read must not stop the wait for the verdict.
        let job = null;
        if (check?.jobId) {
          try {
            job = (await getJob(workspaceId, check.jobId))?.job;
          } catch {
            job = null;
          }
          if (cancelled) return;
          setCheckStatus(job?.status || '');
          const failure = failedPreflightMessage(job);
          if (failure) {
            setWaiting(false);
            setLocalError(failure);
            return;
          }
        }
        // The minute starts once an approver has let the job go.
        if (job?.status !== 'pending_approval') attempts += 1;
        const expected = expectedPairRef.current;
        const pairMatches = Boolean(
          current?.lastPreflight?.caConfig === expected?.caConfig &&
          current?.lastPreflight?.template === expected?.template &&
          current?.lastPreflightJobId &&
          current.lastPreflightJobId !== expected?.previousJobId
        );
        const safe =
          pairMatches &&
          current?.lastPreflight?.templateCheck?.verdict === 'safe' &&
          current?.lastPreflight?.caCheck?.verdict === 'safe';
        if (safe || pairMatches) {
          setWaiting(false);
          setLocalError('');
          setCheckPassed(safe);
        } else if (attempts >= 20) {
          // A job that is still open can finish later, so keep watching it.
          const open = Boolean(job?.status) && !isJobFinal(job.status);
          if (open) setOverdue(true);
          else setWaiting(false);
          if (!open || attempts === 20) {
            // Without this the dialog just waits and says nothing.
            setLocalError(
              'The agent has not reported a verdict yet. Check that it is online, that its enrollment rule names this CA config and template, and that TokenTimerAgent was restarted after the rule was saved. Then run the check again.'
            );
          }
        }
      } catch (err) {
        if (!cancelled) {
          setWaiting(false);
          setLocalError(
            errorText(err, 'Could not refresh the preflight verdict.')
          );
        }
      } finally {
        reading = false;
      }
    }, 3000);
    return () => {
      cancelled = true;
      clearInterval(timer);
    };
  }, [isOpen, waiting, issuer?.id, workspaceId, check]);

  const checking = waiting && !overdue;
  // The passed check has its own message until the operator continues.
  const lastAdvice =
    step === 0 || step >= 3 || (step === 1 && checkPassed)
      ? null
      : adviceFor(issuer, agents);
  // A verdict of the previous check says nothing about the one that runs now.
  const advice = checking && lastAdvice?.status === 'error' ? null : lastAdvice;
  const checkedAgent = agents.find(agent => agent.id === check?.agentId);
  const groups = groupCaCertificates(issuer?.lastPreflight?.caCertificates);

  async function handleDismiss() {
    const draftId = draftIdRef.current;
    const finished = finishedRef.current;
    const keepUnsafe = preflightCameBackUnsafe(issuer);
    draftIdRef.current = null;
    if (draftId && !finished && !keepUnsafe) {
      try {
        await discardIssuer(workspaceId, draftId);
      } catch {
        // A draft that could not be discarded stays out of the list until a certificate is chosen.
      }
    }
    onClose();
    if (keepUnsafe && onChanged) await onChanged();
  }

  async function handlePreflight() {
    setBusy(true);
    setLocalError('');
    setOverdue(false);
    try {
      let issuerId = issuer?.id;
      if (!issuerId) {
        const created = await createIssuer(workspaceId, {
          kind: 'adcs',
          name: name.trim(),
        });
        issuerId = created?.issuer?.id;
        if (!issuerId) throw new Error('Could not start the CA check.');
        draftIdRef.current = issuerId;
        setIssuer({ id: issuerId, name: name.trim(), currentVersion: 0 });
      }
      expectedPairRef.current = {
        caConfig: caConfig.trim(),
        template: template.trim(),
        previousJobId: issuer?.lastPreflightJobId || null,
      };
      const dispatched = await dispatchIssuerPreflight(workspaceId, issuerId, {
        agentId,
        caConfig: caConfig.trim(),
        template: template.trim(),
      });
      setCheck({
        jobId: dispatched?.job?.id || '',
        agentId,
        caConfig: caConfig.trim(),
        template: template.trim(),
      });
      setCheckStatus(dispatched?.job?.status || '');
      setWaiting(true);
    } catch (err) {
      setLocalError(errorText(err, 'Could not dispatch preflight.'));
    } finally {
      setBusy(false);
    }
  }

  async function handleConfirm(keySha256) {
    setBusy(true);
    setLocalError('');
    try {
      const expected = expectedPairRef.current;
      await confirmIssuerKey(workspaceId, issuer.id, {
        caKeySha256: keySha256,
        caConfig: expected?.caConfig || issuer.lastPreflight?.caConfig,
        template: expected?.template || issuer.lastPreflight?.template,
      });
      finishedRef.current = true;
      draftIdRef.current = null;
      expectedPairRef.current = null;
      showSuccess(
        'Issuer created. Enrollment runs only for a CA and template named by an agent enrollment rule.'
      );
      if (onChanged) await onChanged();
      setStep(3);
    } catch (err) {
      const message = errorText(err, 'Could not confirm the CA certificate.');
      setLocalError(message);
      showError(message);
    } finally {
      setBusy(false);
    }
  }

  return (
    <Modal isOpen={isOpen} onClose={handleDismiss} size='xl'>
      <ModalOverlay {...modal.overlayProps} />
      <DashboardModalFrame>
        <ModalHeader {...modal.headerProps}>
          <DashboardModalTitle>New AD CS issuer</DashboardModalTitle>
          <DashboardModalDescription>
            {STEPS[Math.min(step, 2)]}
            {step < 3 ? ` · step ${step + 1} of 3` : ''}
          </DashboardModalDescription>
        </ModalHeader>
        <ModalCloseButton {...modal.closeButtonProps} />
        <ModalBody {...modal.bodyProps}>
          <Stack spacing={4}>
            <HStack spacing={3} fontSize='xs'>
              {STEPS.map((label, index) => (
                <Text
                  key={label}
                  fontWeight={
                    index === Math.min(step, 2) ? 'semibold' : 'normal'
                  }
                >
                  {index + 1}. {label}
                </Text>
              ))}
            </HStack>
            {localError ? (
              <Alert status='error' borderRadius='md'>
                <AlertIcon />
                <AlertDescription fontSize='sm'>{localError}</AlertDescription>
              </Alert>
            ) : null}
            {advice ? (
              <Alert status={advice.status} borderRadius='md'>
                <AlertIcon />
                <AlertDescription fontSize='sm'>{advice.text}</AlertDescription>
              </Alert>
            ) : null}
            {step === 1 && (checking || checkPassed) ? (
              <>
                {checkPassed ? (
                  <Alert status='success' borderRadius='md'>
                    <AlertIcon />
                    <AlertDescription fontSize='sm'>
                      The CA and template checks passed. Continue to choose the
                      CA certificate to trust.
                    </AlertDescription>
                  </Alert>
                ) : (
                  <Text fontSize='sm' role='status'>
                    Waiting for the agent to report the preflight verdict.
                  </Text>
                )}
                <FactsList
                  testId='adcs-check-facts'
                  items={[
                    {
                      label: 'Agent',
                      value:
                        checkedAgent?.name ||
                        checkedAgent?.hostname ||
                        checkedAgent?.agentId,
                    },
                    { label: 'CA config', value: check?.caConfig },
                    { label: 'Template', value: check?.template },
                  ]}
                />
              </>
            ) : null}
            {step === 1 && check?.jobId ? (
              <>
                <ApprovalWaitPanel job={{ status: checkStatus }} />
                <JobActivity
                  key={check.jobId}
                  workspaceId={workspaceId}
                  jobId={check.jobId}
                  title='CA check activity'
                  knownStatus={checkStatus}
                />
              </>
            ) : null}
            {step === 0 ? (
              <FormControl isRequired>
                <FormLabel {...modal.labelProps}>Issuer name</FormLabel>
                <Input
                  {...modal.fieldProps}
                  value={name}
                  aria-label='Issuer name'
                  maxLength={128}
                  onChange={event => setName(event.target.value)}
                />
                <FormHelperText>
                  A name you will recognize later, such as Corp Issuing CA.
                </FormHelperText>
              </FormControl>
            ) : null}
            {step === 1 && !checking && !checkPassed ? (
              <Stack spacing={3}>
                <FormControl isRequired>
                  <FormLabel {...modal.labelProps}>
                    Agent that reads the CA
                  </FormLabel>
                  <Select
                    {...modal.fieldProps}
                    aria-label='Preflight agent'
                    value={agentId}
                    onChange={event => setAgentId(event.target.value)}
                  >
                    <option value=''>Select an agent</option>
                    {agents.map(agent => (
                      <option key={agent.id} value={agent.id}>
                        {agent.name || agent.hostname || agent.agentId}
                      </option>
                    ))}
                  </Select>
                  <FormHelperText>
                    TokenTimer does not contact the CA. This Windows agent reads
                    the template and stores the CA certificate and template OID
                    for later enrollment. Run the check on the agent that will
                    enroll the certificate. A different agent cannot enroll
                    until it has run the same check.
                  </FormHelperText>
                </FormControl>
                <FormControl isRequired>
                  <FormLabel {...modal.labelProps}>CA config</FormLabel>
                  <Input
                    {...modal.fieldProps}
                    aria-label='CA config'
                    placeholder='ca01.corp.example.com\Corp Issuing CA'
                    value={caConfig}
                    onChange={event => setCaConfig(event.target.value)}
                  />
                  <FormHelperText>
                    DNS host, a backslash, then the CA name from the
                    Certification Authority console. Use the same string as this
                    agent's enrollment rule.
                  </FormHelperText>
                </FormControl>
                <FormControl isRequired>
                  <FormLabel {...modal.labelProps}>Template</FormLabel>
                  <Input
                    {...modal.fieldProps}
                    aria-label='Template'
                    placeholder='WebServer'
                    value={template}
                    onChange={event => setTemplate(event.target.value)}
                  />
                  <FormHelperText>
                    The template common name already published on that CA. In
                    Certificate Templates this is the Template name, not the
                    display name. TokenTimer does not create it, and the same
                    name must be in the agent's enrollment rule or the check
                    never contacts the CA.
                  </FormHelperText>
                </FormControl>
                <LearnMorePanel
                  variant='compact'
                  links={[
                    {
                      label: 'Where the CA name comes from',
                      url: ADCS_DOCS.caConfig,
                    },
                    {
                      label: 'Where the template name comes from',
                      url: ADCS_DOCS.template,
                    },
                    {
                      label: 'How the agent allows this CA',
                      url: ADCS_DOCS.enrollmentRules,
                    },
                  ]}
                />
              </Stack>
            ) : null}
            {step === 2 ? (
              <Stack spacing={3}>
                <Text fontSize='sm'>
                  Verify the certificate details with your CA administrator
                  before choosing the certificate to trust.
                </Text>
                {groups.map((group, index) => (
                  <Stack
                    key={group.keySha256}
                    direction={{ base: 'column', md: 'row' }}
                    justify='space-between'
                    align='flex-start'
                    spacing={3}
                    p={4}
                    borderWidth='1px'
                    borderRadius='md'
                  >
                    <Stack spacing={1} minW={0} flex='1'>
                      <Text fontSize='sm' fontWeight='semibold'>
                        {groups.length === 1
                          ? 'CA certificate'
                          : index === 0
                            ? 'Newest CA certificate'
                            : 'Earlier CA certificate'}
                      </Text>
                      <Text fontSize='xs' overflowWrap='anywhere'>
                        {group.thumbprintSha1 || group.keySha256.slice(0, 16)}
                        {group.certificates[0]
                          ? ` · ${formatDate(group.certificates[0].notBefore)} to ${formatDate(group.certificates[0].notAfter)}`
                          : ''}
                      </Text>
                    </Stack>
                    <Button
                      {...modal.primaryButtonProps}
                      size='sm'
                      flexShrink={0}
                      isLoading={busy}
                      isDisabled={paused}
                      onClick={() => handleConfirm(group.keySha256)}
                    >
                      Use this certificate
                    </Button>
                  </Stack>
                ))}
              </Stack>
            ) : null}
            {step === 3 ? (
              <Stack spacing={3}>
                <Alert status='success' borderRadius='md'>
                  <AlertIcon />
                  <AlertDescription fontSize='sm' fontWeight='semibold'>
                    Issuer saved and CA certificate pinned.
                  </AlertDescription>
                </Alert>
                {setupGuide ? (
                  <Text fontSize='sm'>
                    Close this dialog to return to the setup guide. A new CA
                    check must pass after pinning before enrollment can proceed:
                    run it there, then follow the next step of the guide.
                  </Text>
                ) : (
                  <Callout title='Next steps'>
                    <Stack spacing={2}>
                      <Text>
                        Choose Check again on the issuer to run a fresh CA check
                        after pinning the certificate.
                      </Text>
                      <Text>
                        In Renewal profiles, choose New AD CS profile and attach
                        it to a certificate already in inventory. Enrollment
                        runs when the certificate reaches the profile lead time
                        and an online agent that declares its DNS name has
                        passed the post-pin CA check.
                      </Text>
                    </Stack>
                  </Callout>
                )}
              </Stack>
            ) : null}
          </Stack>
        </ModalBody>
        <ModalFooter {...modal.footerProps}>
          <Button {...modal.outlineButtonProps} onClick={handleDismiss}>
            {step === 3 ? 'Done' : 'Close'}
          </Button>
          {step === 0 ? (
            <Button
              {...modal.primaryButtonProps}
              isDisabled={paused || !name.trim()}
              onClick={() => setStep(1)}
            >
              Continue
            </Button>
          ) : null}
          {step === 1 && checkPassed ? (
            <Button {...modal.primaryButtonProps} onClick={() => setStep(2)}>
              Continue
            </Button>
          ) : null}
          {step === 1 && !checkPassed ? (
            <Button
              {...modal.primaryButtonProps}
              isLoading={busy || checking}
              loadingText='Checking the CA'
              isDisabled={
                paused || !agentId || !caConfig.trim() || !template.trim()
              }
              onClick={handlePreflight}
            >
              Run check
            </Button>
          ) : null}
        </ModalFooter>
      </DashboardModalFrame>
    </Modal>
  );
}
