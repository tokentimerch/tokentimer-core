import { useState, useEffect, useRef } from 'react';
import { logger } from '../utils/logger.js';
import {
  Box,
  Checkbox,
  Button,
  Text,
  VStack,
  HStack,
  Alert,
  AlertIcon,
  AlertTitle,
  AlertDescription,
  Modal,
  ModalOverlay,
  ModalHeader,
  ModalFooter,
  ModalBody,
  ModalCloseButton,
  useDisclosure,
  useClipboard,
  Divider,
  Flex,
  Circle,
  Icon,
  SimpleGrid,
  useColorModeValue,
  FormControl,
  FormLabel,
  Input,
  Link,
} from '@chakra-ui/react';
import { FiChevronRight, FiSettings, FiUser } from 'react-icons/fi';
import SEO from '../components/SEO.jsx';
import DashboardPageLayout from '../components/DashboardPageLayout';
import {
  DashboardActionButton,
  DashboardPanel,
  DashboardPanelHeader,
} from '../components/DashboardPrimitives';
import {
  DashboardModalFrame,
  DashboardModalDescription,
  DashboardModalTitle,
  useDashboardModalProps,
} from '../components/DashboardModalFrame.jsx';
import { SettingsFormWidth } from '../components/SettingsPageShell.jsx';
import { useDashboardTheme } from '../hooks/useDashboardTheme';
import apiClient, { handleApiError, workspaceAPI } from '../utils/apiClient';
import { showSuccess } from '../utils/toast.js';
import { useWorkspace } from '../utils/WorkspaceContext.jsx';
import { Link as RouterLink } from 'react-router';
import { trackEvent } from '../utils/analytics.js';
import { displayDay } from '../utils/displayDates.js';
import PasswordRules from '../components/PasswordRules.jsx';

function resolveLoginMethodDisplay(session) {
  const providerSlug = session?.ssoProviderSlug;
  const method = String(session?.authMethod || 'local').toLowerCase();
  const isSsoSession =
    providerSlug ||
    session?.loginMethod === 'sso' ||
    ['sso', 'saml', 'oidc'].includes(method);

  if (isSsoSession) {
    const providerLabel = providerSlug
      ? ` (${providerSlug.replace(/-/g, ' ')})`
      : '';
    return {
      label: `Single Sign-On${providerLabel}`,
      colorScheme: 'purple',
    };
  }
  if (method === 'local') {
    return { label: 'Email and password', colorScheme: 'green' };
  }
  if (method === 'google') {
    return { label: 'Google', colorScheme: 'blue' };
  }
  return { label: method, colorScheme: 'gray' };
}

function AccountDetailRow({
  label,
  children,
  muted,
  text,
  showDivider = false,
}) {
  return (
    <>
      <Flex
        direction='row'
        align='center'
        gap={2}
        flexWrap='wrap'
        px={{ base: 3, md: 4 }}
        py={3}
      >
        <Text
          color={muted}
          fontSize='sm'
          fontWeight='semibold'
          minW='fit-content'
        >
          {label}:
        </Text>
        <Box color={text} fontSize='sm' minW={0} wordBreak='break-word'>
          {children}
        </Box>
      </Flex>
      {showDivider ? <Divider opacity={0.65} /> : null}
    </>
  );
}

function AccountSettingsLinkCard({
  to,
  title,
  description,
  icon,
  border,
  muted,
}) {
  const { dashboard } = useDashboardTheme();
  const hoverBg = dashboard.accent.interactiveSurface;
  const hoverBorder = dashboard.accent.interactiveBorder;
  const iconBg = dashboard.accent.interactiveSurface;
  const iconColor = dashboard.accent.interactiveForeground;

  return (
    <Link
      as={RouterLink}
      to={to}
      _hover={{ textDecoration: 'none' }}
      display='block'
    >
      <HStack
        p={3}
        border='1px solid'
        borderColor={border}
        borderRadius='md'
        spacing={3}
        transition='background 0.15s ease, border-color 0.15s ease'
        _hover={{ bg: hoverBg, borderColor: hoverBorder }}
      >
        <Circle size='40px' bg={iconBg} color={iconColor} flexShrink={0}>
          <Icon as={icon} boxSize={4} aria-hidden />
        </Circle>
        <Box flex='1' minW={0}>
          <Text fontWeight='semibold' fontSize='sm' lineHeight='short'>
            {title}
          </Text>
          <Text fontSize='sm' color={muted} lineHeight='1.45' mt={0.5}>
            {description}
          </Text>
        </Box>
        <Icon as={FiChevronRight} boxSize={4} color={muted} flexShrink={0} />
      </HStack>
    </Link>
  );
}

function AccountSecuritySection({
  title,
  description,
  text,
  muted,
  children,
  showDivider = false,
}) {
  return (
    <>
      <Box px={{ base: 3, md: 4 }} py={4}>
        <Text
          color={text}
          fontSize='sm'
          fontWeight='semibold'
          lineHeight='short'
        >
          {title}
        </Text>
        <Text fontSize='sm' color={muted} lineHeight='1.45' mt={0.5} mb={4}>
          {description}
        </Text>
        {children}
      </Box>
      {showDivider ? <Divider opacity={0.65} /> : null}
    </>
  );
}

function AccountProfileIdentity({
  session,
  text,
  muted,
  profileIconBg,
  profileIconColor,
  sessionInitials,
}) {
  return (
    <HStack spacing={4} align='flex-start'>
      <Circle
        size='56px'
        bg={profileIconBg}
        color={profileIconColor}
        fontWeight='bold'
        fontSize='md'
        flexShrink={0}
      >
        {sessionInitials || <Icon as={FiUser} boxSize={5} aria-hidden />}
      </Circle>
      <Box minW={0}>
        <Text
          fontSize='sm'
          fontWeight='semibold'
          color={text}
          lineHeight='short'
          wordBreak='break-word'
        >
          {session.displayName}
        </Text>
        <Text fontSize='sm' color={muted} mt={0.5} wordBreak='break-all'>
          {session.email}
        </Text>
      </Box>
    </HStack>
  );
}

function accountActionError(err, fallback) {
  const { status, data } = err?.response || {};
  if (status === 401) {
    return (
      handleApiError(err) || 'Your session has expired. Please log in again.'
    );
  }
  if (status >= 500 || data?.code === 'INTERNAL_ERROR') return fallback;
  return typeof data?.error === 'string' && data.error.trim()
    ? data.error
    : fallback;
}

async function accountExportError(err) {
  const { status, headers, data } = err?.response || {};
  if (status === 429) {
    const seconds = Number(headers?.['retry-after']);
    if (Number.isSafeInteger(seconds) && seconds > 0) {
      return `Try exporting again in ${seconds} ${seconds === 1 ? 'second' : 'seconds'}.`;
    }
    const retry = 'Too many requests. Please wait a moment and try again.';
    if (data instanceof Blob) {
      if (data.size > 16384 || !data.type.includes('json')) return retry;
      try {
        const body = JSON.parse(await data.text());
        return typeof body?.error === 'string' && body.error.trim()
          ? body.error
          : retry;
      } catch {
        return retry;
      }
    }
    return accountActionError(err, retry);
  }
  return accountActionError(err, 'Failed to export data. Please try again.');
}

function accountDeletionError(err) {
  return accountActionError(err, 'Failed to delete account. Please try again.');
}

function Account({
  session,
  onAccountDeleted,
  onLogout,
  onAccountClick,
  onSessionUpdate,
}) {
  const loginMethodDisplay = resolveLoginMethodDisplay(session);
  // The session does not always carry this date; today's date would be wrong.
  const accountCreated = displayDay(session?.created_at);
  const { selectWorkspace: _selectWorkspace } = useWorkspace();
  const { border, text, bodySecondary, dashboard } = useDashboardTheme();
  const {
    overlayProps,
    headerProps,
    bodyProps,
    footerProps,
    closeButtonProps,
    outlineButtonProps,
    primaryButtonProps,
    dangerButtonProps,
    tokens: modalTokens,
  } = useDashboardModalProps();
  const [canSeeManagerNav, setCanSeeManagerNav] = useState(false);
  const [loginRequired, setLoginRequired] = useState(false);
  const [isDeleting, setIsDeleting] = useState(false);
  const [deletionReview, setDeletionReview] = useState(null);
  const [deleteShared, setDeleteShared] = useState(false);
  const reviewHeading = useRef(null);
  useEffect(() => {
    if (deletionReview) reviewHeading.current?.focus();
  }, [deletionReview]);
  const [error, setError] = useState('');
  const [exportError, setExportError] = useState('');
  const [isExporting, setIsExporting] = useState(false);
  const [info, _setInfo] = useState('');
  const [pwdMessage, setPwdMessage] = useState('');
  const [pwdError, setPwdError] = useState('');
  const [twoFaError, setTwoFaError] = useState('');
  const [isPwdSaving, setIsPwdSaving] = useState(false);
  const [currentPassword, setCurrentPassword] = useState('');
  const [newPassword, setNewPassword] = useState('');
  const [confirmNewPassword, setConfirmNewPassword] = useState('');
  const [qrData, setQrData] = useState('');
  const [secret, setSecret] = useState('');
  const { hasCopied: copiedSecret, onCopy: copySecret } = useClipboard(secret);
  const [_otpAuth, setOtpAuth] = useState('');
  const [twoFaCode, setTwoFaCode] = useState('');
  const [disablePwd, setDisablePwd] = useState('');
  const { isOpen, onOpen, onClose } = useDisclosure();
  const {
    isOpen: isTwoFaWizardOpen,
    onOpen: onTwoFaWizardOpen,
    onClose: onTwoFaWizardClose,
  } = useDisclosure();

  const profileIconBg = useColorModeValue('blue.50', 'whiteAlpha.100');
  const profileIconColor = useColorModeValue('blue.600', 'blue.200');
  const authMethod = String(session?.authMethod || '').toLowerCase();
  const isGoogleAuth = authMethod === 'google';
  const isSsoAccount = ['sso', 'oidc', 'saml'].includes(authMethod);
  const sessionInitials = String(session?.displayName || session?.email || 'U')
    .split(/\s+/)
    .filter(Boolean)
    .slice(0, 2)
    .map(part => part[0])
    .join('')
    .toUpperCase();
  const formLabelProps = {
    color: bodySecondary,
    fontSize: 'sm',
    fontWeight: 'medium',
    mb: 2,
  };

  useEffect(() => {
    let cancelled = false;

    async function loadManagerNav() {
      if (!session) {
        if (!cancelled) setCanSeeManagerNav(false);
        return;
      }
      const isSystemAdmin = session.isAdmin === true;
      try {
        const ws = await workspaceAPI.list(50, 0);
        if (cancelled) return;
        const items = ws?.items || [];
        const roles = items.map(w => String(w.role || '').toLowerCase());
        const hasManagerOrAdmin =
          roles.includes('admin') || roles.includes('workspace_manager');
        setCanSeeManagerNav(isSystemAdmin || hasManagerOrAdmin);
      } catch (_) {
        if (!cancelled) setCanSeeManagerNav(isSystemAdmin);
      }
    }

    loadManagerNav();
    return () => {
      cancelled = true;
    };
  }, [session]);

  const layoutProps = {
    variant: 'wide',
    pageTitle: 'Account Settings',
    session,
    onLogout,
    onAccountClick,
    contentProps: { w: 'full', maxW: '100%' },
  };

  const closeTwoFaWizard = () => {
    onTwoFaWizardClose();
    setQrData('');
    setSecret('');
    setOtpAuth('');
    setTwoFaCode('');
    setTwoFaError('');
  };

  const requireLoginAfterSave = err => {
    if (
      err?.response?.status !== 500 ||
      err.response.data?.code !== 'ACCOUNT_CHANGE_SAVED_RELOGIN_REQUIRED'
    ) {
      return false;
    }

    closeTwoFaWizard();
    setCurrentPassword('');
    setNewPassword('');
    setConfirmNewPassword('');
    setDisablePwd('');
    setLoginRequired(true);
    return true;
  };

  const startTwoFaSetup = async () => {
    setTwoFaError('');
    onTwoFaWizardOpen();
    try {
      const { data } = await apiClient.post('/api/account/2fa/setup');
      setOtpAuth(data.otpauth || '');
      setQrData(data.qr || '');
      setSecret(data.secret || '');
    } catch (e) {
      const msg = accountActionError(e, 'Failed to start 2FA setup');
      setTwoFaError(msg);
    }
  };

  if (!session || loginRequired) {
    return (
      <>
        <SEO
          title='Account Settings'
          description='Manage your profile, password, security, and data export.'
          noindex
        />
        <DashboardPageLayout {...layoutProps}>
          <VStack spacing={6} align='stretch' w='full'>
            <Alert status={loginRequired ? 'warning' : 'error'}>
              <AlertIcon />
              <AlertDescription>
                {loginRequired
                  ? 'Your change was saved. Please log in again.'
                  : 'Session not found. Please log in again.'}
              </AlertDescription>
            </Alert>
            {loginRequired && (
              <Button
                as='a'
                href='/login'
                colorScheme='blue'
                alignSelf='flex-start'
              >
                Log in
              </Button>
            )}
          </VStack>
        </DashboardPageLayout>
      </>
    );
  }

  const clearDeletionReview = () => {
    setDeletionReview(null);
    setDeleteShared(false);
    onClose();
  };

  const closeDeletion = () => {
    if (isDeleting) return;
    if (deletionReview) setError('Account deletion canceled.');
    clearDeletionReview();
  };

  const handleDeleteAccount = async () => {
    if (isDeleting || (deletionReview && !deleteShared)) return;
    setIsDeleting(true);
    setError('');

    try {
      if (deletionReview) {
        await apiClient.delete('/api/account', {
          params: {
            force: 1,
            confirmed_workspace_id: deletionReview.workspaces.map(w => w.id),
            workspace_confirmation: deletionReview.workspace_confirmation,
          },
          paramsSerializer: { indexes: null },
        });
      } else {
        await apiClient.delete('/api/account');
      }
      try {
        trackEvent(
          deletionReview ? 'account_deletion_force' : 'account_deletion'
        );
      } catch (_) {}
      onAccountDeleted();
    } catch (err) {
      const data = err?.response?.data;
      if (
        !deletionReview &&
        err?.response?.status === 409 &&
        data?.code === 'ONLY_ADMIN'
      ) {
        const { workspaces } = data;
        if (
          Array.isArray(workspaces) &&
          workspaces.length &&
          workspaces.every(
            w =>
              typeof w?.name === 'string' &&
              w.name.trim() &&
              typeof w.id === 'string' &&
              w.id.trim()
          ) &&
          new Set(workspaces.map(w => w.id)).size === workspaces.length &&
          typeof data.workspace_confirmation === 'string' &&
          /^[a-f0-9]{64}$/.test(data.workspace_confirmation)
        ) {
          setDeletionReview({
            workspaces,
            workspace_confirmation: data.workspace_confirmation,
          });
          return;
        }
        setError(
          'Unable to confirm the workspaces. Start account deletion again.'
        );
      } else {
        setError(accountDeletionError(err));
      }
      clearDeletionReview();
    } finally {
      setIsDeleting(false);
    }
  };

  const handleExportData = async () => {
    setExportError('');
    setIsExporting(true);
    try {
      const response = await apiClient.get('/api/account/export', {
        responseType: 'blob',
      });

      const url = window.URL.createObjectURL(new Blob([response.data]));
      const link = document.createElement('a');
      link.href = url;
      link.setAttribute(
        'download',
        `tokentimer-data-${new Date().toISOString().split('T')[0]}.json`
      );
      document.body.appendChild(link);
      link.click();
      link.remove();
      window.URL.revokeObjectURL(url);
    } catch (err) {
      logger.error('Data export error:', err);
      setExportError(await accountExportError(err));
    } finally {
      setIsExporting(false);
    }
  };

  return (
    <>
      <SEO
        title='Account Settings'
        description='Manage your profile, password, security, and data export.'
        noindex
      />
      <DashboardPageLayout {...layoutProps}>
        <VStack spacing={6} align='stretch' w='full'>
          <DashboardPanel p={{ base: 4, md: 5 }}>
            <DashboardPanelHeader
              title='Profile'
              description='Your sign-in identity for this account.'
            />
            {info && (
              <Alert status='success' mb={4} borderRadius='md'>
                <AlertIcon />
                <AlertDescription>{info}</AlertDescription>
              </Alert>
            )}
            <Box
              border='1px solid'
              borderColor={border}
              borderRadius='md'
              overflow='hidden'
              px={{ base: 3, md: 4 }}
              py={4}
              mb={4}
            >
              <AccountProfileIdentity
                session={session}
                text={text}
                muted={bodySecondary}
                profileIconBg={profileIconBg}
                profileIconColor={profileIconColor}
                sessionInitials={sessionInitials}
              />
            </Box>
            <Box
              border='1px solid'
              borderColor={border}
              borderRadius='md'
              overflow='hidden'
            >
              <AccountDetailRow
                label='Login method'
                muted={bodySecondary}
                text={text}
                showDivider
              >
                {loginMethodDisplay.label}
              </AccountDetailRow>
              <AccountDetailRow
                label='Installation role'
                muted={bodySecondary}
                text={text}
                showDivider={Boolean(accountCreated)}
              >
                {session.isAdmin ? 'System administrator' : 'Standard user'}
              </AccountDetailRow>
              {accountCreated ? (
                <AccountDetailRow
                  label='Account created'
                  muted={bodySecondary}
                  text={text}
                >
                  {accountCreated}
                </AccountDetailRow>
              ) : null}
            </Box>
          </DashboardPanel>

          <SimpleGrid columns={{ base: 1, xl: 2 }} spacing={6} w='full'>
            <DashboardPanel p={{ base: 4, md: 5 }}>
              <DashboardPanelHeader
                title='Security'
                description='Password and two-factor authentication for this account.'
              />
              {isGoogleAuth || isSsoAccount ? (
                <Alert status='info' borderRadius='md'>
                  <AlertIcon />
                  <AlertDescription>
                    {isGoogleAuth
                      ? 'This account uses Google sign-in. Password and 2FA settings are managed in your Google account.'
                      : 'Your identity provider manages password and two-factor authentication for this account.'}
                  </AlertDescription>
                </Alert>
              ) : (
                <>
                  {pwdMessage && (
                    <Alert status='success' mb={4} borderRadius='md'>
                      <AlertIcon />
                      <AlertDescription>{pwdMessage}</AlertDescription>
                    </Alert>
                  )}
                  {pwdError && (
                    <Alert status='error' mb={4} borderRadius='md'>
                      <AlertIcon />
                      <AlertDescription>{pwdError}</AlertDescription>
                    </Alert>
                  )}

                  <Box
                    border='1px solid'
                    borderColor={border}
                    borderRadius='md'
                    overflow='hidden'
                  >
                    <AccountSecuritySection
                      title='Change password'
                      description='Use at least 12 characters with uppercase, lowercase, a number and a special character.'
                      text={text}
                      muted={bodySecondary}
                      showDivider
                    >
                      <SettingsFormWidth maxW='100%'>
                        <form
                          onSubmit={async e => {
                            e.preventDefault();
                            setPwdMessage('');
                            setPwdError('');
                            setIsPwdSaving(true);
                            try {
                              if (newPassword !== confirmNewPassword) {
                                setPwdError(
                                  'New password and confirmation do not match'
                                );
                                setIsPwdSaving(false);
                                return;
                              }
                              const { data } = await apiClient.post(
                                '/api/account/change-password',
                                { currentPassword, newPassword }
                              );
                              setPwdMessage(
                                data.message || 'Password changed successfully'
                              );
                              setCurrentPassword('');
                              setNewPassword('');
                              setConfirmNewPassword('');
                            } catch (err) {
                              if (requireLoginAfterSave(err)) return;
                              const msg = accountActionError(
                                err,
                                'Failed to change password'
                              );
                              setPwdError(msg);
                            } finally {
                              setIsPwdSaving(false);
                            }
                          }}
                        >
                          <VStack align='stretch' spacing={4}>
                            <FormControl>
                              <FormLabel {...formLabelProps}>
                                Current password
                              </FormLabel>
                              <Input
                                type='password'
                                autoComplete='current-password'
                                value={currentPassword}
                                onChange={e =>
                                  setCurrentPassword(e.target.value)
                                }
                                placeholder='Enter current password'
                              />
                            </FormControl>
                            <FormControl>
                              <FormLabel {...formLabelProps}>
                                New password
                              </FormLabel>
                              <Input
                                type='password'
                                autoComplete='new-password'
                                value={newPassword}
                                onChange={e => setNewPassword(e.target.value)}
                                placeholder='Enter new password'
                              />
                              <PasswordRules password={newPassword} />
                            </FormControl>
                            <FormControl>
                              <FormLabel {...formLabelProps}>
                                Confirm new password
                              </FormLabel>
                              <Input
                                type='password'
                                autoComplete='new-password'
                                value={confirmNewPassword}
                                onChange={e =>
                                  setConfirmNewPassword(e.target.value)
                                }
                                placeholder='Re-enter new password'
                              />
                            </FormControl>
                            <HStack>
                              <DashboardActionButton
                                type='submit'
                                colorScheme='blue'
                                isLoading={isPwdSaving}
                                w={{ base: '100%', md: 'auto' }}
                              >
                                Update password
                              </DashboardActionButton>
                            </HStack>
                          </VStack>
                        </form>
                      </SettingsFormWidth>
                    </AccountSecuritySection>

                    <AccountSecuritySection
                      title='Two-factor authentication'
                      description={
                        session?.twoFactorEnabled
                          ? 'Your account requires a code from an authenticator app at sign-in.'
                          : 'Add an authenticator app for stronger account protection.'
                      }
                      text={text}
                      muted={bodySecondary}
                    >
                      <SettingsFormWidth>
                        <VStack align='stretch' spacing={3} w='full'>
                          {session?.twoFactorEnabled ? (
                            <>
                              <FormControl>
                                <FormLabel {...formLabelProps}>
                                  Confirm password to disable 2FA
                                </FormLabel>
                                <Input
                                  type='password'
                                  autoComplete='current-password'
                                  placeholder='Enter your current password'
                                  value={disablePwd}
                                  onChange={e => setDisablePwd(e.target.value)}
                                />
                              </FormControl>
                              <HStack>
                                <DashboardActionButton
                                  variant='outline'
                                  colorScheme='red'
                                  w={{ base: '100%', md: 'auto' }}
                                  onClick={async () => {
                                    setTwoFaError('');
                                    try {
                                      const { data } = await apiClient.post(
                                        '/api/account/2fa/disable',
                                        { currentPassword: disablePwd }
                                      );
                                      showSuccess(
                                        data.message ||
                                          'Two-factor authentication disabled'
                                      );
                                      onSessionUpdate?.({
                                        twoFactorEnabled: false,
                                      });
                                      setDisablePwd('');
                                    } catch (e) {
                                      if (requireLoginAfterSave(e)) return;
                                      const msg = accountActionError(
                                        e,
                                        'Failed to disable 2FA'
                                      );
                                      setTwoFaError(msg);
                                    }
                                  }}
                                >
                                  Disable 2FA
                                </DashboardActionButton>
                              </HStack>
                            </>
                          ) : (
                            <HStack>
                              <DashboardActionButton
                                colorScheme='blue'
                                w={{ base: '100%', md: 'auto' }}
                                onClick={startTwoFaSetup}
                              >
                                Set up 2FA
                              </DashboardActionButton>
                            </HStack>
                          )}
                          {twoFaError && !isTwoFaWizardOpen && (
                            <Alert status='error' borderRadius='md'>
                              <AlertIcon />
                              <AlertDescription>{twoFaError}</AlertDescription>
                            </Alert>
                          )}
                        </VStack>
                      </SettingsFormWidth>
                    </AccountSecuritySection>
                  </Box>
                </>
              )}
            </DashboardPanel>

            <DashboardPanel p={{ base: 4, md: 5 }}>
              <DashboardPanelHeader
                title='Data'
                description='Export your account data or jump to related settings.'
              />
              <VStack align='stretch' spacing={4}>
                <Box
                  border='1px solid'
                  borderColor={border}
                  borderRadius='md'
                  px={{ base: 3, md: 4 }}
                  py={4}
                >
                  <Text
                    color={text}
                    fontSize='sm'
                    fontWeight='semibold'
                    lineHeight='short'
                  >
                    Export my data
                  </Text>
                  <Text
                    fontSize='sm'
                    color={bodySecondary}
                    lineHeight='1.45'
                    mt={0.5}
                  >
                    Download a JSON backup of your profile, settings, and tokens
                    you can access. For audit history, use the Audit export
                    page.
                  </Text>
                  <DashboardActionButton
                    onClick={handleExportData}
                    isLoading={isExporting}
                    colorScheme='blue'
                    variant='outline'
                    mt={3}
                    w={{ base: '100%', md: 'auto' }}
                  >
                    Export my data
                  </DashboardActionButton>
                  {exportError && (
                    <Alert status='error' mt={3} borderRadius='md'>
                      <AlertIcon />
                      <AlertDescription>{exportError}</AlertDescription>
                    </Alert>
                  )}
                </Box>

                <AccountSettingsLinkCard
                  to='/preferences'
                  title='User preferences'
                  description='Theme, product tour, and documentation links.'
                  icon={FiUser}
                  border={border}
                  muted={bodySecondary}
                />
                {canSeeManagerNav ? (
                  <AccountSettingsLinkCard
                    to='/workspace-preferences'
                    title='Workspace preferences'
                    description='Alert thresholds, contacts, webhooks, and delivery windows.'
                    icon={FiSettings}
                    border={border}
                    muted={bodySecondary}
                  />
                ) : null}
              </VStack>
            </DashboardPanel>
          </SimpleGrid>

          <DashboardPanel
            p={{ base: 4, md: 5 }}
            bg={dashboard.callout.dangerSurface}
            borderColor={dashboard.callout.dangerBorder}
          >
            <DashboardPanelHeader
              title='Danger zone'
              description='Destructive account actions that cannot be undone.'
            />
            <Alert status='warning' mb={4} borderRadius='md'>
              <AlertIcon />
              <Box>
                <AlertTitle fontSize='sm' fontWeight='semibold'>
                  Account deletion
                </AlertTitle>
                <AlertDescription>
                  This permanently deletes your account and removes associated
                  data you own in this deployment.
                </AlertDescription>
              </Box>
            </Alert>

            {error && (
              <Alert status='error' mb={4} borderRadius='md'>
                <AlertIcon />
                <AlertDescription>{error}</AlertDescription>
              </Alert>
            )}

            <DashboardActionButton
              colorScheme='red'
              onClick={onOpen}
              w={{ base: '100%', md: 'auto' }}
            >
              Delete my account
            </DashboardActionButton>
          </DashboardPanel>
        </VStack>

        <Modal
          isOpen={isTwoFaWizardOpen}
          onClose={closeTwoFaWizard}
          isCentered
          size='md'
          scrollBehavior='inside'
        >
          <ModalOverlay {...overlayProps} />
          <DashboardModalFrame maxW='520px'>
            <ModalHeader {...headerProps}>
              <DashboardModalTitle>
                Set up two-factor authentication
              </DashboardModalTitle>
              <DashboardModalDescription>
                Scan the QR code, then enter the 6-digit code from your app.
              </DashboardModalDescription>
            </ModalHeader>
            <ModalCloseButton {...closeButtonProps} />
            <ModalBody {...bodyProps}>
              <VStack align='stretch' spacing={4}>
                <Box w='full' display='flex' justifyContent='center'>
                  {qrData ? (
                    <img
                      src={qrData}
                      alt='2FA QR'
                      style={{
                        width: '200px',
                        height: '200px',
                        display: 'block',
                      }}
                    />
                  ) : (
                    <Box
                      w='200px'
                      h='200px'
                      border='1px dashed'
                      borderColor={border}
                      borderRadius='md'
                      display='flex'
                      alignItems='center'
                      justifyContent='center'
                      color={bodySecondary}
                    >
                      Loading QR code...
                    </Box>
                  )}
                </Box>
                {secret && (
                  <Box as='details'>
                    <Box as='summary' cursor='pointer' fontWeight='medium'>
                      Enter a setup key manually
                    </Box>
                    <Text
                      fontSize='sm'
                      color={bodySecondary}
                      mt={2}
                      wordBreak='break-all'
                    >
                      {secret}
                    </Text>
                    <Button
                      size='sm'
                      variant='outline'
                      mt={2}
                      onClick={copySecret}
                    >
                      {copiedSecret ? 'Copied' : 'Copy setup key'}
                    </Button>
                  </Box>
                )}
                <FormControl>
                  <FormLabel {...formLabelProps}>Authenticator code</FormLabel>
                  <Input
                    type='text'
                    inputMode='numeric'
                    pattern='[0-9]*'
                    autoComplete='one-time-code'
                    placeholder='Enter 6-digit code'
                    value={twoFaCode}
                    onChange={e => setTwoFaCode(e.target.value)}
                  />
                </FormControl>
                {twoFaError && (
                  <Alert status='error' borderRadius='md'>
                    <AlertIcon />
                    <AlertDescription>{twoFaError}</AlertDescription>
                  </Alert>
                )}
              </VStack>
            </ModalBody>
            <ModalFooter {...footerProps}>
              <Flex
                w='100%'
                gap={3}
                justify={{ base: 'stretch', sm: 'flex-end' }}
                direction={{ base: 'column-reverse', sm: 'row' }}
              >
                <Button
                  onClick={closeTwoFaWizard}
                  minW={{ base: '100%', sm: '104px' }}
                  {...outlineButtonProps}
                >
                  Cancel
                </Button>
                <Button
                  isDisabled={!twoFaCode.trim()}
                  minW={{ base: '100%', sm: '160px' }}
                  onClick={async () => {
                    setTwoFaError('');
                    try {
                      const { data } = await apiClient.post(
                        '/api/account/2fa/enable',
                        { token: twoFaCode }
                      );
                      showSuccess(
                        data.message || 'Two-factor authentication enabled'
                      );
                      onSessionUpdate?.({ twoFactorEnabled: true });
                      setTwoFaCode('');
                      closeTwoFaWizard();
                    } catch (e) {
                      if (requireLoginAfterSave(e)) return;
                      const msg = accountActionError(e, 'Failed to enable 2FA');
                      setTwoFaError(msg);
                    }
                  }}
                  {...primaryButtonProps}
                >
                  Confirm & Enable
                </Button>
              </Flex>
            </ModalFooter>
          </DashboardModalFrame>
        </Modal>

        <Modal
          isOpen={isOpen}
          onClose={closeDeletion}
          closeOnEsc={!isDeleting}
          closeOnOverlayClick={!isDeleting}
          isCentered
          scrollBehavior='inside'
        >
          <ModalOverlay {...overlayProps} />
          <DashboardModalFrame maxW='560px'>
            <ModalHeader {...headerProps}>
              <DashboardModalTitle color={dashboard.state.danger}>
                {deletionReview ? 'Review workspaces' : 'Delete account'}
              </DashboardModalTitle>
              <DashboardModalDescription>
                {deletionReview
                  ? 'Check each workspace name and ID before you continue.'
                  : 'Confirm this permanent account action.'}
              </DashboardModalDescription>
            </ModalHeader>
            <ModalCloseButton {...closeButtonProps} isDisabled={isDeleting} />
            <ModalBody {...bodyProps}>
              {deletionReview ? (
                <VStack spacing={4} align='stretch'>
                  <Alert status='error'>
                    <AlertIcon />
                    <Box>
                      <AlertTitle
                        ref={reviewHeading}
                        tabIndex={-1}
                        fontSize='sm'
                      >
                        Everyone will lose access to these workspaces.
                      </AlertTitle>
                      <AlertDescription>
                        You are the only admin. Deleting your account also
                        deletes all data in the listed workspaces.
                      </AlertDescription>
                    </Box>
                  </Alert>
                  <VStack
                    as='ul'
                    listStyleType='none'
                    m={0}
                    spacing={3}
                    align='stretch'
                  >
                    {deletionReview.workspaces.map(workspace => (
                      <Box as='li' key={workspace.id} overflowWrap='anywhere'>
                        <Text fontSize='sm' fontWeight='semibold'>
                          <bdi>{workspace.name}</bdi>
                        </Text>
                        <Text
                          fontFamily='mono'
                          fontSize='xs'
                          color={bodySecondary}
                        >
                          {workspace.id}
                        </Text>
                      </Box>
                    ))}
                  </VStack>
                  <Text fontSize='sm' color={bodySecondary}>
                    Cancel to keep them. Granting system administrator access
                    does not transfer workspace ownership.
                  </Text>
                  <Checkbox
                    isChecked={deleteShared}
                    onChange={event => setDeleteShared(event.target.checked)}
                    isDisabled={isDeleting}
                  >
                    I agree to delete all listed workspaces for everyone.
                  </Checkbox>
                </VStack>
              ) : (
                <VStack spacing={4} align='stretch'>
                  <Alert status='error'>
                    <AlertIcon />
                    <Box>
                      <AlertTitle fontSize='sm' fontWeight='semibold'>
                        This action is irreversible!
                      </AlertTitle>
                      <AlertDescription>
                        Your account, settings and memberships will be removed.
                        Tokens in workspaces that remain will be kept.
                      </AlertDescription>
                    </Box>
                  </Alert>
                  <Text fontSize='sm' color={bodySecondary}>
                    Workspaces you created where you are the only member will be
                    deleted with their tokens.
                  </Text>
                  <Text fontSize='sm' color={bodySecondary}>
                    Deleting your account disconnects your assistants and
                    cancels their certificate requests that have not started.
                  </Text>
                  <Text fontSize='sm' color={modalTokens.text}>
                    Are you sure you want to delete your account{' '}
                    <strong>{session.displayName}</strong>?
                  </Text>
                  <Text fontSize='sm' color={bodySecondary}>
                    Consider exporting your data first if you need a backup.
                  </Text>
                </VStack>
              )}
            </ModalBody>
            <ModalFooter {...footerProps}>
              <Flex
                w='100%'
                gap={3}
                justify={{ base: 'stretch', sm: 'flex-end' }}
                direction={{ base: 'column-reverse', sm: 'row' }}
              >
                <Button
                  onClick={closeDeletion}
                  minW={{ base: '100%', sm: '104px' }}
                  {...outlineButtonProps}
                  isDisabled={isDeleting}
                >
                  Cancel
                </Button>
                <Button
                  onClick={handleDeleteAccount}
                  isLoading={isDeleting}
                  isDisabled={Boolean(deletionReview) && !deleteShared}
                  loadingText='Deleting...'
                  minW={{ base: '100%', sm: '180px' }}
                  {...dangerButtonProps}
                  whiteSpace='normal'
                  h='auto'
                  minH={10}
                  py={2}
                  lineHeight='short'
                >
                  {deletionReview
                    ? 'Delete account and workspaces'
                    : 'Yes, delete my account'}
                </Button>
              </Flex>
            </ModalFooter>
          </DashboardModalFrame>
        </Modal>
      </DashboardPageLayout>
    </>
  );
}

export default Account;
