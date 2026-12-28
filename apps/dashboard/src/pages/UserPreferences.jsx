import { useEffect, useState } from 'react';
import { Link as RouterLink, useNavigate } from 'react-router';
import {
  Box,
  Circle,
  Divider,
  FormControl,
  HStack,
  Icon,
  Link,
  SimpleGrid,
  Select,
  Switch,
  Text,
  useColorMode,
  useColorModeValue,
  VStack,
} from '@chakra-ui/react';
import {
  FiBookOpen,
  FiChevronRight,
  FiClock,
  FiMoon,
  FiPlay,
  FiSettings,
  FiSun,
  FiUser,
} from 'react-icons/fi';
import DashboardPageLayout from '../components/DashboardPageLayout';
import {
  DashboardActionButton,
  DashboardPanel,
  DashboardPanelHeader,
} from '../components/DashboardPrimitives';
import SEO from '../components/SEO.jsx';
import AssistantConnectionsPanel from '../components/certops/AssistantConnectionsPanel.jsx';
import { useDashboardTheme } from '../hooks/useDashboardTheme';
import { workspaceAPI } from '../utils/apiClient';
import { onboardingAPI } from '../utils/onboardingApi.js';
import { showError } from '../utils/toast.js';
import { useWorkspace } from '../utils/WorkspaceContext.jsx';
import { onboardingPath } from '../utils/onboardingPath.js';
import { resetTourCompleted } from '../utils/tourStorage.js';
import { SELF_HOSTED_DOCS_BASE } from '../utils/docsUrls';
import {
  NEWEST_FIRST,
  OLDEST_FIRST,
  setTimelineOrder,
  useTimelineOrder,
} from '../components/certops/timelineOrderPreference.js';

function ThemePreviewStrip({ isDarkMode, border, bodySecondary, text }) {
  const shellBg = useColorModeValue('#e2e8f0', '#0f172a');
  const panelBg = useColorModeValue('#ffffff', '#1e293b');
  const accent = useColorModeValue('#2563eb', '#60a5fa');
  const line = useColorModeValue('#cbd5e1', '#475569');
  const previewBg = useColorModeValue('gray.50', 'whiteAlpha.50');

  return (
    <Box
      mt={4}
      p={3}
      border='1px solid'
      borderColor={border}
      borderRadius='md'
      bg={previewBg}
    >
      <Text
        fontSize='xs'
        color={bodySecondary}
        mb={2}
        fontWeight='semibold'
        letterSpacing='0.06em'
        textTransform='uppercase'
      >
        Preview
      </Text>
      <HStack spacing={3} align='stretch'>
        <Box
          flex='1'
          maxW='140px'
          borderRadius='md'
          overflow='hidden'
          border='1px solid'
          borderColor={border}
          bg={panelBg}
        >
          <Box h='7px' bg={shellBg} />
          <Box p={2}>
            <Box h='2' w='55%' bg={accent} borderRadius='full' mb={1.5} />
            <Box h='1.5' w='75%' bg={line} borderRadius='full' mb={1} />
            <Box h='1.5' w='40%' bg={line} borderRadius='full' />
          </Box>
        </Box>
        <VStack align='start' justify='center' spacing={0.5} flex='1' minW={0}>
          <HStack spacing={1.5}>
            <Icon
              as={isDarkMode ? FiMoon : FiSun}
              boxSize={3.5}
              color={accent}
              aria-hidden
            />
            <Text fontSize='sm' fontWeight='semibold' color={text}>
              {isDarkMode ? 'Dark' : 'Light'} mode
            </Text>
          </HStack>
          <Text fontSize='xs' color={bodySecondary} lineHeight='1.45'>
            Applies across the dashboard and settings pages.
          </Text>
        </VStack>
      </HStack>
    </Box>
  );
}

function DisplayActionRow({
  label,
  description,
  text,
  bodySecondary,
  showDivider = false,
  children,
}) {
  return (
    <>
      <Box px={{ base: 3, md: 4 }} py={3}>
        <HStack
          justify='space-between'
          align={{ base: 'flex-start', sm: 'center' }}
          w='full'
          spacing={4}
          flexDirection={{ base: 'column', sm: 'row' }}
        >
          <Box
            minW={0}
            pr={{ base: 0, sm: 2 }}
            w={{ base: 'full', sm: 'auto' }}
          >
            <Text
              color={text}
              fontSize='sm'
              fontWeight='semibold'
              lineHeight='short'
            >
              {label}
            </Text>
            <Text
              fontSize='sm'
              color={bodySecondary}
              lineHeight='1.45'
              mt={0.5}
            >
              {description}
            </Text>
          </Box>
          <Box flexShrink={0} w={{ base: 'full', sm: 'auto' }}>
            {children}
          </Box>
        </HStack>
      </Box>
      {showDivider ? <Divider opacity={0.65} /> : null}
    </>
  );
}

function SettingsLinkCard({
  to,
  title,
  description,
  icon,
  border,
  bodySecondary,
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
          <Text fontSize='sm' color={bodySecondary} lineHeight='1.45' mt={0.5}>
            {description}
          </Text>
        </Box>
        <Icon
          as={FiChevronRight}
          boxSize={4}
          color={bodySecondary}
          flexShrink={0}
        />
      </HStack>
    </Link>
  );
}

function PreferencesPanelHeader({ title, description, bodySecondary }) {
  const { sectionTitleColor } = useDashboardTheme();

  return (
    <Box color={sectionTitleColor}>
      <DashboardPanelHeader title={title}>
        <Text mt={1} color={bodySecondary} fontSize='sm' lineHeight='1.45'>
          {description}
        </Text>
      </DashboardPanelHeader>
    </Box>
  );
}

export default function UserPreferences({
  session,
  onLogout,
  onAccountClick,
  onNavigateToDashboard: _onNavigateToDashboard,
  onNavigateToLanding: _onNavigateToLanding,
  isViewer = false,
}) {
  const navigate = useNavigate();
  const { colorMode, toggleColorMode } = useColorMode();
  const { text, bodySecondary, border, dashboard } = useDashboardTheme();
  const appearanceIconBg = dashboard.accent.interactiveSurface;
  const appearanceIconColor = dashboard.accent.interactiveForeground;
  const [permission, setPermission] = useState(null);

  const { workspaceId } = useWorkspace();
  const viewerOnly =
    isViewer ||
    permission?.workspaceId !== workspaceId ||
    permission?.accountId !== session?.id ||
    !['admin', 'workspace_manager'].includes(permission?.role);
  const [restartingSetup, setRestartingSetup] = useState(false);

  // Starting over only clears the guide's own progress. Assets, monitors and
  // contact groups it created are untouched.
  const handleRestartSetup = async () => {
    setRestartingSetup(true);
    try {
      if (workspaceId) await onboardingAPI.resetSession(workspaceId, 'mega');
      // The guide must reopen the workspace whose session was just reset.
      navigate(onboardingPath({ workspaceId }));
    } catch (e) {
      showError(e?.message || 'Could not restart the setup guide.');
    } finally {
      setRestartingSetup(false);
    }
  };

  const handleRestartTour = () => {
    try {
      resetTourCompleted('dashboard');
    } catch (_) {
      /* ignore */
    }
    navigate('/dashboard?tour=dashboard');
  };

  useEffect(() => {
    if (isViewer || !workspaceId) {
      setPermission(null);
      return;
    }

    let cancelled = false;
    (async () => {
      try {
        const ws = await workspaceAPI.get(workspaceId);
        if (cancelled) return;
        setPermission({
          workspaceId,
          accountId: session?.id,
          role: String(ws?.role || '').toLowerCase(),
        });
      } catch (_) {
        if (!cancelled) setPermission(null);
      }
    })();

    return () => {
      cancelled = true;
    };
  }, [isViewer, session?.id, workspaceId]);

  const isDarkMode = colorMode === 'dark';
  const timelineOrder = useTimelineOrder();

  return (
    <>
      <SEO
        title='Preferences'
        description='Customize how TokenTimer looks and behaves for you'
        noindex
      />
      <DashboardPageLayout
        variant='wide'
        pageTitle='Preferences'
        session={session}
        onLogout={onLogout}
        onAccountClick={onAccountClick}
        isViewer={viewerOnly}
        contentProps={{
          w: 'full',
          maxW: '100%',
        }}
      >
        <VStack
          spacing={6}
          align='stretch'
          w='full'
          data-tour='user-preferences-page'
        >
          <SimpleGrid columns={{ base: 1, xl: 2 }} spacing={6} w='full'>
            <DashboardPanel p={{ base: 4, md: 5 }}>
              <PreferencesPanelHeader
                title='Appearance'
                description='Control the visual theme and how job timelines are ordered.'
                bodySecondary={bodySecondary}
              />
              <FormControl display='flex' alignItems='center'>
                <HStack justify='space-between' w='full' spacing={4}>
                  <HStack spacing={3} minW={0}>
                    <Circle
                      size='36px'
                      bg={appearanceIconBg}
                      color={appearanceIconColor}
                      flexShrink={0}
                    >
                      <Icon
                        as={isDarkMode ? FiMoon : FiSun}
                        boxSize={4}
                        aria-hidden
                      />
                    </Circle>
                    <Box minW={0}>
                      <Text
                        color={text}
                        fontSize='sm'
                        fontWeight='semibold'
                        lineHeight='short'
                      >
                        Color mode
                      </Text>
                      <Text
                        fontSize='sm'
                        color={bodySecondary}
                        lineHeight='1.45'
                      >
                        {isDarkMode ? 'Dark mode' : 'Light mode'}
                      </Text>
                    </Box>
                  </HStack>
                  <Switch
                    isChecked={isDarkMode}
                    onChange={toggleColorMode}
                    aria-label='Toggle light or dark mode'
                    flexShrink={0}
                  />
                </HStack>
              </FormControl>
              <FormControl mt={4}>
                <HStack
                  justify='space-between'
                  align={{ base: 'stretch', sm: 'center' }}
                  flexDir={{ base: 'column', sm: 'row' }}
                  w='full'
                  spacing={4}
                >
                  <HStack spacing={3} minW={0}>
                    <Circle
                      size='36px'
                      bg={appearanceIconBg}
                      color={appearanceIconColor}
                      flexShrink={0}
                    >
                      <Icon as={FiClock} boxSize={4} aria-hidden />
                    </Circle>
                    <Box minW={0}>
                      <Text
                        color={text}
                        fontSize='sm'
                        fontWeight='semibold'
                        lineHeight='short'
                      >
                        Job timeline
                      </Text>
                      <Text
                        fontSize='sm'
                        color={bodySecondary}
                        lineHeight='1.45'
                      >
                        Oldest events first, or the latest event at the top.
                        Saved in this browser.
                      </Text>
                    </Box>
                  </HStack>
                  <Select
                    size='sm'
                    w={{ base: 'full', sm: '210px' }}
                    flexShrink={0}
                    aria-label='Timeline order'
                    value={timelineOrder}
                    onChange={event => setTimelineOrder(event.target.value)}
                  >
                    <option value={OLDEST_FIRST}>Oldest first</option>
                    <option value={NEWEST_FIRST}>Newest first</option>
                  </Select>
                </HStack>
              </FormControl>
              <ThemePreviewStrip
                isDarkMode={isDarkMode}
                border={border}
                bodySecondary={bodySecondary}
                text={text}
              />
            </DashboardPanel>

            <DashboardPanel p={{ base: 4, md: 5 }}>
              <PreferencesPanelHeader
                title='Display'
                description='Guidance and help for using the dashboard.'
                bodySecondary={bodySecondary}
              />
              <Box
                border='1px solid'
                borderColor={border}
                borderRadius='md'
                overflow='hidden'
              >
                {!viewerOnly ? (
                  <DisplayActionRow
                    label='Setup guide'
                    description='Configure assets, alerts and Certificate Management step by step. Starting over keeps everything already created.'
                    text={text}
                    bodySecondary={bodySecondary}
                    showDivider
                  >
                    <HStack
                      spacing={2}
                      w={{ base: 'full', sm: 'auto' }}
                      flexWrap='wrap'
                    >
                      <DashboardActionButton
                        leftIcon={<Icon as={FiPlay} aria-hidden />}
                        onClick={() =>
                          navigate(onboardingPath({ workspaceId }))
                        }
                        w={{ base: 'full', sm: 'auto' }}
                      >
                        Open setup guide
                      </DashboardActionButton>
                      <DashboardActionButton
                        onClick={handleRestartSetup}
                        isLoading={restartingSetup}
                        variant='outline'
                        w={{ base: 'full', sm: 'auto' }}
                      >
                        Start over
                      </DashboardActionButton>
                    </HStack>
                  </DisplayActionRow>
                ) : null}
                {!viewerOnly ? (
                  <DisplayActionRow
                    label='Product tour'
                    description='Walk through the dashboard features step by step.'
                    text={text}
                    bodySecondary={bodySecondary}
                    showDivider
                  >
                    <Text
                      display={{ base: 'block', lg: 'none' }}
                      fontSize='sm'
                      color={bodySecondary}
                    >
                      Available on desktop
                    </Text>
                    <DashboardActionButton
                      display={{ base: 'none', lg: 'inline-flex' }}
                      leftIcon={<Icon as={FiPlay} aria-hidden />}
                      onClick={handleRestartTour}
                      variant='outline'
                    >
                      Restart tour
                    </DashboardActionButton>
                  </DisplayActionRow>
                ) : null}
                <DisplayActionRow
                  label='Documentation'
                  description='Learn how TokenTimer works and how to configure alerts.'
                  text={text}
                  bodySecondary={bodySecondary}
                >
                  <DashboardActionButton
                    as='a'
                    href={SELF_HOSTED_DOCS_BASE}
                    target='_blank'
                    rel='noopener noreferrer'
                    leftIcon={<Icon as={FiBookOpen} aria-hidden />}
                    variant='outline'
                    w={{ base: 'full', sm: 'auto' }}
                  >
                    Open docs
                  </DashboardActionButton>
                </DisplayActionRow>
              </Box>
            </DashboardPanel>
          </SimpleGrid>

          <AssistantConnectionsPanel userId={session?.id} />

          <DashboardPanel p={{ base: 4, md: 5 }}>
            <PreferencesPanelHeader
              title='Account'
              description='Manage profile, password, security, and exports from your account page.'
              bodySecondary={bodySecondary}
            />
            <SettingsLinkCard
              to='/account'
              title='Account settings'
              description='Profile, password, two-factor authentication, and data export.'
              icon={FiUser}
              border={border}
              bodySecondary={bodySecondary}
            />
          </DashboardPanel>

          {!viewerOnly && (
            <DashboardPanel p={{ base: 4, md: 5 }}>
              <PreferencesPanelHeader
                title='Workspace preferences'
                description='Alert thresholds, contacts, webhooks, and delivery windows are configured per workspace.'
                bodySecondary={bodySecondary}
              />
              <SettingsLinkCard
                to='/workspace-preferences'
                title='Workspace preferences'
                description='Thresholds, contacts, webhooks, and delivery windows.'
                icon={FiSettings}
                border={border}
                bodySecondary={bodySecondary}
              />
            </DashboardPanel>
          )}
        </VStack>
      </DashboardPageLayout>
    </>
  );
}
