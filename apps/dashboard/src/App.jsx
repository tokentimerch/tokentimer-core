import { logger } from './utils/logger.js';
import { getColorFromString, getExpiryStatus } from './styles/colors.js';

import {
  useEffect,
  useLayoutEffect,
  useState,
  useCallback,
  useRef,
  Suspense,
  lazy,
  useMemo,
  memo,
  startTransition,
} from 'react';
import { flushSync } from 'react-dom';
import {
  ChakraProvider,
  ColorModeScript,
  Box,
  SimpleGrid,
  FormControl,
  FormLabel,
  FormErrorMessage,
  Input,
  Textarea,
  Select,
  Button,
  Flex,
  Text,
  VStack,
  useColorModeValue,
  IconButton,
  Modal,
  ModalOverlay,
  ModalHeader,
  ModalFooter,
  ModalBody,
  ModalCloseButton,
  useDisclosure,
  HStack,
  Alert,
  AlertIcon,
  AlertDescription,
  AlertDialog,
  AlertDialogOverlay,
  AlertDialogContent,
  AlertDialogHeader,
  AlertDialogBody,
  AlertDialogFooter,
  Menu,
  MenuButton,
  MenuList,
  MenuItem,
  Portal,
} from '@chakra-ui/react';
import {
  Routes,
  Route,
  Navigate,
  useSearchParams,
  useNavigate,
  useLocation,
} from 'react-router';
import toast, { Toaster } from 'react-hot-toast';
import { HelmetProvider } from 'react-helmet-async';
import { trackEvent } from './utils/analytics.js';
import { isTourCompleted, markTourCompleted } from './utils/tourStorage.js';
import { FiTrash2, FiPlus, FiX } from 'react-icons/fi';
import {
  Activity as ActivityIcon,
  BadgeCheck,
  Database,
  Download,
  KeyRound,
  LockKeyhole,
} from 'lucide-react';

import { theme } from './styles/theme';
import SEO from './components/SEO.jsx';
import Footer from './components/Footer';
import ErrorBoundary from './components/ErrorBoundary';
import WelcomeModal from './components/WelcomeModal';
import SetupNudge from './components/onboarding/SetupNudge.jsx';
import ProductTour from './components/ProductTour';
import { AccessibleSpinner } from './components/Accessibility';
import ImportTokensModal from './components/ImportTokensModal.jsx';
import DashboardTokenDetailModal from './components/DashboardTokenDetailModal.jsx';
import {
  isAutomationExpiryReminder,
  TokenDeletionModal,
  TokenRenewModal,
} from './components/TokenActionModals.jsx';
import EndpointSslMonitorModal from './components/EndpointSslMonitorModal.jsx';
import RetireCertificateModal from './components/certops/RetireCertificateModal.jsx';
import RequireManagerRoute from './components/RequireManagerRoute.jsx';
import { isSsoLoginError, loginNextPath } from './lib/sso-ui-shared.js';
import { useWorkspaceCertOps } from './components/certops/useCertOps.js';
import { retireCertificateAndRefreshAssets } from './components/certops/certificateRetirement.js';
import {
  resolveTokenCertificate,
  isRetiredStatus,
  AMBIGUOUS_CERTIFICATE_LINK_MESSAGE,
} from './components/certops/certopsFormat.js';
import {
  DashboardModalFrame,
  DashboardModalDescription,
  DashboardModalTitle,
  useDashboardModalProps,
} from './components/DashboardModalFrame.jsx';
import DashboardShell from './components/DashboardShell.jsx';
import AssetFilters from './components/AssetFilters.jsx';
import DashboardPagination from './components/DashboardPagination.jsx';
import AssetInventoryTable, {
  resolveContactGroupLabel,
} from './components/AssetInventoryTable.jsx';
import ContactGroupCheckboxGroup from './components/ContactGroupCheckboxGroup.jsx';
import {
  canonicalContactGroupFields,
  joinContactGroupIdsForExport,
} from './utils/contactGroupAssignment.js';
import {
  DashboardThemeProvider,
  useDashboardTheme,
} from './hooks/useDashboardTheme.js';
import { useDashboardMenuStyles } from './hooks/useDashboardMenuStyles.js';
import { useDashboardNotifications } from './hooks/useDashboardNotifications.js';
import { useLoadedAssetMetrics } from './hooks/useLoadedAssetMetrics.js';
import {
  categoriesEqual,
  useInventoryUrlState,
} from './hooks/useInventoryUrlState.js';
import {
  buildCategoryFilterOptions,
  buildInventoryFilterContext,
  buildSectionFilterOptions,
  computeInventoryStatusMetrics,
  filterTokensForInventoryCounts,
  isAnyInventoryFilterActive,
  pruneSelectedCategories,
  shouldClearSectionSelection,
} from './utils/inventoryFilterCounts.js';

import apiClient, {
  API_ENDPOINTS,
  authAPI,
  tokenAPI,
  workspaceAPI,
  showSuccessMessage,
} from './utils/apiClient';

import {
  formatExpirationDate,
  getDaysUntilExpiration as calendarDaysUntilExpiration,
  NEVER_EXPIRES_DATE_VALUE,
} from './utils/dateUtils';
import { ContactGroupPluralWritesProvider } from './utils/contactGroupPluralWrites.jsx';
import {
  TOUR_MOCK_TOKENS,
  TOUR_MOCK_CONTACT_GROUPS,
  TOUR_MOCK_WORKSPACE_CONTACTS,
} from './constants/tourMockData.js';
import { TOKEN_CATEGORIES } from './constants/tokenCategories.js';

const Login = lazy(() => import('./pages/Login'));
const Register = lazy(() => import('./pages/Register'));
const VerifyEmail = lazy(() => import('./pages/VerifyEmail'));
const ResetPassword = lazy(() => import('./pages/ResetPassword'));
const Account = lazy(() => import('./pages/Account'));
const NotFound = lazy(() => import('./pages/NotFound.jsx'));
const AlertPreferences = lazy(() => import('./pages/AlertPreferences'));
const UserPreferences = lazy(() => import('./pages/UserPreferences'));
const McpAuthorizePage = lazy(() => import('./pages/McpAuthorizePage.jsx'));
const ControlCenter = lazy(() => import('./pages/ControlCenter'));
const CertOpsRoutes = lazy(() => import('./pages/certops/CertOpsRoutes.jsx'));
const OnboardingRoutes = lazy(
  () => import('./components/onboarding/OnboardingRoutes.jsx')
);
const Audit = lazy(() => import('./pages/Audit'));
const AutomationTokens = lazy(() => import('./pages/AutomationTokens.jsx'));
const Workspaces = lazy(() => import('./pages/Workspaces.jsx'));
const SystemSettings = lazy(() => import('./pages/SystemSettings.jsx'));
const SsoProviders = lazy(() => import('./pages/SsoProviders.jsx'));
const SsoProviderWizard = lazy(() => import('./pages/SsoProviderWizard.jsx'));
const SsoProviderEdit = lazy(() => import('./pages/SsoProviderEdit.jsx'));
import { useWorkspace } from './utils/WorkspaceContext.jsx';
import { onboardingPath } from './utils/onboardingPath.js';
import { ContactGroupWorkspaceProvider } from './utils/ContactGroupCreationContext.jsx';
import { SessionContext } from './utils/SessionContext.js';
import {
  AdcsStoreIssueAttemptsProvider,
  useAdcsStoreIssueAttemptStore,
} from './components/certops/AdcsStoreIssueAttempts.jsx';
import {
  readLastWorkspaceId,
  readSessionLastWorkspaceId,
  writeLastWorkspaceId,
} from './utils/lastWorkspacePreference.js';
import {
  hasManagerRoleAnywhere,
  isManagerRole,
  loadWorkspaceSelection,
} from './utils/workspaceLookup.js';

function AccountWorkspaceProvider({
  session,
  adcsStoreIssueAttempts,
  children,
}) {
  return (
    <SessionContext.Provider value={session}>
      <ContactGroupWorkspaceProvider accountId={session?.id}>
        <AdcsStoreIssueAttemptsProvider attempts={adcsStoreIssueAttempts}>
          {children}
        </AdcsStoreIssueAttemptsProvider>
      </ContactGroupWorkspaceProvider>
    </SessionContext.Provider>
  );
}

// VerifyEmailWrapper component to handle session-based redirects
function VerifyEmailWrapper({ session }) {
  // If user has a verified session, don't stay on verify screen
  if (session && !session.needsVerification) {
    return <Navigate to='/dashboard' replace />;
  }

  // Allow unverified users to navigate to landing or logout from verify page via UI controls
  return <VerifyEmail />;
}

// While the app loads, the workspace provider can put the old address back with
// ?workspace=. Reading the location makes the redirect run again. A fixed target
// would leave an empty page.
function RedirectTo({ pathname }) {
  const { search, hash } = useLocation();
  return <Navigate to={{ pathname, search, hash }} replace />;
}

function AdminOnlyRoute({ session, children }) {
  const [isAllowed, setIsAllowed] = useState(null);

  useEffect(() => {
    let cancelled = false;
    (async () => {
      if (!session) {
        if (!cancelled) setIsAllowed(false);
        return;
      }
      try {
        // Source of truth for system settings access is backend auth middleware.
        await apiClient.get('/api/admin/system-settings');
        if (!cancelled) setIsAllowed(true);
      } catch (_) {
        if (!cancelled) setIsAllowed(false);
      }
    })();
    return () => {
      cancelled = true;
    };
  }, [session]);

  if (!session) return <Navigate to='/login' replace />;
  if (isAllowed === null) return null;
  if (!isAllowed) return <Navigate to='/dashboard' replace />;
  return children;
}

/**
 * Token Categories with their specific types, fields, and styling.
 */
function buildAccountPathFromDashboardSearch(search) {
  const params = new URLSearchParams(search);
  const workspace = params.get('workspace');
  return workspace
    ? `/account?workspace=${encodeURIComponent(workspace)}`
    : '/account';
}

// Deterministic color mapping for section chips
// Now uses centralized color system from styles/colors.js
const _getSectionColorScheme = getColorFromString;

const PRODUCT_TOUR_MOBILE_BREAKPOINT_PX = 992;
const INTRODUCTION_VIDEO_URL = 'https://tokentimer.ch/blog/video-introduction';

function isProductTourMobileViewport() {
  return (
    typeof window !== 'undefined' &&
    window.innerWidth < PRODUCT_TOUR_MOBILE_BREAKPOINT_PX
  );
}

function useProductTourMobileViewport() {
  const [isMobileViewport, setIsMobileViewport] = useState(
    isProductTourMobileViewport
  );

  useEffect(() => {
    if (typeof window === 'undefined') return undefined;

    const mediaQuery = window.matchMedia(
      `(max-width: ${PRODUCT_TOUR_MOBILE_BREAKPOINT_PX - 1}px)`
    );
    const syncViewport = () => setIsMobileViewport(mediaQuery.matches);

    syncViewport();
    if (mediaQuery.addEventListener) {
      mediaQuery.addEventListener('change', syncViewport);
      return () => mediaQuery.removeEventListener('change', syncViewport);
    }

    mediaQuery.addListener(syncViewport);
    return () => mediaQuery.removeListener(syncViewport);
  }, []);

  return isMobileViewport;
}

function getDaysUntilExpiration(expiry) {
  return calendarDaysUntilExpiration(expiry) ?? Number.POSITIVE_INFINITY;
}

function getDashboardStatusMeta(expiry) {
  const days = getDaysUntilExpiration(expiry);
  const { label } = getExpiryStatus(expiry);

  if (days === Number.POSITIVE_INFINITY) {
    return {
      key: 'never-expires',
      label,
      color: '#06b6d4',
      bg: 'rgba(6, 182, 212, 0.14)',
    };
  }
  if (days < 0) {
    return {
      key: 'expired',
      label,
      color: '#f43f5e',
      bg: 'rgba(244, 63, 94, 0.14)',
    };
  }
  if (days <= 7) {
    return {
      key: 'critical',
      label,
      color: '#ef4444',
      bg: 'rgba(239, 68, 68, 0.14)',
    };
  }
  if (days <= 30) {
    return {
      key: 'due-soon',
      label,
      color: '#f97316',
      bg: 'rgba(249, 115, 22, 0.14)',
    };
  }
  return {
    key: 'healthy',
    label,
    color: '#22c55e',
    bg: 'rgba(34, 197, 94, 0.12)',
  };
}

function getTokenLocation(token) {
  if (Array.isArray(token?.domains) && token.domains.length > 0) {
    return token.domains[0];
  }
  return (
    token?.location ||
    token?.vendor ||
    token?.used_by ||
    token?.issuer ||
    token?.section ||
    '-'
  );
}

function getTokenOwner(token) {
  return token?.used_by || token?.contacts || token?.vendor || '-';
}

const ASSET_PAGE_SIZE_OPTIONS = [5, 10, 20, 50, 100];

function DashboardPanel({
  title,
  action,
  children,
  surface,
  border,
  ...props
}) {
  const titleColor = useColorModeValue('gray.900', 'white');

  return (
    <Box
      bg={surface}
      border='1px solid'
      borderColor={border}
      borderRadius='md'
      boxShadow='0 16px 48px rgba(0, 0, 0, 0.2)'
      overflow='hidden'
      {...props}
    >
      {(title || action) && (
        <Flex
          align='center'
          justify='space-between'
          px={{ base: 4, md: 5 }}
          py={3}
          borderBottom='1px solid'
          borderColor='rgba(148, 163, 184, 0.13)'
        >
          <Text color={titleColor} fontWeight='semibold' fontSize='sm'>
            {title}
          </Text>
          {action}
        </Flex>
      )}
      <Box p={{ base: 4, md: 5 }}>{children}</Box>
    </Box>
  );
}

// Helper component for displaying text with tooltip
// Using shared TruncatedText component from ./components/TruncatedText

// TokenDetailModal has been extracted to ./components/TokenDetailModal.jsx

/** Full-page tint so the branding background stays visible (75% in both themes). */
function ThemeBackgroundOverlay() {
  const overlayBg = useColorModeValue(
    'rgba(255, 255, 255, 0.75)',
    'rgba(9, 13, 21, 0.75)'
  );

  return (
    <Box
      position='fixed'
      top={0}
      left={0}
      right={0}
      bottom={0}
      bg={overlayBg}
      pointerEvents='none'
      zIndex={0}
    />
  );
}

function DashboardModalSectionTitle({ children, tokens, withDivider = false }) {
  return (
    <Box
      gridColumn={{ base: '1', sm: '1 / -1' }}
      borderTop={withDivider ? '1px solid' : '0'}
      borderColor={tokens.border}
      pt={withDivider ? { base: 4, md: 5 } : 0}
      mt={withDivider ? { base: 1, md: 2 } : 0}
    >
      <HStack spacing={3}>
        <Box
          w='3px'
          h='18px'
          borderRadius='full'
          bg={tokens.sectionAccent}
          flexShrink={0}
        />
        <Text
          fontSize={{ base: 'md', md: 'lg' }}
          fontWeight='bold'
          fontFamily='Archivo, system-ui, sans-serif'
          color={tokens.text}
        >
          {children}
        </Text>
      </HStack>
    </Box>
  );
}

function DashboardModalFieldCard({ label, children, tokens, gridColumn }) {
  return (
    <Box
      bg={tokens.fieldBg}
      border='1px solid'
      borderColor={tokens.border}
      borderRadius='12px'
      p={{ base: 3.5, md: 4 }}
      minH='88px'
      gridColumn={gridColumn}
    >
      <Text fontSize='sm' fontWeight='semibold' color={tokens.muted} mb={2}>
        {label}
      </Text>
      {children}
    </Box>
  );
}

function DashboardModalValue({ children, tokens }) {
  return (
    <Text
      fontSize={{ base: 'sm', md: 'md' }}
      fontWeight='semibold'
      color={tokens.text}
      lineHeight='1.45'
      wordBreak='break-word'
    >
      {children || '-'}
    </Text>
  );
}

function DuplicateTokenModal({
  isOpen,
  onClose,
  duplicateTokenInfo,
  onConfirm,
  isSubmitting,
}) {
  const {
    overlayProps,
    headerProps,
    bodyProps,
    footerProps,
    closeButtonProps,
    outlineButtonProps,
    primaryButtonProps,
    tokens,
  } = useDashboardModalProps();

  const existing = duplicateTokenInfo?.existing_token;

  return (
    <Modal isOpen={isOpen} onClose={onClose} isCentered scrollBehavior='inside'>
      <ModalOverlay {...overlayProps} />
      <DashboardModalFrame
        maxW={{ base: 'calc(100vw - 24px)', md: '560px' }}
        maxH={{ base: 'calc(100dvh - 24px)', md: 'calc(100dvh - 64px)' }}
      >
        <ModalHeader {...headerProps}>
          <DashboardModalTitle>Token Already Exists</DashboardModalTitle>
          <DashboardModalDescription>
            A token with the same name and location already exists in this
            workspace.
          </DashboardModalDescription>
        </ModalHeader>
        <ModalCloseButton {...closeButtonProps} />
        <ModalBody {...bodyProps}>
          <VStack spacing={4} align='stretch'>
            <Alert status='info' borderRadius='12px'>
              <AlertIcon />
              <AlertDescription>
                {duplicateTokenInfo?.message ||
                  'A token with the same name and location already exists in this workspace.'}
              </AlertDescription>
            </Alert>
            {existing && (
              <SimpleGrid columns={{ base: 1, sm: 2 }} spacing={3}>
                <DashboardModalSectionTitle tokens={tokens}>
                  Existing Token
                </DashboardModalSectionTitle>
                <DashboardModalFieldCard label='Name' tokens={tokens}>
                  <DashboardModalValue tokens={tokens}>
                    {existing.name}
                  </DashboardModalValue>
                </DashboardModalFieldCard>
                {existing.location && (
                  <DashboardModalFieldCard
                    label='Locations'
                    tokens={tokens}
                    gridColumn={{ base: '1', sm: '1 / -1' }}
                  >
                    <DashboardModalValue tokens={tokens}>
                      {existing.location}
                    </DashboardModalValue>
                  </DashboardModalFieldCard>
                )}
                {existing.expiration && (
                  <DashboardModalFieldCard label='Expires' tokens={tokens}>
                    <DashboardModalValue tokens={tokens}>
                      {formatExpirationDate(existing.expiration)}
                    </DashboardModalValue>
                  </DashboardModalFieldCard>
                )}
              </SimpleGrid>
            )}
            <Text fontSize='sm' color={tokens.muted} lineHeight='1.5'>
              Creating this token will update the existing one with the new
              information you provided.
            </Text>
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
              onClick={onClose}
              minW={{ base: '100%', sm: '104px' }}
              {...outlineButtonProps}
            >
              Cancel
            </Button>
            <Button
              onClick={onConfirm}
              isLoading={isSubmitting}
              minW={{ base: '100%', sm: '128px' }}
              {...primaryButtonProps}
            >
              Update Existing Token
            </Button>
          </Flex>
        </ModalFooter>
      </DashboardModalFrame>
    </Modal>
  );
}

/**
 * Main App Component
 */
function App() {
  const location = useLocation();
  const navigate = useNavigate();
  const [session, setSession] = useState(null);
  const adcsStoreIssueAttempts = useAdcsStoreIssueAttemptStore(session?.id);
  const isPublicPath = useCallback(p => {
    try {
      const PUBLIC = ['/'];
      return PUBLIC.some(v => p === v || (v !== '/' && p.startsWith(v)));
    } catch (_) {
      return false;
    }
  }, []);
  const [loading, setLoading] = useState(() => {
    try {
      const path =
        (typeof window !== 'undefined' &&
          window.location &&
          window.location.pathname) ||
        '';
      return !isPublicPath(path);
    } catch (_) {
      return true;
    }
  });
  const [contactGroupPluralWrites, setContactGroupPluralWrites] =
    useState(true);
  const isDev =
    typeof import.meta !== 'undefined' &&
    import.meta.env &&
    import.meta.env.DEV;

  // NOTE: App does not consume WorkspaceContext directly; it reads the URL param
  // and children inside <WorkspaceProvider> manage the soft-reload behavior.

  // Token manager (stored in database)
  const [tokens, setTokens] = useState([]);
  const [tokensLoading, _setTokensLoading] = useState(false);
  const [tokensReloadTick, setTokensReloadTick] = useState(0);
  const [tokenFacets, _setTokenFacets] = useState({ category: [] });
  const [globalFacets, setGlobalFacets] = useState({ category: [] });
  const [isRefreshing, setIsRefreshing] = useState(false);
  // Per-category pagination state
  const [categoryOffsets, setCategoryOffsets] = useState({}); // { [category]: number }
  const [categoryHasMore, setCategoryHasMore] = useState({}); // { [category]: boolean }
  const [categoryLoading, setCategoryLoading] = useState({}); // { [category]: boolean }
  const [categoryCounts, setCategoryCounts] = useState({}); // { [category]: number }
  const [limit] = useState(500);
  const [_offset, setOffset] = useState(0);
  const [debouncedQuery, setDebouncedQuery] = useState('');
  const setCommittedSearchQuery = useCallback(
    value => setDebouncedQuery(String(value || '').trim()),
    []
  );
  const [selectedCategories, setSelectedCategories] = useState([]); // array of values
  const [serverSort, setServerSort] = useState('expiration_asc');

  // Welcome modal state for new users
  const [showWelcomeModal, setShowWelcomeModal] = useState(false);
  const [welcomeData, setWelcomeData] = useState({
    userEmail: '',
    userName: '',
    isNewUser: false,
  });
  // Product tour state
  const [showProductTour, setShowProductTour] = useState(false);
  const [tourType, setTourType] = useState('dashboard');
  const [forceRunTour, setForceRunTour] = useState(false);
  const [dashboardRouteKey, setDashboardRouteKey] = useState(0);
  const isProductTourMobile = useProductTourMobileViewport();

  useEffect(() => {
    if (!isProductTourMobile || !showProductTour) return;
    setShowProductTour(false);
    setForceRunTour(false);
  }, [isProductTourMobile, showProductTour]);

  useEffect(() => {
    let cancelled = false;
    (async () => {
      try {
        const res = await apiClient.get(API_ENDPOINTS.AUTH_FEATURES);
        if (!cancelled) {
          // Only force single-select when the API explicitly disables it.
          setContactGroupPluralWrites(
            res?.data?.contactGroupPluralWrites !== false
          );
        }
      } catch (_) {
        // Keep the on-by-default optimistic value if features are unreachable.
      }
    })();
    return () => {
      cancelled = true;
    };
  }, []);

  // Token detail modal state
  const [selectedToken, setSelectedToken] = useState(null);
  const pendingTokenUrlFrameRef = useRef(null);

  // Per-category sort configurations (default to expiration ascending)
  const [sortConfigs, setSortConfigs] = useState(() =>
    TOKEN_CATEGORIES.reduce((acc, category) => {
      acc[category.value] = { key: 'expiresAt', direction: 'asc' };
      return acc;
    }, {})
  );

  // Keep per-panel sort in sync with global serverSort selection
  useEffect(() => {
    const mapGlobalToPanel = sortValue => {
      switch (sortValue) {
        case 'expiration_asc':
          return { key: 'expiresAt', direction: 'asc' };
        case 'expiration_desc':
          return { key: 'expiresAt', direction: 'desc' };
        case 'name_asc':
          return { key: 'name', direction: 'asc' };
        case 'last_used_desc':
          return { key: 'last_used', direction: 'desc' };
        case 'last_used_asc':
          return { key: 'last_used', direction: 'asc' };
        case 'imported_desc':
          return { key: 'imported_at', direction: 'desc' };
        case 'imported_asc':
          return { key: 'imported_at', direction: 'asc' };
        // Default to expiration ascending (closest to expiry first)
        default:
          return { key: 'expiresAt', direction: 'asc' };
      }
    };

    const next = mapGlobalToPanel(serverSort);
    setSortConfigs(_prev =>
      TOKEN_CATEGORIES.reduce((acc, category) => {
        acc[category.value] = next;
        return acc;
      }, {})
    );
  }, [serverSort]);

  // Deletion confirmation modal
  const {
    isOpen: isDeleteModalOpen,
    onOpen: onDeleteModalOpen,
    onClose: onDeleteModalClose,
  } = useDisclosure();
  const [tokenToDelete, setTokenToDelete] = useState(null);

  // Renew token modal
  const {
    isOpen: isRenewModalOpen,
    onOpen: onRenewModalOpen,
    onClose: onRenewModalClose,
  } = useDisclosure();
  const [tokenToRenew, setTokenToRenew] = useState(null);
  const [renewDate, setRenewDate] = useState('');
  const [renewErrors, setRenewErrors] = useState({});
  const [isRenewSubmitting, setIsRenewSubmitting] = useState(false);

  // Function to calculate default expiration date based on category and type
  const calculateDefaultExpiration = (category, type) => {
    const date = new Date();

    // Default to 90 days for security
    let daysToAdd = 90;

    if (category === 'key_secret') {
      switch (type) {
        case 'api_key':
        case 'ssh_key':
          daysToAdd = 365; // 1 year
          break;
        case 'password':
        case 'secret':
        case 'encryption_key':
          daysToAdd = 90; // 90 days
          break;
      }
    } else if (category === 'cert') {
      daysToAdd = 90; // 90 days for certificates
    } else if (category === 'license') {
      daysToAdd = 365; // 1 year for licenses
    } else {
      daysToAdd = 90; // Default for general/other
    }

    date.setDate(date.getDate() + daysToAdd);
    return date.toISOString().split('T')[0];
  };

  // Form state for token creation
  const [formData, setFormData] = useState({
    name: '',
    type: '',
    category: 'general',
    expiresAt: '', // Optional - empty means "never expires"
    section: '',
    domains: '',
    location: '',
    used_by: '',
    contact_group_ids: [],
    issuer: '',
    serial_number: '',
    subject: '',
    key_size: '',
    algorithm: '',
    license_type: '',
    vendor: '',
    cost: '',
    renewal_url: '',
    renewal_date: '',
    contacts: '',
    description: '',
    notes: '',
    privileges: '',
  });

  // Location entries array for dynamic location fields
  const [locationEntries, setLocationEntries] = useState(['']);
  const locationSyncRef = useRef(false);
  const createTokenNotesFlushRef = useRef(() => {});

  // Sync locationEntries when formData.location changes externally (e.g., from import)
  useEffect(() => {
    if (locationSyncRef.current) {
      locationSyncRef.current = false;
      return;
    }
    if (formData.location && formData.location.trim()) {
      const entries = formData.location.split('\n').filter(loc => loc.trim());
      if (entries.length > 0) {
        setLocationEntries(entries);
      }
    } else if (!formData.location) {
      setLocationEntries(['']);
    }
  }, [formData.location]);

  // Helper functions for location entries
  const addLocationEntry = () => {
    setLocationEntries([...locationEntries, '']);
  };

  const removeLocationEntry = index => {
    const newEntries = locationEntries.filter((_, i) => i !== index);
    setLocationEntries(newEntries.length > 0 ? newEntries : ['']);
    // Update formData.location
    locationSyncRef.current = true;
    const joinedLocations = newEntries.filter(loc => loc.trim()).join('\n');
    setFormData(prev => ({ ...prev, location: joinedLocations }));
  };

  const updateLocationEntry = (index, value) => {
    const newEntries = [...locationEntries];
    newEntries[index] = value;
    setLocationEntries(newEntries);
    // Update formData.location by joining all non-empty entries
    locationSyncRef.current = true;
    const joinedLocations = newEntries.filter(loc => loc.trim()).join('\n');
    setFormData(prev => ({ ...prev, location: joinedLocations }));
  };

  // Contact groups for token alert selection (workspace-scoped)
  const [tokenContactGroups, setTokenContactGroups] = useState([]);
  const [defaultContactGroupId, setDefaultContactGroupId] = useState('');
  // Workspace contacts (from Preferences) for suggestions in token forms
  const [workspaceContacts, setWorkspaceContacts] = useState([]);

  // Form validation state
  const [formErrors, setFormErrors] = useState({});
  const [isSubmitting, setIsSubmitting] = useState(false);

  // Duplicate token confirmation state
  const [duplicateTokenInfo, setDuplicateTokenInfo] = useState(null);
  const {
    isOpen: isDuplicateModalOpen,
    onOpen: onDuplicateModalOpen,
    onClose: onDuplicateModalClose,
  } = useDisclosure();

  /**
   * Check user session with retry mechanism
   */
  const isCheckingSessionRef = useRef(false);
  const checkSessionWithRetry = useCallback(
    async (retryCount = 0) => {
      try {
        if (isCheckingSessionRef.current) return;
        isCheckingSessionRef.current = true;
        // Only show global loader for non-public routes to avoid flicker on public pages
        try {
          const path = (window.location && window.location.pathname) || '';
          if (!isPublicPath(path)) setLoading(true);
        } catch (_) {}
        logger.log(`Checking session (attempt ${retryCount + 1})...`);
        const sessionData = await authAPI.getSession();

        if (sessionData && sessionData.loggedIn) {
          logger.log('Session found:', sessionData.user);
          setSession(sessionData.user);
          // Strict privacy: do not identify users

          // Check if this is a new user (first login)
          const urlParams = new URLSearchParams(window.location.search);
          const newUser = urlParams.get('new_user');
          const firstLogin = urlParams.get('first_login');
          const justRegistered = urlParams.get('registered');

          if (
            newUser === 'true' ||
            firstLogin === 'true' ||
            justRegistered === 'true'
          ) {
            setWelcomeData({
              userEmail: sessionData.user.email,
              userName: sessionData.user.displayName,
              isNewUser: true,
            });
            setShowWelcomeModal(true);
          }
        } else {
          logger.log('No session found');
          // No session found, retry with shorter delays for better UX
          const maxRetries = window.location.pathname === '/dashboard' ? 3 : 1;
          if (retryCount < maxRetries) {
            const delay = Math.min(100 + retryCount * 100, 500); // 100ms, 200ms, 300ms, 400ms, 500ms
            if (isDev)
              logger.log(
                `Session not found, retrying in ${delay}ms (attempt ${retryCount + 1}/${maxRetries})`
              );
            setTimeout(() => checkSessionWithRetry(retryCount + 1), delay);
            return;
          }
          // No session found after retries, ensure session is null
          if (isDev)
            logger.log(
              'No session found after retries, setting session to null'
            );
          setSession(null);
        }
      } catch (error) {
        logger.error('Session check failed:', error);
        // On error, retry with shorter delays for better UX
        const maxRetries = window.location.pathname === '/dashboard' ? 3 : 1;
        if (retryCount < maxRetries) {
          const delay = Math.min(100 + retryCount * 100, 500); // 100ms, 200ms, 300ms, 400ms, 500ms
          if (isDev)
            logger.log(
              `Session check error, retrying in ${delay}ms (attempt ${retryCount + 1}/${maxRetries})`
            );
          setTimeout(() => checkSessionWithRetry(retryCount + 1), delay);
          return;
        }
        // On error after retries, ensure session is null so landing page shows
        setSession(null);
      } finally {
        try {
          const path = (window.location && window.location.pathname) || '';
          if (!isPublicPath(path)) setLoading(false);
        } catch (_) {
          setLoading(false);
        }
        isCheckingSessionRef.current = false;
      }
    },
    [isDev, isPublicPath]
  );

  // Fetch tokens for a single category (used for per-panel pagination)
  const fetchTokensForCategory = useCallback(
    async (categoryValue, opts = {}) => {
      const { reset: resetFlag = false, workspaceId: workspaceOverride } =
        opts && typeof opts === 'object' ? opts : {};
      // Prevent concurrent fetches for the same category
      if (categoryLoading?.[categoryValue]) return;
      try {
        setCategoryLoading(prev => ({ ...prev, [categoryValue]: true }));
        if (resetFlag) setIsRefreshing(true);
        const nextOffset = resetFlag
          ? 0
          : Number(categoryOffsets[categoryValue] || 0);
        const urlParams = new URLSearchParams(window.location.search);
        const selectedWorkspaceId =
          workspaceOverride != null && String(workspaceOverride).trim() !== ''
            ? String(workspaceOverride).trim()
            : urlParams.get('workspace') || null;
        const selectedSection = urlParams.get('section') || '__all__';
        const params = {
          limit,
          offset: nextOffset,
          q: debouncedQuery || undefined,
          sort: serverSort,
          category: [categoryValue],
          ...(selectedWorkspaceId ? { workspace_id: selectedWorkspaceId } : {}),
          ...(selectedSection && selectedSection !== '__all__'
            ? { section: selectedSection }
            : {}),
        };
        const {
          items,
          total,
          facets: _facets,
        } = await tokenAPI.getTokens(params);
        const applyResults =
          workspaceOverride != null && String(workspaceOverride).trim() !== ''
            ? true
            : (() => {
                const currentWs =
                  new URLSearchParams(window.location.search).get(
                    'workspace'
                  ) || null;
                return currentWs === selectedWorkspaceId;
              })();
        if (applyResults) {
          setTokens(prev => {
            const byId = new Map(prev.map(t => [t.id, t]));
            (items || []).forEach(it => {
              byId.set(it.id, it);
            });
            return Array.from(byId.values());
          });
          const fetchedCount = items?.length || 0;
          const newOffset = nextOffset + fetchedCount;
          setCategoryOffsets(prev => ({ ...prev, [categoryValue]: newOffset }));
          setCategoryHasMore(prev => ({
            ...prev,
            [categoryValue]: newOffset < (total || 0),
          }));
          setCategoryCounts(prev => ({
            ...prev,
            [categoryValue]: total || 0,
          }));
        }
      } catch (error) {
        logger.error(
          'Failed to fetch tokens for category:',
          categoryValue,
          error
        );
      } finally {
        setCategoryLoading(prev => ({ ...prev, [categoryValue]: false }));
        setTimeout(() => setIsRefreshing(false), 150);
      }
    },
    [categoryOffsets, limit, debouncedQuery, serverSort, categoryLoading]
  );

  // Fetch tokens for a single category from offset 0 (used during initial reset to avoid effect loops)
  const fetchTokensForCategoryReset = useCallback(
    async (categoryValue, opts = {}) => {
      const { workspaceId: workspaceOverride } =
        opts && typeof opts === 'object' ? opts : {};
      if (categoryLoading?.[categoryValue]) return;
      try {
        setCategoryLoading(prev => ({ ...prev, [categoryValue]: true }));
        setIsRefreshing(true);
        const urlParams = new URLSearchParams(window.location.search);
        const selectedWorkspaceId =
          workspaceOverride != null && String(workspaceOverride).trim() !== ''
            ? String(workspaceOverride).trim()
            : urlParams.get('workspace') || null;
        const selectedSection = urlParams.get('section') || '__all__';
        const params = {
          limit,
          offset: 0,
          q: debouncedQuery || undefined,
          sort: serverSort,
          category: [categoryValue],
          ...(selectedWorkspaceId ? { workspace_id: selectedWorkspaceId } : {}),
          ...(selectedSection && selectedSection !== '__all__'
            ? { section: selectedSection }
            : {}),
        };
        const {
          items,
          total,
          facets: _facets,
        } = await tokenAPI.getTokens(params);
        const applyResults =
          workspaceOverride != null && String(workspaceOverride).trim() !== ''
            ? true
            : (() => {
                const currentWs =
                  new URLSearchParams(window.location.search).get(
                    'workspace'
                  ) || null;
                return currentWs === selectedWorkspaceId;
              })();
        if (applyResults) {
          setTokens(prev => {
            const byId = new Map(prev.map(t => [t.id, t]));
            (items || []).forEach(it => {
              byId.set(it.id, it);
            });
            return Array.from(byId.values());
          });
          const fetchedCount = items?.length || 0;
          const newOffset = 0 + fetchedCount;
          setCategoryOffsets(prev => ({ ...prev, [categoryValue]: newOffset }));
          setCategoryHasMore(prev => ({
            ...prev,
            [categoryValue]: newOffset < (total || 0),
          }));
          setCategoryCounts(prev => ({
            ...prev,
            [categoryValue]: total || 0,
          }));
        }
      } catch (error) {
        logger.error(
          'Failed to fetch tokens for category (reset):',
          categoryValue,
          error
        );
      } finally {
        setCategoryLoading(prev => ({ ...prev, [categoryValue]: false }));
        setTimeout(() => setIsRefreshing(false), 150);
      }
    },
    [limit, debouncedQuery, serverSort, categoryLoading]
  );

  // Fetch global facets (all categories) for badge counts
  const fetchGlobalFacets = useCallback(
    async (opts = {}) => {
      try {
        const urlParams = new URLSearchParams(location.search);
        const selectedWorkspaceId =
          opts &&
          opts.workspaceId != null &&
          String(opts.workspaceId).trim() !== ''
            ? String(opts.workspaceId).trim()
            : urlParams.get('workspace') || null;
        // Global facets must list every section regardless of the active
        // section filter, so the section chips stay visible and multi-select
        // works. We intentionally do not pass `section` here.
        const params = {
          limit: 1,
          offset: 0,
          ...(selectedWorkspaceId ? { workspace_id: selectedWorkspaceId } : {}),
          ...(debouncedQuery ? { q: debouncedQuery } : {}),
          ...(Array.isArray(selectedCategories) && selectedCategories.length > 0
            ? { category: selectedCategories }
            : {}),
          t: Date.now(),
        };

        // Fetch all facets in a single call (backend returns both category and section facets)
        const { facets } = await tokenAPI.getTokens(params);

        const applyFacets =
          opts &&
          opts.workspaceId != null &&
          String(opts.workspaceId).trim() !== ''
            ? true
            : (() => {
                const currentParams = new URLSearchParams(location.search);
                return currentParams.get('workspace') === selectedWorkspaceId;
              })();
        if (applyFacets) {
          setGlobalFacets({
            category: (facets && facets.category) || [],
            section: (facets && facets.section) || [],
          });
        }
      } catch (_) {
        setGlobalFacets(prev =>
          prev && prev.category ? prev : { category: [] }
        );
      }
    },
    [selectedCategories, debouncedQuery, location.search]
  );

  // Restore pending welcome from previous navigation (robust to URL churn)
  useEffect(() => {
    try {
      const pending = localStorage.getItem('tt_welcome_pending');
      if (pending === '1') {
        setShowWelcomeModal(true);
      }
    } catch (_) {}
  }, []);

  // Check session on mount and show welcome promptly when flags are present
  const __didBootstrapSessionRef = useRef(false);
  useEffect(() => {
    if (__didBootstrapSessionRef.current) return;
    __didBootstrapSessionRef.current = true;
    // Check for OAuth redirect parameters
    const urlParams = new URLSearchParams(window.location.search);
    const newUser = urlParams.get('new_user');
    const verificationSuccess = urlParams.get('verification_success');
    const firstLogin = urlParams.get('first_login');

    // If this is a new user from OAuth registration, set welcome data
    if (newUser === 'true') {
      setWelcomeData({
        userEmail: '',
        userName: '',
        isNewUser: true,
      });
      setShowWelcomeModal(true);
      try {
        localStorage.setItem('tt_welcome_pending', '1');
      } catch (_) {}
    }

    // Also show welcome immediately for first email/password login after verification
    if (firstLogin === 'true' && newUser !== 'true') {
      setWelcomeData({
        userEmail: '',
        userName: '',
        isNewUser: true,
      });
      setShowWelcomeModal(true);
      try {
        localStorage.setItem('tt_welcome_pending', '1');
      } catch (_) {}
    }

    // Track sign up completion when arriving from registration flow
    if (newUser === 'true' || verificationSuccess === 'true') {
      try {
        trackEvent('sign_up_completed');
      } catch (_) {}
    }

    // Check session with retry mechanism - add longer delay for registration flow
    const isFromRegistration =
      newUser === 'true' || window.location.pathname === '/dashboard';
    const initialDelay = isFromRegistration ? 500 : 0; // 500ms delay for registration flow

    // Avoid kicking global session loading on public routes to prevent micro flicker

    setTimeout(() => {
      checkSessionWithRetry();
    }, initialDelay);
  }, [checkSessionWithRetry]);

  // Fetch tokens when session is available
  useEffect(() => {
    try {
      const path = (window.location && window.location.pathname) || '';
      const isPublic = [
        '/',
        '/login',
        '/register',
        '/reset-password',
        '/verify-email',
      ].some(p => path === p || (p !== '/' && path.startsWith(p)));
      if (isPublic) setLoading(false);
    } catch (_) {}
  }, [location.pathname, location.search]);
  // Load workspace contact groups for token form selector
  useEffect(() => {
    let cancelled = false;
    // Load when authenticated on non-public routes only
    if (!session) return;
    try {
      const path = (window.location && window.location.pathname) || '';
      const isPublic = [
        '/',
        '/login',
        '/register',
        '/reset-password',
        '/verify-email',
      ].some(p => path === p || (p !== '/' && path.startsWith(p)));
      if (isPublic) return;
    } catch (_) {}
    (async () => {
      try {
        const urlParams = new URLSearchParams(location.search);
        let wsId = urlParams.get('workspace') || null;
        // Fallback: if no workspace query param, prefer admin/manager workspace and persist in URL
        if (!wsId) {
          try {
            const ws = await workspaceAPI.list(100, 0);
            const items = ws?.items || [];
            const preferred =
              items.find(
                w => w.role === 'admin' || w.role === 'workspace_manager'
              ) || items[0];
            if (preferred?.id) {
              wsId = preferred.id;
              // Do not mutate URL here to avoid micro reloads; URL normalization is handled by WorkspaceContext
            }
          } catch (_) {
            wsId = null;
          }
        }
        if (!wsId) {
          if (!cancelled) {
            setTokenContactGroups([]);
            setDefaultContactGroupId('');
          }
          return;
        }
        const res = await workspaceAPI.getAlertSettings(wsId);
        const data = res?.data || res || {};
        if (cancelled) return;
        setTokenContactGroups(
          Array.isArray(data.contact_groups) ? data.contact_groups : []
        );
        setDefaultContactGroupId(String(data.default_contact_group_id || ''));
      } catch (_) {
        if (!cancelled) {
          setTokenContactGroups([]);
          setDefaultContactGroupId('');
        }
      }
    })();
    return () => {
      cancelled = true;
    };
  }, [session, location.search, location.pathname]);

  // Load workspace contacts for token forms and modal suggestions
  useEffect(() => {
    let cancelled = false;
    if (!session) return;
    (async () => {
      try {
        const urlParams = new URLSearchParams(location.search);
        const wsId = urlParams.get('workspace') || null;
        if (!wsId) {
          if (!cancelled) setWorkspaceContacts([]);
          return;
        }
        const contactsRes = await apiClient.get(
          `/api/v1/workspaces/${wsId}/contacts`
        );
        if (cancelled) return;
        setWorkspaceContacts(
          Array.isArray(contactsRes?.data?.items) ? contactsRes.data.items : []
        );
      } catch (_) {
        if (!cancelled) setWorkspaceContacts([]);
      }
    })();
    return () => {
      cancelled = true;
    };
  }, [session, location.search]);
  const didInitialLoadRef = useRef('');
  const reloadTimeoutRef = useRef(null);
  // True until the categories of the latest reload have all answered, so an
  // empty inventory is not shown as "No assets yet" before data arrives.
  const [categoriesPending, setCategoriesPending] = useState(true);
  const categoriesReloadSeqRef = useRef(0);

  useEffect(() => {
    const handler = () => setDashboardRouteKey(key => key + 1);
    window.addEventListener('tt:tour-dashboard-remount', handler);
    return () =>
      window.removeEventListener('tt:tour-dashboard-remount', handler);
  }, []);

  useEffect(() => {
    if (!session) return;
    if (showProductTour) return;
    // Only run dashboard reloads on the dashboard route
    try {
      if ((window.location.pathname || '') !== '/dashboard') return;
    } catch (_) {}

    // Debounce rapid reloads to prevent multiple triggers
    if (reloadTimeoutRef.current) {
      clearTimeout(reloadTimeoutRef.current);
    }

    reloadTimeoutRef.current = setTimeout(() => {
      // Avoid duplicate initial loads caused by multiple effects or route churn
      const urlParams = new URLSearchParams(location.search);
      const workspaceId = urlParams.get('workspace') || '';
      const sectionId = urlParams.get('section') || '';

      const key = `${debouncedQuery}::${selectedCategories.join(',')}::${serverSort}::${workspaceId}::${sectionId}::${location.pathname}::${tokensReloadTick}`;
      if (didInitialLoadRef.current === key) return;

      // Detect if workspace changed to decide whether to clear tokens immediately (security/context switch)
      // or keep them for a smooth transition (filter/sort change)
      const prevKey = didInitialLoadRef.current || '';
      const prevWorkspaceId = prevKey.split('::')[3] || '';
      const isWorkspaceSwitch = workspaceId !== prevWorkspaceId;

      didInitialLoadRef.current = key;

      // Reset and load per selected categories (or all if none selected)
      setOffset(0);
      setCategoryOffsets({});
      setCategoryHasMore({});

      if (isWorkspaceSwitch) {
        // Clear existing tokens strictly on workspace switch to avoid seeing stale data from other contexts
        setTokens([]);
        // Also clear facets to prevent showing section labels from the previous workspace
        setGlobalFacets({ category: [], section: [] });
      } else {
        // For filter/sort changes, we keep previous tokens visible for a smoother transition
        // New data will replace old data as it arrives category-by-category
      }

      // Fetch facets in the background; do not block rendering
      try {
        fetchGlobalFacets();
      } catch (_) {}
      const catsToLoad =
        selectedCategories.length > 0
          ? selectedCategories
          : TOKEN_CATEGORIES.map(c => c.value);
      // Load all categories concurrently for faster initial render
      const reloadSeq = categoriesReloadSeqRef.current + 1;
      categoriesReloadSeqRef.current = reloadSeq;
      setCategoriesPending(true);
      (async () => {
        await Promise.all(
          catsToLoad.map(cat => fetchTokensForCategoryReset(cat))
        );
        if (categoriesReloadSeqRef.current === reloadSeq) {
          setCategoriesPending(false);
        }
      })();
    }, 100); // 100ms debounce to coalesce rapid changes

    return () => {
      if (reloadTimeoutRef.current) {
        clearTimeout(reloadTimeoutRef.current);
      }
    };
  }, [
    session,
    debouncedQuery,
    selectedCategories,
    serverSort,
    fetchGlobalFacets,
    fetchTokensForCategoryReset,
    location.search,
    location.pathname,
    tokensReloadTick,
    showProductTour,
  ]);

  // Listen for token updates from other views (e.g., transfers) and trigger a throttled reload while on dashboard
  useEffect(() => {
    let timerId = null;
    let lastReloadTime = 0;
    const scheduleReloadIfDashboard = () => {
      // Prevent reloads more frequent than 800ms
      const now = Date.now();
      if (now - lastReloadTime < 800) return;

      if (timerId) return; // coalesce multiple events
      timerId = setTimeout(() => {
        lastReloadTime = Date.now();
        setTokensReloadTick(t => t + 1);
        timerId = null;
      }, 350);
    };
    const onTokensUpdated = () => {
      try {
        // Force next dashboard effect pass to reload by clearing dedup key
        didInitialLoadRef.current = '';
      } catch (_) {}
      scheduleReloadIfDashboard();
    };
    try {
      window.addEventListener('tt:tokens-updated', onTokensUpdated);
    } catch (_) {}
    return () => {
      if (timerId)
        try {
          clearTimeout(timerId);
        } catch (_) {}
      try {
        window.removeEventListener('tt:tokens-updated', onTokensUpdated);
      } catch (_) {}
    };
  }, []);

  // Remove redirect behavior on token updates to avoid disrupting the current view

  /**
   * Handle user logout
   */
  const handleLogout = async () => {
    if (!adcsStoreIssueAttempts.confirmSignOut()) return;
    let ssoLogoutUrl = null;
    if (session?.ssoProtocol === 'oidc' || session?.ssoProviderSlug) {
      try {
        const { data } = await apiClient.get('/api/sso/logout-url');
        ssoLogoutUrl = data?.url || null;
      } catch (error) {
        logger.warn('SSO logout URL lookup failed:', error);
      }
    }
    try {
      await authAPI.logout();
      setSession(null);
      setTokens([]);
      if (ssoLogoutUrl) window.location.assign(ssoLogoutUrl);
    } catch (error) {
      logger.error('Logout failed:', error);
    }
  };

  const handleNavigateToLanding = () => {
    navigate('/');
  };

  const handleHelpAccountClick = () => {
    navigate('/account');
  };

  const handleHelpNavigateToDashboard = () => {
    try {
      const search = new URLSearchParams(window.location.search);
      if (!search.get('workspace')) {
        const last = readSessionLastWorkspaceId();
        if (last) search.set('workspace', last);
      }
      const q = search.toString();
      navigate(q ? `/dashboard?${q}` : '/dashboard');
    } catch (_) {
      navigate('/dashboard');
    }
  };

  /**
   * Validate form data
   */
  const validateForm = () => {
    const errors = {};

    // Name validation
    if (!formData.name.trim()) {
      errors.name = 'Name is required';
    } else if (formData.name.trim().length > 255) {
      errors.name = 'Name must be 255 characters or less';
    }

    // Type validation - check if type is valid for selected category
    if (!formData.type) {
      errors.type = 'Type is required';
    } else {
      const selectedCategory = TOKEN_CATEGORIES.find(
        cat => cat.value === formData.category
      );
      if (selectedCategory) {
        const validTypes = selectedCategory.types.map(t => t.value);
        if (!validTypes.includes(formData.type)) {
          errors.type = `Invalid type for ${selectedCategory.label} category`;
        }
      }
    }

    // Category validation
    if (!formData.category) {
      errors.category = 'Category is required';
    }

    // Expiration date validation (optional - empty means "never expires")
    if (formData.expiresAt && formData.expiresAt.trim()) {
      const expDate = new Date(formData.expiresAt);
      const now = new Date();

      if (isNaN(expDate.getTime())) {
        errors.expiresAt = 'Invalid date format';
      } else if (expDate <= now) {
        errors.expiresAt = 'Expiration date must be in the future';
      } else {
        // Check for very far future dates (warn but allow)
        const maxDate = new Date();
        maxDate.setFullYear(maxDate.getFullYear() + 100);
        if (expDate > maxDate) {
          // Show warning but don't block
          // logger.warn('Very far future date selected:', formData.expiresAt);
        }
      }
    }

    // Category-specific validations (optional fields - only validate if provided)
    const selectedCategory = TOKEN_CATEGORIES.find(
      cat => cat.value === formData.category
    );
    if (selectedCategory) {
      // Validate domains for certificates (must be valid if provided)
      if (selectedCategory.value === 'cert' && formData.domains.trim()) {
        const domains = formData.domains
          .split(',')
          .map(d => d.trim())
          .filter(d => d);
        if (domains.length === 0) {
          errors.domains = 'Please provide at least one valid domain';
        }
      }

      // Validate cost for licenses (optional but must be valid if provided)
      if (selectedCategory.value === 'license' && formData.cost.trim()) {
        const cost = parseFloat(formData.cost);
        if (isNaN(cost) || cost < 0) {
          errors.cost = 'Cost must be a valid positive number';
        } else if (cost > 999999999999.99) {
          errors.cost = 'Cost must be less than 1 trillion (1,000,000,000,000)';
        }
      }

      // Validate key_size if provided (only for encryption_key, ssh_key, and certificates)
      if (
        formData.key_size.trim() &&
        [
          'encryption_key',
          'ssh_key',
          'ssl_cert',
          'tls_cert',
          'code_signing',
          'client_cert',
        ].includes(formData.type)
      ) {
        const keySize = parseInt(formData.key_size);
        if (isNaN(keySize) || keySize <= 0) {
          errors.key_size = 'Key size must be a valid positive integer';
        }
      }

      // Validate algorithm if provided (only for encryption_key, ssh_key, and certificates)
      if (
        formData.algorithm.trim() &&
        ![
          'encryption_key',
          'ssh_key',
          'ssl_cert',
          'tls_cert',
          'code_signing',
          'client_cert',
        ].includes(formData.type)
      ) {
        errors.algorithm =
          'Algorithm is only valid for encryption keys, SSH keys, and certificates';
      }

      if (
        selectedCategory.value === 'key_secret' &&
        formData.privileges.trim().length > 5000
      ) {
        errors.privileges = 'Privileges must be 5000 characters or less';
      }
    }

    setFormErrors(errors);
    return Object.keys(errors).length === 0;
  };

  /**
   * Handle form input changes
   */
  const handleInputChange = e => {
    const { name, value } = e.target;

    // If category changes, reset type to empty (don't auto-set expiration)
    if (name === 'category') {
      setFormData(prev => ({
        ...prev,
        [name]: value,
        type: '', // Reset type when category changes
        // Keep expiration as-is (user can set it manually if needed)
      }));
    } else {
      setFormData(prev => ({
        ...prev,
        [name]: value,
      }));
    }

    // Clear error when user starts typing
    if (formErrors[name]) {
      setFormErrors(prev => ({
        ...prev,
        [name]: '',
      }));
    }
  };

  /**
   * Handle token creation
   */
  const handleTokenAdd = async e => {
    e.preventDefault();
    flushSync(() => {
      createTokenNotesFlushRef.current();
    });

    if (!validateForm()) {
      return;
    }

    try {
      setIsSubmitting(true);

      // Prepare domains array if provided
      let domainsArray = null;
      if (formData.domains.trim()) {
        domainsArray = formData.domains
          .split(',')
          .map(d => d.trim())
          .filter(d => d);
      }

      // Prepare cost value if provided
      let costValue = null;
      if (formData.cost.trim()) {
        costValue = parseFloat(formData.cost);
      }

      // Prepare key_size value if provided
      let keySizeValue = null;
      if (formData.key_size.trim()) {
        keySizeValue = parseInt(formData.key_size);
      }

      // Prepare section array if provided
      let sectionArray = null;
      if (formData.section.trim()) {
        sectionArray = formData.section
          .split(',')
          .map(s => s.trim())
          .filter(s => s);
      }

      const urlParams = new URLSearchParams(window.location.search);
      let selectedWorkspaceId = urlParams.get('workspace') || null;
      if (!selectedWorkspaceId) {
        try {
          const ws = await workspaceAPI.list(100, 0);
          const items = ws?.items || [];
          const preferred =
            items.find(
              w => w.role === 'admin' || w.role === 'workspace_manager'
            ) || items[0];
          if (preferred?.id) {
            selectedWorkspaceId = preferred.id;
            // Persist selection into URL for subsequent operations
            const search = new URLSearchParams(window.location.search);
            search.set('workspace', selectedWorkspaceId);
            const newUrl = `${window.location.pathname}?${search.toString()}${window.location.hash || ''}`;
            window.history.replaceState(null, '', newUrl);
          }
        } catch (_) {
          /* no-op */
        }
      }
      // If expiration date is empty, set it to "never expires" (2099-12-31)
      const expirationDate =
        formData.expiresAt && formData.expiresAt.trim()
          ? formData.expiresAt
          : NEVER_EXPIRES_DATE_VALUE;

      const newToken = await tokenAPI.createToken({
        name: formData.name.trim(),
        type: formData.type,
        category: formData.category,
        expiresAt: expirationDate,
        workspace_id: selectedWorkspaceId,
        section: sectionArray,
        domains: domainsArray,
        location: formData.location.trim() || null,
        used_by: formData.used_by.trim() || null,
        ...(isViewer
          ? { contact_group_ids: [], contact_group_id: null }
          : canonicalContactGroupFields(formData.contact_group_ids)),
        issuer: formData.issuer.trim() || null,
        serial_number: formData.serial_number.trim() || null,
        subject: formData.subject.trim() || null,
        key_size: keySizeValue,
        algorithm: formData.algorithm.trim() || null,
        license_type: formData.license_type.trim() || null,
        vendor: formData.vendor.trim() || null,
        cost: costValue,
        renewal_url: formData.renewal_url.trim() || null,
        renewal_date: formData.renewal_date.trim() || null,
        contacts: formData.contacts.trim() || null,
        description: formData.description.trim() || null,
        notes: formData.notes.trim() || null,
        privileges: formData.privileges.trim() || null,
      });

      // Add to local state
      setTokens(prev => [...prev, newToken]);

      // Refresh global facets so new sections appear immediately
      try {
        await fetchGlobalFacets({ section: '__all__' });
      } catch (_) {}

      // Track analytics event
      try {
        trackEvent('token_created', {
          category: newToken.category,
          type: newToken.type,
          has_domains:
            Array.isArray(newToken.domains) && newToken.domains.length > 0
              ? 'yes'
              : 'no',
        });
      } catch (_) {}

      // Reset form
      setFormData({
        name: '',
        type: '',
        category: 'general',
        expiresAt: '', // Optional - empty means "never expires"
        section: '',
        domains: '',
        location: '',
        used_by: '',
        contact_group_ids: [],
        issuer: '',
        serial_number: '',
        subject: '',
        key_size: '',
        algorithm: '',
        license_type: '',
        vendor: '',
        cost: '',
        renewal_url: '',
        renewal_date: '',
        contacts: '',
        description: '',
        notes: '',
        privileges: '',
      });
      setLocationEntries(['']);

      setFormErrors({});
    } catch (error) {
      // Check if it's a duplicate token error
      if (error.code === 'DUPLICATE_TOKEN' && error.existing_token) {
        setDuplicateTokenInfo(error);
        onDuplicateModalOpen();
        setIsSubmitting(false);
        return;
      }
      logger.error('Failed to create token:', error);
      setFormErrors({ submit: error.message || 'Failed to create token' });
    } finally {
      setIsSubmitting(false);
    }
  };

  // Handle duplicate token confirmation
  const handleConfirmDuplicate = async () => {
    if (!duplicateTokenInfo) return;

    try {
      setIsSubmitting(true);
      onDuplicateModalClose();
      flushSync(() => {
        createTokenNotesFlushRef.current();
      });

      // Prepare token data again (same as in handleTokenAdd)
      let domainsArray = null;
      if (formData.domains.trim()) {
        domainsArray = formData.domains
          .split(',')
          .map(d => d.trim())
          .filter(d => d);
      }
      let costValue = null;
      if (formData.cost.trim()) {
        costValue = parseFloat(formData.cost);
      }
      let keySizeValue = null;
      if (formData.key_size.trim()) {
        keySizeValue = parseInt(formData.key_size);
      }
      const urlParams = new URLSearchParams(window.location.search);
      let selectedWorkspaceId = urlParams.get('workspace') || null;
      if (!selectedWorkspaceId) {
        try {
          const ws = await workspaceAPI.list(100, 0);
          const items = ws?.items || [];
          const preferred =
            items.find(
              w => w.role === 'admin' || w.role === 'workspace_manager'
            ) || items[0];
          if (preferred?.id) {
            selectedWorkspaceId = preferred.id;
            const search = new URLSearchParams(window.location.search);
            search.set('workspace', selectedWorkspaceId);
            const newUrl = `${window.location.pathname}?${search.toString()}${window.location.hash || ''}`;
            window.history.replaceState(null, '', newUrl);
          }
        } catch (_) {
          setFormErrors({ submit: 'Please select a workspace first.' });
          setIsSubmitting(false);
          return;
        }
      }
      const expirationDate =
        formData.expiresAt && formData.expiresAt.trim()
          ? formData.expiresAt
          : NEVER_EXPIRES_DATE_VALUE;

      // Prepare section array if provided
      let sectionArray = null;
      if (formData.section.trim()) {
        sectionArray = formData.section
          .split(',')
          .map(s => s.trim())
          .filter(s => s);
      }

      const updatedToken = await tokenAPI.createToken(
        {
          name: formData.name.trim(),
          type: formData.type,
          category: formData.category,
          expiresAt: expirationDate,
          workspace_id: selectedWorkspaceId,
          section: sectionArray,
          domains: domainsArray,
          location: formData.location.trim() || null,
          used_by: formData.used_by.trim() || null,
          ...(isViewer
            ? { contact_group_ids: [], contact_group_id: null }
            : canonicalContactGroupFields(formData.contact_group_ids)),
          issuer: formData.issuer.trim() || null,
          serial_number: formData.serial_number.trim() || null,
          subject: formData.subject.trim() || null,
          key_size: keySizeValue,
          algorithm: formData.algorithm.trim() || null,
          license_type: formData.license_type.trim() || null,
          vendor: formData.vendor.trim() || null,
          cost: costValue,
          renewal_url: formData.renewal_url.trim() || null,
          renewal_date: formData.renewal_date.trim() || null,
          contacts: formData.contacts.trim() || null,
          description: formData.description.trim() || null,
          notes: formData.notes.trim() || null,
          privileges: formData.privileges.trim() || null,
          confirm_duplicate: true,
        },
        true
      );

      // Update token in local state if it exists
      setTokens(prev => {
        const existingIndex = prev.findIndex(t => t.id === updatedToken.id);
        if (existingIndex >= 0) {
          const updated = [...prev];
          updated[existingIndex] = updatedToken;
          return updated;
        }
        return [...prev, updatedToken];
      });

      // Refresh global facets
      try {
        await fetchGlobalFacets({ section: '__all__' });
      } catch (_) {}

      // Reset form
      setFormData({
        name: '',
        type: '',
        category: 'general',
        expiresAt: '',
        section: '',
        domains: '',
        location: '',
        used_by: '',
        contact_group_ids: [],
        issuer: '',
        serial_number: '',
        subject: '',
        key_size: '',
        algorithm: '',
        license_type: '',
        vendor: '',
        cost: '',
        renewal_url: '',
        renewal_date: '',
        contacts: '',
        description: '',
        notes: '',
        privileges: '',
      });
      setLocationEntries(['']);
      setFormErrors({});
      setDuplicateTokenInfo(null);
    } catch (error) {
      logger.error('Failed to update token:', error);
      setFormErrors({ submit: error.message || 'Failed to update token' });
    } finally {
      setIsSubmitting(false);
    }
  };

  // Do not render management/setup controls before this account's selected
  // workspace role is known, or reuse the previous workspace's permissions.
  const permissionWorkspaceId =
    new URLSearchParams(location.search).get('workspace') || null;
  const [workspaceAccess, setWorkspaceAccess] = useState(null);
  const accessIsCurrent =
    workspaceAccess?.workspaceId === permissionWorkspaceId &&
    workspaceAccess?.accountId === session?.id;
  const isViewer = !accessIsCurrent || !workspaceAccess.canManage;
  useEffect(() => {
    let cancelled = false;
    async function loadWorkspaceMeta() {
      let canManage = false;
      try {
        if (permissionWorkspaceId) {
          const workspace = await workspaceAPI.get(permissionWorkspaceId);
          const role = String(workspace?.role || '').toLowerCase();
          canManage = role === 'admin' || role === 'workspace_manager';
        } else {
          canManage = await hasManagerRoleAnywhere();
        }
      } catch (_) {
        // Permission metadata is unavailable: keep management controls hidden.
      }
      if (!cancelled) {
        setWorkspaceAccess({
          workspaceId: permissionWorkspaceId,
          accountId: session?.id,
          canManage,
        });
      }
    }
    loadWorkspaceMeta();
    const refresh = () => loadWorkspaceMeta();
    window.addEventListener('tt:workspaces-updated', refresh);
    return () => {
      cancelled = true;
      window.removeEventListener('tt:workspaces-updated', refresh);
    };
  }, [permissionWorkspaceId, session?.id]);

  /**
   * Auto-open token detail modal from URL parameter (deep linking)
   * Simpler approach: load all categories when token-id is present
   */
  const hasOpenedFromUrl = useRef(false);
  const hasTriggeredLoad = useRef(false);

  useEffect(() => {
    const params = new URLSearchParams(location.search);
    const tokenIdParam = params.get('token-id');

    logger.info('[Deep Link Debug] Effect running', {
      tokenIdParam,
      hasOpenedFromUrl: hasOpenedFromUrl.current,
      hasTriggeredLoad: hasTriggeredLoad.current,
      tokensCount: tokens.length,
      selectedToken: selectedToken?.id,
    });

    // Reset flags when URL changes or modal is closed
    if (!tokenIdParam) {
      hasOpenedFromUrl.current = false;
      hasTriggeredLoad.current = false;
      return;
    }

    if (tokenIdParam && !hasOpenedFromUrl.current) {
      const tokenId = String(tokenIdParam).trim();
      if (!tokenId) {
        hasOpenedFromUrl.current = true;
        return;
      }

      logger.info(
        '[Deep Link] Looking for token:',
        tokenId,
        'in',
        tokens.length,
        'tokens'
      );

      // Try to find token in existing state
      const existingToken = tokens.find(t => String(t.id) === tokenId);
      if (existingToken) {
        logger.info(
          '[Deep Link] ✅ Found token, opening modal:',
          existingToken
        );
        setSelectedToken(existingToken);
        hasOpenedFromUrl.current = true;
      } else if (!hasTriggeredLoad.current) {
        // Load all categories to ensure token is fetched
        logger.info('[Deep Link] 📥 Token not found, loading all categories');
        hasTriggeredLoad.current = true;
        TOKEN_CATEGORIES.forEach(cat => {
          logger.info('[Deep Link] Loading category:', cat.value);
          fetchTokensForCategoryReset(cat.value);
        });
      } else {
        logger.info(
          '[Deep Link] ⏳ Waiting for tokens to load... (triggered, not opened yet)'
        );
      }
    }
  }, [location.search, tokens, selectedToken, fetchTokensForCategoryReset]);

  /**
   * Handle token deletion - open confirmation modal
   */
  const handleDeleteToken = id => {
    const token = tokens.find(t => t.id === id);
    setTokenToDelete(token);
    // Close token detail panel immediately for better UX when deleting from within it
    if (selectedToken && selectedToken.id === id) {
      handleCloseTokenModal();
    }
    onDeleteModalOpen();
  };

  // Open renew modal with default date based on category/type
  const handleOpenRenew = token => {
    if (token.__certificateLinkAmbiguous) {
      toast.error(AMBIGUOUS_CERTIFICATE_LINK_MESSAGE);
      return;
    }
    setTokenToRenew(token);
    const defaultDate = calculateDefaultExpiration(
      token.category,
      token.type || ''
    );
    setRenewDate(defaultDate);
    setRenewErrors({});
    onRenewModalOpen();
  };

  const handleCloseRenew = () => {
    setTokenToRenew(null);
    setRenewDate('');
    setRenewErrors({});
    onRenewModalClose();
  };

  const handleConfirmRenew = async () => {
    if (!tokenToRenew) return;
    const errors = {};
    if (!renewDate) {
      errors.renewDate = 'Expiration date is required';
    } else {
      const d = new Date(renewDate);
      if (isNaN(d.getTime())) {
        errors.renewDate = 'Invalid date format';
      } else if (d <= new Date()) {
        errors.renewDate = 'Expiration date must be in the future';
      }
    }
    setRenewErrors(errors);
    if (Object.keys(errors).length > 0) return;

    try {
      setIsRenewSubmitting(true);
      const updated = await tokenAPI.updateToken(tokenToRenew.id, {
        expiresAt: renewDate,
      });
      setTokens(prev => prev.map(t => (t.id === updated.id ? updated : t)));
      if (selectedToken && selectedToken.id === updated.id) {
        setSelectedToken(updated);
      }
      try {
        trackEvent('token_renewed', {
          category: tokenToRenew.category,
          type: tokenToRenew.type,
        });
      } catch (_) {}
      handleCloseRenew();
    } catch (e) {
      logger.error('Failed to renew token:', e);
    } finally {
      setIsRenewSubmitting(false);
    }
  };

  /**
   * Confirm and execute token deletion
   */
  const confirmDeleteToken = async () => {
    if (!tokenToDelete) return;
    try {
      await tokenAPI.deleteToken(tokenToDelete.id);
      const deleted = tokenToDelete;
      if (isAutomationExpiryReminder(deleted)) {
        showSuccessMessage(
          'Expiry reminder removed. The automation token was not revoked.'
        );
      }
      setTokens(prev => prev.filter(token => token.id !== deleted.id));
      // Opportunistically remove empty section facet when last token of that section is deleted
      try {
        const remainingInSection = (prev =>
          prev.filter(t => {
            const norm = v =>
              String(v || '')
                .trim()
                .toLowerCase();
            return (
              !(t.id === deleted.id) &&
              norm(t.section) === norm(deleted.section)
            );
          }))(tokens);
        if (remainingInSection.length === 0) {
          setGlobalFacets(prev => ({
            ...prev,
            section: (prev?.section || []).filter(r => {
              const norm = v =>
                String(v || '')
                  .trim()
                  .toLowerCase();
              return norm(r.section) !== norm(deleted.section || '');
            }),
          }));
        }
      } catch (_) {}
      // Decrement category count so category chips update immediately
      try {
        setCategoryCounts(prev => ({
          ...prev,
          [deleted.category]: Math.max(0, (prev?.[deleted.category] || 0) - 1),
        }));
      } catch (_) {}
      // Refresh global facets so section chips/counts reflect deletion
      try {
        await fetchGlobalFacets();
      } catch (_) {}
      try {
        trackEvent('token_deleted', {
          category: deleted.category,
          type: deleted.type,
        });
      } catch (_) {}
      onDeleteModalClose();
      setTokenToDelete(null);
    } catch (error) {
      logger.error('Failed to delete token:', error);
      const code = error?.response?.data?.code;
      try {
        if (code === 'CERTOPS_MANAGED_CERTIFICATE_RETIRE_REQUIRED') {
          toast.error(
            'This certificate is managed and cannot be deleted. Revoke or decommission it from the certificate panel instead.'
          );
        } else {
          toast.error(
            error?.response?.data?.error ||
              'Failed to delete token. Please try again.'
          );
        }
      } catch (_) {}
      onDeleteModalClose();
      setTokenToDelete(null);
    }
  };

  /**
   * Cancel token deletion
   */
  const cancelDeleteToken = () => {
    setTokenToDelete(null);
    onDeleteModalClose();
  };

  /**
   * Filter and sort tokens
   * Memoized with useCallback to prevent unnecessary re-renders
   */
  const getFilteredAndSortedTokens = useCallback(
    (tokens, category, searchTerm = '', sectionParam = '__all__') => {
      // First filter by category
      let filteredTokens = tokens.filter(
        token => token.category === category.value
      );

      // Apply section filter (from URL/panelQueries)
      if (sectionParam && sectionParam !== '__all__') {
        if (sectionParam === '__none__') {
          filteredTokens = filteredTokens.filter(
            t =>
              !t.section ||
              (Array.isArray(t.section) && t.section.length === 0) ||
              String(t.section).trim() === ''
          );
        } else {
          const norm = v =>
            String(v || '')
              .trim()
              .toLowerCase();
          // Support multi-select: split by comma
          const wantedList = String(sectionParam)
            .split(',')
            .map(s => norm(s))
            .filter(Boolean);

          filteredTokens = filteredTokens.filter(t => {
            const tokenSections = Array.isArray(t.section)
              ? t.section.map(s => norm(s))
              : [norm(t.section)];

            // Match if ANY of the selected sections is present (OR logic)
            return wantedList.some(w => tokenSections.includes(w));
          });
        }
      }

      // Apply per-panel search term across common fields
      if (searchTerm) {
        const q = String(searchTerm).toLowerCase();
        filteredTokens = filteredTokens.filter(token => {
          const fields = [
            token.name,
            token.type,
            token.vendor,
            token.license_type,
            token.issuer,
            token.location,
            token.used_by,
            token.description,
            token.subject,
            token.serial_number,
            token.privileges,
          ];
          if (Array.isArray(token.domains))
            fields.push(token.domains.join(', '));
          if (Array.isArray(token.section))
            fields.push(token.section.join(', '));
          return fields.some(v =>
            v ? String(v).toLowerCase().includes(q) : false
          );
        });
      }

      // Apply per-category sorting
      const panelSort = sortConfigs[category.value];
      if (panelSort && panelSort.key) {
        filteredTokens.sort((a, b) => {
          let aVal = a[panelSort.key];
          let bVal = b[panelSort.key];

          // Special handling for dates
          const dateFields = [
            'expiresAt',
            'created_at',
            'imported_at',
            'last_used',
            'updated_at',
          ];
          if (dateFields.includes(panelSort.key)) {
            const normDate = v =>
              !v || String(v) === 'N/A' ? new Date(0) : new Date(v);
            aVal = normDate(aVal);
            bVal = normDate(bVal);
          } else if (Array.isArray(aVal)) {
            aVal = aVal.join(', ');
          } else if (Array.isArray(bVal)) {
            bVal = bVal.join(', ');
          }

          // Convert to strings for comparison if not dates
          if (!(aVal instanceof Date)) {
            aVal = String(aVal || '').toLowerCase();
            bVal = String(bVal || '').toLowerCase();
          }

          if (aVal < bVal) return panelSort.direction === 'asc' ? -1 : 1;
          if (aVal > bVal) return panelSort.direction === 'asc' ? 1 : -1;
          return 0;
        });
      }

      return filteredTokens;
    },
    [sortConfigs]
  );

  /**
   * Handle account deletion
   */
  const handleAccountDeleted = () => {
    setSession(null);
    setTokens([]);
  };

  /**
   * Handle opening token detail modal
   */
  const cancelPendingTokenUrlUpdate = useCallback(() => {
    if (
      pendingTokenUrlFrameRef.current != null &&
      typeof window !== 'undefined'
    ) {
      window.cancelAnimationFrame(pendingTokenUrlFrameRef.current);
      pendingTokenUrlFrameRef.current = null;
    }
  }, []);

  const updateTokenIdInUrl = useCallback(
    (tokenId, { clearAlertEvent = false } = {}) => {
      const search = new URLSearchParams(window.location.search);
      if (tokenId == null) {
        search.delete('token-id');
        if (clearAlertEvent) {
          search.delete('alert-event');
        }
      } else {
        search.set('token-id', tokenId);
      }
      const query = search.toString();
      startTransition(() => {
        navigate(`${window.location.pathname}${query ? `?${query}` : ''}`, {
          replace: true,
        });
      });
    },
    [navigate]
  );

  const scheduleTokenIdUrlUpdate = useCallback(
    tokenId => {
      if (typeof window === 'undefined') return;
      cancelPendingTokenUrlUpdate();
      pendingTokenUrlFrameRef.current = window.requestAnimationFrame(() => {
        pendingTokenUrlFrameRef.current = window.requestAnimationFrame(() => {
          pendingTokenUrlFrameRef.current = null;
          updateTokenIdInUrl(tokenId);
        });
      });
    },
    [cancelPendingTokenUrlUpdate, updateTokenIdInUrl]
  );

  useEffect(() => cancelPendingTokenUrlUpdate, [cancelPendingTokenUrlUpdate]);

  const handleOpenTokenModal = token => {
    setSelectedToken(token);
    hasOpenedFromUrl.current = true;
    hasTriggeredLoad.current = false;
    // Defer the shareable URL update so the modal can paint before route work.
    scheduleTokenIdUrlUpdate(token.id);
  };

  /**
   * Handle closing token detail modal
   */
  const handleCloseTokenModal = () => {
    cancelPendingTokenUrlUpdate();
    setSelectedToken(null);
    updateTokenIdInUrl(null, { clearAlertEvent: true });
  };

  return (
    <ChakraProvider theme={theme}>
      <ColorModeScript initialColorMode={theme.config.initialColorMode} />
      <ContactGroupPluralWritesProvider value={contactGroupPluralWrites}>
        <DashboardThemeProvider>
          <HelmetProvider>
            <ErrorBoundary>
              <ThemeBackgroundOverlay />

              <Box
                minH='100vh'
                display='flex'
                flexDirection='column'
                position='relative'
                zIndex={1}
                w='100%'
                maxW='100%'
                overflowX='hidden'
              >
                <Box flex='1'>
                  {loading &&
                  ![
                    '/login',
                    '/register',
                    '/reset-password',
                    '/verify-email',
                  ].includes(location.pathname) ? (
                    <div
                      style={{
                        display: 'flex',
                        justifyContent: 'center',
                        alignItems: 'center',
                        height: '100%',
                      }}
                    >
                      <AccessibleSpinner
                        size='lg'
                        aria-label='Loading application'
                      />
                    </div>
                  ) : (
                    <AccountWorkspaceProvider
                      session={session}
                      adcsStoreIssueAttempts={adcsStoreIssueAttempts}
                    >
                      <Suspense
                        fallback={
                          <Flex align='center' justify='center' minH='60vh'>
                            <AccessibleSpinner label='Loading content…' />
                          </Flex>
                        }
                      >
                        <Routes>
                          <Route
                            path='/mcp/authorize'
                            element={<McpAuthorizePage session={session} />}
                          />
                          <Route
                            path='/'
                            element={<Navigate to='/login' replace />}
                          />
                          <Route
                            path='/login'
                            element={
                              session ? (
                                session.needsVerification ? (
                                  <Navigate
                                    to={`/verify-email?email=${encodeURIComponent(
                                      session.email || ''
                                    )}`}
                                    replace
                                  />
                                ) : session.isAdmin === true &&
                                  isSsoLoginError(
                                    new URLSearchParams(
                                      window.location.search
                                    ).get('error')
                                  ) ? (
                                  <Login session={session} />
                                ) : (
                                  <Navigate
                                    to={
                                      loginNextPath(
                                        new URLSearchParams(
                                          window.location.search
                                        )
                                      ) || '/dashboard'
                                    }
                                    replace
                                  />
                                )
                              ) : (
                                <Login />
                              )
                            }
                          />

                          <Route
                            path='/register'
                            element={
                              session ? (
                                session.needsVerification ? (
                                  <Navigate
                                    to={`/verify-email?email=${encodeURIComponent(
                                      session.email || ''
                                    )}`}
                                    replace
                                  />
                                ) : (
                                  <Navigate to='/dashboard' replace />
                                )
                              ) : (
                                <Register />
                              )
                            }
                          />
                          <Route
                            path='/verify-email'
                            element={<VerifyEmailWrapper session={session} />}
                          />
                          <Route
                            path='/reset-password'
                            element={
                              session ? (
                                <Navigate to='/dashboard' replace />
                              ) : (
                                <ResetPassword />
                              )
                            }
                          />
                          <Route
                            path='/account'
                            element={
                              session ? (
                                session.needsVerification ? (
                                  <Navigate
                                    to={`/verify-email?email=${encodeURIComponent(
                                      session.email || ''
                                    )}`}
                                    replace
                                  />
                                ) : (
                                  <Account
                                    session={session}
                                    onLogout={handleLogout}
                                    onAccountClick={handleHelpAccountClick}
                                    onAccountDeleted={handleAccountDeleted}
                                    onSessionUpdate={updates =>
                                      setSession(prev =>
                                        prev ? { ...prev, ...updates } : prev
                                      )
                                    }
                                  />
                                )
                              ) : (
                                <Navigate to='/login' replace />
                              )
                            }
                          />
                          <Route
                            path='/preferences'
                            element={
                              session ? (
                                session.needsVerification ? (
                                  <Navigate
                                    to={`/verify-email?email=${encodeURIComponent(
                                      session?.email || ''
                                    )}`}
                                    replace
                                  />
                                ) : (
                                  <UserPreferences
                                    session={session}
                                    onLogout={handleLogout}
                                    onAccountClick={handleHelpAccountClick}
                                    onNavigateToDashboard={
                                      handleHelpNavigateToDashboard
                                    }
                                    onNavigateToLanding={
                                      handleNavigateToLanding
                                    }
                                  />
                                )
                              ) : (
                                <Navigate to='/login' replace />
                              )
                            }
                          />
                          <Route
                            path='/workspace-preferences'
                            element={
                              <RequireManagerRoute session={session}>
                                {session?.needsVerification ? (
                                  <Navigate
                                    to={`/verify-email?email=${encodeURIComponent(
                                      session?.email || ''
                                    )}`}
                                    replace
                                  />
                                ) : (
                                  <AlertPreferences
                                    session={session}
                                    showProductTour={showProductTour}
                                    onLogout={handleLogout}
                                    onAccountClick={handleHelpAccountClick}
                                    onNavigateToDashboard={
                                      handleHelpNavigateToDashboard
                                    }
                                    onNavigateToLanding={
                                      handleNavigateToLanding
                                    }
                                  />
                                )}
                              </RequireManagerRoute>
                            }
                          />
                          <Route
                            path='/alert-preferences'
                            element={
                              <RedirectTo pathname='/workspace-preferences' />
                            }
                          />
                          <Route
                            path='/control-center'
                            element={
                              <RequireManagerRoute session={session}>
                                <ControlCenter
                                  session={session}
                                  onLogout={handleLogout}
                                  onAccountClick={handleHelpAccountClick}
                                  onNavigateToDashboard={
                                    handleHelpNavigateToDashboard
                                  }
                                  onNavigateToLanding={handleNavigateToLanding}
                                />
                              </RequireManagerRoute>
                            }
                          />
                          <Route
                            path='/usage'
                            element={<RedirectTo pathname='/control-center' />}
                          />
                          <Route
                            path='/onboarding/*'
                            element={
                              <RequireManagerRoute
                                session={session}
                                scope='active-workspace'
                              >
                                <OnboardingRoutes
                                  session={session}
                                  onLogout={handleLogout}
                                  onAccountClick={handleHelpAccountClick}
                                />
                              </RequireManagerRoute>
                            }
                          />
                          <Route
                            path='/certops/*'
                            element={
                              <RequireManagerRoute
                                session={session}
                                scope='active-workspace'
                              >
                                <CertOpsRoutes
                                  session={session}
                                  onLogout={handleLogout}
                                  onAccountClick={handleHelpAccountClick}
                                />
                              </RequireManagerRoute>
                            }
                          />
                          <Route
                            path='/workspaces'
                            element={
                              <RequireManagerRoute session={session}>
                                <Workspaces
                                  session={session}
                                  onLogout={handleLogout}
                                  onAccountClick={handleHelpAccountClick}
                                  onNavigateToDashboard={
                                    handleHelpNavigateToDashboard
                                  }
                                  onNavigateToLanding={handleNavigateToLanding}
                                />
                              </RequireManagerRoute>
                            }
                          />
                          <Route
                            path='/automation-tokens'
                            element={
                              <RequireManagerRoute
                                session={session}
                                scope='active-workspace'
                              >
                                <AutomationTokens
                                  session={session}
                                  onLogout={handleLogout}
                                  onAccountClick={handleHelpAccountClick}
                                />
                              </RequireManagerRoute>
                            }
                          />
                          <Route
                            path='/audit'
                            element={
                              <RequireManagerRoute session={session}>
                                <Audit
                                  session={session}
                                  onLogout={handleLogout}
                                  onAccountClick={handleHelpAccountClick}
                                  onNavigateToDashboard={
                                    handleHelpNavigateToDashboard
                                  }
                                  onNavigateToLanding={handleNavigateToLanding}
                                />
                              </RequireManagerRoute>
                            }
                          />
                          <Route
                            path='/sso-providers'
                            element={
                              <AdminOnlyRoute session={session}>
                                <SsoProviders
                                  session={session}
                                  onLogout={handleLogout}
                                  onAccountClick={handleHelpAccountClick}
                                />
                              </AdminOnlyRoute>
                            }
                          />
                          <Route
                            path='/sso-providers/new'
                            element={
                              <AdminOnlyRoute session={session}>
                                <SsoProviderWizard
                                  session={session}
                                  onLogout={handleLogout}
                                  onAccountClick={handleHelpAccountClick}
                                />
                              </AdminOnlyRoute>
                            }
                          />
                          <Route
                            path='/sso-providers/:slug'
                            element={
                              <AdminOnlyRoute session={session}>
                                <SsoProviderEdit
                                  session={session}
                                  onLogout={handleLogout}
                                  onAccountClick={handleHelpAccountClick}
                                />
                              </AdminOnlyRoute>
                            }
                          />
                          <Route
                            path='/system-settings'
                            element={
                              <AdminOnlyRoute session={session}>
                                <SystemSettings
                                  session={session}
                                  onLogout={handleLogout}
                                  onAccountClick={handleHelpAccountClick}
                                  onNavigateToDashboard={
                                    handleHelpNavigateToDashboard
                                  }
                                  onNavigateToLanding={handleNavigateToLanding}
                                />
                              </AdminOnlyRoute>
                            }
                          />
                          <Route
                            path='/dashboard'
                            element={
                              session ? (
                                session.needsVerification ? (
                                  <Navigate
                                    to={`/verify-email?email=${encodeURIComponent(
                                      session.email || ''
                                    )}`}
                                    replace
                                  />
                                ) : new URLSearchParams(location.search).get(
                                    'view'
                                  ) === 'account' ? (
                                  <Navigate
                                    to={buildAccountPathFromDashboardSearch(
                                      location.search
                                    )}
                                    replace
                                  />
                                ) : (
                                  <DashboardWrapper
                                    key={dashboardRouteKey}
                                    session={session}
                                    tokens={
                                      showProductTour
                                        ? TOUR_MOCK_TOKENS
                                        : tokens
                                    }
                                    tokensLoading={tokensLoading}
                                    categoriesPending={categoriesPending}
                                    contactGroups={
                                      showProductTour
                                        ? TOUR_MOCK_CONTACT_GROUPS
                                        : tokenContactGroups
                                    }
                                    workspaceContacts={
                                      showProductTour
                                        ? TOUR_MOCK_WORKSPACE_CONTACTS
                                        : workspaceContacts
                                    }
                                    formData={formData}
                                    formErrors={formErrors}
                                    isSubmitting={isSubmitting}
                                    onInputChange={handleInputChange}
                                    setFormData={setFormData}
                                    onTokenAdd={handleTokenAdd}
                                    onDeleteToken={
                                      isViewer ? undefined : handleDeleteToken
                                    }
                                    onOpenRenew={
                                      isViewer ? undefined : handleOpenRenew
                                    }
                                    TOKEN_CATEGORIES={TOKEN_CATEGORIES}
                                    onOpenTokenModal={handleOpenTokenModal}
                                    onLogout={handleLogout}
                                    getFilteredAndSortedTokens={
                                      getFilteredAndSortedTokens
                                    }
                                    showWelcomeModal={showWelcomeModal}
                                    setShowWelcomeModal={setShowWelcomeModal}
                                    welcomeData={welcomeData}
                                    selectedToken={selectedToken}
                                    setSelectedToken={setSelectedToken}
                                    handleCloseTokenModal={
                                      handleCloseTokenModal
                                    }
                                    // Thread global filtering/search/sort state into wrapper
                                    setSearchQuery={setCommittedSearchQuery}
                                    showProductTour={showProductTour}
                                    setShowProductTour={setShowProductTour}
                                    tourType={tourType}
                                    setTourType={setTourType}
                                    forceRunTour={forceRunTour}
                                    setForceRunTour={setForceRunTour}
                                    isProductTourMobile={isProductTourMobile}
                                    setServerSort={setServerSort}
                                    selectedCategories={selectedCategories}
                                    setSelectedCategories={
                                      setSelectedCategories
                                    }
                                    tokenFacets={tokenFacets}
                                    globalFacets={globalFacets}
                                    fetchGlobalFacets={fetchGlobalFacets}
                                    fetchTokensForCategoryReset={
                                      fetchTokensForCategoryReset
                                    }
                                    setTokens={setTokens}
                                    isRefreshing={isRefreshing}
                                    categoryHasMore={categoryHasMore}
                                    categoryLoading={categoryLoading}
                                    categoryCounts={categoryCounts}
                                    fetchTokensForCategory={
                                      fetchTokensForCategory
                                    }
                                    isViewer={isViewer}
                                    locationEntries={locationEntries}
                                    addLocationEntry={addLocationEntry}
                                    removeLocationEntry={removeLocationEntry}
                                    updateLocationEntry={updateLocationEntry}
                                    defaultContactGroupId={
                                      defaultContactGroupId
                                    }
                                    createTokenNotesFlushRef={
                                      createTokenNotesFlushRef
                                    }
                                  />
                                )
                              ) : (
                                <Navigate to='/login' replace />
                              )
                            }
                          />
                          <Route path='*' element={<NotFound />} />
                        </Routes>
                      </Suspense>
                    </AccountWorkspaceProvider>
                  )}
                </Box>
                <Footer />
              </Box>

              <Toaster />

              <TokenDeletionModal
                isOpen={isDeleteModalOpen}
                onClose={cancelDeleteToken}
                tokenToDelete={tokenToDelete}
                onConfirm={confirmDeleteToken}
              />

              <DuplicateTokenModal
                isOpen={isDuplicateModalOpen}
                onClose={onDuplicateModalClose}
                duplicateTokenInfo={duplicateTokenInfo}
                onConfirm={handleConfirmDuplicate}
                isSubmitting={isSubmitting}
              />

              <TokenRenewModal
                isOpen={isRenewModalOpen}
                onClose={handleCloseRenew}
                tokenToRenew={tokenToRenew}
                renewDate={renewDate}
                renewErrors={renewErrors}
                isRenewSubmitting={isRenewSubmitting}
                onRenewDateChange={setRenewDate}
                onConfirm={handleConfirmRenew}
              />
            </ErrorBoundary>

            {!isViewer && !isProductTourMobile && (
              <ProductTour
                run={showProductTour}
                tourType={tourType}
                forceRun={forceRunTour}
                onTourComplete={completed => {
                  setShowProductTour(false);
                  setForceRunTour(false);
                  if (completed) {
                    trackEvent('product_tour_finished', {
                      tour_type: tourType,
                    });
                  }
                }}
              />
            )}
          </HelmetProvider>
        </DashboardThemeProvider>
      </ContactGroupPluralWritesProvider>
    </ChakraProvider>
  );
}

/**
 * Dashboard Wrapper Component - handles URL parameters and view state
 */
function DashboardWrapper({
  session,
  tokens,
  tokensLoading,
  categoriesPending = false,
  contactGroups,
  workspaceContacts = [],
  formData,
  formErrors,
  isSubmitting,
  onInputChange,
  setFormData,
  onTokenAdd,
  onDeleteToken,
  onOpenRenew,
  TOKEN_CATEGORIES,
  onOpenTokenModal,
  onLogout,
  showWelcomeModal,
  setShowWelcomeModal,
  welcomeData,
  selectedToken,
  setSelectedToken,
  handleCloseTokenModal,
  getFilteredAndSortedTokens,
  // Global filtering/search/sort state/handlers from App
  setSearchQuery,
  setServerSort,
  selectedCategories,
  setSelectedCategories,
  tokenFacets,
  globalFacets,
  fetchGlobalFacets,
  fetchTokensForCategoryReset,
  setTokens,
  isRefreshing,
  categoryHasMore,
  categoryLoading,
  categoryCounts,
  fetchTokensForCategory,
  isViewer,
  // Product tour state
  showProductTour: _showProductTour,
  setShowProductTour,
  tourType: _tourType,
  setTourType,
  forceRunTour: _forceRunTour,
  setForceRunTour,
  isProductTourMobile = false,
  // Location entries props
  locationEntries,
  addLocationEntry,
  removeLocationEntry,
  updateLocationEntry,
  defaultContactGroupId = '',
  createTokenNotesFlushRef,
}) {
  const { pageBg } = useDashboardTheme();
  const navigateToOnboarding = useNavigate();
  const { workspaceId: nudgeWorkspaceId } = useWorkspace();
  const openOnboarding = () =>
    navigateToOnboarding(onboardingPath({ workspaceId: nudgeWorkspaceId }));

  // Restore product tour after hard navigation back from /workspace-preferences
  useEffect(() => {
    if (
      typeof window === 'undefined' ||
      isViewer ||
      isProductTourMobile ||
      !session
    ) {
      return;
    }
    try {
      if (window.location.pathname !== '/dashboard') return;
      const raw = sessionStorage.getItem('tt_tour_resume_pending');
      if (!raw) return;
      const parsed = JSON.parse(raw);
      if (parsed?.tourType) setTourType(parsed.tourType);
      setForceRunTour(true);
      setShowProductTour(true);
    } catch (_) {}
  }, [
    session,
    isViewer,
    isProductTourMobile,
    setForceRunTour,
    setShowProductTour,
    setTourType,
  ]);

  // Listen for manual tour trigger events (for testing) - skip for viewers
  useEffect(() => {
    if (isViewer || isProductTourMobile) return;
    const handleTourStart = event => {
      const tourType = event.detail?.type || 'dashboard';
      setTourType(tourType);
      setShowProductTour(true);
    };

    window.addEventListener('tt:start-tour', handleTourStart);
    return () => {
      window.removeEventListener('tt:start-tour', handleTourStart);
    };
  }, [isViewer, isProductTourMobile, setShowProductTour, setTourType]);

  // Check for ?tour=dashboard query parameter to force-run tour - skip for viewers
  useEffect(() => {
    if (typeof window === 'undefined' || isViewer) return;

    const urlParams = new URLSearchParams(window.location.search);
    const tourParam = urlParams.get('tour');

    if (tourParam && window.location.pathname === '/dashboard') {
      if (isProductTourMobile) {
        urlParams.delete('tour');
        const newUrl =
          window.location.pathname +
          (urlParams.toString() ? `?${urlParams.toString()}` : '');
        window.history.replaceState({}, '', newUrl);
        setForceRunTour(false);
        setShowProductTour(false);
        return;
      }

      setForceRunTour(true);

      urlParams.delete('tour');
      const newUrl =
        window.location.pathname +
        (urlParams.toString() ? `?${urlParams.toString()}` : '');
      window.history.replaceState({}, '', newUrl);

      const tourType = tourParam === 'dashboard' ? 'dashboard' : tourParam;
      setTimeout(() => {
        setTourType(tourType);
        setShowProductTour(true);
      }, 500);
    }
  }, [
    isViewer,
    isProductTourMobile,
    setShowProductTour,
    setTourType,
    setForceRunTour,
  ]);

  return (
    <div
      style={{ minHeight: '100vh', display: 'flex', flexDirection: 'column' }}
    >
      <SEO
        title='Dashboard'
        description='Manage your tokens, certificates, and expiring assets'
        noindex
      />
      <main
        id='main-content'
        style={{
          flex: 1,
          padding: 0,
          overflowX: 'hidden',
          background: pageBg,
        }}
      >
        <div
          style={{
            maxWidth: 'none',
            margin: 0,
          }}
        >
          <DashboardView
            setupNudge={
              <SetupNudge
                workspaceId={nudgeWorkspaceId}
                isViewer={isViewer}
                suppress={
                  showWelcomeModal ||
                  _showProductTour ||
                  location.pathname !== '/dashboard'
                }
                onStart={openOnboarding}
              />
            }
            _session={session}
            tokens={tokens}
            tokensLoading={tokensLoading}
            categoriesPending={categoriesPending}
            contactGroups={contactGroups || []}
            workspaceContacts={workspaceContacts}
            formData={formData}
            formErrors={formErrors}
            isSubmitting={isSubmitting}
            onInputChange={onInputChange}
            setFormData={setFormData}
            onTokenAdd={onTokenAdd}
            onDeleteToken={onDeleteToken}
            onOpenRenew={onOpenRenew}
            TOKEN_CATEGORIES={TOKEN_CATEGORIES}
            onOpenTokenModal={onOpenTokenModal}
            getFilteredAndSortedTokens={getFilteredAndSortedTokens}
            selectedCategories={selectedCategories}
            setSelectedCategories={setSelectedCategories}
            tokenFacets={tokenFacets}
            globalFacets={globalFacets}
            fetchGlobalFacets={fetchGlobalFacets}
            fetchTokensForCategoryReset={fetchTokensForCategoryReset}
            _setTokens={setTokens}
            _setSearchQuery={setSearchQuery}
            _setServerSort={setServerSort}
            isRefreshing={isRefreshing}
            categoryHasMore={categoryHasMore}
            categoryLoading={categoryLoading}
            categoryCounts={categoryCounts}
            fetchTokensForCategory={fetchTokensForCategory}
            isViewer={isViewer}
            locationEntries={locationEntries}
            addLocationEntry={addLocationEntry}
            removeLocationEntry={removeLocationEntry}
            updateLocationEntry={updateLocationEntry}
            defaultContactGroupId={defaultContactGroupId}
            createTokenNotesFlushRef={createTokenNotesFlushRef}
            onLogout={onLogout}
            selectedToken={selectedToken}
            handleCloseTokenModal={handleCloseTokenModal}
          />
        </div>
      </main>

      <WelcomeModal
        isOpen={showWelcomeModal && location.pathname === '/dashboard'}
        onClose={() => {
          try {
            // Clear onboarding flags so workspace normalization can proceed
            const url = new URL(window.location.href);
            [
              'new_user',
              'first_login',
              'registered',
              'verification_success',
            ].forEach(k => url.searchParams.delete(k));
            window.history.replaceState({}, '', url.toString());
          } catch (_) {}
          try {
            localStorage.removeItem('tt_welcome_pending');
          } catch (_) {}
          setShowWelcomeModal(false);

          // Ensure product tour is not shown when bypassing via "Go to Dashboard"
          setShowProductTour(false);
          setForceRunTour(false);

          // Mark tour as skipped when user bypasses it via "Go to Dashboard"
          // This prevents the tour from auto-starting and showing mock data
          try {
            const isNewUser = welcomeData?.isNewUser;
            if (isNewUser && window.location.pathname === '/dashboard') {
              const hasCompletedTour = isTourCompleted('dashboard');
              if (!hasCompletedTour) {
                // Mark as completed/skipped so tour doesn't auto-start
                markTourCompleted('dashboard');
              }
            }
          } catch (_) {}
        }}
        onStartSetup={
          isViewer
            ? undefined
            : () => {
                setShowWelcomeModal(false);
                try {
                  const url = new URL(window.location.href);
                  [
                    'new_user',
                    'first_login',
                    'registered',
                    'verification_success',
                  ].forEach(k => url.searchParams.delete(k));
                  window.history.replaceState({}, '', url.toString());
                } catch (_) {}
                try {
                  localStorage.removeItem('tt_welcome_pending');
                } catch (_) {}
                openOnboarding();
              }
        }
        introductionVideoUrl={
          isProductTourMobile ? INTRODUCTION_VIDEO_URL : undefined
        }
        data={welcomeData}
      />

      <DashboardTokenDetailModal
        token={selectedToken}
        isOpen={Boolean(selectedToken)}
        onClose={handleCloseTokenModal}
        TOKEN_CATEGORIES={TOKEN_CATEGORIES}
        isViewer={isViewer}
        contactGroups={contactGroups}
        workspaceContacts={workspaceContacts}
        onTokenUpdated={updated => {
          if (!updated?.id) return;
          const prevSection = selectedToken?.section || '';
          let __nextTokens = null;
          setTokens(prev => {
            const arr = prev.map(t => (t.id === updated.id ? updated : t));
            __nextTokens = arr;
            return arr;
          });
          setSelectedToken(current =>
            current?.id === updated.id ? updated : current
          );
          // Trigger a single dashboard reload so facets/sections update
          try {
            window.dispatchEvent(
              new CustomEvent('tt:tokens-updated', {
                detail: { t: Date.now() },
              })
            );
          } catch (_) {}
          // If section changed, clear section filter in URL so the token remains visible
          try {
            const before = String(prevSection || '');
            const after = String(updated.section || '');
            if (before !== after) {
              const search = new URLSearchParams(window.location.search);
              if (search.get('section')) {
                search.delete('section');
                const qs = search.toString();
                navigate(`${window.location.pathname}${qs ? `?${qs}` : ''}`, {
                  replace: true,
                });
              }
            }
          } catch (_) {}
        }}
      />
    </div>
  );
}

/**
 * Dashboard View Component
 * Note: domain helper functions have been extracted to ./components/DashboardHelpers.jsx
 */

const CreateTokenNotesField = memo(function CreateTokenNotesField({
  parentNotes,
  onCommitNotes,
  submitFlushRef,
  inputBg,
  inputBorder,
  placeholderColor,
}) {
  const [local, setLocal] = useState(() => parentNotes ?? '');
  const taRef = useRef(null);

  useEffect(() => {
    setLocal(parentNotes ?? '');
  }, [parentNotes]);

  useLayoutEffect(() => {
    const el = taRef.current;
    if (!el) return;
    el.style.height = 'auto';
    el.style.height = `${el.scrollHeight}px`;
  }, [local]);

  useEffect(() => {
    submitFlushRef.current = () => {
      onCommitNotes(taRef.current?.value ?? '');
    };
    return () => {
      submitFlushRef.current = () => {};
    };
  }, [local, onCommitNotes, submitFlushRef]);

  return (
    <Textarea
      ref={taRef}
      id='notes'
      name='notes'
      value={local}
      onChange={e => setLocal(e.target.value)}
      onBlur={e => onCommitNotes(e.target.value)}
      bg={inputBg}
      borderColor={inputBorder}
      placeholder='Additional information'
      _placeholder={{ color: placeholderColor }}
      maxLength={10000}
      rows={2}
      resize='none'
      overflow='hidden'
      minH='40px'
    />
  );
});

function DashboardView({
  _session,
  tokens,
  tokensLoading,
  categoriesPending = false,
  contactGroups,
  workspaceContacts = [],
  formData,
  formErrors,
  isSubmitting,
  onInputChange,
  setFormData,
  onTokenAdd,
  onDeleteToken,
  onOpenRenew,
  TOKEN_CATEGORIES,
  onOpenTokenModal,
  getFilteredAndSortedTokens,
  // Added props for global search, sorting, and category filters
  _setSearchQuery,
  _setServerSort,
  selectedCategories,
  setSelectedCategories,
  tokenFacets,
  globalFacets,
  fetchGlobalFacets,
  fetchTokensForCategoryReset,
  _setTokens,
  // Pagination/data controls
  isRefreshing,
  categoryHasMore,
  categoryLoading,
  categoryCounts,
  fetchTokensForCategory,
  isViewer = false,
  // Location entries props
  locationEntries,
  addLocationEntry,
  removeLocationEntry,
  updateLocationEntry,
  defaultContactGroupId = '',
  createTokenNotesFlushRef,
  onLogout,
  selectedToken,
  handleCloseTokenModal,
  setupNudge = null,
}) {
  const navigate = useNavigate();
  const location = useLocation();
  const handleAccountClick = useCallback(() => {
    navigate('/account');
  }, [navigate]);
  const { workspaceId, selectWorkspace } = useWorkspace();
  const dashboardSelectionIdRef = useRef(workspaceId);
  useEffect(() => {
    if (workspaceId) dashboardSelectionIdRef.current = workspaceId;
  }, [workspaceId]);

  // CertOps: workspace-wide managed-certificate index (tokenId -> cert[]), used
  // to gate deletion of managed cert tokens and to hide retired certs by default.
  // Empty/no-op when CertOps is disabled for the workspace. Several
  // sources may reference the same token; cross-fingerprint links require an
  // explicit certificate choice and remain protected against hard deletion.
  const {
    byTokenId: managedByTokenId,
    resolved: certOpsResolved,
    refresh: refreshCertOps,
  } = useWorkspaceCertOps();
  const getCertOpsForToken = useCallback(
    id => resolveTokenCertificate(managedByTokenId.get(Number(id))),
    [managedByTokenId]
  );
  const [showRetired, setShowRetired] = useState(false);
  const {
    isOpen: isRetireModalOpen,
    onOpen: onRetireModalOpen,
    onClose: onRetireModalClose,
  } = useDisclosure();
  const [retireTarget, setRetireTarget] = useState(null);

  // Managed cert tokens cannot be hard-deleted; the row delete action routes to
  // the retire (revoke/decommission) flow instead. Fail closed: while
  // the managed-certificate inventory is still resolving (or its fetch failed),
  // a token missing from the map must not be assumed unmanaged.
  const handleRowDeleteOrRetire = useCallback(
    id => {
      if (!certOpsResolved) {
        try {
          toast.error(
            'Checking certificate management status. Try again in a moment.'
          );
        } catch (_) {}
        refreshCertOps();
        return;
      }
      const resolution = getCertOpsForToken(id);
      const cert = resolution.certificate;
      if (resolution.hasManagedLinks) {
        const token = (Array.isArray(tokens)
          ? tokens.find(t => t.id === id)
          : null) || {
          id,
        };
        setRetireTarget({
          token,
          certificate: cert,
          certificates: managedByTokenId.get(Number(id)) || [],
        });
        onRetireModalOpen();
        return;
      }
      onDeleteToken(id);
    },
    [
      certOpsResolved,
      getCertOpsForToken,
      managedByTokenId,
      onDeleteToken,
      onRetireModalOpen,
      refreshCertOps,
      tokens,
    ]
  );

  const handleRetireConfirm = useCallback(
    async ({ certificate: cert, status, reason, acknowledgeUncertainty }) => {
      if (!cert?.id) return;
      const { refreshFailed } = await retireCertificateAndRefreshAssets({
        workspaceId,
        certificate: cert,
        status,
        reason,
        acknowledgeUncertainty,
        tokenId: retireTarget?.token?.id,
        managedByTokenId,
        updateTokens: _setTokens,
        isCurrentWorkspace: () =>
          dashboardSelectionIdRef.current === workspaceId,
        refreshCertOps,
      });
      onRetireModalClose();
      setRetireTarget(null);
      try {
        showSuccessMessage(
          status === 'revoked'
            ? 'Certificate marked revoked in CertOps.'
            : 'Certificate decommissioned.'
        );
        if (refreshFailed)
          toast.error(
            'Certificate retired. Refresh inventory to reload asset details.'
          );
      } catch (_) {}
    },
    [
      workspaceId,
      retireTarget,
      managedByTokenId,
      _setTokens,
      refreshCertOps,
      onRetireModalClose,
    ]
  );

  const {
    pageBg,
    surface,
    text,
    muted,
    border,
    inputBg: themeInputBg,
  } = useDashboardTheme();

  // Move useColorModeValue calls to the top to comply with Rules of Hooks
  const {
    menuListProps: dashboardMenuListProps,
    menuItemProps: dashboardMenuItemProps,
  } = useDashboardMenuStyles();
  const _popoverBg = useColorModeValue('gray.100', 'gray.800');
  const _popoverBorder = useColorModeValue('gray.400', 'gray.600');
  const helpTextColor = useColorModeValue('gray.500', 'gray.400');

  const inputBg = themeInputBg;
  const inputBorder = border;
  const placeholderColor = muted;
  const emptyTextColor = muted;
  const hoverBgColor = useColorModeValue('gray.50', 'rgba(30, 41, 59, 0.45)');
  const filterLabelColor = useColorModeValue(
    'gray.600',
    'rgba(203, 213, 225, 0.86)'
  );
  const mobileCardBg = useColorModeValue('white', 'rgba(15, 23, 42, 0.55)');
  const secondaryTextColor = useColorModeValue(
    'gray.600',
    'rgba(203, 213, 225, 0.9)'
  );
  const tableHeadBg = useColorModeValue('gray.50', 'rgba(8, 13, 22, 0.84)');
  const tableHeadColor = useColorModeValue(
    'gray.600',
    'rgba(148, 163, 184, 0.92)'
  );
  const tableCellColor = useColorModeValue(
    'gray.800',
    'rgba(226, 232, 240, 0.94)'
  );
  const formLabelColor = useColorModeValue(
    'gray.700',
    'rgba(203, 213, 225, 0.9)'
  );
  const fieldTextColor = useColorModeValue(
    'gray.900',
    'rgba(248, 250, 252, 0.96)'
  );
  const {
    overlayProps: dashboardModalOverlayProps,
    headerProps: dashboardModalHeaderProps,
    bodyProps: dashboardModalBodyProps,
    footerProps: dashboardModalFooterProps,
    closeButtonProps: dashboardModalCloseButtonProps,
    outlineButtonProps: dashboardModalOutlineButtonProps,
    primaryButtonProps: dashboardModalPrimaryButtonProps,
    tokens: dashboardModalTokens,
  } = useDashboardModalProps();
  const createTokenFormId = 'create-token-form';
  const canSubmitCreateToken =
    (typeof canCreateToken === 'boolean' ? canCreateToken : true) &&
    (typeof isViewer === 'boolean' ? !isViewer : true);
  const optionBg = useColorModeValue('white', '#0f172a');
  const optionColor = useColorModeValue('gray.900', 'white');
  const outlineButtonHoverColor = useColorModeValue('gray.900', 'white');
  const bulkActionBarBg = useColorModeValue(
    'gray.50',
    'rgba(30, 41, 59, 0.58)'
  );
  const bulkActionBarBorder = useColorModeValue(
    'gray.200',
    'rgba(148, 163, 184, 0.16)'
  );
  const pageTextColor = text;
  const mutedTextColor = muted;
  const sessionName =
    _session?.displayName || _session?.name || _session?.email || 'User';
  const sessionEmail = _session?.email || '';
  const sessionInitials = String(sessionName)
    .split(/\s+/)
    .filter(Boolean)
    .slice(0, 2)
    .map(part => part[0])
    .join('')
    .toUpperCase();
  const workspaceName =
    _session?.workspaceName || _session?.workspace?.name || 'Current Workspace';
  const workspaceLabel = workspaceName;
  const isSystemAdmin = _session?.isAdmin === true;
  const [dashboardWorkspaces, setDashboardWorkspaces] = useState([]);
  const [dashboardWorkspace, setDashboardWorkspace] = useState(null);
  const [dashboardCanSeeManagerNav, setDashboardCanSeeManagerNav] =
    useState(false);

  useEffect(() => {
    let cancelled = false;
    async function loadDashboardWorkspaces() {
      if (!_session) {
        if (!cancelled) {
          setDashboardWorkspaces([]);
          setDashboardWorkspace(null);
          setDashboardCanSeeManagerNav(false);
        }
        return;
      }

      try {
        const { workspaces, selected } = await loadWorkspaceSelection({
          requestedId: dashboardSelectionIdRef.current || workspaceId || null,
          lastWorkspaceId: readLastWorkspaceId(_session?.id),
        });
        const managerAny =
          workspaces.some(item => isManagerRole(item.role)) ||
          (workspaces.length >= 50 && (await hasManagerRoleAnywhere()));
        if (cancelled) return;
        setDashboardWorkspaces(workspaces);
        setDashboardWorkspace(selected);
        setDashboardCanSeeManagerNav(
          isSystemAdmin || (workspaces.length ? managerAny : true)
        );
      } catch (_) {
        if (!cancelled) {
          setDashboardWorkspaces([]);
          setDashboardWorkspace(null);
          setDashboardCanSeeManagerNav(isSystemAdmin);
        }
      }
    }

    loadDashboardWorkspaces();
    const refresh = () => loadDashboardWorkspaces();
    window.addEventListener('tt:workspaces-updated', refresh);
    window.addEventListener('tt:plan-updated', refresh);
    return () => {
      cancelled = true;
      window.removeEventListener('tt:workspaces-updated', refresh);
      window.removeEventListener('tt:plan-updated', refresh);
    };
  }, [_session, isSystemAdmin, workspaceId]);

  const handleDashboardWorkspaceSelect = workspace => {
    if (!workspace?.id) return;
    dashboardSelectionIdRef.current = String(workspace.id);
    setDashboardWorkspace(workspace);
    try {
      selectWorkspace(workspace.id);
      writeLastWorkspaceId(_session?.id, workspace.id);
    } catch (_) {}
  };

  const {
    dashboardNotifications,
    dashboardUnreadCount,
    onNotificationClick,
    onMarkAllNotificationsRead,
  } = useDashboardNotifications({
    session: _session,
    workspace: dashboardWorkspace,
  });

  const commitCreateNotes = useCallback(
    v => {
      onInputChange({ target: { name: 'notes', value: v } });
    },
    [onInputChange]
  );

  const contactTagBg = 'rgba(59, 130, 246, 0.16)';
  const contactTagColor = '#bfdbfe';

  const contactInputRef = useRef(null);
  const [contactTags, setContactTags] = useState([]);
  const [contactInputValue, setContactInputValue] = useState('');
  const contactsFromTagsRef = useRef(false);

  useEffect(() => {
    if (contactsFromTagsRef.current) {
      contactsFromTagsRef.current = false;
      return;
    }
    if (!formData.contacts) {
      setContactTags([]);
      setContactInputValue('');
    } else {
      const tags = formData.contacts
        .split(',')
        .map(t => t.trim())
        .filter(Boolean);
      setContactTags(tags);
    }
  }, [formData.contacts]);

  const workspaceContactLabels = useMemo(() => {
    const set = new Set();
    for (const c of Array.isArray(workspaceContacts) ? workspaceContacts : []) {
      const name = [c.first_name, c.last_name].filter(Boolean).join(' ').trim();
      const phone = (c.phone_e164 || '').trim();
      const parts = [name, phone].filter(Boolean);
      const label = parts.join(' - ');
      if (label) set.add(label);
    }
    return set;
  }, [workspaceContacts]);

  const selectedContactLabels = useMemo(
    () => new Set(contactTags),
    [contactTags]
  );

  const removeContactTag = index => {
    const newTags = contactTags.filter((_, i) => i !== index);
    setContactTags(newTags);
    contactsFromTagsRef.current = true;
    onInputChange({ target: { name: 'contacts', value: newTags.join(', ') } });
  };

  const commitContactTag = trimmed => {
    if (!trimmed) return;
    if (contactTags.includes(trimmed)) return;
    const newTags = [...contactTags, trimmed];
    const newValue = newTags.join(', ');
    if (newValue.length > 500) return;
    setContactTags(newTags);
    setContactInputValue('');
    contactsFromTagsRef.current = true;
    onInputChange({ target: { name: 'contacts', value: newValue } });
  };

  const handleContactInputChange = e => {
    const v = e.target.value;
    const trimmed = v.trim();
    setContactInputValue(v);
    if (
      workspaceContactLabels.has(trimmed) &&
      !selectedContactLabels.has(trimmed)
    ) {
      commitContactTag(trimmed);
    }
  };

  const handleContactKeyDown = e => {
    if (e.key === 'Enter' && contactInputValue.trim()) {
      e.preventDefault();
      commitContactTag(contactInputValue.trim());
    } else if (
      e.key === 'Backspace' &&
      !contactInputValue &&
      contactTags.length > 0
    ) {
      removeContactTag(contactTags.length - 1);
    }
  };

  const renderContactTagInput = placeholder => (
    <Box
      border='1px solid'
      borderColor={dashboardModalTokens.inputBorder}
      borderRadius='10px'
      bg={dashboardModalTokens.inputBg}
      px={3}
      py='3px'
      minH='32px'
      color={dashboardModalTokens.text}
      cursor='text'
      transition='border-color 120ms ease, box-shadow 120ms ease'
      onClick={() => contactInputRef.current?.focus()}
      _hover={{ borderColor: dashboardModalTokens.focusBorder }}
      _focusWithin={{
        borderColor: dashboardModalTokens.focusBorder,
        boxShadow: `0 0 0 1px ${dashboardModalTokens.focusBorder}`,
      }}
    >
      <Flex wrap='wrap' gap={1} alignItems='center'>
        {contactTags.map((tag, i) => (
          <Flex
            key={i}
            align='center'
            bg={contactTagBg}
            color={contactTagColor}
            border='1px solid'
            borderColor='rgba(96, 165, 250, 0.28)'
            borderRadius='8px'
            px={2}
            py='2px'
            fontSize='xs'
            gap={1}
          >
            <Text fontSize='xs' lineHeight='short'>
              {tag}
            </Text>
            <Box
              as='button'
              type='button'
              aria-label={`Remove contact ${tag}`}
              onClick={e => {
                e.stopPropagation();
                removeContactTag(i);
              }}
              lineHeight={1}
              cursor='pointer'
              opacity={0.7}
              _hover={{ opacity: 1 }}
              fontSize='0'
              fontWeight='bold'
              sx={{
                '&::after': {
                  content: '"x"',
                  fontSize: '0.75rem',
                },
              }}
            >
              ×
            </Box>
          </Flex>
        ))}
        <Box
          as='input'
          ref={contactInputRef}
          type='text'
          value={contactInputValue}
          onChange={handleContactInputChange}
          onKeyDown={handleContactKeyDown}
          list='workspace-contacts-suggestions'
          placeholder={contactTags.length === 0 ? placeholder : ''}
          aria-label='Contacts'
          border='none'
          bg='transparent'
          color={dashboardModalTokens.text}
          p={0}
          h='24px'
          flex={1}
          minW='120px'
          fontFamily='inherit'
          fontSize='0.875rem'
          fontWeight='normal'
          lineHeight='1.5'
          outline='none'
          boxShadow='none'
          sx={{
            caretColor: dashboardModalTokens.text,
            appearance: 'none',
            border: '0 !important',
            borderRadius: '0 !important',
            background: 'transparent !important',
            boxShadow: 'none !important',
            '&::placeholder': {
              color: dashboardModalTokens.muted,
              opacity: 1,
            },
            '&:hover': {
              border: '0 !important',
              boxShadow: 'none !important',
            },
            '&:focus': {
              border: '0 !important',
              boxShadow: 'none !important',
            },
            '&:focus-visible': {
              border: '0 !important',
              boxShadow: 'none !important',
            },
          }}
        />
      </Flex>
    </Box>
  );

  const inventoryUrl = useInventoryUrlState();

  const panelQueries = useMemo(
    () => ({
      __section: inventoryUrl.section,
      __global: inventoryUrl.search,
    }),
    [inventoryUrl.section, inventoryUrl.search]
  );

  const setPanelQueries = useCallback(
    updater => {
      const prev = {
        __section: inventoryUrl.section,
        __global: inventoryUrl.search,
      };
      const next = typeof updater === 'function' ? updater(prev) : updater;
      if (next.__section !== prev.__section) {
        inventoryUrl.setSection(next.__section);
      }
      if (next.__global !== prev.__global) {
        inventoryUrl.setSearch(next.__global || '');
      }
    },
    [inventoryUrl]
  );

  const statusFilter = inventoryUrl.status;
  const setStatusFilter = inventoryUrl.setStatus;

  const [assetPage, setAssetPage] = useState(1);
  const [selectedTokenIds, setSelectedTokenIds] = useState([]);
  const [bulkDeleteConfirmOpen, setBulkDeleteConfirmOpen] = useState(false);
  const [bulkDeleteBusy, setBulkDeleteBusy] = useState(false);
  const bulkDeleteCancelRef = useRef(null);

  useEffect(() => {
    setSelectedCategories(prev => {
      if (categoriesEqual(prev, inventoryUrl.categories)) return prev;
      return inventoryUrl.categories;
    });
    setSelectedTokenIds([]);
    setAssetPage(1);
    if (inventoryUrl.offset > 0) {
      inventoryUrl.setOffset(0);
    }
  }, [inventoryUrl.categories, inventoryUrl.offset, inventoryUrl.setOffset]);

  useEffect(() => {
    if (typeof _setSearchQuery === 'function') {
      _setSearchQuery(inventoryUrl.search);
    }
  }, [inventoryUrl.search, _setSearchQuery]);

  const pendingUserFilterModalCheckRef = useRef(false);

  const handleFilterReset = useCallback(() => {
    setSelectedTokenIds([]);
    setAssetPage(1);
    if (inventoryUrl.offset > 0) {
      inventoryUrl.setOffset(0);
    }
    pendingUserFilterModalCheckRef.current = true;
  }, [inventoryUrl]);

  const handleClearAllFilters = useCallback(() => {
    inventoryUrl.clearAllFilters();
    setSelectedCategories([]);
    if (typeof _setSearchQuery === 'function') {
      _setSearchQuery('');
    }
    handleFilterReset();
  }, [inventoryUrl, setSelectedCategories, _setSearchQuery, handleFilterReset]);

  const handleSetSelectedCategories = useCallback(
    updater => {
      setSelectedCategories(prev => {
        const next = typeof updater === 'function' ? updater(prev) : updater;
        inventoryUrl.setCategories(next);
        return next;
      });
    },
    [inventoryUrl, setSelectedCategories]
  );

  const categoryIcons = useMemo(
    () => ({
      cert: BadgeCheck,
      key_secret: KeyRound,
      license: LockKeyhole,
      general: Database,
    }),
    []
  );
  const [assetSort, setAssetSort] = useState({
    key: 'expiresAt',
    direction: 'asc',
  });
  const [assetPageSize, setAssetPageSize] = useState(50);

  const [bulkSectionDrafts, setBulkSectionDrafts] = useState({});

  const safeSetTokens = updater => {
    if (typeof _setTokens === 'function') {
      _setTokens(updater);
      return true;
    }
    logger.error('Dashboard token setter is unavailable in DashboardView');
    return false;
  };

  // Memoize filtered tokens per category to avoid recomputing on every render
  const _filteredTokensByCategory = useMemo(() => {
    const sectionParam = (panelQueries && panelQueries.__section) || '__all__';
    const result = {};
    TOKEN_CATEGORIES.forEach(category => {
      const panelSearch = (panelQueries && panelQueries[category.value]) || '';
      result[category.value] = getFilteredAndSortedTokens(
        tokens,
        category,
        panelSearch,
        sectionParam
      );
    });
    return result;
  }, [tokens, panelQueries, getFilteredAndSortedTokens, TOKEN_CATEGORIES]);

  // Endpoint (SSL) monitor modal
  const {
    isOpen: isDomainModalOpen,
    onOpen: onDomainModalOpen,
    onClose: onDomainModalClose,
  } = useDisclosure();
  // Form collapse state - collapsed by default for cleaner UI
  const [isCreateTokenModalOpen, setCreateTokenModalOpen] = useState(false);
  const createTokenErrorRef = useRef(null);
  useEffect(() => {
    if (isCreateTokenModalOpen && formErrors.submit) {
      createTokenErrorRef.current?.focus();
    }
  }, [isCreateTokenModalOpen, formErrors.submit]);

  useEffect(() => {
    const handleOpenCreate = () => setCreateTokenModalOpen(true);
    window.addEventListener('tt:open-create-token', handleOpenCreate);
    return () => {
      window.removeEventListener('tt:open-create-token', handleOpenCreate);
    };
  }, []);

  const toggleTokenSelection = tokenId => {
    if (isViewer) return;
    setSelectedTokenIds(prev =>
      prev.includes(tokenId)
        ? prev.filter(id => id !== tokenId)
        : [...prev, tokenId]
    );
  };

  const handleBulkDelete = async (confirmed = false) => {
    if (isViewer) return;
    const selectedIds = selectedVisibleTokenIds;
    if (selectedIds.length === 0) return;
    // Fail closed: without a resolved managed-certificate inventory
    // we cannot tell managed cert tokens apart from ordinary ones, so bulk
    // deletion must wait rather than treat unknown tokens as unmanaged.
    if (!certOpsResolved) {
      try {
        toast.error(
          'Checking certificate management status. Try again in a moment.'
        );
      } catch (_) {}
      refreshCertOps();
      return;
    }
    // Managed cert tokens cannot be hard-deleted; exclude them from bulk delete
    // (they must be revoked/decommissioned individually).
    const bulkDeleteIds = selectedIds.filter(
      id => !getCertOpsForToken(id).hasManagedLinks
    );
    if (bulkDeleteIds.length === 0) {
      try {
        toast.error(
          'Selected certificates are managed and cannot be deleted. Revoke or decommission them individually.'
        );
      } catch (_) {}
      return;
    }
    if (!confirmed) {
      setBulkDeleteConfirmOpen(true);
      return;
    }

    setBulkDeleteBusy(true);
    try {
      const response = await apiClient.delete('/api/tokens/bulk', {
        data: { ids: bulkDeleteIds },
      });

      const data = response.data || {};
      const successCount = data.successCount ?? 0;
      const failedCount = data.failedCount ?? 0;

      // Filter out successfully deleted tokens from the local state
      const deletedIds = (data.results?.success || []).map(id => String(id));
      const reminderDeletedCount = deletedIds.filter(id =>
        isAutomationReminderId(id)
      ).length;
      safeSetTokens(prev =>
        prev.filter(t => !deletedIds.includes(String(t.id)))
      );

      // Clear deleted ids from selection (other pages may retain selection)
      setSelectedTokenIds(prev =>
        prev.filter(id => !deletedIds.includes(String(id)))
      );

      // Notify user
      const reminderNote = reminderDeletedCount
        ? ` For ${reminderDeletedCount} of them, only the expiry reminder was removed. No automation token was revoked.`
        : '';
      if (failedCount === 0) {
        showSuccessMessage(
          reminderDeletedCount > 0 && reminderDeletedCount === successCount
            ? `Removed ${successCount} expiry ${successCount === 1 ? 'reminder' : 'reminders'}. No automation token was revoked.`
            : `Successfully deleted ${successCount} tokens.${reminderNote}`
        );
      } else {
        const retireRequiredCount = (data.results?.failed || []).filter(
          f => f?.code === 'CERTOPS_MANAGED_CERTIFICATE_RETIRE_REQUIRED'
        ).length;
        if (retireRequiredCount > 0) {
          try {
            toast.error(
              `${retireRequiredCount} certificate(s) are managed and were not deleted. Revoke or decommission them individually.`
            );
          } catch (_) {}
          // The inventory believed those tokens were unmanaged; refresh so
          // the next attempt routes them to the retire flow.
          refreshCertOps();
        }
        showSuccessMessage(
          `Deleted ${successCount} tokens. ${failedCount} failed.${reminderNote}`
        );
      }

      // Trigger a refresh of the counts and visible tokens for ALL categories
      // and refresh global facets to update the section filter counts accurately
      if (fetchGlobalFacets) fetchGlobalFacets();
      TOKEN_CATEGORIES.forEach(cat => fetchTokensForCategoryReset(cat.value));
    } catch (error) {
      console.error('Bulk delete error:', error);
      alert('Failed to delete tokens. Please try again.');
    } finally {
      setBulkDeleteBusy(false);
      setBulkDeleteConfirmOpen(false);
    }
  };

  const handleBulkAssignSection = async (tokenIds, categoryValue) => {
    if (isViewer) return;
    const draft = String(bulkSectionDrafts?.[categoryValue] || '').trim();
    if (!draft) {
      toast.error('Enter a section label first');
      return;
    }
    if (tokenIds.length === 0) {
      toast.error('Select at least one token');
      return;
    }

    try {
      const res = await apiClient.put('/api/tokens/bulk', {
        ids: tokenIds,
        section: [draft],
      });
      const data = res.data || {};
      const successIds = Array.isArray(data.results?.success)
        ? data.results.success
        : [];
      const failedCount =
        typeof data.failedCount === 'number'
          ? data.failedCount
          : Math.max(tokenIds.length - successIds.length, 0);

      if (successIds.length > 0) {
        const successSet = new Set(successIds.map(id => String(id)));
        _setTokens(prev =>
          prev.map(token =>
            successSet.has(String(token.id))
              ? { ...token, section: [draft] }
              : token
          )
        );
      }
      if (fetchGlobalFacets) fetchGlobalFacets();

      if (failedCount === 0) {
        showSuccessMessage(`Assigned section to ${successIds.length} token(s)`);
      } else if (successIds.length > 0) {
        toast.success(
          `Updated ${successIds.length} token(s), ${failedCount} failed`
        );
      } else {
        toast.error('Failed to assign section');
      }
    } catch (error) {
      logger.error('Bulk section assignment failed', error);
      toast.error(error?.response?.data?.error || 'Failed to assign section');
    }
  };

  const exportTokens = async format => {
    try {
      // Gather tokens for current workspace and section filters from in-memory list
      const sectionParam =
        (panelQueries && panelQueries.__section) || '__all__';
      const bySection = arr => {
        if (!sectionParam || sectionParam === '__all__') return arr;
        const norm = v =>
          String(v || '')
            .trim()
            .toLowerCase();
        if (sectionParam === '__none__')
          return arr.filter(
            t =>
              !t.section ||
              (Array.isArray(t.section) && t.section.length === 0) ||
              String(t.section).trim() === ''
          );

        // Support multi-select: split by comma
        const wantedList = String(sectionParam)
          .split(',')
          .map(s => norm(s))
          .filter(Boolean);

        return arr.filter(t => {
          const tokenSections = Array.isArray(t.section)
            ? t.section.map(s => norm(s))
            : [norm(t.section)];

          // Match if ALL of the selected sections are present in the token (AND logic)
          return wantedList.every(w => tokenSections.includes(w));
        });
      };
      // Filter and de-duplicate by id to avoid duplicates from category loads
      const filtered = bySection(Array.isArray(tokens) ? tokens : []);
      const byId = new Map();
      for (const t of filtered) {
        if (t && (t.id ?? t._id ?? true))
          byId.set(
            t.id ?? `${t.name}-${t.expiresAt}-${t.category}-${t.type}`,
            t
          );
      }
      const currentTokens = Array.from(byId.values());
      const fileBase = 'tokentimer-tokens';

      if (format === 'json') {
        const blob = new Blob([JSON.stringify(currentTokens, null, 2)], {
          type: 'application/json',
        });
        const url = URL.createObjectURL(blob);
        const a = document.createElement('a');
        a.href = url;
        a.download = `${fileBase}.json`;
        a.click();
        URL.revokeObjectURL(url);
        return;
      }

      if (format === 'yaml') {
        const yamlMod = await import('js-yaml');
        const yaml = yamlMod?.default ?? yamlMod;
        const payload = { tokens: currentTokens };
        const text = yaml.dump ? yaml.dump(payload) : yaml.dump(payload);
        const blob = new Blob([text], { type: 'text/yaml' });
        const url = URL.createObjectURL(blob);
        const a = document.createElement('a');
        a.href = url;
        a.download = `${fileBase}.yaml`;
        a.click();
        URL.revokeObjectURL(url);
        return;
      }

      if (format === 'csv') {
        // Full export with all supported fields (aligned with importer)
        const header = [
          'name',
          'category',
          'type',
          'expiresAt',
          'section',
          'domains',
          'location',
          'used_by',
          'issuer',
          'serial_number',
          'subject',
          'key_size',
          'algorithm',
          'license_type',
          'vendor',
          'cost',
          'renewal_url',
          'renewal_date',
          'contacts',
          'description',
          'notes',
          'privileges',
          'last_used',
          'imported_at',
          'created_at',
          'contact_group_id',
          'contact_group_ids',
        ];
        const rows = currentTokens.map(t => ({
          name: t.name ?? '',
          category: t.category ?? '',
          type: t.type ?? '',
          expiresAt: t.expiresAt ?? '',
          section: Array.isArray(t.section)
            ? t.section.join(', ')
            : (t.section ?? ''),
          domains: Array.isArray(t.domains)
            ? t.domains.join(', ')
            : (t.domains ?? ''),
          location: t.location ?? '',
          used_by: t.used_by ?? '',
          issuer: t.issuer ?? '',
          serial_number: t.serial_number ?? '',
          subject: t.subject ?? '',
          key_size: t.key_size ?? '',
          algorithm: t.algorithm ?? '',
          license_type: t.license_type ?? '',
          vendor: t.vendor ?? '',
          cost: t.cost ?? '',
          renewal_url: t.renewal_url ?? '',
          renewal_date: t.renewal_date ?? '',
          contacts: t.contacts ?? '',
          description: t.description ?? '',
          notes: t.notes ?? '',
          privileges: t.privileges ?? '',
          last_used: t.last_used ?? '',
          imported_at: t.imported_at ?? '',
          created_at: t.created_at ?? '',
          contact_group_id: t.contact_group_id ?? '',
          contact_group_ids: joinContactGroupIdsForExport(t),
        }));
        const escape = v => {
          const s = String(v == null ? '' : v);
          if (/[",\n]/.test(s)) return `"${s.replace(/"/g, '""')}"`;
          return s;
        };
        const lines = [header.join(',')].concat(
          rows.map(r => header.map(h => escape(r[h])).join(','))
        );
        const blob = new Blob([lines.join('\n')], { type: 'text/csv' });
        const url = URL.createObjectURL(blob);
        const a = document.createElement('a');
        a.href = url;
        a.download = `${fileBase}.csv`;
        a.click();
        URL.revokeObjectURL(url);
        return;
      }

      if (format === 'xlsx') {
        const XLSX = await import('xlsx');
        const rows = currentTokens.map(t => ({
          name: t.name ?? '',
          category: t.category ?? '',
          type: t.type ?? '',
          expiresAt: t.expiresAt ?? '',
          section: Array.isArray(t.section)
            ? t.section.join(', ')
            : (t.section ?? ''),
          domains: Array.isArray(t.domains)
            ? t.domains.join(', ')
            : (t.domains ?? ''),
          location: t.location ?? '',
          used_by: t.used_by ?? '',
          issuer: t.issuer ?? '',
          serial_number: t.serial_number ?? '',
          subject: t.subject ?? '',
          key_size: t.key_size ?? '',
          algorithm: t.algorithm ?? '',
          license_type: t.license_type ?? '',
          vendor: t.vendor ?? '',
          cost: t.cost ?? '',
          renewal_url: t.renewal_url ?? '',
          renewal_date: t.renewal_date ?? '',
          contacts: t.contacts ?? '',
          description: t.description ?? '',
          notes: t.notes ?? '',
          privileges: t.privileges ?? '',
          last_used: t.last_used ?? '',
          imported_at: t.imported_at ?? '',
          created_at: t.created_at ?? '',
          contact_group_id: t.contact_group_id ?? '',
          contact_group_ids: joinContactGroupIdsForExport(t),
        }));
        const header = [
          'name',
          'category',
          'type',
          'expiresAt',
          'section',
          'domains',
          'location',
          'used_by',
          'issuer',
          'serial_number',
          'subject',
          'key_size',
          'algorithm',
          'license_type',
          'vendor',
          'cost',
          'renewal_url',
          'renewal_date',
          'contacts',
          'description',
          'notes',
          'privileges',
          'last_used',
          'imported_at',
          'created_at',
          'contact_group_id',
          'contact_group_ids',
        ];
        const ws = XLSX.utils.json_to_sheet(rows, { header });
        const wb = XLSX.utils.book_new();
        XLSX.utils.book_append_sheet(wb, ws, 'Tokens');
        const wbout = XLSX.write(wb, { type: 'array', bookType: 'xlsx' });
        const blob = new Blob([wbout], {
          type: 'application/vnd.openxmlformats-officedocument.spreadsheetml.sheet',
        });
        const url = URL.createObjectURL(blob);
        const a = document.createElement('a');
        a.href = url;
        a.download = `${fileBase}.xlsx`;
        a.click();
        URL.revokeObjectURL(url);
      }
    } catch (_) {}
  };

  // Move useColorModeValue calls outside of map functions

  // Guard against missing optional callbacks to avoid ReferenceError in production bundles
  const safeFetchGlobalFacets = useMemo(
    () =>
      typeof fetchGlobalFacets === 'function' ? fetchGlobalFacets : () => {},
    [fetchGlobalFacets]
  );
  const _safeFetchTokensForCategoryReset =
    typeof fetchTokensForCategoryReset === 'function'
      ? fetchTokensForCategoryReset
      : async () => {};

  const activePanelSection = panelQueries?.__section || '__all__';

  // Keep category badge counts in sync when section chip changes
  useEffect(() => {
    try {
      safeFetchGlobalFacets({ section: activePanelSection });
    } catch (_) {}
  }, [activePanelSection, safeFetchGlobalFacets]);

  // Refresh facets on event
  useEffect(() => {
    const handler = () => {
      try {
        safeFetchGlobalFacets({ section: activePanelSection });
      } catch (_) {}
    };
    window.addEventListener('tt:tokens-imported', handler);
    return () => window.removeEventListener('tt:tokens-imported', handler);
  }, [activePanelSection, safeFetchGlobalFacets]);

  const categoryByValue = useMemo(
    () =>
      TOKEN_CATEGORIES.reduce((acc, category) => {
        acc[category.value] = category;
        return acc;
      }, {}),
    [TOKEN_CATEGORIES]
  );

  const selectedCategoryValues = useMemo(
    () => (Array.isArray(selectedCategories) ? selectedCategories : []),
    [selectedCategories]
  );

  const allLoadedTokens = useMemo(() => {
    const dedupe = new Map();
    const source = Array.isArray(tokens) ? tokens.filter(Boolean) : [];
    for (const token of source) {
      const key =
        token.id ??
        token._id ??
        `${token.name}-${token.category}-${token.type}-${token.expiresAt}`;
      dedupe.set(String(key), token);
    }
    return Array.from(dedupe.values());
  }, [tokens]);

  const isTokenRetired = useCallback(
    token => {
      return (
        isRetiredStatus(token?.cert_lifecycle_status) ||
        resolveTokenCertificate(managedByTokenId.get(Number(token?.id)))
          .allRetired
      );
    },
    [managedByTokenId]
  );

  const retiredLoadedCount = useMemo(
    () => allLoadedTokens.filter(isTokenRetired).length,
    [allLoadedTokens, isTokenRetired]
  );

  // Tokens in scope for the status chips/metrics: retired managed certs are
  // hidden unless the "Retired" toggle is on, matching the visible list.
  const scopedLoadedTokens = useMemo(
    () =>
      showRetired
        ? allLoadedTokens.map(token => ({
            ...token,
            __managedCertificatesRetired: isTokenRetired(token),
          }))
        : allLoadedTokens.filter(token => !isTokenRetired(token)),
    [allLoadedTokens, isTokenRetired, showRetired]
  );

  const loadedAssetMetrics = useLoadedAssetMetrics(scopedLoadedTokens, {
    categoryCounts,
    categoryHasMore,
    categoryLoading,
  });

  const visibleTokens = useMemo(() => {
    const sectionParam = panelQueries?.__section || '__all__';
    const dashboardSearch = panelQueries?.__global || '';
    const selected =
      selectedCategoryValues.length > 0
        ? selectedCategoryValues
        : TOKEN_CATEGORIES.map(category => category.value);
    const dedupe = new Map();

    for (const categoryValue of selected) {
      const category = categoryByValue[categoryValue];
      if (!category) continue;
      const categoryTokens = getFilteredAndSortedTokens(
        tokens,
        category,
        dashboardSearch,
        sectionParam
      );
      for (const token of categoryTokens) {
        const resolution = resolveTokenCertificate(
          managedByTokenId.get(Number(token.id))
        );
        const managedCert = resolution.certificate;
        const retired =
          isRetiredStatus(token.cert_lifecycle_status) || resolution.allRetired;
        if (retired && !showRetired) continue;
        const status = getDashboardStatusMeta(token.expiresAt).key;
        const matchesStatus =
          statusFilter === 'all' ||
          (!retired &&
            (statusFilter === status ||
              (statusFilter === 'due' && status === 'due-soon') ||
              (statusFilter === 'critical' &&
                (status === 'critical' || status === 'expired')) ||
              (statusFilter === 'healthy' && status === 'healthy')));
        if (matchesStatus) {
          dedupe.set(
            String(token.id),
            resolution.ambiguousLink
              ? {
                  ...token,
                  __certificateLinkAmbiguous: true,
                  __managedCertificates:
                    managedByTokenId.get(Number(token.id)) || [],
                  __managedCertificatesRetired: resolution.allRetired,
                }
              : managedCert
                ? { ...token, __managedCert: managedCert }
                : token
          );
        }
      }
    }

    return Array.from(dedupe.values()).sort(
      (a, b) =>
        getDaysUntilExpiration(a.expiresAt) -
          getDaysUntilExpiration(b.expiresAt) ||
        String(a.name || '').localeCompare(String(b.name || ''))
    );
  }, [
    TOKEN_CATEGORIES,
    categoryByValue,
    getFilteredAndSortedTokens,
    managedByTokenId,
    panelQueries,
    selectedCategoryValues,
    showRetired,
    statusFilter,
    tokens,
  ]);

  useEffect(() => {
    if (!pendingUserFilterModalCheckRef.current) return;
    pendingUserFilterModalCheckRef.current = false;
    if (!selectedToken || typeof handleCloseTokenModal !== 'function') return;

    const visibleIds = new Set(visibleTokens.map(token => String(token.id)));
    if (!visibleIds.has(String(selectedToken.id))) {
      handleCloseTokenModal();
    }
  }, [
    handleCloseTokenModal,
    panelQueries.__global,
    panelQueries.__section,
    selectedCategoryValues,
    selectedToken,
    statusFilter,
    visibleTokens,
  ]);

  const inventoryFilterContext = useMemo(
    () =>
      buildInventoryFilterContext({
        statusFilter,
        selectedCategoryValues,
        sectionParam: panelQueries?.__section || '__all__',
        search: panelQueries?.__global || '',
      }),
    [
      panelQueries?.__global,
      panelQueries?.__section,
      selectedCategoryValues,
      statusFilter,
    ]
  );

  const getInventoryStatusKey = useCallback(
    expiry => getDashboardStatusMeta(expiry).key,
    []
  );

  const statusFilterMetrics = useMemo(() => {
    if (!isAnyInventoryFilterActive(inventoryFilterContext)) {
      return loadedAssetMetrics;
    }

    return computeInventoryStatusMetrics(
      filterTokensForInventoryCounts(
        scopedLoadedTokens,
        inventoryFilterContext,
        'status',
        getInventoryStatusKey
      )
    );
  }, [
    scopedLoadedTokens,
    getInventoryStatusKey,
    inventoryFilterContext,
    loadedAssetMetrics,
  ]);

  const statusFilterOptions = useMemo(
    () => [
      {
        value: 'all',
        label: 'All',
        count: statusFilterMetrics.total,
        color: '#3b82f6',
      },
      {
        value: 'critical',
        label: 'Critical',
        count: statusFilterMetrics.critical,
        color: '#ef4444',
      },
      {
        value: 'due',
        label: 'Due Soon',
        count: statusFilterMetrics.expiring30,
        color: '#f97316',
      },
      {
        value: 'healthy',
        label: 'Healthy',
        count: statusFilterMetrics.healthy,
        color: '#22c55e',
      },
      {
        value: 'expired',
        label: 'Expired',
        count: statusFilterMetrics.expired,
        color: '#64748b',
      },
    ],
    [statusFilterMetrics]
  );

  const categoryFilterOptions = useMemo(
    () =>
      buildCategoryFilterOptions({
        tokenCategories: TOKEN_CATEGORIES,
        tokens: allLoadedTokens,
        ctx: inventoryFilterContext,
        selectedCategoryValues,
        globalFacets,
        tokenFacets,
        categoryCounts,
        getStatusKey: getInventoryStatusKey,
      }),
    [
      TOKEN_CATEGORIES,
      allLoadedTokens,
      categoryCounts,
      getInventoryStatusKey,
      globalFacets,
      inventoryFilterContext,
      selectedCategoryValues,
      tokenFacets,
    ]
  );

  const sectionFilterOptions = useMemo(
    () =>
      buildSectionFilterOptions({
        tokens: allLoadedTokens,
        ctx: inventoryFilterContext,
        facetSource: globalFacets?.section || tokenFacets?.section || [],
        categoryCounts,
        getSectionColorScheme: _getSectionColorScheme,
        getStatusKey: getInventoryStatusKey,
      }),
    [
      allLoadedTokens,
      categoryCounts,
      getInventoryStatusKey,
      globalFacets,
      inventoryFilterContext,
      tokenFacets,
    ]
  );

  useEffect(() => {
    const sectionParam = inventoryUrl.section || '__all__';
    if (sectionParam === '__all__') return;

    if (
      shouldClearSectionSelection({
        sectionParam,
        tokens: allLoadedTokens,
        ctx: inventoryFilterContext,
        facetSource: globalFacets?.section || tokenFacets?.section || [],
        categoryCounts,
        getStatusKey: getInventoryStatusKey,
      })
    ) {
      inventoryUrl.setSection('__all__');
    }
  }, [
    allLoadedTokens,
    categoryCounts,
    getInventoryStatusKey,
    globalFacets?.section,
    inventoryFilterContext,
    inventoryUrl.section,
    inventoryUrl.setSection,
    tokenFacets?.section,
  ]);

  useEffect(() => {
    if (selectedCategoryValues.length === 0) return;

    const pruned = pruneSelectedCategories({
      selectedCategoryValues,
      tokens: allLoadedTokens,
      ctx: inventoryFilterContext,
      globalFacets,
      tokenFacets,
      categoryCounts,
      getStatusKey: getInventoryStatusKey,
    });

    if (!categoriesEqual(pruned, selectedCategoryValues)) {
      handleSetSelectedCategories(pruned);
    }
  }, [
    allLoadedTokens,
    categoryCounts,
    getInventoryStatusKey,
    globalFacets,
    handleSetSelectedCategories,
    inventoryFilterContext,
    selectedCategoryValues,
    tokenFacets,
  ]);

  const requestAssetSort = useCallback(
    key => {
      const nextSort = {
        key,
        direction:
          assetSort.key === key && assetSort.direction === 'asc'
            ? 'desc'
            : 'asc',
      };
      setAssetSort(nextSort);
      setAssetPage(1);

      const serverSortByKey = {
        expiresAt:
          nextSort.direction === 'asc' ? 'expiration_asc' : 'expiration_desc',
        last_used:
          nextSort.direction === 'asc' ? 'last_used_asc' : 'last_used_desc',
        name: 'name_asc',
      };
      const nextServerSort = serverSortByKey[key];
      if (nextServerSort && typeof _setServerSort === 'function') {
        _setServerSort(nextServerSort);
      }
    },
    [assetSort, _setServerSort]
  );

  const sortedVisibleTokens = useMemo(() => {
    const getTypeLabel = token => {
      const category = categoryByValue[token.category];
      const type = category?.types?.find(t => t.value === token.type);
      return type?.label || token.type || '';
    };
    const getSortValue = token => {
      if (assetSort.key === 'category') {
        return categoryByValue[token.category]?.label || token.category || '';
      }
      if (assetSort.key === 'type') return getTypeLabel(token);
      if (assetSort.key === 'location') return getTokenLocation(token);
      if (assetSort.key === 'owner') return getTokenOwner(token);
      if (assetSort.key === 'contact_group') {
        return resolveContactGroupLabel(
          token,
          contactGroups,
          defaultContactGroupId
        );
      }
      if (assetSort.key === 'last_used') {
        return token.last_used ? new Date(token.last_used).getTime() : 0;
      }
      if (assetSort.key === 'expiresAt') {
        return getDaysUntilExpiration(token.expiresAt);
      }
      if (assetSort.key === 'status') {
        return getDashboardStatusMeta(token.expiresAt).key;
      }
      return token.name || '';
    };

    return visibleTokens.slice().sort((a, b) => {
      const aValue = getSortValue(a);
      const bValue = getSortValue(b);
      const direction = assetSort.direction === 'asc' ? 1 : -1;

      if (typeof aValue === 'number' && typeof bValue === 'number') {
        return (aValue - bValue) * direction;
      }

      return (
        String(aValue).localeCompare(String(bValue), undefined, {
          numeric: true,
          sensitivity: 'base',
        }) * direction
      );
    });
  }, [
    assetSort,
    categoryByValue,
    visibleTokens,
    contactGroups,
    defaultContactGroupId,
  ]);

  const assetPageCount = Math.max(
    1,
    Math.ceil(sortedVisibleTokens.length / assetPageSize)
  );

  useEffect(() => {
    setAssetPage(page => Math.min(Math.max(page, 1), assetPageCount));
  }, [assetPageCount]);

  const paginatedVisibleTokens = useMemo(() => {
    const start = (assetPage - 1) * assetPageSize;
    return sortedVisibleTokens.slice(start, start + assetPageSize);
  }, [assetPage, assetPageSize, sortedVisibleTokens]);

  const selectedVisibleTokenIds = useMemo(() => {
    const visibleIds = new Set(paginatedVisibleTokens.map(token => token.id));
    return selectedTokenIds.filter(id => visibleIds.has(id));
  }, [paginatedVisibleTokens, selectedTokenIds]);

  const isAutomationReminderId = id =>
    isAutomationExpiryReminder(
      tokens.find(token => String(token.id) === String(id))
    );
  const bulkDeleteSummary = (() => {
    const eligible = selectedVisibleTokenIds.filter(
      id => !getCertOpsForToken(id).hasManagedLinks
    );
    const reminders = eligible.filter(id => isAutomationReminderId(id)).length;
    return {
      reminders,
      assets: eligible.length - reminders,
    };
  })();
  const reminderOnlyBulk =
    bulkDeleteSummary.reminders > 0 && bulkDeleteSummary.assets === 0;

  const handleToggleSelectAll = useCallback(
    (checked, pageIds) => {
      if (isViewer) return;
      setSelectedTokenIds(prev => {
        if (checked) {
          return Array.from(new Set([...prev, ...pageIds]));
        }
        const pageSet = new Set(pageIds);
        return prev.filter(id => !pageSet.has(id));
      });
    },
    [isViewer]
  );

  const inventoryBulkActions =
    !isViewer && selectedTokenIds.length > 0 ? (
      <Flex
        mb={4}
        gap={3}
        align={{ base: 'stretch', md: 'center' }}
        justify='space-between'
        direction={{ base: 'column', md: 'row' }}
        p={3}
        bg={bulkActionBarBg}
        border='1px solid'
        borderColor={bulkActionBarBorder}
        borderRadius='md'
      >
        <Text color={text} fontSize='sm'>
          {selectedTokenIds.length} asset(s) selected in total ·{' '}
          {selectedVisibleTokenIds.length} on this page
        </Text>
        <HStack spacing={2} flexWrap='wrap'>
          <Button
            size='xs'
            variant='outline'
            onClick={() => setSelectedTokenIds([])}
          >
            Clear selection
          </Button>
          <Button
            size='xs'
            colorScheme='red'
            variant='outline'
            leftIcon={<FiTrash2 />}
            onClick={() => handleBulkDelete()}
            isDisabled={selectedVisibleTokenIds.length === 0}
          >
            Delete selected on this page
          </Button>
          <Input
            size='xs'
            w='170px'
            placeholder='Section label'
            value={bulkSectionDrafts?.__dashboard || ''}
            onChange={event =>
              setBulkSectionDrafts(prev => ({
                ...prev,
                __dashboard: event.target.value,
              }))
            }
            bg={inputBg}
            borderColor={inputBorder}
          />
          <Button
            size='xs'
            colorScheme='blue'
            variant='outline'
            onClick={() =>
              handleBulkAssignSection(selectedVisibleTokenIds, '__dashboard')
            }
          >
            Assign section
          </Button>
        </HStack>
      </Flex>
    ) : null;

  const loadMoreCategories = useMemo(
    () =>
      TOKEN_CATEGORIES.filter(category => categoryHasMore?.[category.value]),
    [TOKEN_CATEGORIES, categoryHasMore]
  );

  const getAssetTypeLabel = useCallback(
    token => {
      const category = categoryByValue[token?.category];
      const type = category?.types?.find(t => t.value === token?.type);
      return type?.label || token?.type || '-';
    },
    [categoryByValue]
  );

  const getCategoryLabel = useCallback(
    token => categoryByValue[token?.category]?.label || token?.category || '-',
    [categoryByValue]
  );

  const renderAssetPaginationControls = () => (
    <DashboardPagination
      limit={assetPageSize}
      offset={(assetPage - 1) * assetPageSize}
      total={sortedVisibleTokens.length}
      pageSizeOptions={ASSET_PAGE_SIZE_OPTIONS}
      noun='assets'
      onChange={({ limit, offset }) => {
        setAssetPageSize(limit);
        setAssetPage(Math.floor(offset / limit) + 1);
      }}
    />
  );

  const renderDashboardWorkspace = () => (
    <VStack spacing={3} align='stretch' minW={0}>
      <DashboardPanel surface={surface} border={border}>
        <AssetFilters
          panelQueries={panelQueries}
          setPanelQueries={setPanelQueries}
          statusFilter={statusFilter}
          setStatusFilter={setStatusFilter}
          selectedCategories={selectedCategoryValues}
          setSelectedCategories={handleSetSelectedCategories}
          statusFilterOptions={statusFilterOptions}
          categoryFilterOptions={categoryFilterOptions}
          sectionFilterOptions={sectionFilterOptions}
          TOKEN_CATEGORIES={TOKEN_CATEGORIES}
          categoryIcons={categoryIcons}
          onGlobalSearchChange={_setSearchQuery}
          onFilterReset={handleFilterReset}
          onClearAllFilters={handleClearAllFilters}
          onSectionNavigate={inventoryUrl.setSection}
          showRetired={showRetired}
          onToggleShowRetired={setShowRetired}
          retiredCount={retiredLoadedCount}
        />
      </DashboardPanel>

      <DashboardPanel
        title='Assets'
        surface={surface}
        border={border}
        data-tour='token-list'
        style={{
          transition: 'opacity 180ms ease, transform 180ms ease',
          opacity: isRefreshing ? 0.35 : 1,
          transform: isRefreshing ? 'scale(0.995)' : 'scale(1)',
        }}
      >
        <AssetInventoryTable
          workspaceId={workspaceId}
          tokens={paginatedVisibleTokens}
          selectedCategories={selectedCategoryValues}
          sort={assetSort}
          onSort={requestAssetSort}
          selectedIds={selectedTokenIds}
          onToggleSelect={toggleTokenSelection}
          onToggleSelectAll={handleToggleSelectAll}
          bulkActions={inventoryBulkActions}
          onClearFilters={handleClearAllFilters}
          paginationControls={renderAssetPaginationControls()}
          visibleCount={sortedVisibleTokens.length}
          tokensLoading={
            tokensLoading ||
            categoriesPending ||
            Object.values(categoryLoading || {}).some(Boolean)
          }
          allTokensCount={tokens.length}
          sortedVisibleCount={sortedVisibleTokens.length}
          isViewer={isViewer}
          loadMoreCategories={loadMoreCategories}
          fetchTokensForCategory={fetchTokensForCategory}
          categoryLoading={categoryLoading}
          onOpenTokenModal={onOpenTokenModal}
          onOpenRenew={onOpenRenew}
          onDeleteToken={handleRowDeleteOrRetire}
          getAssetTypeLabel={getAssetTypeLabel}
          getCategoryLabel={getCategoryLabel}
          getStatusMeta={getDashboardStatusMeta}
          getTokenLocation={getTokenLocation}
          getTokenOwner={getTokenOwner}
          contactGroups={contactGroups}
          defaultContactGroupId={defaultContactGroupId}
          emptyTextColor={emptyTextColor}
          mutedTextColor={mutedTextColor}
          secondaryTextColor={secondaryTextColor}
          mobileCardBg={mobileCardBg}
          hoverBgColor={hoverBgColor}
        />
      </DashboardPanel>
    </VStack>
  );

  return (
    <Box
      color={pageTextColor}
      minH='100vh'
      bg={pageBg}
      sx={{
        '.chakra-form__label': { color: formLabelColor },
        '.chakra-table th': {
          color: tableHeadColor,
          borderColor: border,
          background: tableHeadBg,
          fontSize: '0.72rem',
          letterSpacing: '0',
          textTransform: 'none',
          paddingTop: '0.55rem',
          paddingBottom: '0.55rem',
        },
        '.chakra-table td': {
          color: tableCellColor,
          borderColor: border,
          paddingTop: '0.55rem',
          paddingBottom: '0.55rem',
        },
        '.chakra-input, .chakra-select, .chakra-textarea': {
          color: fieldTextColor,
        },
        option: {
          background: optionBg,
          color: optionColor,
        },
      }}
    >
      <DashboardShell
        dashboardColors={{
          pageBg,
          surface,
          text,
          muted,
          border,
          inputBg: themeInputBg,
        }}
        currentPath={location.pathname}
        sessionName={sessionName}
        sessionEmail={sessionEmail}
        sessionInitials={sessionInitials}
        dashboardWorkspaces={dashboardWorkspaces}
        dashboardWorkspace={dashboardWorkspace}
        workspaceLabel={workspaceLabel}
        onWorkspaceSelect={handleDashboardWorkspaceSelect}
        dashboardNotifications={dashboardNotifications}
        dashboardUnreadCount={dashboardUnreadCount}
        onNotificationClick={onNotificationClick}
        onMarkAllNotificationsRead={onMarkAllNotificationsRead}
        onLogout={onLogout}
        onAccountClick={handleAccountClick}
        isViewer={isViewer}
        dashboardCanSeeManagerNav={dashboardCanSeeManagerNav}
        isSystemAdmin={isSystemAdmin}
        pageTitle='Asset Inventory'
      >
        <Box px={{ base: 4, lg: 4, '2xl': 5 }} py={{ base: 5, lg: 3 }}>
          {setupNudge}
          {/* Token creation actions (hidden for viewers) */}
          {!isViewer && (
            <>
              <Box
                bg={surface}
                p={{ base: 4, md: 4 }}
                borderRadius='md'
                boxShadow='0 14px 42px rgba(0, 0, 0, 0.18)'
                border='1px solid'
                borderColor={border}
                mb={4}
                overflow='visible'
              >
                <HStack spacing={3} flexWrap='wrap' justify='flex-start'>
                  <Button
                    data-tour='create-token-button'
                    size='sm'
                    colorScheme='blue'
                    leftIcon={<FiPlus />}
                    borderRadius='md'
                    onClick={() => setCreateTokenModalOpen(true)}
                  >
                    Create New Token
                  </Button>
                  <Menu placement='bottom-end' autoSelect={false}>
                    <MenuButton
                      data-tour='export-tokens'
                      as={Button}
                      leftIcon={<Download size={16} />}
                      size='sm'
                      variant='outline'
                      minW='fit-content'
                      maxW={{ base: '100%', sm: 'none' }}
                      whiteSpace='nowrap'
                    >
                      Export tokens
                    </MenuButton>
                    <Portal>
                      <MenuList {...dashboardMenuListProps}>
                        <MenuItem
                          onClick={() => exportTokens('csv')}
                          {...dashboardMenuItemProps}
                        >
                          CSV
                        </MenuItem>
                        <MenuItem
                          onClick={() => exportTokens('xlsx')}
                          {...dashboardMenuItemProps}
                        >
                          XLSX
                        </MenuItem>
                        <MenuItem
                          onClick={() => exportTokens('json')}
                          {...dashboardMenuItemProps}
                        >
                          JSON
                        </MenuItem>
                        <MenuItem
                          onClick={() => exportTokens('yaml')}
                          {...dashboardMenuItemProps}
                        >
                          YAML
                        </MenuItem>
                      </MenuList>
                    </Portal>
                  </Menu>
                  <Button
                    data-tour='endpoint-ssl-monitor'
                    size='sm'
                    colorScheme='blue'
                    variant='outline'
                    leftIcon={<ActivityIcon size={16} />}
                    onClick={onDomainModalOpen}
                    minW='fit-content'
                    aria-label='Endpoint and SSL monitoring'
                  >
                    Endpoint & SSL monitor
                  </Button>
                  <Box data-tour='import-tokens'>
                    <ImportTokensButton label='Import tokens' />
                  </Box>
                </HStack>
              </Box>

              <Modal
                isOpen={isCreateTokenModalOpen}
                onClose={() => setCreateTokenModalOpen(false)}
                size='6xl'
                isCentered
                scrollBehavior='inside'
                motionPreset='none'
              >
                <ModalOverlay {...dashboardModalOverlayProps} />
                <DashboardModalFrame maxW='1100px'>
                  <ModalHeader {...dashboardModalHeaderProps}>
                    <DashboardModalTitle color={dashboardModalTokens.text}>
                      Create New Token
                    </DashboardModalTitle>
                    <DashboardModalDescription>
                      Add a certificate, key, secret, license, or general asset.
                    </DashboardModalDescription>
                  </ModalHeader>
                  <ModalCloseButton {...dashboardModalCloseButtonProps} />
                  <ModalBody {...dashboardModalBodyProps}>
                    <Box pt={0}>
                      <form id={createTokenFormId} onSubmit={onTokenAdd}>
                        <SimpleGrid columns={{ base: 1, md: 4 }} spacing={6}>
                          {/* Name Field */}
                          <FormControl isInvalid={!!formErrors.name} minW={0}>
                            <FormLabel htmlFor='name'>Name *</FormLabel>
                            <Input
                              type='text'
                              id='name'
                              name='name'
                              value={formData.name}
                              onChange={onInputChange}
                              bg={inputBg}
                              borderColor={
                                formErrors.name ? 'red.500' : inputBorder
                              }
                              _placeholder={{ color: placeholderColor }}
                              maxLength={255}
                              aria-required='true'
                              aria-invalid={formErrors.name ? 'true' : 'false'}
                              aria-describedby={
                                formErrors.name ? 'name-error' : undefined
                              }
                            />
                            {formErrors.name && (
                              <FormErrorMessage id='name-error'>
                                {formErrors.name}
                              </FormErrorMessage>
                            )}
                          </FormControl>

                          {/* Category Field */}
                          <FormControl
                            isInvalid={!!formErrors.category}
                            minW={0}
                          >
                            <FormLabel htmlFor='category'>Category *</FormLabel>
                            <Select
                              id='category'
                              name='category'
                              value={formData.category}
                              onChange={onInputChange}
                              bg={inputBg}
                              borderColor={
                                formErrors.category ? 'red.500' : inputBorder
                              }
                              aria-required='true'
                              aria-invalid={
                                formErrors.category ? 'true' : 'false'
                              }
                              aria-describedby={
                                formErrors.category
                                  ? 'category-error'
                                  : undefined
                              }
                            >
                              {TOKEN_CATEGORIES.map(category => (
                                <option
                                  key={category.value}
                                  value={category.value}
                                >
                                  {category.label}
                                </option>
                              ))}
                            </Select>
                            {formErrors.category && (
                              <FormErrorMessage id='category-error'>
                                {formErrors.category}
                              </FormErrorMessage>
                            )}
                          </FormControl>

                          {/* Type Field - Dynamic based on category */}
                          <FormControl isInvalid={!!formErrors.type} minW={0}>
                            <FormLabel htmlFor='type'>Type *</FormLabel>
                            <Select
                              id='type'
                              name='type'
                              value={formData.type}
                              onChange={onInputChange}
                              bg={inputBg}
                              borderColor={
                                formErrors.type ? 'red.500' : inputBorder
                              }
                              aria-required='true'
                              aria-invalid={formErrors.type ? 'true' : 'false'}
                              aria-describedby={
                                formErrors.type ? 'type-error' : undefined
                              }
                            >
                              <option value=''>Select a type</option>
                              {formData.category &&
                                TOKEN_CATEGORIES.find(
                                  cat => cat.value === formData.category
                                )?.types.map(type => (
                                  <option key={type.value} value={type.value}>
                                    {type.label}
                                  </option>
                                ))}
                            </Select>
                            {formErrors.type && (
                              <FormErrorMessage id='type-error'>
                                {formErrors.type}
                              </FormErrorMessage>
                            )}
                          </FormControl>

                          {/* Section Field */}
                          <FormControl minW={0}>
                            <FormLabel htmlFor='section'>Section</FormLabel>
                            <Input
                              type='text'
                              id='section'
                              name='section'
                              value={formData.section}
                              onChange={onInputChange}
                              bg={inputBg}
                              borderColor={inputBorder}
                              placeholder='e.g., prod, AWS, security team'
                              maxLength={255}
                            />
                          </FormControl>

                          {/* Contact group selector - replaces per-token email override */}
                          <FormControl as='fieldset' minW={0} overflow='hidden'>
                            <FormLabel as='legend'>
                              Contact groups (alerts)
                            </FormLabel>
                            <ContactGroupCheckboxGroup
                              contactGroups={contactGroups}
                              value={formData.contact_group_ids}
                              onChange={ids =>
                                setFormData(prev => ({
                                  ...prev,
                                  contact_group_ids: ids,
                                }))
                              }
                              isDisabled={isViewer}
                            />
                            {isViewer ? (
                              <Text fontSize='xs' color={helpTextColor} mt={1}>
                                Only workspace managers and admins can set
                                per-token contact groups.
                              </Text>
                            ) : null}
                          </FormControl>

                          {/* Expiration Date Field */}
                          <FormControl
                            isInvalid={!!formErrors.expiresAt}
                            minW={0}
                          >
                            <FormLabel htmlFor='expiresAt'>
                              Expiration Date
                            </FormLabel>
                            <Input
                              type='date'
                              id='expiresAt'
                              name='expiresAt'
                              value={formData.expiresAt}
                              onChange={onInputChange}
                              bg={inputBg}
                              borderColor={
                                formErrors.expiresAt ? 'red.500' : inputBorder
                              }
                              aria-invalid={
                                formErrors.expiresAt ? 'true' : 'false'
                              }
                              aria-describedby={
                                formErrors.expiresAt
                                  ? 'expiresAt-error'
                                  : undefined
                              }
                            />
                            {formErrors.expiresAt && (
                              <FormErrorMessage id='expiresAt-error'>
                                {formErrors.expiresAt}
                              </FormErrorMessage>
                            )}
                          </FormControl>
                        </SimpleGrid>

                        {/* Category-specific fields */}
                        {formData.category === 'cert' && (
                          <SimpleGrid
                            columns={{ base: 1, md: 3 }}
                            spacing={6}
                            mt={6}
                          >
                            <FormControl isInvalid={!!formErrors.domains}>
                              <FormLabel htmlFor='domains'>
                                Domains (comma-separated)
                              </FormLabel>
                              <Input
                                type='text'
                                id='domains'
                                name='domains'
                                value={formData.domains}
                                onChange={onInputChange}
                                bg={inputBg}
                                borderColor={
                                  formErrors.domains ? 'red.500' : inputBorder
                                }
                                placeholder='example.com, www.example.com'
                                _placeholder={{ color: placeholderColor }}
                                maxLength={500}
                              />
                              {formErrors.domains && (
                                <FormErrorMessage id='domains-error'>
                                  {formErrors.domains}
                                </FormErrorMessage>
                              )}
                            </FormControl>

                            <FormControl>
                              <FormLabel htmlFor='issuer'>Issuer</FormLabel>
                              <Input
                                type='text'
                                id='issuer'
                                name='issuer'
                                value={formData.issuer}
                                onChange={onInputChange}
                                bg={inputBg}
                                borderColor={inputBorder}
                                placeholder={"Let's Encrypt, DigiCert"}
                                _placeholder={{ color: placeholderColor }}
                                maxLength={255}
                              />
                            </FormControl>

                            <FormControl>
                              <FormLabel htmlFor='serial_number'>
                                Serial Number
                              </FormLabel>
                              <Input
                                type='text'
                                id='serial_number'
                                name='serial_number'
                                value={formData.serial_number}
                                onChange={onInputChange}
                                bg={inputBg}
                                borderColor={inputBorder}
                                placeholder='Optional'
                                _placeholder={{ color: placeholderColor }}
                                maxLength={255}
                              />
                            </FormControl>

                            <FormControl>
                              <FormLabel htmlFor='subject'>Subject</FormLabel>
                              <Input
                                type='text'
                                id='subject'
                                name='subject'
                                value={formData.subject}
                                onChange={onInputChange}
                                bg={inputBg}
                                borderColor={inputBorder}
                                placeholder='CN=example.com, O=Example Corp, C=US'
                                _placeholder={{ color: placeholderColor }}
                                maxLength={1000}
                              />
                            </FormControl>

                            <FormControl>
                              <FormLabel htmlFor='renewal_url'>
                                Renewal URL
                              </FormLabel>
                              <Input
                                type='url'
                                id='renewal_url'
                                name='renewal_url'
                                value={formData.renewal_url}
                                onChange={onInputChange}
                                bg={inputBg}
                                borderColor={inputBorder}
                                placeholder='https://provider.com/renew'
                                _placeholder={{ color: placeholderColor }}
                                maxLength={500}
                              />
                            </FormControl>

                            <FormControl>
                              <FormLabel htmlFor='contacts'>
                                Contacts (Key custodian)
                              </FormLabel>
                              {renderContactTagInput(
                                'Who manages this certificate?'
                              )}
                            </FormControl>
                          </SimpleGrid>
                        )}

                        {formData.category === 'key_secret' && (
                          <SimpleGrid
                            columns={{ base: 1, md: 3 }}
                            spacing={6}
                            mt={6}
                          >
                            <FormControl>
                              <FormLabel>Locations</FormLabel>
                              <VStack spacing={2} align='stretch'>
                                {locationEntries.map((location, index) => (
                                  <HStack key={index} spacing={2}>
                                    <Input
                                      type='text'
                                      value={location}
                                      onChange={e =>
                                        updateLocationEntry(
                                          index,
                                          e.target.value
                                        )
                                      }
                                      bg={inputBg}
                                      borderColor={inputBorder}
                                      placeholder='AWS Secrets Manager, /etc/ssl/certs'
                                      _placeholder={{
                                        color: placeholderColor,
                                      }}
                                    />
                                    {locationEntries.length > 1 && (
                                      <IconButton
                                        icon={<FiX />}
                                        onClick={() =>
                                          removeLocationEntry(index)
                                        }
                                        aria-label='Remove location'
                                        size='sm'
                                        colorScheme='red'
                                        variant='ghost'
                                      />
                                    )}
                                  </HStack>
                                ))}
                                <Button
                                  leftIcon={<FiPlus />}
                                  onClick={addLocationEntry}
                                  size='sm'
                                  variant='outline'
                                  alignSelf='flex-start'
                                >
                                  Add Location
                                </Button>
                              </VStack>
                            </FormControl>

                            <FormControl>
                              <FormLabel htmlFor='used_by'>Used By</FormLabel>
                              <Input
                                type='text'
                                id='used_by'
                                name='used_by'
                                value={formData.used_by}
                                onChange={onInputChange}
                                bg={inputBg}
                                borderColor={inputBorder}
                                placeholder='Web server, API service'
                                _placeholder={{ color: placeholderColor }}
                                maxLength={500}
                              />
                            </FormControl>

                            <FormControl>
                              <FormLabel htmlFor='privileges'>
                                Privileges
                              </FormLabel>
                              <Textarea
                                id='privileges'
                                name='privileges'
                                value={formData.privileges}
                                onChange={onInputChange}
                                bg={inputBg}
                                borderColor={inputBorder}
                                placeholder='e.g. read:api, write:registry, secrets:read'
                                _placeholder={{ color: placeholderColor }}
                                rows={3}
                                maxLength={5000}
                              />
                            </FormControl>

                            <FormControl>
                              <FormLabel htmlFor='description'>
                                Description
                              </FormLabel>
                              <Input
                                type='text'
                                id='description'
                                name='description'
                                value={formData.description}
                                onChange={onInputChange}
                                bg={inputBg}
                                borderColor={inputBorder}
                                placeholder='Use case or context for this key/secret'
                                _placeholder={{ color: placeholderColor }}
                                maxLength={10000}
                              />
                            </FormControl>

                            {/* Algorithm and Key Size only for encryption_key and ssh_key */}
                            {(formData.type === 'encryption_key' ||
                              formData.type === 'ssh_key') && (
                              <>
                                <FormControl>
                                  <FormLabel htmlFor='algorithm'>
                                    Algorithm
                                  </FormLabel>
                                  <Input
                                    type='text'
                                    id='algorithm'
                                    name='algorithm'
                                    value={formData.algorithm}
                                    onChange={onInputChange}
                                    bg={inputBg}
                                    borderColor={inputBorder}
                                    placeholder='AES-256, RSA'
                                    _placeholder={{ color: placeholderColor }}
                                    maxLength={100}
                                  />
                                </FormControl>

                                <FormControl isInvalid={!!formErrors.key_size}>
                                  <FormLabel htmlFor='key_size'>
                                    Key Size (bits)
                                  </FormLabel>
                                  <Input
                                    type='number'
                                    id='key_size'
                                    name='key_size'
                                    value={formData.key_size}
                                    onChange={onInputChange}
                                    bg={inputBg}
                                    borderColor={
                                      formErrors.key_size
                                        ? 'red.500'
                                        : inputBorder
                                    }
                                    placeholder='256, 2048'
                                    _placeholder={{ color: placeholderColor }}
                                    min={128}
                                    max={16384}
                                    step={1}
                                  />
                                  {formErrors.key_size && (
                                    <FormErrorMessage id='key_size-error'>
                                      {formErrors.key_size}
                                    </FormErrorMessage>
                                  )}
                                </FormControl>
                              </>
                            )}

                            <FormControl>
                              <FormLabel htmlFor='renewal_url'>
                                Renewal URL
                              </FormLabel>
                              <Input
                                type='url'
                                id='renewal_url'
                                name='renewal_url'
                                value={formData.renewal_url}
                                onChange={onInputChange}
                                bg={inputBg}
                                borderColor={inputBorder}
                                placeholder='https://provider.com/renew'
                                _placeholder={{ color: placeholderColor }}
                                maxLength={500}
                              />
                            </FormControl>

                            <FormControl>
                              <FormLabel htmlFor='contacts'>
                                Contacts (Key custodian)
                              </FormLabel>
                              {renderContactTagInput(
                                'Who manages this key/secret?'
                              )}
                            </FormControl>
                          </SimpleGrid>
                        )}

                        {formData.category === 'license' && (
                          <SimpleGrid
                            columns={{ base: 1, md: 3 }}
                            spacing={6}
                            mt={6}
                          >
                            <FormControl>
                              <FormLabel htmlFor='vendor'>Vendor</FormLabel>
                              <Input
                                type='text'
                                id='vendor'
                                name='vendor'
                                value={formData.vendor}
                                onChange={onInputChange}
                                bg={inputBg}
                                borderColor={inputBorder}
                                placeholder='Microsoft, Adobe'
                                _placeholder={{ color: placeholderColor }}
                                maxLength={255}
                              />
                            </FormControl>

                            <FormControl>
                              <FormLabel htmlFor='license_type'>
                                License Type
                              </FormLabel>
                              <Input
                                type='text'
                                id='license_type'
                                name='license_type'
                                value={formData.license_type}
                                onChange={onInputChange}
                                bg={inputBg}
                                borderColor={inputBorder}
                                placeholder='Perpetual, Subscription'
                                _placeholder={{ color: placeholderColor }}
                                maxLength={100}
                              />
                            </FormControl>

                            <FormControl isInvalid={!!formErrors.cost}>
                              <FormLabel htmlFor='cost'>Cost ($)</FormLabel>
                              <Input
                                type='number'
                                id='cost'
                                name='cost'
                                value={formData.cost}
                                onChange={onInputChange}
                                bg={inputBg}
                                borderColor={
                                  formErrors.cost ? 'red.500' : inputBorder
                                }
                                placeholder='0.00'
                                step='0.01'
                                min='0'
                                max='999999999999.99'
                                _placeholder={{ color: placeholderColor }}
                              />
                              {formErrors.cost && (
                                <FormErrorMessage id='cost-error'>
                                  {formErrors.cost}
                                </FormErrorMessage>
                              )}
                            </FormControl>

                            <FormControl>
                              <FormLabel htmlFor='renewal_url'>
                                Renewal URL
                              </FormLabel>
                              <Input
                                type='url'
                                id='renewal_url'
                                name='renewal_url'
                                value={formData.renewal_url}
                                onChange={onInputChange}
                                bg={inputBg}
                                borderColor={inputBorder}
                                placeholder='https://vendor.com/renew'
                                _placeholder={{ color: placeholderColor }}
                                maxLength={500}
                              />
                            </FormControl>

                            <FormControl>
                              <FormLabel htmlFor='renewal_date'>
                                Renewal Date
                              </FormLabel>
                              <Input
                                type='date'
                                id='renewal_date'
                                name='renewal_date'
                                value={formData.renewal_date}
                                onChange={onInputChange}
                                bg={inputBg}
                                borderColor={inputBorder}
                                placeholder='Optional'
                                _placeholder={{ color: placeholderColor }}
                              />
                            </FormControl>

                            <FormControl>
                              <FormLabel htmlFor='contacts'>Contacts</FormLabel>
                              {renderContactTagInput('Who owns this renewal?')}
                            </FormControl>
                          </SimpleGrid>
                        )}

                        {formData.category === 'general' && (
                          <SimpleGrid
                            columns={{ base: 1, md: 2 }}
                            spacing={6}
                            mt={6}
                          >
                            <FormControl>
                              <FormLabel>Locations</FormLabel>
                              <VStack spacing={2} align='stretch'>
                                {locationEntries.map((location, index) => (
                                  <HStack key={index} spacing={2}>
                                    <Input
                                      type='text'
                                      value={location}
                                      onChange={e =>
                                        updateLocationEntry(
                                          index,
                                          e.target.value
                                        )
                                      }
                                      bg={inputBg}
                                      borderColor={inputBorder}
                                      placeholder='Folder path, cloud location'
                                      _placeholder={{
                                        color: placeholderColor,
                                      }}
                                    />
                                    {locationEntries.length > 1 && (
                                      <IconButton
                                        icon={<FiX />}
                                        onClick={() =>
                                          removeLocationEntry(index)
                                        }
                                        aria-label='Remove location'
                                        size='sm'
                                        colorScheme='red'
                                        variant='ghost'
                                      />
                                    )}
                                  </HStack>
                                ))}
                                <Button
                                  leftIcon={<FiPlus />}
                                  onClick={addLocationEntry}
                                  size='sm'
                                  variant='outline'
                                  alignSelf='flex-start'
                                >
                                  Add Location
                                </Button>
                              </VStack>
                            </FormControl>

                            <FormControl>
                              <FormLabel htmlFor='used_by'>Used By</FormLabel>
                              <Input
                                type='text'
                                id='used_by'
                                name='used_by'
                                value={formData.used_by}
                                onChange={onInputChange}
                                bg={inputBg}
                                borderColor={inputBorder}
                                placeholder='Application, service'
                                _placeholder={{ color: placeholderColor }}
                                maxLength={500}
                              />
                            </FormControl>

                            <FormControl>
                              <FormLabel htmlFor='renewal_url'>
                                Renewal URL
                              </FormLabel>
                              <Input
                                type='url'
                                id='renewal_url'
                                name='renewal_url'
                                value={formData.renewal_url}
                                onChange={onInputChange}
                                bg={inputBg}
                                borderColor={inputBorder}
                                placeholder='https://provider.com/renew'
                                _placeholder={{ color: placeholderColor }}
                                maxLength={500}
                              />
                            </FormControl>

                            <FormControl>
                              <FormLabel htmlFor='contacts'>Contacts</FormLabel>
                              {renderContactTagInput('Who manages this item?')}
                            </FormControl>
                          </SimpleGrid>
                        )}

                        {/* Datalist for workspace contacts suggestions (creation form) */}
                        <datalist id='workspace-contacts-suggestions'>
                          {(Array.isArray(workspaceContacts)
                            ? workspaceContacts
                            : []
                          )
                            .map(c => {
                              const name = [c.first_name, c.last_name]
                                .filter(Boolean)
                                .join(' ')
                                .trim();
                              const phone = (c.phone_e164 || '').trim();
                              const parts = [name, phone].filter(Boolean);
                              const label = parts.join(' - ');
                              return { c, label };
                            })
                            .filter(
                              ({ label }) =>
                                label && !selectedContactLabels.has(label)
                            )
                            .map(({ c, label }) => (
                              <option key={c.id} value={label} />
                            ))}
                        </datalist>

                        {/* Notes field for all categories */}
                        <FormControl mt={6}>
                          <FormLabel htmlFor='notes'>Notes</FormLabel>
                          <CreateTokenNotesField
                            parentNotes={formData.notes}
                            onCommitNotes={commitCreateNotes}
                            submitFlushRef={createTokenNotesFlushRef}
                            inputBg={dashboardModalTokens.inputBg}
                            inputBorder={dashboardModalTokens.inputBorder}
                            placeholderColor={dashboardModalTokens.muted}
                          />
                        </FormControl>
                        {formErrors.submit && (
                          <Alert
                            ref={createTokenErrorRef}
                            tabIndex={-1}
                            status='error'
                            mt={4}
                            role='alert'
                          >
                            <AlertIcon />
                            <AlertDescription>
                              {formErrors.submit}
                            </AlertDescription>
                          </Alert>
                        )}
                      </form>
                    </Box>
                  </ModalBody>
                  <ModalFooter {...dashboardModalFooterProps}>
                    <Flex
                      w='100%'
                      gap={3}
                      justify={{ base: 'stretch', sm: 'flex-end' }}
                      direction={{ base: 'column-reverse', sm: 'row' }}
                    >
                      <Button
                        onClick={() => setCreateTokenModalOpen(false)}
                        minW={{ base: '100%', sm: '104px' }}
                        {...dashboardModalOutlineButtonProps}
                      >
                        Cancel
                      </Button>
                      {canSubmitCreateToken && (
                        <Button
                          type='submit'
                          form={createTokenFormId}
                          disabled={isSubmitting}
                          minW={{ base: '100%', sm: '128px' }}
                          isLoading={isSubmitting}
                          loadingText='Creating...'
                          {...dashboardModalPrimaryButtonProps}
                        >
                          Create Token
                        </Button>
                      )}
                    </Flex>
                  </ModalFooter>
                </DashboardModalFrame>
              </Modal>
            </>
          )}

          {renderDashboardWorkspace()}
        </Box>
      </DashboardShell>

      <EndpointSslMonitorModal
        showDiagnostics={!isViewer}
        isOpen={isDomainModalOpen}
        onClose={onDomainModalClose}
        contactGroups={contactGroups}
        defaultContactGroupId={defaultContactGroupId}
        panelQueries={panelQueries}
        TOKEN_CATEGORIES={TOKEN_CATEGORIES}
        fetchGlobalFacets={fetchGlobalFacets}
        fetchTokensForCategoryReset={fetchTokensForCategoryReset}
      />

      <AlertDialog
        isOpen={bulkDeleteConfirmOpen}
        leastDestructiveRef={bulkDeleteCancelRef}
        onClose={() => !bulkDeleteBusy && setBulkDeleteConfirmOpen(false)}
      >
        <AlertDialogOverlay />
        <AlertDialogContent>
          <AlertDialogHeader>
            {reminderOnlyBulk
              ? 'Remove expiry reminders?'
              : 'Delete selected assets?'}
          </AlertDialogHeader>
          <AlertDialogBody>
            <Text>{selectedVisibleTokenIds.length} selected on this page.</Text>
            <Text mt={2}>
              {
                selectedVisibleTokenIds.filter(
                  id => !getCertOpsForToken(id).hasManagedLinks
                ).length
              }{' '}
              eligible for deletion.{' '}
              {
                selectedVisibleTokenIds.filter(
                  id => getCertOpsForToken(id).hasManagedLinks
                ).length
              }{' '}
              {selectedVisibleTokenIds.filter(
                id => getCertOpsForToken(id).hasManagedLinks
              ).length === 1
                ? 'managed certificate'
                : 'managed certificates'}{' '}
              will be skipped.
            </Text>
            {bulkDeleteSummary.reminders > 0 && (
              <Text mt={2}>
                {reminderOnlyBulk
                  ? 'Only the expiry reminders are removed. This does not revoke the automation tokens. To stop their access, use Revoke in Workspaces > Automation tokens.'
                  : `For ${bulkDeleteSummary.reminders} of them, only the expiry reminder of an automation token is removed. This does not revoke the token.`}
              </Text>
            )}
            {bulkDeleteSummary.assets > 0 && (
              <Text mt={2}>
                Linked endpoint monitors for deleted assets will also be
                deleted.
              </Text>
            )}
          </AlertDialogBody>
          <AlertDialogFooter gap={3}>
            <Button
              ref={bulkDeleteCancelRef}
              onClick={() => setBulkDeleteConfirmOpen(false)}
              isDisabled={bulkDeleteBusy}
            >
              Cancel
            </Button>
            <Button
              colorScheme='red'
              isLoading={bulkDeleteBusy}
              onClick={() => handleBulkDelete(true)}
            >
              {reminderOnlyBulk ? 'Remove reminders' : 'Delete eligible assets'}
            </Button>
          </AlertDialogFooter>
        </AlertDialogContent>
      </AlertDialog>

      <RetireCertificateModal
        isOpen={isRetireModalOpen}
        onClose={onRetireModalClose}
        token={retireTarget?.token}
        certificate={retireTarget?.certificate}
        certificates={retireTarget?.certificates}
        workspaceId={workspaceId}
        onRetire={handleRetireConfirm}
      />
    </Box>
  );
}
function ImportTokensButton({ label = 'Import' }) {
  const { isOpen, onOpen, onClose } = useDisclosure();
  const [searchParams, setSearchParams] = useSearchParams();
  const [openRequest, setOpenRequest] = useState(null);
  const [_created, setCreated] = useState([]);

  const handleOpenRequestHandled = useCallback(() => {
    setOpenRequest(null);
  }, []);

  useEffect(() => {
    const KNOWN_IMPORT_PROVIDERS = [
      'file',
      'vault',
      'gitlab',
      'github',
      'aws',
      'azure',
      'azure-ad',
      'gcp',
    ];
    const provider = searchParams.get('import');
    if (!provider) return;
    if (KNOWN_IMPORT_PROVIDERS.includes(provider)) {
      const autoSyncManage = searchParams.get('autoSyncManage') === '1';
      const autoSyncConfigId = autoSyncManage
        ? searchParams.get('autoSyncConfigId')
        : null;
      setOpenRequest({
        provider,
        integrationSubTab: autoSyncManage ? 'manage' : 'scan',
        ...(autoSyncConfigId ? { autoSyncConfigId } : {}),
      });
      onOpen();
    }
    const next = new URLSearchParams(searchParams);
    next.delete('import');
    next.delete('autoSyncManage');
    next.delete('autoSyncConfigId');
    setSearchParams(next, { replace: true });
  }, [searchParams, onOpen, setSearchParams]);

  useEffect(() => {
    const handleOpenImport = () => onOpen();
    window.addEventListener('tt:open-import-tokens', handleOpenImport);
    return () => {
      window.removeEventListener('tt:open-import-tokens', handleOpenImport);
    };
  }, [onOpen]);

  const onImported = (newOnes, deletedCount = 0) => {
    try {
      if ((Array.isArray(newOnes) && newOnes.length > 0) || deletedCount > 0) {
        // Broadcast event so parent can refresh facets
        window.dispatchEvent(new CustomEvent('tt:tokens-imported'));
        // Also notify dashboard listeners to trigger a reload from backend
        window.dispatchEvent(new CustomEvent('tt:tokens-updated'));
        setCreated(newOnes);
      }
    } catch (_) {}
  };
  return (
    <>
      <Button
        onClick={onOpen}
        colorScheme='purple'
        variant='outline'
        size='sm'
        minW='fit-content'
        maxW={{ base: '100%', sm: 'none' }}
        whiteSpace='nowrap'
      >
        {label}
      </Button>
      <ImportTokensModal
        isOpen={isOpen}
        onClose={() => {
          setOpenRequest(null);
          onClose();
        }}
        openRequest={openRequest}
        onOpenRequestHandled={handleOpenRequestHandled}
        onImported={onImported}
      />
    </>
  );
}

export default App;
