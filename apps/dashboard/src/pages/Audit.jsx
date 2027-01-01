import { useEffect, useState, useCallback, useMemo } from 'react';
import { useNavigate, useLocation } from 'react-router';
import {
  Box,
  Text,
  Flex,
  HStack,
  VStack,
  Table,
  Thead,
  Tbody,
  Tr,
  Th,
  Td,
  Badge,
  Select,
  Input,
  InputGroup,
  InputLeftElement,
  Button,
  IconButton,
  Tooltip,
  useColorModeValue,
} from '@chakra-ui/react';
import {
  FiBriefcase,
  FiChevronDown,
  FiChevronRight,
  FiChevronUp,
  FiDownload,
  FiRefreshCw,
  FiSearch,
  FiUser,
} from 'react-icons/fi';
import DashboardShell from '../components/DashboardShell';
import { useDashboardShellProps } from '../hooks/useDashboardShellProps';
import SEO from '../components/SEO.jsx';
import { useDashboardTheme } from '../hooks/useDashboardTheme';
import TruncatedText from '../components/TruncatedText';
import {
  DashboardState,
  DashboardErrorAlert,
} from '../components/DashboardPrimitives';
import apiClient, {
  API_ENDPOINTS,
  alertAPI,
  workspaceAPI,
} from '../utils/apiClient';
import { useWorkspace } from '../utils/WorkspaceContext.jsx';
import { useCertOpsAgents } from '../components/certops/useCertOpsAgents.js';
import {
  formatAgentAuditParts,
  indexAgentsByAnyId,
} from '../components/certops/certopsAgentLabel.js';
import { displayDayTime } from '../utils/displayDates.js';

function _download(filename, text, type = 'text/plain') {
  const element = document.createElement('a');
  const file = new Blob([text], { type });
  element.href = URL.createObjectURL(file);
  element.download = filename;
  document.body.appendChild(element);
  element.click();
  document.body.removeChild(element);
}

function formatDateTime(dateString) {
  return (
    displayDayTime(dateString, { seconds: true }) || String(dateString || '')
  );
}

const AUDIT_FILTER_VALUE_RE = /^\d{4}-\d{2}-\d{2}(?:T\d{2}:\d{2})?$/;
const AUDIT_DATE_ONLY_RE = /^\d{4}-\d{2}-\d{2}$/;

function dateInputToAuditDateParam(value, boundary = 'start') {
  if (!value || !AUDIT_FILTER_VALUE_RE.test(value)) return null;

  if (AUDIT_DATE_ONLY_RE.test(value)) {
    const localDate =
      boundary === 'end'
        ? new Date(`${value}T23:59:59.999`)
        : new Date(`${value}T00:00:00`);
    if (Number.isNaN(localDate.getTime())) return null;
    return localDate.toISOString();
  }

  const normalized = value.length === 16 ? `${value}:00` : value;
  const date = new Date(normalized);
  if (Number.isNaN(date.getTime())) return null;
  return date.toISOString();
}

// Suggestions for the exact-action filter. Operators can also enter any action name.
const ALL_ACTION_TYPES = [
  // Authentication
  'LOGIN_SUCCESS',
  'LOGIN_FAILED',
  'LOGIN_SUCCESS_2FA',
  'MEMBERSHIP_SYNCED_FROM_SSO',
  'LOGOUT',
  'PASSWORD_CHANGED',
  'PASSWORD_RESET_REQUESTED',
  'PASSWORD_RESET_COMPLETED',
  'EMAIL_VERIFIED',
  'EMAIL_VERIFICATION_SENT',
  'EMAIL_VERIFICATION_RESENT',
  'EMAIL_VERIFICATION_FAILED',
  'TWO_FACTOR_ENABLED',
  'TWO_FACTOR_DISABLED',
  // Token operations
  'TOKEN_CREATED',
  'TOKEN_UPDATED',
  'TOKEN_DELETED',
  'TOKEN_IMPORTED',
  'TOKENS_IMPORTED',
  'TOKENS_TRANSFERRED_BETWEEN_WORKSPACES',
  'TOKENS_REASSIGNED_CONTACT_GROUP',
  'AUTOMATION_TOKEN_CREATED',
  'AUTOMATION_TOKEN_REVOKED',
  'AUTOMATION_RENEWAL_PREVIEWED',
  'AUTOMATION_RENEWAL_REQUESTED',
  // CertOps machine tokens, jobs, and inventory
  'CERTOPS_API_TOKEN_CREATED',
  'CERTOPS_API_TOKEN_REVOKED',
  'CERTOPS_ISSUER_CREATED',
  'CERTOPS_ISSUER_PREFLIGHT_DISPATCHED',
  'CERTOPS_ISSUER_KEY_CONFIRMED',
  'CERTOPS_ENROLLMENT_CREATED',
  'CERTOPS_ENROLLMENT_RECONCILE_PROPOSED',
  'CERTOPS_ENROLLMENT_CANCELLED',
  'CERTOPS_ENROLLMENT_ABANDONED',
  'CERTOPS_AGENT_LOG_REJECTED',
  'CERTOPS_AGENT_ALERT_SETTINGS_UPDATED',
  'CERTOPS_DIAGNOSTIC_AGENT_BOOTSTRAPPED',
  'CERTOPS_RENEWAL_PROFILE_CREATED',
  'CERTOPS_JOB_CREATED_MANUAL',
  'CERTOPS_JOB_CREATED_AUTOMATIC',
  'CERTOPS_JOB_FAILED',
  'CERTOPS_CERTIFICATE_REGISTERED',
  'CERTOPS_CERTIFICATE_IMPORTED',
  'CERTOPS_CERTIFICATE_ISSUED',
  'CERTOPS_CERTIFICATE_ISSUANCE_UNRECONCILED',
  'CERTOPS_CERTIFICATE_RENEWAL_UNRECONCILED',
  'CERTOPS_CERTIFICATE_RETIRED',
  'CERTOPS_KEY_MATERIAL_REJECTED',
  'CERTOPS_EVIDENCE_REJECTED',
  'CERTOPS_EVIDENCE_ACCEPTED',
  'CERTOPS_EXECUTOR_EVENT_ACCEPTED',
  'CERTOPS_GENERIC_SECRET_REDACTION_APPLIED',
  'CERTOPS_ISSUER_REVOCATION_RECONFIRMED',
  'CERTOPS_ISSUER_REVOCATION_VERIFIED',
  'CERTOPS_JOB_APPROVAL_GRANTED',
  'CERTOPS_JOB_SOLO_CONFIRMED',
  'CERTOPS_JOB_APPROVAL_REJECTED',
  'CERTOPS_JOB_CANCELLED',
  'CERTOPS_AGENT_BOOTSTRAP_TOKEN_CREATED',
  'CERTOPS_AGENT_BOOTSTRAP_TOKEN_REVOKED',
  'CERTOPS_AGENT_REGISTERED',
  'CERTOPS_AGENT_CAPABILITIES_CHANGED',
  'CERTOPS_AGENT_RETIRED',
  'CERTOPS_RENEWAL_PROFILE_DERIVED',
  'CERTOPS_RENEWAL_PROFILE_DERIVATION_DECLINED',
  'CERTOPS_RENEWAL_PROFILE_UPDATED',
  'CERTOPS_RENEWAL_PROFILE_DETACHED',
  'CERTOPS_MANAGEMENT_STARTED',
  'CERTOPS_MANAGEMENT_STOPPED',
  'CERTOPS_WINDOWS_STORE_REASSOCIATED',
  'CERTOPS_WINDOWS_IIS_UPDATE_ENABLED',
  'CERTOPS_WINDOWS_IIS_UPDATE_DISABLED',
  'CERTOPS_WORKSPACE_PAUSED',
  'CERTOPS_WORKSPACE_RESUMED',
  'CERTOPS_CONTROLLER_PROVISION_INTENT_CREATED',
  'CERTOPS_CONTROLLER_OBSERVATION_ACCEPTED',
  'CERTOPS_SIGNING_KEY_ROTATION_STARTED',
  'CERTOPS_SIGNING_KEY_ROTATION_COMPLETED',
  // CertOps trust anchors
  'CERTOPS_TRUST_ANCHOR_APPROVED',
  'CERTOPS_TRUST_ANCHOR_RETIRED',
  'CERTOPS_TRUST_DISTRIBUTE_JOB_CREATED',
  'CERTOPS_TRUST_REVOKE_JOB_CREATED',
  'CERTOPS_TRUST_ANCHOR_DISTRIBUTED',
  'CERTOPS_TRUST_ANCHOR_REVOKED',
  'CERTOPS_TRUST_REFERENCE_RELEASED',
  // Operator connections
  'OPERATOR_CONNECTION_INITIALIZED',
  'OPERATOR_READ_ACTIVITY',
  // Alert operations
  'ALERT_QUEUED',
  'ALERT_SENT',
  'ALERT_SEND_FAILED',
  'ALERT_NOT_QUEUED_NO_CHANNEL',
  'ALERT_CHANNELS_UPDATED',
  'ALERT_MANUAL_RETRY',
  'ALERT_PARTIAL_SUCCESS',
  'ALERT_BLOCKED_MAX_ATTEMPTS',
  'ALERT_BLOCKED_WHATSAPP_ERROR',
  'ALERT_RETRY_SCHEDULED',
  'ALERTS_BULK_REQUEUED',
  // Settings
  'ALERT_PREFS_UPDATED',
  'WORKSPACE_ALERT_SETTINGS_UPDATED',
  // Plan changes
  // Workspace operations
  'WORKSPACE_CREATED',
  'WORKSPACE_RENAMED',
  'WORKSPACE_DELETED',
  'WORKSPACE_MEMBERSHIP_ACCEPTED',
  // Member management
  'WORKSPACE_ADMIN_RECOVERED',
  'MEMBER_INVITED_OR_UPDATED',
  'MEMBER_ROLE_CHANGED',
  'MEMBER_REMOVED',
  'INVITE_EMAIL_SENT',
  'INVITATION_CANCELLED',
  // Contact management
  'WORKSPACE_CONTACT_CREATED',
  'WORKSPACE_CONTACT_UPDATED',
  'WORKSPACE_CONTACT_DELETED',
  // Integrations
  'INTEGRATION_SCAN',
  'INTEGRATION_DETECT_REGIONS',
  'AUTO_SYNC_CREATED',
  'AUTO_SYNC_UPDATED',
  'AUTO_SYNC_DELETED',
  'AUTO_SYNC_TRIGGERED',
  'AUTO_SYNC_COMPLETED',
  'AUTO_SYNC_FAILED',
  // WhatsApp
  'WHATSAPP_TEST_SENT',
  'WHATSAPP_TEST_FAILED',
  'WHATSAPP_TEST_SENT_TEMPLATE',
  'WHATSAPP_TEST_FAILED_TEMPLATE',
  'WHATSAPP_TEST_ERROR',
  'WHATSAPP_TEST_RATE_LIMITED',
  // Limits
  'LIMIT_WARNING_SENT',
  'LIMIT_REMINDER_SENT',
  'CHANNEL_LIMIT_WARNING_SENT',
  'CHANNEL_LIMIT_REACHED_SENT',
  // Domain monitors
  'DOMAIN_MONITOR_CREATED',
  'DOMAIN_MONITOR_UPDATED',
  'DOMAIN_MONITOR_DELETED',
  'DOMAIN_MONITOR_HEALTH_CHECK',
  // Domain checker (subfinder)
  'DOMAIN_CHECKER_LOOKUP',
  'DOMAIN_CHECKER_IMPORT',
  // Digests
  'WEEKLY_DIGEST_SENT',
].sort();

/** Fixed column shares so the audit table uses the full width evenly. */
const AUDIT_TABLE_COLUMN_WIDTHS = {
  time: '15%',
  action: '17%',
  user: '16%',
  workspace: '17%',
  metadata: '35%',
};

const AUDIT_PAGE_SIZE_OPTIONS = [5, 10, 20, 50, 100];
const AUDIT_CONTROL_HEIGHT = '32px';

function getAuditEventKey(ev) {
  return String(ev?.id ?? `${ev?.action || 'event'}-${ev?.occurred_at || ''}`);
}

function getAuthenticationLabels({ action, metadata = {} }) {
  const md = metadata || {};
  const login = action === 'LOGIN_SUCCESS' || action === 'LOGIN_SUCCESS_2FA';
  const methods = login
    ? {
        local: 'Password',
        password: 'Password',
        google: 'Google sign-in',
        oidc: 'OIDC SSO',
        saml: 'SAML SSO',
        sso: 'SSO',
      }
    : {
        workspace_automation_token: 'Workspace automation token',
        internal_worker_token: 'Internal worker token',
        user_session: 'User session',
      };
  const transports = { http_api: 'HTTP API', browser_sso: 'Browser SSO flow' };
  const methodKey = login ? md.method : md.auth_method;
  let method = Object.hasOwn(methods, methodKey) ? methods[methodKey] : '';
  if (login && !method) method = 'Unknown';
  if (login && (md.factor === 'totp' || md.secondFactor === 'totp'))
    method += ' + TOTP';
  if (
    !login &&
    !method &&
    md.automation_token_id &&
    [
      'INTEGRATION_SCAN',
      'TOKEN_IMPORTED',
      'TOKENS_IMPORTED',
      'TOKEN_UPDATED',
      'TOKEN_DELETED',
      'AUTOMATION_RENEWAL_PREVIEWED',
      'AUTOMATION_RENEWAL_REQUESTED',
    ].includes(action)
  )
    method = methods.workspace_automation_token;
  const transport = Object.hasOwn(transports, md.auth_transport)
    ? transports[md.auth_transport]
    : '';
  return { method, transport };
}

/** Keep full action names readable within fixed-width cells and mobile cards. */
function AuditActionBadge({ event }) {
  const label = String(event.action || '');
  const { method, transport } = getAuthenticationLabels(event);
  return (
    <Box minW={0}>
      <Tooltip label={label} hasArrow placement='top' openDelay={300}>
        <Badge
          colorScheme='blue'
          variant='subtle'
          display='inline-block'
          maxW='100%'
          minW={0}
          whiteSpace='normal'
          overflowWrap='anywhere'
          textAlign='left'
          title={label}
        >
          {label
            .split('_')
            .flatMap((part, index) =>
              index ? ['_', <wbr key={index} />, part] : [part]
            )}
        </Badge>
      </Tooltip>
      {method && (
        <Text fontSize='xs' mt={1} overflowWrap='anywhere'>
          Authentication: {method}
          {transport && ` (${transport})`}
        </Text>
      )}
    </Box>
  );
}

export default function Audit({ session, onLogout, onAccountClick }) {
  const navigate = useNavigate();
  const location = useLocation();
  const theme = useDashboardTheme();
  const { pageBg, surface, text, muted, border, inputBg, dashboard } = theme;
  const strongBorder = dashboard.border.strong;
  const secondaryText = dashboard.text.secondary;
  const panelHoverBg = dashboard.bg.panelHover;
  const accentColor = dashboard.accent.primary;
  const tableHeaderBg = useColorModeValue('gray.50', 'rgba(8, 13, 22, 0.84)');
  const tableCellColor = useColorModeValue(
    'gray.800',
    'rgba(226, 232, 240, 0.94)'
  );
  const fieldTextColor = useColorModeValue(
    'gray.900',
    'rgba(248, 250, 252, 0.96)'
  );
  const optionBg = useColorModeValue('white', '#0f172a');
  const optionColor = useColorModeValue('gray.900', 'white');
  const searchIconColor = useColorModeValue(
    'var(--chakra-colors-gray-500)',
    'rgba(148, 163, 184, 0.86)'
  );
  const dateInputColorScheme = useColorModeValue('light', 'dark');
  const datePickerIconFilter = useColorModeValue(
    'none',
    'brightness(0) invert(1)'
  );
  const paginationControlColor = useColorModeValue(
    'gray.600',
    'rgba(203, 213, 225, 0.9)'
  );
  const paginationPageBg = useColorModeValue(
    'blue.50',
    'rgba(37, 99, 235, 0.18)'
  );
  const paginationPageColor = useColorModeValue('blue.700', 'white');
  const paginationPageBorder = useColorModeValue(
    'blue.200',
    'rgba(59, 130, 246, 0.38)'
  );
  const mobileCardBg = useColorModeValue('white', 'rgba(13, 19, 26, 0.78)');
  const mobileDetailBg = useColorModeValue('gray.50', 'rgba(8, 13, 22, 0.58)');
  const mobileSubtleBorder = useColorModeValue(
    'gray.200',
    'rgba(148, 163, 184, 0.16)'
  );
  const mobileAccentBg = useColorModeValue(
    'blue.50',
    'rgba(147, 197, 253, 0.1)'
  );
  const mobileAccentBorder = useColorModeValue(
    'blue.200',
    'rgba(147, 197, 253, 0.34)'
  );
  const [events, setEvents] = useState([]);
  const [loading, setLoading] = useState(false);
  const [hasMore, setHasMore] = useState(true);
  const [error, setError] = useState('');
  const [query, setQuery] = useState(() => {
    try {
      return new URLSearchParams(location.search).get('q') || '';
    } catch (_) {
      return '';
    }
  });
  const [actionFilter, setActionFilter] = useState('');
  const [actionInput, setActionInput] = useState('');
  const [dateFrom, setDateFrom] = useState('');
  const [dateTo, setDateTo] = useState('');
  const [auditPage, setAuditPage] = useState(1);
  const [auditPageSize, setAuditPageSize] = useState(10);
  const [expandedEventIds, setExpandedEventIds] = useState(() => new Set());
  // Deep links like /audit?q=<jobId> (CertOps "View audit log") target job /
  // machine-token events that do not appear under "My actions". Prefer workspace
  // scope whenever the URL carries a search query so the first fetch is useful.
  const [scope, setScope] = useState(() => {
    try {
      const urlQuery = new URLSearchParams(location.search).get('q');
      if (urlQuery) {
        try {
          localStorage.setItem('tt_audit_scope', 'workspace');
        } catch (_) {
          /* ignore */
        }
        return 'workspace';
      }
      return localStorage.getItem('tt_audit_scope') || 'user';
    } catch (_) {
      return 'user';
    }
  }); // 'workspace' | 'organization' | 'user'
  const [workspaces, setWorkspaces] = useState([]);
  const [isManagerOrAdminAny, setIsManagerOrAdminAny] = useState(false);
  const [hasWorkspaceManagerRole, setHasWorkspaceManagerRole] = useState(false);
  const [isAdminAny, setIsAdminAny] = useState(false);
  const [isAdminOrg, setIsAdminOrg] = useState(false);
  const { workspaceId } = useWorkspace();
  const { agents: certOpsAgents } = useCertOpsAgents();
  const certOpsAgentsById = useMemo(
    () => indexAgentsByAnyId(certOpsAgents),
    [certOpsAgents]
  );
  const [auditWorkspaceId, setAuditWorkspaceId] = useState('');
  const [authorized, setAuthorized] = useState(null);
  const [_rolesLoaded, setRolesLoaded] = useState(false);

  const isSystemAdmin = session?.isAdmin === true;
  const canViewOrganizationAudit = isSystemAdmin || (isAdminAny && isAdminOrg);

  const load = useCallback(
    async (pageToLoad = 1) => {
      if (authorized === false) return;
      try {
        setLoading(true);
        setError('');
        const viewerOnly = !isManagerOrAdminAny && !isSystemAdmin;
        // Core: block viewers (no backend calls)
        if (viewerOnly) {
          setEvents([]);
          setHasMore(false);
          return;
        }
        // Core: non-admins cannot view organization scope
        let effectiveScope = scope;
        if (!canViewOrganizationAudit && effectiveScope === 'organization') {
          effectiveScope = 'workspace';
        }
        const effectiveWorkspaceId = auditWorkspaceId || workspaceId || null;
        const page = Math.max(1, pageToLoad);
        const pageLimit = auditPageSize + 1;
        const currentOffset = (page - 1) * auditPageSize;
        const since = dateInputToAuditDateParam(dateFrom);
        const until = dateInputToAuditDateParam(dateTo, 'end');
        const eventsData = await alertAPI.getAuditEvents(
          pageLimit,
          currentOffset,
          {
            scope: effectiveScope,
            workspaceId: effectiveWorkspaceId,
            action: actionFilter || null,
            query: query || null,
            since,
            until,
          }
        );

        const newEvents = Array.isArray(eventsData) ? eventsData : [];
        setEvents(newEvents.slice(0, auditPageSize));
        setHasMore(newEvents.length > auditPageSize);
      } catch (e) {
        setError('Failed to load audit events');
      } finally {
        setLoading(false);
      }
    },
    [
      authorized,
      auditPageSize,
      scope,
      workspaceId,
      auditWorkspaceId,
      isManagerOrAdminAny,
      actionFilter,
      isSystemAdmin,
      canViewOrganizationAudit,
      query,
      dateFrom,
      dateTo,
    ]
  );

  useEffect(() => {
    load(auditPage);
  }, [load, auditPage]);

  // Keep query in sync with the URL when navigating between /audit?q=... links
  // (e.g. from CertOps evidence timeline entries) while the component stays mounted.
  // Intentionally omits `query` from deps: this effect must only react to
  // external URL changes, not to the user typing in the search box (which
  // updates `query` but never pushes to the URL), or it would revert typed input.
  useEffect(() => {
    try {
      const nextQuery = new URLSearchParams(location.search).get('q') || '';
      if (nextQuery !== query) {
        setQuery(nextQuery);
        setAuditPage(1);
        // URL-driven job/search deep links need workspace scope; "My actions"
        // hides machine-token CertOps executor/evidence rows for the job id.
        if (nextQuery) {
          setScope(prev => {
            if (prev === 'workspace' || prev === 'organization') return prev;
            try {
              localStorage.setItem('tt_audit_scope', 'workspace');
            } catch (_) {
              /* ignore */
            }
            return 'workspace';
          });
        }
      }
    } catch (_) {
      // ignore malformed search string
    }
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, [location.search]);

  // Redirect viewers (no manager/admin role) only when we have workspaces; avoid redirect when list empty (e.g. bootstrap admin)
  useEffect(() => {
    if (
      _rolesLoaded &&
      workspaces.length > 0 &&
      !isManagerOrAdminAny &&
      !isSystemAdmin
    ) {
      try {
        navigate('/dashboard', { replace: true });
      } catch (_) {}
    }
  }, [
    _rolesLoaded,
    workspaces.length,
    isManagerOrAdminAny,
    isSystemAdmin,
    navigate,
  ]);

  // Load accessible workspaces for scope selector (managers/admins only)
  useEffect(() => {
    (async () => {
      try {
        const ws = await workspaceAPI.list(100, 0);
        const items = ws?.items || [];
        setWorkspaces(items);
        const roles = items.map(w => String(w.role || '').toLowerCase());
        const hasAdmin = roles.includes('admin');
        const hasMgrRole = roles.includes('workspace_manager');
        const hasMgr = hasAdmin || hasMgrRole;
        setIsAdminAny(hasAdmin);
        setIsManagerOrAdminAny(hasMgr);
        setHasWorkspaceManagerRole(hasMgrRole);
        const adminOrg = items.some(
          w => !w.is_personal && String(w.role || '').toLowerCase() === 'admin'
        );
        setIsAdminOrg(adminOrg);
        setRolesLoaded(true);
        // Seed local selection once from context or first item
        if (!auditWorkspaceId) {
          const initial = workspaceId || items[0]?.id || '';
          setAuditWorkspaceId(initial);
        }
      } catch (_) {
        setWorkspaces([]);
        setIsManagerOrAdminAny(false);
        setIsAdminAny(false);
        setRolesLoaded(true);
      }
    })();
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, [workspaceId]);

  // Authorization gate per rules
  useEffect(() => {
    let cancelled = false;
    (async () => {
      try {
        const _planRes = await apiClient
          .get(API_ENDPOINTS.ACCOUNT_PLAN)
          .catch(() => ({ data: { plan: 'oss' } }));
        if (cancelled) return;
        const ws = await workspaceAPI.list(100, 0).catch(() => ({ items: [] }));
        const items = ws?.items || [];
        const roles = items.map(w => String(w.role || '').toLowerCase());
        const adminAny = roles.includes('admin');
        // Core: authorize by role. When list empty allow access (bootstrap admin / list not loaded yet).
        const managerAny = adminAny || roles.includes('workspace_manager');
        const allow = isSystemAdmin || (items.length === 0 ? true : managerAny);
        setAuthorized(allow);
        if (!allow) {
          try {
            navigate('/dashboard', { replace: true });
          } catch (_) {}
        }
      } catch (_) {
        setAuthorized(isSystemAdmin);
        if (!isSystemAdmin) {
          try {
            navigate('/dashboard', { replace: true });
          } catch (_) {}
        }
      }
    })();
    return () => {
      cancelled = true;
    };
  }, [navigate, isSystemAdmin]);

  // Both action filtering and search are now handled by backend, so no client-side filtering needed
  // Events from backend are already filtered based on actionFilter and query parameters
  const filtered = events.filter(
    ev => ev.action !== 'ACCOUNT_DELETION_FEEDBACK'
  );

  function applyActionFilter(value) {
    const action = value.trim();
    setActionInput(action);
    if (action === actionFilter) return;
    setAuditPage(1);
    setActionFilter(action);
  }

  function toTitle(v) {
    return String(v || '')
      .replace(/_/g, ' ')
      .replace(/\b\w/g, c => c.toUpperCase());
  }

  function boolLabel(v) {
    return v ? 'Enabled' : 'Disabled';
  }

  function formatArrayValue(values, limit = 5) {
    if (!Array.isArray(values) || values.length === 0) return 'none';
    return values
      .slice(0, limit)
      .map(v => String(v))
      .join(', ');
  }

  function formatWorkspaceSettingsMetadata(ev) {
    try {
      const md = ev?.metadata || {};
      const parts = [];
      if (Array.isArray(md.changed) && md.changed.length > 0) {
        const labelMap = {
          alert_thresholds: 'Thresholds',
          webhook_urls: 'Webhooks',
          email_alerts_enabled: 'Email alerts',
          slack_alerts_enabled: 'Slack alerts',
          webhooks_alerts_enabled: 'Webhook alerts',
          contact_groups: 'Contact groups',
          default_contact_group_id: 'Default contact group',
        };
        const labels = md.changed.map(k => labelMap[k] || toTitle(k));
        parts.push(`Changed: ${labels.join(', ')}`);
      }
      if (md.contact_groups_changes) {
        parts.push(String(md.contact_groups_changes));
      } else if (md.contact_groups_from || md.contact_groups_to) {
        // Legacy format support
        const from = String(md.contact_groups_from || '').trim();
        const to = String(md.contact_groups_to || '').trim();
        parts.push(`Contact groups: ${from || '(none)'} -> ${to || '(none)'}`);
      }
      return parts.join(' | ') || JSON.stringify(md);
    } catch (_) {
      return ev?.metadata ? JSON.stringify(ev.metadata) : '';
    }
  }

  function formatUserPrefsMetadata(ev) {
    try {
      const md = ev?.metadata || {};
      const ch = md.changed || {};
      const parts = [];
      if (ch.alert_thresholds) {
        const b = Array.isArray(ch.alert_thresholds.before)
          ? ch.alert_thresholds.before.join(',')
          : ch.alert_thresholds.before == null
            ? '(none)'
            : String(ch.alert_thresholds.before);
        const a = Array.isArray(ch.alert_thresholds.after)
          ? ch.alert_thresholds.after.join(',')
          : ch.alert_thresholds.after == null
            ? '(none)'
            : String(ch.alert_thresholds.after);
        parts.push(`Thresholds: ${b} -> ${a}`);
      }
      if (ch.email_alerts_enabled) {
        parts.push(
          `Email alerts: ${boolLabel(ch.email_alerts_enabled.before)} -> ${boolLabel(ch.email_alerts_enabled.after)}`
        );
      }
      if (ch.slack_alerts_enabled) {
        parts.push(
          `Slack alerts: ${boolLabel(ch.slack_alerts_enabled.before)} -> ${boolLabel(ch.slack_alerts_enabled.after)}`
        );
      }
      if (ch.webhooks_alerts_enabled) {
        parts.push(
          `Webhook alerts: ${boolLabel(ch.webhooks_alerts_enabled.before)} -> ${boolLabel(ch.webhooks_alerts_enabled.after)}`
        );
      }
      if (ch.webhook_urls) {
        const urls = arr =>
          Array.isArray(arr)
            ? Array.from(
                new Set(
                  arr.map(x => String(x?.url || '').trim()).filter(Boolean)
                )
              ).join(', ')
            : '';
        const b = urls(ch.webhook_urls.before) || '(none)';
        const a = urls(ch.webhook_urls.after) || '(none)';
        parts.push(`Webhooks: ${b} -> ${a}`);
      }
      return (
        parts.join(' | ') || (ev?.metadata ? JSON.stringify(ev.metadata) : '')
      );
    } catch (_) {
      return ev?.metadata ? JSON.stringify(ev.metadata) : '';
    }
  }

  function formatTokenMetadata(ev) {
    try {
      const md = ev?.metadata || {};
      const parts = [];
      if (md.name) parts.push(`Name: ${md.name}`);
      if (
        ev.action === 'TOKEN_DELETED' &&
        typeof md.reason === 'string' &&
        md.reason
      )
        parts.push(`Reason: ${md.reason}`);
      if (md.token_name) parts.push(`Token: ${md.token_name}`);
      if (md.old_name && md.new_name)
        parts.push(`Renamed: ${md.old_name} -> ${md.new_name}`);
      if (md.expiry_date)
        parts.push(`Expiry: ${formatDateTime(md.expiry_date)}`);
      if (md.old_expiry && md.new_expiry)
        parts.push(
          `Expiry changed: ${formatDateTime(md.old_expiry)} -> ${formatDateTime(md.new_expiry)}`
        );
      if (md.category) parts.push(`Category: ${md.category}`);
      if (md.contact_group_id)
        parts.push(`Contact group: ${md.contact_group_id}`);
      if (md.count) parts.push(`Count: ${md.count}`);
      if (md.created_count != null) parts.push(`Created: ${md.created_count}`);
      if (md.updated_count != null) parts.push(`Updated: ${md.updated_count}`);
      if (md.error_count) parts.push(`Errors: ${md.error_count}`);
      if (Array.isArray(md.errors) && md.errors.length > 0)
        parts.push(
          `Error details: ${md.errors
            .map(e => `${e.item}: ${e.error}`)
            .join('; ')}`
        );
      return parts.length > 0 ? parts.join(' | ') : '';
    } catch (_) {
      return '';
    }
  }

  function formatCertOpsTokenMetadata(ev) {
    try {
      const md = ev?.metadata || {};
      const parts = [];
      if (md.name) parts.push(`Name: ${md.name}`);
      if (md.token_prefix) parts.push(`Prefix: ${md.token_prefix}`);
      if (Array.isArray(md.scopes) && md.scopes.length > 0)
        parts.push(`Scopes: ${md.scopes.join(', ')}`);
      if (md.status) parts.push(`Status: ${md.status}`);
      if (md.expires_at) parts.push(`Expiry: ${formatDateTime(md.expires_at)}`);
      if (md.revoked_at)
        parts.push(`Revoked: ${formatDateTime(md.revoked_at)}`);
      return parts.length > 0 ? parts.join(' | ') : '';
    } catch (_) {
      return '';
    }
  }

  function formatCertOpsJobMetadata(ev) {
    try {
      const md = ev?.metadata || {};
      const parts = [];
      if (md.operation) parts.push(`Operation: ${md.operation}`);
      if (Number.isInteger(md.retryAttempt) && md.retryAttempt > 0) {
        parts.push(`Retry attempt: ${md.retryAttempt}`);
        if (md.previousJobId) parts.push(`Previous job: ${md.previousJobId}`);
      }
      if (md.mode) parts.push(`Mode: ${md.mode}`);
      if (md.subjectType) parts.push(`Subject: ${md.subjectType}`);
      if (md.subjectId) parts.push(`Subject ID: ${md.subjectId}`);
      if (md.commonName) parts.push(`Common name: ${md.commonName}`);
      if (md.source) parts.push(`Source: ${md.source}`);
      if (md.trigger) parts.push(`Trigger: ${md.trigger}`);
      parts.push(
        ...formatAgentAuditParts(
          {
            ...md,
            agentId: md.agentId || md.assignedAgentId,
          },
          certOpsAgentsById
        )
      );
      parts.push(...formatWindowsTargetParts(md));
      if (typeof md.connection_id === 'string' && md.connection_id)
        parts.push(`Connection ID: ${md.connection_id}`);
      if (typeof md.request_id === 'string' && md.request_id)
        parts.push(`Request ID: ${md.request_id}`);
      return parts.length > 0 ? parts.join(' | ') : '';
    } catch (_) {
      return '';
    }
  }

  function formatCertOpsTrustAnchorMetadata(ev) {
    try {
      const md = ev?.metadata || {};
      const parts = [];
      if (md.anchorName) parts.push(`Anchor: ${md.anchorName}`);
      if (md.trustAnchorId) parts.push(`Anchor ID: ${md.trustAnchorId}`);
      if (md.fingerprintSha256)
        parts.push(`Fingerprint: ${md.fingerprintSha256}`);
      parts.push(...formatAgentAuditParts(md, certOpsAgentsById));
      if (md.store) parts.push(`Store: ${md.store}`);
      if (md.owner) parts.push(`Owner: ${md.owner}`);
      if (md.transitionState) parts.push(`State: ${md.transitionState}`);
      if (md.provenance) parts.push(`Provenance: ${md.provenance}`);
      if (md.transitionGeneration != null)
        parts.push(`Generation: ${md.transitionGeneration}`);
      // Only present on the terminal DISTRIBUTED/REVOKED events: what the
      // agent actually observed/did on the OS store, not just where the row
      // ended up.
      if (md.outcome) parts.push(`Outcome: ${md.outcome}`);
      if (md.mutationPerformed != null)
        parts.push(`Mutated: ${boolLabel(md.mutationPerformed)}`);
      if (md.failureCategory) parts.push(`Failure: ${md.failureCategory}`);
      if (md.otherLiveReferences != null)
        parts.push(`Other live refs: ${md.otherLiveReferences}`);
      if (md.jobId) parts.push(`Job: ${md.jobId}`);
      return parts.length > 0 ? parts.join(' | ') : '';
    } catch (_) {
      return '';
    }
  }

  function formatCertOpsInventoryMetadata(ev) {
    try {
      const md = ev?.metadata || {};
      const parts = [];
      if (md.source) parts.push(`Source: ${md.source}`);
      if (md.count != null) parts.push(`Certificates: ${md.count}`);
      if (
        Array.isArray(md.fingerprints_sha256) &&
        md.fingerprints_sha256.length > 0
      ) {
        parts.push(`Fingerprints: ${formatArrayValue(md.fingerprints_sha256)}`);
      }
      return parts.length > 0 ? parts.join(' | ') : '';
    } catch (_) {
      return '';
    }
  }

  function formatCertOpsRetireMetadata(ev) {
    try {
      const md = ev?.metadata || {};
      const parts = [];
      if (md.managedCertificateId)
        parts.push(`Certificate: ${md.managedCertificateId}`);
      if (md.tokenId) parts.push(`Token: ${md.tokenId}`);
      if (md.status) parts.push(`Status: ${md.status}`);
      if (md.reason) parts.push(`Reason: ${md.reason}`);
      if (md.fingerprintSha256)
        parts.push(`Fingerprint: ${md.fingerprintSha256}`);
      return parts.length > 0 ? parts.join(' | ') : '';
    } catch (_) {
      return '';
    }
  }

  // Shared by every CertOps audit event that carries a windows-iis target:
  // deployedCertPath/certPath is always null for that target type (its
  // destination is a machine certificate store + IIS binding, not a file),
  // so these are the fields that actually say where a Windows deployment
  // touched.
  function formatWindowsTargetParts(md) {
    const parts = [];
    if (md.targetType === 'windows-iis') {
      if (md.windowsStore) parts.push(`Store: ${md.windowsStore}`);
      if (md.windowsBindingSite) {
        const port =
          md.windowsBindingPort != null ? `:${md.windowsBindingPort}` : '';
        parts.push(`IIS site: ${md.windowsBindingSite}${port}`);
      }
      if (md.windowsBindingSniHost)
        parts.push(`SNI host: ${md.windowsBindingSniHost}`);
    }
    return parts;
  }

  function formatCertOpsIssuedMetadata(ev) {
    try {
      const md = ev?.metadata || {};
      const parts = [];
      if (md.commonName) parts.push(`Certificate: ${md.commonName}`);
      if (md.managedCertificateId) parts.push(`ID: ${md.managedCertificateId}`);
      // 'issue' is a first issuance; 'renew' here is a retry against a
      // certificate that had not reconciled, which is worth telling apart.
      if (md.operation) parts.push(`Operation: ${md.operation}`);
      parts.push(...formatAgentAuditParts(md, certOpsAgentsById));
      if (md.notAfter)
        parts.push(`Expires: ${displayDayTime(md.notAfter) || md.notAfter}`);
      if (md.serialNumber) parts.push(`Serial: ${md.serialNumber}`);
      if (md.issuer) parts.push(`Issuer: ${md.issuer}`);
      if (md.fingerprintSha256)
        parts.push(`Fingerprint: ${md.fingerprintSha256}`);
      if (md.deployedCertPath) parts.push(`Path: ${md.deployedCertPath}`);
      parts.push(...formatWindowsTargetParts(md));
      if (md.profileId) parts.push(`Renewal profile: ${md.profileId}`);
      if (md.jobId) parts.push(`Job: ${md.jobId}`);
      return parts.length > 0 ? parts.join(' | ') : '';
    } catch (_) {
      return '';
    }
  }

  function formatCertOpsUnreconciledMetadata(ev) {
    try {
      const md = ev?.metadata || {};
      const parts = [];
      if (md.commonName) parts.push(`Certificate: ${md.commonName}`);
      if (md.managedCertificateId) parts.push(`ID: ${md.managedCertificateId}`);
      // The reason is the actionable part: it names the proof that was missing.
      if (md.reconciliationReason)
        parts.push(`Reason: ${md.reconciliationReason}`);
      if (md.derivationReason)
        parts.push(`Derivation reason: ${md.derivationReason}`);
      if (md.detail) parts.push(`Detail: ${md.detail}`);
      if (md.operation) parts.push(`Operation: ${md.operation}`);
      parts.push(...formatAgentAuditParts(md, certOpsAgentsById));
      if (md.jobId) parts.push(`Job: ${md.jobId}`);
      // Unlike DERIVATION_DECLINED below, an _UNRECONCILED event's
      // windowsStore/binding fields ARE trustworthy: agentDispatch.js's
      // windowsIisAuditFields() is shared across CERTOPS_CERTIFICATE_ISSUED,
      // both _UNRECONCILED events, CERTOPS_JOB_FAILED, and
      // CERTOPS_RENEWAL_PROFILE_DERIVED specifically because the target the
      // agent actually attempted is already known at this point; only the
      // verify-evidence step failed, not the target validation itself.
      parts.push(...formatWindowsTargetParts(md));
      return parts.length > 0 ? parts.join(' | ') : '';
    } catch (_) {
      return '';
    }
  }

  function formatCertOpsDerivationDeclinedMetadata(ev) {
    try {
      const md = ev?.metadata || {};
      const parts = [];
      if (md.commonName) parts.push(`Certificate: ${md.commonName}`);
      if (md.managedCertificateId) parts.push(`ID: ${md.managedCertificateId}`);
      if (md.reconciliationReason)
        parts.push(`Reason: ${md.reconciliationReason}`);
      if (md.derivationReason)
        parts.push(`Derivation reason: ${md.derivationReason}`);
      if (md.detail) parts.push(`Detail: ${md.detail}`);
      if (md.operation) parts.push(`Operation: ${md.operation}`);
      parts.push(...formatAgentAuditParts(md, certOpsAgentsById));
      if (md.jobId) parts.push(`Job: ${md.jobId}`);
      // Unlike the _UNRECONCILED events and CERTOPS_RENEWAL_PROFILE_DERIVED,
      // only targetType is safe to show here: a decline usually means the
      // store/binding fields themselves were the ones that failed
      // validation and were never trusted enough to persist.
      if (md.targetType) parts.push(`Target type: ${md.targetType}`);
      return parts.length > 0 ? parts.join(' | ') : '';
    } catch (_) {
      return '';
    }
  }

  function formatCertOpsJobFailedMetadata(ev) {
    try {
      const md = ev?.metadata || {};
      const parts = [];
      if (md.jobId) parts.push(`Job: ${md.jobId}`);
      if (md.operation) parts.push(`Operation: ${md.operation}`);
      if (md.jobStatus) parts.push(`Status: ${md.jobStatus}`);
      // Leads with the flag an operator has to act on rather than burying it
      // among identifiers.
      if (md.needsOperatorReconciliation)
        parts.push('Needs operator reconciliation');
      if (md.reconciliationReason)
        parts.push(`Reason: ${md.reconciliationReason}`);
      if (md.errorCode) parts.push(`Error code: ${md.errorCode}`);
      if (md.errorMessage) {
        // Agent error text is multi-line command output. Rows are single-line
        // label/value pairs, so the newlines have to collapse or the whole row
        // becomes an unreadable blob. Pipes are stripped because this string is
        // joined with ' | ' and would otherwise split into fake fields.
        const collapsed = String(md.errorMessage)
          .replace(/\s+/g, ' ')
          .replace(/\|/g, '/')
          .trim();
        parts.push(
          `Error: ${collapsed.length > 300 ? `${collapsed.slice(0, 300)}...` : collapsed}`
        );
      }
      parts.push(...formatAgentAuditParts(md, certOpsAgentsById));
      if (md.subjectId) parts.push(`Subject ID: ${md.subjectId}`);
      if (md.source) parts.push(`Source: ${md.source}`);
      if (md.mode) parts.push(`Mode: ${md.mode}`);
      parts.push(...formatWindowsTargetParts(md));
      return parts.length > 0 ? parts.join(' | ') : '';
    } catch (_) {
      return '';
    }
  }

  function formatCertOpsRenewalProfileMetadata(ev) {
    try {
      const md = ev?.metadata || {};
      const parts = [];
      if (md.profileName) parts.push(`Profile: ${md.profileName}`);
      if (md.profileId) parts.push(`ID: ${md.profileId}`);
      if (md.issuerName) parts.push(`Issuer: ${md.issuerName}`);
      if (md.issuerId) parts.push(`Issuer ID: ${md.issuerId}`);
      if (md.changes?.issuerId) {
        const previous =
          md.previousIssuerName || md.changes.issuerId.from || 'none';
        const next = md.issuerName || md.changes.issuerId.to || 'none';
        parts.push(`Issuer changed: ${previous} → ${next}`);
        if (md.changes.issuerId.from)
          parts.push(`Previous issuer ID: ${md.changes.issuerId.from}`);
      }
      if (md.changes?.status?.from && md.changes?.status?.to)
        parts.push(
          `Status changed: ${md.changes.status.from} → ${md.changes.status.to}`
        );
      if (md.managedCertificateId)
        parts.push(`Certificate: ${md.managedCertificateId}`);
      if (md.commonName) parts.push(`CN: ${md.commonName}`);
      // What the profile actually runs, and where. These are the fields that
      // decide the real-world effect of every future renewal.
      if (md.commandRef) parts.push(`Command: ${md.commandRef}`);
      if (md.caEndpoint) parts.push(`CA: ${md.caEndpoint}`);
      if (md.certPath) parts.push(`Path: ${md.certPath}`);
      parts.push(...formatWindowsTargetParts(md));
      if (md.dnsProvider) parts.push(`DNS: ${md.dnsProvider}`);
      if (md.dnsZone) parts.push(`Zone: ${md.dnsZone}`);
      if (md.webrootRef) parts.push(`HTTP-01 webroot: ${md.webrootRef}`);
      if (md.renewBeforeDays != null)
        parts.push(`Renew before: ${md.renewBeforeDays} days`);
      if (md.changes && typeof md.changes === 'object') {
        const changed = Object.keys(md.changes);
        if (changed.length > 0) parts.push(`Changed: ${changed.join(', ')}`);
      }
      // Detach-only: how many pending derivation intents this detach voided,
      // so a standing-authority withdrawal shows its actual blast radius.
      if (md.invalidatedIntents != null)
        parts.push(`Invalidated intents: ${md.invalidatedIntents}`);
      return parts.length > 0 ? parts.join(' | ') : '';
    } catch (_) {
      return '';
    }
  }

  function formatCertOpsAgentRegisteredMetadata(ev) {
    try {
      const md = ev?.metadata || {};
      const parts = [];
      parts.push(...formatAgentAuditParts(md, certOpsAgentsById));
      if (md.platform) parts.push(`Platform: ${md.platform}`);
      if (md.agentVersion) parts.push(`Version: ${md.agentVersion}`);
      // The scope the agent asked for. Sent only at registration, so this event
      // is the only record of it.
      if (
        Array.isArray(md.declaredTargetSelectors) &&
        md.declaredTargetSelectors.length > 0
      )
        parts.push(`Targets: ${formatArrayValue(md.declaredTargetSelectors)}`);
      if (
        Array.isArray(md.declaredCommandProfileNames) &&
        md.declaredCommandProfileNames.length > 0
      )
        parts.push(
          `Commands: ${formatArrayValue(md.declaredCommandProfileNames)}`
        );
      if (
        Array.isArray(md.declaredCapabilities) &&
        md.declaredCapabilities.length > 0
      )
        parts.push(
          `Capabilities: ${formatArrayValue(md.declaredCapabilities)}`
        );
      if (md.credentialPrefix) parts.push(`Credential: ${md.credentialPrefix}`);
      if (md.bootstrapTokenId)
        parts.push(`Bootstrap token: ${md.bootstrapTokenId}`);
      if (md.signingKeyId) parts.push(`Signing key: ${md.signingKeyId}`);
      return parts.length > 0 ? parts.join(' | ') : '';
    } catch (_) {
      return '';
    }
  }

  function formatCertOpsAgentCapabilitiesChangedMetadata(ev) {
    try {
      const md = ev?.metadata || {};
      const parts = [];
      parts.push(...formatAgentAuditParts(md, certOpsAgentsById));
      const previous = Array.isArray(md.previousCapabilities)
        ? md.previousCapabilities
        : [];
      const current = Array.isArray(md.declaredCapabilities)
        ? md.declaredCapabilities
        : [];
      const previousSet = new Set(previous);
      const currentSet = new Set(current);
      const added = current.filter(item => !previousSet.has(item));
      const removed = previous.filter(item => !currentSet.has(item));
      if (added.length > 0) parts.push(`Added: ${formatArrayValue(added)}`);
      if (removed.length > 0)
        parts.push(`Removed: ${formatArrayValue(removed)}`);
      parts.push(
        `Capabilities: ${current.length > 0 ? formatArrayValue(current) : '(none)'}`
      );
      return parts.length > 0 ? parts.join(' | ') : '';
    } catch (_) {
      return '';
    }
  }

  function formatCertOpsKeyMaterialRejectedMetadata(ev) {
    try {
      const md = ev?.metadata || {};
      const parts = [];
      if (md.code) parts.push(`Rejection: ${md.code}`);
      if (md.method) parts.push(`Method: ${md.method}`);
      if (md.path) parts.push(`Path: ${md.path}`);
      if (md.routeFamily) parts.push(`Route: ${md.routeFamily}`);
      if (md.apiTokenId) parts.push(`Machine token: ${md.apiTokenId}`);
      if (md.body_type) parts.push(`Body type: ${md.body_type}`);
      return parts.length > 0 ? parts.join(' | ') : '';
    } catch (_) {
      return '';
    }
  }

  function formatCertOpsEvidenceRejectedMetadata(ev) {
    try {
      const md = ev?.metadata || {};
      const parts = [];
      if (md.jobId) parts.push(`Job: ${md.jobId}`);
      if (md.eventId) parts.push(`Event: ${md.eventId}`);
      if (md.eventType) parts.push(`Event type: ${md.eventType}`);
      if (md.rejectionCode) parts.push(`Rejection: ${md.rejectionCode}`);
      if (Array.isArray(md.evidenceIds) && md.evidenceIds.length > 0) {
        parts.push(`Evidence items: ${md.evidenceIds.length}`);
      }
      if (md.redactionApplied != null) {
        parts.push(`Redaction applied: ${md.redactionApplied ? 'yes' : 'no'}`);
      }
      if (md.redactionCount != null)
        parts.push(`Redacted fields: ${md.redactionCount}`);
      if (md.routeFamily) parts.push(`Route: ${md.routeFamily}`);
      if (md.createdByApiTokenId)
        parts.push(`Machine token: ${md.createdByApiTokenId}`);
      return parts.length > 0 ? parts.join(' | ') : '';
    } catch (_) {
      return '';
    }
  }

  function formatCertOpsExecutorEventMetadata(ev) {
    try {
      const md = ev?.metadata || {};
      const parts = [];
      if (md.jobId) parts.push(`Job: ${md.jobId}`);
      if (md.certificateName)
        parts.push(`Certificate name: ${md.certificateName}`);
      if (md.namespace) parts.push(`Namespace: ${md.namespace}`);
      if (md.executorEventId) parts.push(`Event: ${md.executorEventId}`);
      if (md.eventType) parts.push(`Event type: ${md.eventType}`);
      if (md.status) parts.push(`Status: ${md.status}`);
      if (md.issuerRef?.kind && md.issuerRef?.name)
        parts.push(`Issuer: ${md.issuerRef.kind}/${md.issuerRef.name}`);
      if (Array.isArray(md.dnsNames) && md.dnsNames.length > 0)
        parts.push(`DNS names: ${formatArrayValue(md.dnsNames)}`);
      if (Array.isArray(md.evidenceIds) && md.evidenceIds.length > 0) {
        parts.push(`Evidence items: ${md.evidenceIds.length}`);
      }
      if (md.apiTokenId) parts.push(`Machine token: ${md.apiTokenId}`);
      return parts.length > 0 ? parts.join(' | ') : '';
    } catch (_) {
      return '';
    }
  }

  function formatCertOpsRedactionMetadata(ev) {
    try {
      const md = ev?.metadata || {};
      const parts = [];
      if (md.jobId) parts.push(`Job: ${md.jobId}`);
      if (md.executorEventId) parts.push(`Event: ${md.executorEventId}`);
      if (Array.isArray(md.redactedFields) && md.redactedFields.length > 0) {
        parts.push(`Redacted fields: ${formatArrayValue(md.redactedFields)}`);
      }
      if (md.redactionCount != null)
        parts.push(`Redaction count: ${md.redactionCount}`);
      if (md.apiTokenId) parts.push(`Machine token: ${md.apiTokenId}`);
      return parts.length > 0 ? parts.join(' | ') : '';
    } catch (_) {
      return '';
    }
  }

  function formatCertOpsApprovalMetadata(ev) {
    try {
      const md = ev?.metadata || {};
      const parts = [];
      if (md.jobId) parts.push(`Job: ${md.jobId}`);
      if (md.status) parts.push(`Status: ${md.status}`);
      if (md.previousStatus)
        parts.push(`Previous status: ${md.previousStatus}`);
      if (md.needsOperatorReconciliation)
        parts.push('Host verification required');
      if (md.payloadHash) parts.push(`Payload hash: ${md.payloadHash}`);
      if (md.canonicalIntentHash)
        parts.push(`Intent hash: ${md.canonicalIntentHash}`);
      if (md.rejectedByUserId)
        parts.push(`Rejected by: ${md.rejectedByUserId}`);
      if (md.reason) parts.push(`Reason: ${md.reason}`);
      return parts.length > 0 ? parts.join(' | ') : '';
    } catch (_) {
      return '';
    }
  }

  function formatCertOpsBootstrapTokenMetadata(ev) {
    try {
      const md = ev?.metadata || {};
      const parts = [];
      if (md.bootstrap_token_id) parts.push(`Token: ${md.bootstrap_token_id}`);
      if (md.name) parts.push(`Name: ${md.name}`);
      if (md.token_prefix) parts.push(`Prefix: ${md.token_prefix}`);
      if (md.status) parts.push(`Status: ${md.status}`);
      if (md.expires_at) parts.push(`Expiry: ${formatDateTime(md.expires_at)}`);
      if (md.revoked_at)
        parts.push(`Revoked: ${formatDateTime(md.revoked_at)}`);
      return parts.length > 0 ? parts.join(' | ') : '';
    } catch (_) {
      return '';
    }
  }

  function formatCertOpsAgentRetiredMetadata(ev) {
    try {
      const md = ev?.metadata || {};
      const parts = [];
      parts.push(...formatAgentAuditParts(md, certOpsAgentsById));
      if (md.force != null) parts.push(`Forced: ${md.force ? 'yes' : 'no'}`);
      if (md.reason) parts.push(`Reason: ${md.reason}`);
      if (md.leasedJobs != null) parts.push(`Leased jobs: ${md.leasedJobs}`);
      return parts.length > 0 ? parts.join(' | ') : '';
    } catch (_) {
      return '';
    }
  }

  function formatCertOpsWorkspacePauseMetadata(ev) {
    try {
      const md = ev?.metadata || {};
      const parts = [];
      if (md.certOpsPaused != null)
        parts.push(`Paused: ${md.certOpsPaused ? 'yes' : 'no'}`);
      if (md.previousCertOpsPaused != null)
        parts.push(
          `Previously: ${md.previousCertOpsPaused ? 'paused' : 'active'}`
        );
      if (md.certOpsActive != null)
        parts.push(`Active: ${md.certOpsActive ? 'yes' : 'no'}`);
      if (md.reason) parts.push(`Reason: ${md.reason}`);
      return parts.length > 0 ? parts.join(' | ') : '';
    } catch (_) {
      return '';
    }
  }

  function formatCertOpsProvisionIntentMetadata(ev) {
    try {
      const md = ev?.metadata || {};
      const parts = [];
      if (md.clusterId) parts.push(`Cluster: ${md.clusterId}`);
      if (md.jobId) parts.push(`Job: ${md.jobId}`);
      if (md.certificateName)
        parts.push(`Certificate name: ${md.certificateName}`);
      if (md.namespace) parts.push(`Namespace: ${md.namespace}`);
      if (md.managedCertificateId)
        parts.push(`Certificate: ${md.managedCertificateId}`);
      if (md.targetId) parts.push(`Target: ${md.targetId}`);
      if (md.issuerRef?.kind && md.issuerRef?.name)
        parts.push(`Issuer: ${md.issuerRef.kind}/${md.issuerRef.name}`);
      if (Array.isArray(md.dnsNames) && md.dnsNames.length > 0)
        parts.push(`DNS names: ${formatArrayValue(md.dnsNames)}`);
      return parts.length > 0 ? parts.join(' | ') : '';
    } catch (_) {
      return '';
    }
  }

  function formatCertOpsObservationAcceptedMetadata(ev) {
    try {
      const md = ev?.metadata || {};
      const parts = [];
      if (md.clusterId) parts.push(`Cluster: ${md.clusterId}`);
      if (md.managedCertificateId)
        parts.push(`Certificate: ${md.managedCertificateId}`);
      if (md.observationId) parts.push(`Observation: ${md.observationId}`);
      if (md.resourceRecreated != null)
        parts.push(`Recreated: ${md.resourceRecreated ? 'yes' : 'no'}`);
      if (md.apiTokenId) parts.push(`Machine token: ${md.apiTokenId}`);
      return parts.length > 0 ? parts.join(' | ') : '';
    } catch (_) {
      return '';
    }
  }

  function formatCertOpsSigningKeyRotationMetadata(ev) {
    try {
      const md = ev?.metadata || {};
      const parts = [];
      if (md.signing_key_id) parts.push(`New key: ${md.signing_key_id}`);
      if (md.supersedes_signing_key_id)
        parts.push(`Supersedes: ${md.supersedes_signing_key_id}`);
      if (md.retired_signing_key_id)
        parts.push(`Retired: ${md.retired_signing_key_id}`);
      if (md.active_signing_key_id)
        parts.push(`Active: ${md.active_signing_key_id}`);
      if (md.forced != null) parts.push(`Forced: ${md.forced ? 'yes' : 'no'}`);
      if (md.force_reason) parts.push(`Force reason: ${md.force_reason}`);
      if (md.active_agents != null)
        parts.push(`Active agents: ${md.active_agents}`);
      if (md.ack_count != null) parts.push(`Acknowledged: ${md.ack_count}`);
      return parts.length > 0 ? parts.join(' | ') : '';
    } catch (_) {
      return '';
    }
  }

  function formatAuthMetadata(ev) {
    try {
      const md = ev?.metadata || {};
      const parts = [];
      if (md.reason) parts.push(`Reason: ${md.reason}`);
      if (md.ip) parts.push(`IP: ${md.ip}`);
      if (md.user_agent) parts.push(`User agent: ${md.user_agent}`);
      if (md.email) parts.push(`Email: ${md.email}`);
      return parts.length > 0 ? parts.join(' | ') : '';
    } catch (_) {
      return '';
    }
  }

  function formatSsoLoginMetadata(ev) {
    try {
      const md = ev?.metadata || {};
      const parts = [];
      if (md.method) parts.push(`Method: ${md.method}`);
      if (md.provider_slug) parts.push(`Provider: ${md.provider_slug}`);
      if (md.protocol) parts.push(`Protocol: ${md.protocol}`);
      if (md.idp_groups_seen != null)
        parts.push(`IdP groups seen: ${md.idp_groups_seen}`);
      if (Array.isArray(md.idp_groups_sample)) {
        parts.push(
          `Observed groups: ${formatArrayValue(md.idp_groups_sample)}`
        );
      }
      if (Array.isArray(md.configured_admin_idp_groups)) {
        parts.push(
          `Configured admin groups: ${formatArrayValue(md.configured_admin_idp_groups)}`
        );
      }
      if (Array.isArray(md.matched_groups)) {
        parts.push(`Matched groups: ${formatArrayValue(md.matched_groups)}`);
      }
      if (md.is_admin_resolved != null) {
        parts.push(
          `Admin mapping: ${md.is_admin_resolved ? 'matched' : 'not matched'}`
        );
      }
      if (md.is_admin_after_login != null) {
        parts.push(
          `System admin after login: ${md.is_admin_after_login ? 'yes' : 'no'}`
        );
      }
      if (md.admin_granted != null) {
        parts.push(`Admin granted: ${md.admin_granted ? 'yes' : 'no'}`);
      }
      if (md.workspace_grants_count != null) {
        parts.push(`Workspace grants: ${md.workspace_grants_count}`);
      }
      if (md.workspace_revocations_count != null) {
        parts.push(`Workspace revocations: ${md.workspace_revocations_count}`);
      }
      return parts.join(' | ');
    } catch (_) {
      return '';
    }
  }

  function formatSsoMembershipMetadata(ev) {
    try {
      const md = ev?.metadata || {};
      const parts = [];
      if (md.provider_slug) parts.push(`Provider: ${md.provider_slug}`);
      if (md.change) parts.push(`Change: ${md.change}`);
      if (md.role) parts.push(`Role: ${md.role}`);
      if (Array.isArray(md.matched_groups)) {
        parts.push(`Matched groups: ${formatArrayValue(md.matched_groups)}`);
      }
      if (md.previous_role) parts.push(`Previous role: ${md.previous_role}`);
      if (md.reason) parts.push(`Reason: ${md.reason}`);
      return parts.join(' | ');
    } catch (_) {
      return '';
    }
  }

  function formatAlertMetadata(ev) {
    try {
      const md = ev?.metadata || {};
      const parts = [];
      if (md.token_id) parts.push(`Token ID: ${md.token_id}`);
      if (md.token_name) parts.push(`Token: ${md.token_name}`);
      if (md.alert_id) parts.push(`Alert ID: ${md.alert_id}`);
      if (md.channel) parts.push(`Channel: ${md.channel}`);
      if (Number.isInteger(md.failed_webhook_count))
        parts.push(`Failed webhooks: ${md.failed_webhook_count}`);
      if (['sent', 'partial', 'failed', 'blocked'].includes(md.queue_status))
        parts.push(`Queue status: ${md.queue_status}`);
      if (md.channels)
        parts.push(
          `Channels: ${Array.isArray(md.channels) ? md.channels.join(', ') : md.channels}`
        );
      if (md.threshold_days != null)
        parts.push(`Threshold: ${md.threshold_days} days`);
      if (md.days_until_expiry != null)
        parts.push(`Days until expiry: ${md.days_until_expiry}`);
      if (md.reason) parts.push(`Reason: ${md.reason}`);
      if (md.error) parts.push(`Error: ${md.error}`);
      if (md.attempt) parts.push(`Attempt: ${md.attempt}`);
      if (md.retry_at) parts.push(`Retry at: ${formatDateTime(md.retry_at)}`);
      if (md.count) parts.push(`Count: ${md.count}`);
      return parts.length > 0 ? parts.join(' | ') : '';
    } catch (_) {
      return '';
    }
  }

  function formatWorkspaceMetadata(ev) {
    try {
      const md = ev?.metadata || {};
      const parts = [];
      if (md.workspace_name) parts.push(`Workspace: ${md.workspace_name}`);
      if (md.before?.name && md.after?.name)
        parts.push(`Renamed: ${md.before.name} -> ${md.after.name}`);
      else if (md.old_name && md.new_name)
        parts.push(`Renamed: ${md.old_name} -> ${md.new_name}`);
      else if (md.name) parts.push(`Name: ${md.name}`);
      if (md.workspace_id) parts.push(`Workspace ID: ${md.workspace_id}`);
      if (md.from_workspace_id && md.to_workspace_id)
        parts.push(
          `From workspace: ${md.from_workspace_id} to: ${md.to_workspace_id}`
        );
      if (md.token_count) parts.push(`Tokens: ${md.token_count}`);
      if (md.role) parts.push(`Role: ${md.role}`);
      if (md.kind) parts.push(`Kind: ${md.kind}`);
      return parts.length > 0 ? parts.join(' | ') : '';
    } catch (_) {
      return '';
    }
  }

  function formatDomainMonitorMetadata(ev) {
    try {
      const md = ev?.metadata || {};
      const parts = [];
      if (md.url) parts.push(`URL: ${md.url}`);
      if (md.monitor_id) parts.push(`Monitor ID: ${md.monitor_id}`);
      if (md.ssl_detected != null)
        parts.push(`SSL: ${md.ssl_detected ? 'Yes' : 'No'}`);
      if (md.status) parts.push(`Status: ${md.status}`);
      const statusCode = md.statusCode ?? md.status_code;
      const responseMs = md.responseMs ?? md.response_time_ms ?? md.response_ms;
      if (statusCode != null) parts.push(`HTTP status: ${statusCode}`);
      if (responseMs != null) parts.push(`Response time: ${responseMs} ms`);
      if (Array.isArray(md.fields_updated) && md.fields_updated.length)
        parts.push(`Fields updated: ${md.fields_updated.join(', ')}`);
      if (md.ssl_valid != null)
        parts.push(`SSL valid: ${md.ssl_valid ? 'Yes' : 'No'}`);
      if (md.error) parts.push(`Error: ${md.error}`);
      return parts.length > 0 ? parts.join(' | ') : '';
    } catch (_) {
      return '';
    }
  }

  function getMemberMetadataEntries(ev) {
    try {
      const md = ev?.metadata || {};
      const entries = [];
      if (
        ev.action === 'WORKSPACE_ADMIN_RECOVERED' &&
        ev.subject_user_id != null
      ) {
        entries.push({ label: 'New owner ID', value: ev.subject_user_id });
      }
      if (md.email) entries.push({ label: 'Email', value: md.email });
      const previousRole = md.previous_role ?? md.old_role;
      const role = md.role ?? md.new_role;
      if (previousRole && role) {
        entries.push({ label: 'Role', value: `${previousRole} -> ${role}` });
      } else if (role) {
        entries.push({ label: 'Role', value: role });
      }
      if (md.removed_role)
        entries.push({ label: 'Removed role', value: md.removed_role });
      if (md.workspace_name)
        entries.push({ label: 'Workspace', value: md.workspace_name });
      if (md.recipient_type) {
        entries.push({
          label: 'Recipient',
          value:
            md.recipient_type === 'existing_user'
              ? 'existing user'
              : 'new user',
        });
      }
      if (md.invitation_id)
        entries.push({ label: 'Invitation ID', value: md.invitation_id });
      if (md.invited_by)
        entries.push({ label: 'Invited by', value: md.invited_by });
      if (md.reason) entries.push({ label: 'Reason', value: md.reason });
      return entries.map(({ label, value }) => ({
        label,
        value: String(value),
      }));
    } catch (_) {
      return [];
    }
  }

  function formatContactMetadata(ev) {
    try {
      const md = ev?.metadata || {};
      const parts = [];
      if (md.name) parts.push(`Name: ${md.name}`);
      if (md.contact_name) parts.push(`Contact: ${md.contact_name}`);
      if (md.email) parts.push(`Email: ${md.email}`);
      if (md.phone) parts.push(`Phone: ${md.phone}`);
      if (md.contact_group_id)
        parts.push(`Contact group ID: ${md.contact_group_id}`);
      if (md.old_contact_group && md.new_contact_group) {
        parts.push(
          `Contact group: ${md.old_contact_group || '(none)'} -> ${md.new_contact_group || '(none)'}`
        );
      }
      if (md.token_count) parts.push(`Tokens reassigned: ${md.token_count}`);
      return parts.length > 0 ? parts.join(' | ') : '';
    } catch (_) {
      return '';
    }
  }

  function formatIntegrationMetadata(ev) {
    try {
      const md = ev?.metadata || {};
      const parts = [];
      if (md.provider) parts.push(`Provider: ${md.provider}`);
      if (md.region) parts.push(`Region: ${md.region}`);
      if (md.regions)
        parts.push(
          `Regions: ${Array.isArray(md.regions) ? md.regions.join(', ') : md.regions}`
        );
      if (md.discovered) parts.push(`Discovered: ${md.discovered}`);
      if (md.imported) parts.push(`Imported: ${md.imported}`);
      if (md.updated) parts.push(`Updated: ${md.updated}`);
      if (md.error) parts.push(`Error: ${md.error}`);
      if (md.success != null)
        parts.push(`Success: ${md.success ? 'Yes' : 'No'}`);
      return parts.length > 0 ? parts.join(' | ') : '';
    } catch (_) {
      return '';
    }
  }

  function formatWhatsAppMetadata(ev) {
    try {
      const md = ev?.metadata || {};
      const parts = [];
      if (md.phone) parts.push(`Phone: ${md.phone}`);
      if (md.template) parts.push(`Template: ${md.template}`);
      if (md.error) parts.push(`Error: ${md.error}`);
      if (md.message) parts.push(`Message: ${md.message}`);
      if (md.rate_limit) parts.push(`Rate limit: ${md.rate_limit}`);
      return parts.length > 0 ? parts.join(' | ') : '';
    } catch (_) {
      return '';
    }
  }

  function formatLimitMetadata(ev) {
    try {
      const md = ev?.metadata || {};
      const parts = [];
      if (md.limit) parts.push(`Limit: ${md.limit}`);
      if (md.current) parts.push(`Current: ${md.current}`);
      if (md.channel) parts.push(`Channel: ${md.channel}`);
      if (md.threshold_percent != null)
        parts.push(`Threshold: ${md.threshold_percent}%`);
      if (md.usage_percent != null) parts.push(`Usage: ${md.usage_percent}%`);
      return parts.length > 0 ? parts.join(' | ') : '';
    } catch (_) {
      return '';
    }
  }

  function formatDigestMetadata(ev) {
    try {
      const md = ev?.metadata || {};
      const parts = [];
      if (md.recipient) parts.push(`Recipient: ${md.recipient}`);
      if (md.token_count) parts.push(`Tokens: ${md.token_count}`);
      if (md.expiring_soon) parts.push(`Expiring soon: ${md.expiring_soon}`);
      if (md.channel) parts.push(`Channel: ${md.channel}`);
      return parts.length > 0 ? parts.join(' | ') : '';
    } catch (_) {
      return '';
    }
  }

  function formatDomainCheckerMetadata(ev) {
    try {
      let md = ev?.metadata;
      if (md == null) md = {};
      else if (typeof md === 'string') {
        try {
          md = JSON.parse(md);
        } catch (_) {
          md = {};
        }
      }
      const action = String(ev?.action || '');
      const parts = [];
      if (md.domain) parts.push(`Domain: ${md.domain}`);
      if (action === 'DOMAIN_CHECKER_LOOKUP') {
        if (md.results != null) parts.push(`Results: ${md.results}`);
        if (md.source) parts.push(`Source: ${md.source}`);
        if (md.partial) parts.push('Partial: yes');
        if (md.truncated) parts.push('Truncated: yes');
      }
      if (action === 'DOMAIN_CHECKER_IMPORT') {
        if (md.submitted != null) parts.push(`Submitted: ${md.submitted}`);
        if (md.imported != null) parts.push(`Imported: ${md.imported}`);
        if (md.skipped != null) parts.push(`Skipped: ${md.skipped}`);
        if (md.skipped_unreachable != null)
          parts.push(`DNS / no name resolution: ${md.skipped_unreachable}`);
        if (md.skipped_other_invalid != null)
          parts.push(`Other invalid: ${md.skipped_other_invalid}`);
        if (md.skipped_duplicate != null)
          parts.push(`Duplicate: ${md.skipped_duplicate}`);
        if (md.skipped_invalid != null)
          parts.push(`Invalid (total): ${md.skipped_invalid}`);
        if (md.create_monitors != null)
          parts.push(`Create monitors: ${md.create_monitors ? 'yes' : 'no'}`);
        if (md.monitors_created != null)
          parts.push(`Monitors created: ${md.monitors_created}`);
        if (md.monitors_existing != null)
          parts.push(`Monitors existing: ${md.monitors_existing}`);
        if (md.monitor_check_interval)
          parts.push(`Monitor interval: ${md.monitor_check_interval}`);
      }
      return parts.length > 0 ? parts.join(' | ') : '';
    } catch (_) {
      return '';
    }
  }

  function formatAutoSyncMetadata(ev) {
    try {
      const md = ev?.metadata || {};
      const parts = [];
      if (md.provider) parts.push(`Provider: ${md.provider}`);
      if (md.status) parts.push(`Status: ${md.status}`);
      if (md.items_scanned != null) parts.push(`Scanned: ${md.items_scanned}`);
      if (md.items_imported != null)
        parts.push(`Imported: ${md.items_imported}`);
      if (md.created != null) parts.push(`Created: ${md.created}`);
      if (md.updated != null) parts.push(`Updated: ${md.updated}`);
      if (md.detached != null) parts.push(`Detached: ${md.detached}`);
      if (md.deleted != null) parts.push(`Deleted: ${md.deleted}`);
      if (md.errors != null) parts.push(`Errors: ${md.errors}`);
      if (md.error) parts.push(`Error: ${md.error}`);
      if (Array.isArray(md.import_errors) && md.import_errors.length > 0)
        parts.push(
          `Import errors: ${md.import_errors
            .map(e => `${e.item}: ${e.error}`)
            .join('; ')}`
        );
      if (md.http_status != null) parts.push(`HTTP status: ${md.http_status}`);
      if (md.config_id) parts.push(`Config ID: ${md.config_id}`);
      if (md.enabled != null)
        parts.push(`Enabled: ${md.enabled ? 'yes' : 'no'}`);
      return parts.join(' | ');
    } catch (_) {
      return '';
    }
  }

  function getRecentCertOpsMetadataEntries(ev) {
    const action = String(ev?.action || '');
    if (
      [
        'CERTOPS_MANAGEMENT_STARTED',
        'CERTOPS_MANAGEMENT_STOPPED',
        'CERTOPS_WINDOWS_STORE_REASSOCIATED',
        'CERTOPS_WINDOWS_IIS_UPDATE_ENABLED',
        'CERTOPS_WINDOWS_IIS_UPDATE_DISABLED',
      ].includes(action)
    ) {
      const md = ev?.metadata || {};
      return [
        ['Certificate', md.commonName || md.dnsName],
        ['Certificate ID', md.managedCertificateId],
        ['Previous registration ID', md.legacyId],
        ['New registration ID', md.currentId],
        ['Management period ID', md.periodId],
        ['Identity ID', md.identityId],
        ['Previous period ID', md.legacyPeriodId],
        ['Replaced period ID', md.currentPeriodId],
        ['New period ID', md.newPeriodId],
        ['Renewal profile ID', md.renewalProfileId || md.profileId],
        ['Agent ID', md.agentId],
        ['Fingerprint', md.fingerprintSha256],
        ['Previous fingerprint', md.previousFingerprintSha256],
        ['IIS site', md.site],
        ['IIS port', md.port],
        ['IIS host', md.sniHost],
        ['Listener address', md.boundAddress || md.bindingAddress],
        ['Previous listener address', md.previousBindingAddress],
        [
          'Automation',
          md.automationEnabled == null
            ? null
            : md.automationEnabled
              ? 'enabled'
              : 'disabled',
        ],
        ['Running jobs', md.runningJobs],
      ]
        .filter(
          ([, value]) => value !== undefined && value !== null && value !== ''
        )
        .map(([label, value]) => ({ label, value: String(value) }));
    }
    if (
      action.startsWith('CERTOPS_ISSUER_') ||
      action.startsWith('CERTOPS_ENROLLMENT_') ||
      action === 'CERTOPS_AGENT_LOG_REJECTED' ||
      action === 'CERTOPS_AGENT_ALERT_SETTINGS_UPDATED' ||
      action === 'CERTOPS_DIAGNOSTIC_AGENT_BOOTSTRAPPED' ||
      action === 'CERTOPS_RENEWAL_PROFILE_CREATED' ||
      action.startsWith('certops.issuer.') ||
      action.startsWith('certops.enrollment.') ||
      action === 'certops.agent_log.rejected'
    ) {
      const md = ev?.metadata || {};
      return [
        ['Issuer', md.issuerName || md.issuerId],
        ['Issuer ID', md.issuerName ? md.issuerId : null],
        ['Kind', md.kind],
        ['Version', md.version],
        ['CA key SHA-256', md.caKeySha256],
        ['CA', md.caConfig],
        ['Template', md.template],
        ['Enrollment', md.enrollmentId],
        ['Job', md.jobId],
        ['Agent', md.agentId],
        ['Request', md.requestId],
        ['Claim', md.claimId],
        ['Code', md.code],
        ['Profile', md.profileId],
        ['Profile name', md.profileName],
        ['Command', md.commandRef],
        ['Target', md.reference],
        [
          'Downtime alerts',
          md.downtimeAlertsEnabled == null
            ? null
            : md.downtimeAlertsEnabled
              ? 'enabled'
              : 'disabled',
        ],
        ['Contact group', md.contactGroupId],
        ['Credential prefix', md.credentialPrefix],
        ['Signing key', md.signingKeyId],
      ]
        .filter(([, value]) => value !== undefined && value !== null)
        .map(([label, value]) => ({ label, value: String(value) }));
    }
    return null;
  }

  function formatMetadata(ev) {
    const md = ev?.metadata || {};
    const details = formatEventMetadata(ev);
    if (!md.automation_token_id) return details;
    return [
      `Automation token: ${md.automation_token_name} (${md.automation_token_prefix})`,
      `Token ID: ${md.automation_token_id}`,
      details,
    ]
      .filter(Boolean)
      .join(' | ');
  }

  function formatEventMetadata(ev) {
    const action = String(ev?.action || '');
    const certOpsEntries = getRecentCertOpsMetadataEntries(ev);
    if (certOpsEntries) {
      return certOpsEntries
        .map(({ label, value }) => `${label}: ${value}`)
        .join(' | ');
    }

    // Workspace settings
    if (action === 'WORKSPACE_ALERT_SETTINGS_UPDATED')
      return formatWorkspaceSettingsMetadata(ev);

    // User preferences
    if (action === 'ALERT_PREFS_UPDATED') return formatUserPrefsMetadata(ev);

    // Token events
    if (
      action === 'TOKEN_CREATED' ||
      action === 'TOKEN_UPDATED' ||
      action === 'TOKEN_DELETED' ||
      action === 'TOKEN_IMPORTED' ||
      action === 'TOKENS_IMPORTED' ||
      action === 'TOKENS_TRANSFERRED_BETWEEN_WORKSPACES' ||
      action === 'TOKENS_REASSIGNED_CONTACT_GROUP'
    ) {
      const formatted = formatTokenMetadata(ev);
      if (formatted) return formatted;
    }

    // CertOps machine tokens and manual jobs
    if (
      action === 'CERTOPS_API_TOKEN_CREATED' ||
      action === 'CERTOPS_API_TOKEN_REVOKED'
    ) {
      const formatted = formatCertOpsTokenMetadata(ev);
      if (formatted) return formatted;
    }

    if (
      action === 'CERTOPS_JOB_CREATED_MANUAL' ||
      action === 'CERTOPS_JOB_CREATED_AUTOMATIC'
    ) {
      const formatted = formatCertOpsJobMetadata(ev);
      if (formatted) return formatted;
    }

    if (
      action === 'CERTOPS_TRUST_ANCHOR_APPROVED' ||
      action === 'CERTOPS_TRUST_ANCHOR_RETIRED' ||
      action === 'CERTOPS_TRUST_DISTRIBUTE_JOB_CREATED' ||
      action === 'CERTOPS_TRUST_REVOKE_JOB_CREATED' ||
      action === 'CERTOPS_TRUST_ANCHOR_DISTRIBUTED' ||
      action === 'CERTOPS_TRUST_ANCHOR_REVOKED' ||
      action === 'CERTOPS_TRUST_REFERENCE_RELEASED'
    ) {
      const formatted = formatCertOpsTrustAnchorMetadata(ev);
      if (formatted) return formatted;
    }

    if (action === 'CERTOPS_JOB_FAILED') {
      const formatted = formatCertOpsJobFailedMetadata(ev);
      if (formatted) return formatted;
    }

    if (action === 'CERTOPS_CERTIFICATE_ISSUED') {
      const formatted = formatCertOpsIssuedMetadata(ev);
      if (formatted) return formatted;
    }

    if (action === 'CERTOPS_CERTIFICATE_ISSUANCE_UNRECONCILED') {
      const formatted = formatCertOpsUnreconciledMetadata(ev);
      if (formatted) return formatted;
    }

    if (action === 'CERTOPS_CERTIFICATE_RENEWAL_UNRECONCILED') {
      // Same metadata shape as the issuance variant (managedCertificateId,
      // commonName, reconciliationReason, operation, agentId, jobId): both
      // fire from the identical incomplete-verify-evidence gate, one for a
      // certificate's first promotion and one for a later renewal refresh.
      const formatted = formatCertOpsUnreconciledMetadata(ev);
      if (formatted) return formatted;
    }

    if (action === 'CERTOPS_RENEWAL_PROFILE_DERIVATION_DECLINED') {
      // Not the _UNRECONCILED shape: the certificate IS active here, unlike
      // the two events above, but the operator consequence is the same
      // class of problem: it will not auto-renew until someone acts, and
      // the reason is the only thing that says what to fix. Uses its own
      // formatter (targetType only, no windowsStore/binding fields) because
      // a decline usually means the target validation itself is what failed.
      const formatted = formatCertOpsDerivationDeclinedMetadata(ev);
      if (formatted) return formatted;
    }

    if (
      action === 'CERTOPS_RENEWAL_PROFILE_DERIVED' ||
      action === 'CERTOPS_RENEWAL_PROFILE_UPDATED' ||
      action === 'CERTOPS_RENEWAL_PROFILE_DETACHED'
    ) {
      const formatted = formatCertOpsRenewalProfileMetadata(ev);
      if (formatted) return formatted;
    }

    if (action === 'CERTOPS_AGENT_REGISTERED') {
      const formatted = formatCertOpsAgentRegisteredMetadata(ev);
      if (formatted) return formatted;
    }

    if (action === 'CERTOPS_AGENT_CAPABILITIES_CHANGED') {
      const formatted = formatCertOpsAgentCapabilitiesChangedMetadata(ev);
      if (formatted) return formatted;
    }

    if (
      action === 'CERTOPS_CERTIFICATE_REGISTERED' ||
      action === 'CERTOPS_CERTIFICATE_IMPORTED'
    ) {
      const formatted = formatCertOpsInventoryMetadata(ev);
      if (formatted) return formatted;
    }

    if (action === 'CERTOPS_CERTIFICATE_RETIRED') {
      const formatted = formatCertOpsRetireMetadata(ev);
      if (formatted) return formatted;
    }

    if (action === 'CERTOPS_KEY_MATERIAL_REJECTED') {
      const formatted = formatCertOpsKeyMaterialRejectedMetadata(ev);
      if (formatted) return formatted;
    }

    if (action === 'CERTOPS_EVIDENCE_REJECTED') {
      const formatted = formatCertOpsEvidenceRejectedMetadata(ev);
      if (formatted) return formatted;
    }

    if (
      action === 'CERTOPS_EXECUTOR_EVENT_ACCEPTED' ||
      action === 'CERTOPS_EVIDENCE_ACCEPTED'
    ) {
      const formatted = formatCertOpsExecutorEventMetadata(ev);
      if (formatted) return formatted;
    }

    if (action === 'CERTOPS_GENERIC_SECRET_REDACTION_APPLIED') {
      const formatted = formatCertOpsRedactionMetadata(ev);
      if (formatted) return formatted;
    }

    if (
      action === 'CERTOPS_JOB_APPROVAL_GRANTED' ||
      action === 'CERTOPS_JOB_SOLO_CONFIRMED' ||
      action === 'CERTOPS_JOB_APPROVAL_REJECTED' ||
      action === 'CERTOPS_JOB_CANCELLED'
    ) {
      const formatted = formatCertOpsApprovalMetadata(ev);
      if (formatted) return formatted;
    }

    if (
      action === 'CERTOPS_AGENT_BOOTSTRAP_TOKEN_CREATED' ||
      action === 'CERTOPS_AGENT_BOOTSTRAP_TOKEN_REVOKED'
    ) {
      const formatted = formatCertOpsBootstrapTokenMetadata(ev);
      if (formatted) return formatted;
    }

    if (action === 'CERTOPS_AGENT_RETIRED') {
      const formatted = formatCertOpsAgentRetiredMetadata(ev);
      if (formatted) return formatted;
    }

    if (
      action === 'CERTOPS_WORKSPACE_PAUSED' ||
      action === 'CERTOPS_WORKSPACE_RESUMED'
    ) {
      const formatted = formatCertOpsWorkspacePauseMetadata(ev);
      if (formatted) return formatted;
    }

    if (action === 'CERTOPS_CONTROLLER_PROVISION_INTENT_CREATED') {
      const formatted = formatCertOpsProvisionIntentMetadata(ev);
      if (formatted) return formatted;
    }

    if (action === 'CERTOPS_CONTROLLER_OBSERVATION_ACCEPTED') {
      const formatted = formatCertOpsObservationAcceptedMetadata(ev);
      if (formatted) return formatted;
    }

    if (
      action === 'CERTOPS_SIGNING_KEY_ROTATION_STARTED' ||
      action === 'CERTOPS_SIGNING_KEY_ROTATION_COMPLETED'
    ) {
      const formatted = formatCertOpsSigningKeyRotationMetadata(ev);
      if (formatted) return formatted;
    }

    if (
      action === 'LOGIN_SUCCESS' &&
      ['saml', 'oidc', 'sso'].includes(
        String(ev?.metadata?.method || '').toLowerCase()
      )
    ) {
      const formatted = formatSsoLoginMetadata(ev);
      if (formatted) return formatted;
    }

    // Authentication events
    if (
      action === 'LOGIN_SUCCESS' ||
      action === 'LOGIN_FAILED' ||
      action === 'LOGIN_SUCCESS_2FA' ||
      action === 'LOGOUT' ||
      action === 'PASSWORD_CHANGED' ||
      action === 'PASSWORD_RESET_REQUESTED' ||
      action === 'PASSWORD_RESET_COMPLETED' ||
      action === 'EMAIL_VERIFIED' ||
      action === 'EMAIL_VERIFICATION_SENT' ||
      action === 'EMAIL_VERIFICATION_RESENT' ||
      action === 'EMAIL_VERIFICATION_FAILED' ||
      action === 'TWO_FACTOR_ENABLED' ||
      action === 'TWO_FACTOR_DISABLED'
    ) {
      const formatted = formatAuthMetadata(ev);
      if (formatted) return formatted;
    }

    if (action === 'MEMBERSHIP_SYNCED_FROM_SSO') {
      const formatted = formatSsoMembershipMetadata(ev);
      if (formatted) return formatted;
    }

    // Alert events
    if (
      action === 'ALERT_QUEUED' ||
      action === 'ALERT_SENT' ||
      action === 'ALERT_SEND_FAILED' ||
      action === 'ALERT_NOT_QUEUED_NO_CHANNEL' ||
      action === 'ALERT_CHANNELS_UPDATED' ||
      action === 'ALERT_MANUAL_RETRY' ||
      action === 'ALERT_PARTIAL_SUCCESS' ||
      action === 'ALERT_BLOCKED_MAX_ATTEMPTS' ||
      action === 'ALERT_BLOCKED_WHATSAPP_ERROR' ||
      action === 'ALERT_RETRY_SCHEDULED' ||
      action === 'ALERTS_BULK_REQUEUED'
    ) {
      const formatted = formatAlertMetadata(ev);
      if (formatted) return formatted;
    }

    // Workspace events
    if (
      action === 'WORKSPACE_CREATED' ||
      action === 'WORKSPACE_RENAMED' ||
      action === 'WORKSPACE_DELETED' ||
      action === 'WORKSPACE_MEMBERSHIP_ACCEPTED'
    ) {
      const formatted = formatWorkspaceMetadata(ev);
      if (formatted) return formatted;
    }

    // Member events
    if (
      action === 'WORKSPACE_ADMIN_RECOVERED' ||
      action === 'MEMBER_INVITED_OR_UPDATED' ||
      action === 'MEMBER_ROLE_CHANGED' ||
      action === 'MEMBER_REMOVED' ||
      action === 'INVITE_EMAIL_SENT' ||
      action === 'INVITATION_CANCELLED'
    ) {
      const formatted = getMemberMetadataEntries(ev)
        .map(({ label, value }) => `${label}: ${value}`)
        .join(' | ');
      if (formatted) return formatted;
    }

    // Contact events
    if (
      action === 'WORKSPACE_CONTACT_CREATED' ||
      action === 'WORKSPACE_CONTACT_UPDATED' ||
      action === 'WORKSPACE_CONTACT_DELETED'
    ) {
      const formatted = formatContactMetadata(ev);
      if (formatted) return formatted;
    }

    // Integration / auto-sync events
    if (
      action === 'INTEGRATION_SCAN' ||
      action === 'INTEGRATION_DETECT_REGIONS'
    ) {
      const formatted = formatIntegrationMetadata(ev);
      if (formatted) return formatted;
    }

    if (
      action === 'AUTO_SYNC_CREATED' ||
      action === 'AUTO_SYNC_UPDATED' ||
      action === 'AUTO_SYNC_DELETED' ||
      action === 'AUTO_SYNC_TRIGGERED' ||
      action === 'AUTO_SYNC_COMPLETED' ||
      action === 'AUTO_SYNC_FAILED'
    ) {
      const formatted = formatAutoSyncMetadata(ev);
      if (formatted) return formatted;
    }

    // WhatsApp events
    if (
      action === 'WHATSAPP_TEST_SENT' ||
      action === 'WHATSAPP_TEST_FAILED' ||
      action === 'WHATSAPP_TEST_SENT_TEMPLATE' ||
      action === 'WHATSAPP_TEST_FAILED_TEMPLATE' ||
      action === 'WHATSAPP_TEST_ERROR' ||
      action === 'WHATSAPP_TEST_RATE_LIMITED'
    ) {
      const formatted = formatWhatsAppMetadata(ev);
      if (formatted) return formatted;
    }

    // Limit events
    if (
      action === 'LIMIT_WARNING_SENT' ||
      action === 'LIMIT_REMINDER_SENT' ||
      action === 'CHANNEL_LIMIT_WARNING_SENT' ||
      action === 'CHANNEL_LIMIT_REACHED_SENT'
    ) {
      const formatted = formatLimitMetadata(ev);
      if (formatted) return formatted;
    }

    // Domain monitor events
    if (
      action === 'DOMAIN_MONITOR_CREATED' ||
      action === 'DOMAIN_MONITOR_UPDATED' ||
      action === 'DOMAIN_MONITOR_DELETED' ||
      action === 'DOMAIN_MONITOR_HEALTH_CHECK'
    ) {
      const formatted = formatDomainMonitorMetadata(ev);
      if (formatted) return formatted;
    }

    if (
      action === 'DOMAIN_CHECKER_LOOKUP' ||
      action === 'DOMAIN_CHECKER_IMPORT'
    ) {
      const formatted = formatDomainCheckerMetadata(ev);
      if (formatted) return formatted;
    }

    // Digest events
    if (action === 'WEEKLY_DIGEST_SENT') {
      const formatted = formatDigestMetadata(ev);
      if (formatted) return formatted;
    }

    // Account deletion feedback
    if (action === 'ACCOUNT_DELETION_FEEDBACK') {
      return ''; // Hide from view as per user request
    }

    const md = ev?.metadata || {};
    return [
      ['Certificate ID', md.managedCertificateId ?? md.managed_certificate_id],
      ['Job ID', md.jobId ?? md.job_id],
      ['Group ID', md.groupId],
      ['Rollout ID', md.rolloutId],
      ['Incident ID', md.incidentId ?? md.incident_id],
      ['Material version ID', md.materialVersionId],
      ['Cleanup ID', md.cleanupId],
      ['Connection ID', md.connection_id],
      ['Tool', md.tool],
      ['Transport', action?.startsWith('OPERATOR_') ? md.transport : undefined],
      ['Handshake', md.handshake],
      ['Enrollment ID', md.enrollmentId ?? md.enrollment_id],
      ['Contact ID', md.contact_id],
      ['Workflow ID', md.workflow_id],
      ['Outcome', md.outcome],
      ['Status', md.status ?? md.state],
      ['Code', md.code],
    ]
      .filter(
        ([, value]) => typeof value === 'string' || typeof value === 'number'
      )
      .map(([label, value]) => `${label}: ${value}`)
      .join(' | ');
  }

  function getMetadataEntries(ev) {
    const { method, transport } = getAuthenticationLabels(ev);
    const md = ev?.metadata || {};
    const details = getEventMetadataEntries(ev);
    const entries = [
      ...(method ? [{ label: 'Authentication', value: method }] : []),
      ...(transport ? [{ label: 'Transport', value: transport }] : []),
      ...(md.automation_token_id
        ? [
            { label: 'Automation token', value: md.automation_token_name },
            { label: 'Token prefix', value: md.automation_token_prefix },
            { label: 'Token ID', value: md.automation_token_id },
          ].filter(entry => entry.value)
        : []),
      ...details,
    ];
    return entries.length ? entries : [{ label: 'Metadata', value: '-' }];
  }

  function getEventMetadataEntries(ev) {
    const certOpsEntries = getRecentCertOpsMetadataEntries(ev);
    if (certOpsEntries?.length) return certOpsEntries;
    if (ev.action === 'WORKSPACE_ADMIN_RECOVERED') {
      const entries = getMemberMetadataEntries(ev);
      if (entries.length) return entries;
    }
    const formatted = formatEventMetadata(ev);
    if (!formatted) return [];

    return formatted
      .split(' | ')
      .map(part => part.trim())
      .filter(Boolean)
      .map(part => {
        const separatorIndex = part.indexOf(':');
        if (separatorIndex > 0 && separatorIndex < 48) {
          return {
            label: part.slice(0, separatorIndex).trim(),
            value: part.slice(separatorIndex + 1).trim() || '-',
          };
        }

        return { label: 'Detail', value: part };
      });
  }

  const toggleEventExpanded = useCallback(eventId => {
    setExpandedEventIds(previous => {
      const next = new Set(previous);
      if (next.has(eventId)) {
        next.delete(eventId);
      } else {
        next.add(eventId);
      }
      return next;
    });
  }, []);

  async function exportJson() {
    try {
      const effectiveScope = canViewOrganizationAudit
        ? scope
        : scope === 'organization'
          ? 'workspace'
          : scope;
      const effectiveWorkspaceId = auditWorkspaceId || workspaceId || null;
      const since = dateInputToAuditDateParam(dateFrom);
      const until = dateInputToAuditDateParam(dateTo, 'end');
      const { blob, filename, contentType } = await alertAPI.exportAudit({
        scope: effectiveScope,
        workspaceId:
          effectiveScope === 'workspace' ? effectiveWorkspaceId : null,
        format: 'json',
        limit: 10000,
        action: actionFilter || null,
        query: query || null,
        since,
        until,
      });
      const url = URL.createObjectURL(new Blob([blob], { type: contentType }));
      const a = document.createElement('a');
      a.href = url;
      a.download = filename;
      document.body.appendChild(a);
      a.click();
      document.body.removeChild(a);
      URL.revokeObjectURL(url);
    } catch (e) {
      setError('Failed to export JSON');
    }
  }

  async function exportCsv() {
    try {
      const effectiveScope = canViewOrganizationAudit
        ? scope
        : scope === 'organization'
          ? 'workspace'
          : scope;
      const effectiveWorkspaceId = auditWorkspaceId || workspaceId || null;
      const since = dateInputToAuditDateParam(dateFrom);
      const until = dateInputToAuditDateParam(dateTo, 'end');
      const { blob, filename, contentType } = await alertAPI.exportAudit({
        scope: effectiveScope,
        workspaceId:
          effectiveScope === 'workspace' ? effectiveWorkspaceId : null,
        format: 'csv',
        limit: 10000,
        action: actionFilter || null,
        query: query || null,
        since,
        until,
      });
      const url = URL.createObjectURL(new Blob([blob], { type: contentType }));
      const a = document.createElement('a');
      a.href = url;
      a.download = filename;
      document.body.appendChild(a);
      a.click();
      document.body.removeChild(a);
      URL.revokeObjectURL(url);
    } catch (e) {
      setError('Failed to export CSV');
    }
  }
  const auditWorkspace = workspaces.find(
    w => w.id === (auditWorkspaceId || workspaceId)
  );
  const selectedWorkspace = auditWorkspace || workspaces[0] || null;

  // UI scope:
  // - Admins: respect selected scope
  // - Non-admins: allow 'user' and 'workspace'; coerce 'organization' to 'workspace'
  const scopeUI = canViewOrganizationAudit
    ? scope
    : scope === 'organization'
      ? 'workspace'
      : scope;
  const viewerInWorkspace =
    scopeUI === 'workspace' &&
    String(auditWorkspace?.role || '').toLowerCase() === 'viewer';
  const pageOffset = (auditPage - 1) * auditPageSize;
  const auditRangeStart = filtered.length === 0 ? 0 : pageOffset + 1;
  const auditRangeEnd = pageOffset + filtered.length;
  const auditRangeLabel =
    filtered.length === 0
      ? '0 of 0'
      : `${auditRangeStart}-${auditRangeEnd} of ${hasMore ? `${auditRangeEnd}+` : auditRangeEnd}`;
  const fieldStyles = {
    bg: inputBg,
    borderColor: border,
    color: fieldTextColor,
    fontSize: 'sm',
    borderRadius: 'md',
    minH: AUDIT_CONTROL_HEIGHT,
    _hover: { borderColor: strongBorder },
    _focus: {
      borderColor: accentColor,
      boxShadow: `0 0 0 1px ${accentColor}`,
    },
    _placeholder: { color: muted },
    sx: {
      option: {
        background: optionBg,
        color: optionColor,
      },
    },
  };
  const dateFieldStyles = {
    ...fieldStyles,
    sx: {
      ...fieldStyles.sx,
      colorScheme: dateInputColorScheme,
      '&::-webkit-calendar-picker-indicator': {
        filter: datePickerIconFilter,
        opacity: 0.92,
        cursor: 'pointer',
      },
      '&::-webkit-datetime-edit': {
        color: fieldTextColor,
      },
      '&::-webkit-date-and-time-value': {
        color: fieldTextColor,
      },
    },
  };
  const outlineActionButtonStyles = {
    borderColor: strongBorder,
    color: secondaryText,
    bg: 'transparent',
    borderRadius: 'md',
    minW: 'fit-content',
    whiteSpace: 'nowrap',
    _hover: {
      bg: panelHoverBg,
      color: text,
      borderColor: accentColor,
    },
    _active: {
      bg: panelHoverBg,
    },
  };

  const renderHiddenDetailsNotice = ev =>
    ev.metadata?.topologyRedacted === true ? (
      <Text color={secondaryText} fontSize='sm' mt={2}>
        Some details are hidden for this event.
      </Text>
    ) : null;

  const renderMobileAuditCard = ev => {
    const eventId = getAuditEventKey(ev);
    const isExpanded = expandedEventIds.has(eventId);
    const metadataEntries = getMetadataEntries(ev);
    const metadataPreview = formatMetadata(ev) || '-';
    const workspaceLabel = ev.workspace_name || ev.workspace_id || '-';
    const userLabel =
      ev.actor_display_name || ev.metadata?.automation_token_name || '-';

    return (
      <Box
        key={eventId}
        bg={mobileCardBg}
        border='1px solid'
        borderColor={isExpanded ? mobileAccentBorder : mobileSubtleBorder}
        borderLeftColor={isExpanded ? accentColor : mobileSubtleBorder}
        borderLeftWidth={isExpanded ? '3px' : '1px'}
        borderRadius='md'
        boxShadow='0 14px 34px rgba(0, 0, 0, 0.22)'
        p={4}
        minW={0}
      >
        <Flex align='flex-start' gap={3} minW={0}>
          <Box flex='1' minW={0}>
            <AuditActionBadge event={ev} />
            <Text color={text} fontSize='sm' mt={2} noOfLines={1}>
              {formatDateTime(ev.occurred_at)}
            </Text>
            <HStack spacing={2} color={muted} fontSize='sm' mt={1} minW={0}>
              <FiBriefcase size={15} />
              <Text noOfLines={1} minW={0}>
                {workspaceLabel}
              </Text>
            </HStack>
            {!isExpanded && (
              <Text color={secondaryText} fontSize='sm' mt={3} noOfLines={2}>
                {metadataPreview}
              </Text>
            )}
            {renderHiddenDetailsNotice(ev)}
          </Box>

          <IconButton
            aria-label={
              isExpanded ? 'Collapse audit event' : 'Expand audit event'
            }
            icon={isExpanded ? <FiChevronUp /> : <FiChevronDown />}
            size='sm'
            variant='ghost'
            borderRadius='full'
            color={secondaryText}
            bg={panelHoverBg}
            flexShrink={0}
            aria-expanded={isExpanded}
            onClick={() => toggleEventExpanded(eventId)}
            _hover={{
              bg: mobileAccentBg,
              color: accentColor,
            }}
          />
        </Flex>

        {isExpanded && (
          <VStack spacing={3} align='stretch' mt={4}>
            <Box
              bg={mobileDetailBg}
              border='1px solid'
              borderColor={mobileSubtleBorder}
              borderRadius='md'
              p={3}
            >
              <HStack align='flex-start' spacing={3}>
                <Flex
                  align='center'
                  justify='center'
                  w='36px'
                  h='36px'
                  borderRadius='md'
                  bg={panelHoverBg}
                  color={secondaryText}
                  flexShrink={0}
                >
                  <FiUser size={18} />
                </Flex>
                <Box minW={0}>
                  <Text color={muted} fontSize='xs' fontWeight='semibold'>
                    User
                  </Text>
                  <Text color={text} fontSize='sm' wordBreak='break-word'>
                    {userLabel}
                  </Text>
                  <Text
                    color={muted}
                    fontSize='xs'
                    mt={2}
                    fontWeight='semibold'
                  >
                    Workspace
                  </Text>
                  <Text color={text} fontSize='sm' wordBreak='break-word'>
                    {workspaceLabel}
                  </Text>
                </Box>
              </HStack>
            </Box>

            <Box
              bg={mobileDetailBg}
              border='1px solid'
              borderColor={mobileAccentBorder}
              borderRadius='md'
              p={3}
            >
              <Box minW={0}>
                <Text color={accentColor} fontSize='sm' fontWeight='semibold'>
                  Metadata
                </Text>
                <VStack spacing={2} align='stretch' mt={2}>
                  {metadataEntries.map((entry, index) => (
                    <Box key={`${eventId}-metadata-${index}`} minW={0}>
                      <Text color={muted} fontSize='xs' fontWeight='semibold'>
                        {entry.label}
                      </Text>
                      <Text
                        color={text}
                        fontSize='sm'
                        whiteSpace='pre-wrap'
                        wordBreak='break-word'
                      >
                        {entry.value}
                      </Text>
                    </Box>
                  ))}
                </VStack>
              </Box>
            </Box>
          </VStack>
        )}
      </Box>
    );
  };

  const shellProps = useDashboardShellProps({
    session,
    onLogout,
    onAccountClick,
    pageTitle: 'Audit',
    dashboardWorkspaces: workspaces,
    dashboardWorkspace: selectedWorkspace,
    onWorkspaceSelect: workspace => {
      if (workspace?.id) {
        setAuditPage(1);
        setAuditWorkspaceId(workspace.id);
      }
    },
    dashboardCanSeeManagerNav: isManagerOrAdminAny,
  });

  return (
    <>
      <SEO
        title='Audit Log'
        description='View audit logs and activity history'
        noindex
      />
      <Box
        color={text}
        minH='100vh'
        bg={pageBg}
        sx={{
          '.chakra-table': {
            tableLayout: 'fixed',
            width: '100%',
          },
          '.chakra-table th': {
            color: muted,
            borderColor: border,
            fontSize: '0.72rem',
            letterSpacing: '0',
            textTransform: 'none',
            whiteSpace: 'nowrap',
            overflow: 'hidden',
            textOverflow: 'ellipsis',
          },
          '.chakra-table td': {
            color: tableCellColor,
            borderColor: border,
            verticalAlign: 'top',
            overflow: 'hidden',
          },
          '.chakra-input, .chakra-select': {
            color: fieldTextColor,
          },
          option: {
            background: optionBg,
            color: optionColor,
          },
        }}
      >
        <DashboardShell {...shellProps}>
          <Box
            px={{ base: 4, lg: 4, '2xl': 5 }}
            py={{ base: 5, lg: 3 }}
            w='100%'
            minW={0}
            maxW='100%'
          >
            <Flex
              bg={surface}
              border='1px solid'
              borderColor={border}
              borderRadius='md'
              p={{ base: 3, md: 4 }}
              gap={3}
              align={{ base: 'stretch', sm: 'center' }}
              justify='flex-start'
              direction={{ base: 'column', sm: 'row' }}
              flexWrap='wrap'
              mb={4}
            >
              <Button
                leftIcon={<FiRefreshCw />}
                onClick={() => load(auditPage)}
                isLoading={loading}
                colorScheme='blue'
                borderRadius='md'
                size='sm'
                h={AUDIT_CONTROL_HEIGHT}
                w={{ base: '100%', sm: 'auto' }}
              >
                Refresh
              </Button>
              {viewerInWorkspace ? (
                <Text role='status' fontSize='sm' color={muted}>
                  Only admins and workspace managers can export this workspace’s
                  audit log.
                </Text>
              ) : (
                <>
                  <Button
                    leftIcon={<FiDownload />}
                    variant='outline'
                    onClick={exportJson}
                    size='sm'
                    h={AUDIT_CONTROL_HEIGHT}
                    w={{ base: '100%', sm: 'auto' }}
                    {...outlineActionButtonStyles}
                  >
                    Export JSON
                  </Button>
                  <Button
                    leftIcon={<FiDownload />}
                    variant='outline'
                    onClick={exportCsv}
                    size='sm'
                    h={AUDIT_CONTROL_HEIGHT}
                    w={{ base: '100%', sm: 'auto' }}
                    {...outlineActionButtonStyles}
                  >
                    Export CSV
                  </Button>
                </>
              )}
            </Flex>

            <Box
              bg={surface}
              border='1px solid'
              borderColor={border}
              borderRadius='md'
              w='100%'
              minW={0}
              maxW='100%'
              overflow='hidden'
              mb={4}
            >
              <Flex
                p={{ base: 4, md: 5 }}
                gap={3}
                align={{ base: 'stretch', lg: 'center' }}
                direction={{ base: 'column', lg: 'row' }}
                flexWrap='wrap'
              >
                <InputGroup
                  maxW={{ base: '100%', lg: '360px' }}
                  size='sm'
                  flex={{ base: '1 1 auto', lg: '0 1 360px' }}
                >
                  <InputLeftElement
                    pointerEvents='none'
                    h={AUDIT_CONTROL_HEIGHT}
                  >
                    <FiSearch size={16} color={searchIconColor} />
                  </InputLeftElement>
                  <Input
                    size='sm'
                    h={AUDIT_CONTROL_HEIGHT}
                    pl='36px'
                    aria-label='Search action or metadata'
                    placeholder='Search action or metadata...'
                    value={query}
                    onChange={e => {
                      setAuditPage(1);
                      setQuery(e.target.value);
                    }}
                    {...fieldStyles}
                  />
                </InputGroup>
                <Input
                  aria-label='Exact audit action'
                  placeholder='All actions (exact name)'
                  list='audit-action-suggestions'
                  value={actionInput}
                  onChange={e => {
                    const { value } = e.target;
                    setActionInput(value);
                    if (!value || ALL_ACTION_TYPES.includes(value))
                      applyActionFilter(value);
                  }}
                  onBlur={e => applyActionFilter(e.target.value)}
                  onKeyDown={e => {
                    if (e.key === 'Enter') {
                      e.preventDefault();
                      applyActionFilter(e.currentTarget.value);
                    }
                  }}
                  size='sm'
                  maxW={{ base: '100%', md: '240px' }}
                  h={AUDIT_CONTROL_HEIGHT}
                  {...fieldStyles}
                />
                <datalist id='audit-action-suggestions'>
                  {ALL_ACTION_TYPES.map(action => (
                    <option
                      key={action}
                      value={action}
                      label={toTitle(action)}
                    />
                  ))}
                </datalist>
                {canViewOrganizationAudit ? (
                  <Select
                    aria-label='Audit scope'
                    value={scope}
                    onChange={e => {
                      const v = e.target.value;
                      setAuditPage(1);
                      setScope(v);
                      try {
                        localStorage.setItem('tt_audit_scope', v);
                      } catch (_) {}
                    }}
                    size='sm'
                    maxW={{ base: '100%', md: '240px' }}
                    h={AUDIT_CONTROL_HEIGHT}
                    {...fieldStyles}
                  >
                    <option value='user'>My actions</option>
                    <option value='workspace'>This workspace</option>
                    <option value='organization'>Organization (admin)</option>
                  </Select>
                ) : (
                  <Select
                    aria-label='Audit scope'
                    value={scopeUI}
                    onChange={e => {
                      const v = e.target.value;
                      const next = v === 'organization' ? 'workspace' : v;
                      setAuditPage(1);
                      setScope(next);
                      try {
                        localStorage.setItem('tt_audit_scope', next);
                      } catch (_) {}
                    }}
                    size='sm'
                    maxW={{ base: '100%', md: '240px' }}
                    h={AUDIT_CONTROL_HEIGHT}
                    {...fieldStyles}
                  >
                    <option value='user'>My actions</option>
                    <option value='workspace'>This workspace</option>
                  </Select>
                )}
                {isManagerOrAdminAny && (
                  <Select
                    aria-label='Audit workspace'
                    value={auditWorkspaceId || workspaceId || ''}
                    onChange={e => {
                      const nextId = e.target.value;
                      setAuditPage(1);
                      setAuditWorkspaceId(nextId);
                      if (isAdminAny && scope !== 'workspace') {
                        try {
                          setScope('workspace');
                        } catch (_) {}
                      }
                    }}
                    size='sm'
                    maxW={{ base: '100%', md: '280px' }}
                    h={AUDIT_CONTROL_HEIGHT}
                    {...fieldStyles}
                  >
                    {(() => {
                      const list = workspaces || [];
                      const filtered =
                        !isAdminAny && hasWorkspaceManagerRole
                          ? list.filter(
                              w =>
                                w.is_personal === true ||
                                String(w.role || '').toLowerCase() ===
                                  'workspace_manager'
                            )
                          : list;
                      return filtered.map(w => (
                        <option key={w.id} value={w.id}>
                          {w.name}
                        </option>
                      ));
                    })()}
                  </Select>
                )}
                <Input
                  type='datetime-local'
                  aria-label='Audit date range start'
                  title='From date and time'
                  value={dateFrom}
                  max={dateTo || undefined}
                  onChange={event => {
                    setAuditPage(1);
                    setDateFrom(event.target.value);
                  }}
                  size='sm'
                  maxW={{ base: '100%', md: '220px' }}
                  h={AUDIT_CONTROL_HEIGHT}
                  step={60}
                  {...dateFieldStyles}
                />
                <Input
                  type='datetime-local'
                  aria-label='Audit date range end'
                  title='To date and time'
                  value={dateTo}
                  min={dateFrom || undefined}
                  onChange={event => {
                    setAuditPage(1);
                    setDateTo(event.target.value);
                  }}
                  size='sm'
                  maxW={{ base: '100%', md: '220px' }}
                  h={AUDIT_CONTROL_HEIGHT}
                  step={60}
                  {...dateFieldStyles}
                />
              </Flex>
            </Box>

            <Box
              bg={surface}
              border='1px solid'
              borderColor={border}
              borderRadius='md'
              boxShadow='0 16px 48px rgba(0, 0, 0, 0.2)'
              w='100%'
              minW={0}
              maxW='100%'
              overflow='hidden'
            >
              <Flex
                px={{ base: 4, md: 5 }}
                py={3}
                borderBottom='1px solid'
                borderColor='rgba(148, 163, 184, 0.13)'
                align='center'
                justify='space-between'
                gap={3}
              >
                <Text color={text} fontWeight='semibold' fontSize='sm'>
                  Audit events
                </Text>
              </Flex>
              <Box p={{ base: 4, md: 5 }}>
                <Flex
                  align={{ base: 'stretch', md: 'center' }}
                  justify='space-between'
                  direction={{ base: 'column', lg: 'row' }}
                  gap={3}
                  mb={4}
                >
                  <Text color={muted} fontSize='sm' whiteSpace='nowrap'>
                    {filtered.length} visible
                  </Text>
                  <Flex
                    align={{ base: 'stretch', md: 'center' }}
                    justify={{ base: 'space-between', md: 'end' }}
                    direction={{ base: 'column', sm: 'row' }}
                    gap={3}
                    flex='1'
                    minW={0}
                  >
                    <HStack spacing={2}>
                      <Text color={muted} fontSize='sm'>
                        Show
                      </Text>
                      <Select
                        size='sm'
                        w='84px'
                        aria-label='Show audit events per page'
                        value={auditPageSize}
                        onChange={event => {
                          setAuditPageSize(Number(event.target.value));
                          setAuditPage(1);
                        }}
                        {...fieldStyles}
                      >
                        {AUDIT_PAGE_SIZE_OPTIONS.map(size => (
                          <option key={size} value={size}>
                            {size}
                          </option>
                        ))}
                      </Select>
                    </HStack>
                    <HStack
                      spacing={3}
                      justify={{ base: 'space-between', sm: 'end' }}
                    >
                      <Text color={muted} fontSize='sm' whiteSpace='nowrap'>
                        {auditRangeLabel}
                      </Text>
                      <HStack spacing={1}>
                        <IconButton
                          aria-label='Previous audit page'
                          icon={<FiChevronRight />}
                          size='sm'
                          variant='ghost'
                          color={paginationControlColor}
                          isDisabled={auditPage <= 1}
                          onClick={() =>
                            setAuditPage(page => Math.max(1, page - 1))
                          }
                          sx={{ svg: { transform: 'rotate(180deg)' } }}
                          _hover={{ bg: panelHoverBg, color: text }}
                        />
                        <Button
                          size='sm'
                          variant='outline'
                          borderColor={paginationPageBorder}
                          color={paginationPageColor}
                          bg={paginationPageBg}
                          minW='38px'
                          borderRadius='md'
                        >
                          {auditPage}
                        </Button>
                        <IconButton
                          aria-label='Next audit page'
                          icon={<FiChevronRight />}
                          size='sm'
                          variant='ghost'
                          color={paginationControlColor}
                          isDisabled={!hasMore}
                          onClick={() => setAuditPage(page => page + 1)}
                          _hover={{ bg: panelHoverBg, color: text }}
                        />
                      </HStack>
                    </HStack>
                  </Flex>
                </Flex>

                {error ? (
                  <Box p={{ base: 4, md: 6 }}>
                    <DashboardErrorAlert>{error}</DashboardErrorAlert>
                  </Box>
                ) : loading && filtered.length === 0 ? (
                  <DashboardState
                    type='loading'
                    py={6}
                    title='Loading audit events...'
                  />
                ) : filtered.length === 0 ? (
                  <DashboardState
                    py={6}
                    title='No audit events found.'
                    description={
                      scope === 'user' && query.trim()
                        ? 'For events with hidden details, search by action.'
                        : 'Try adjusting the filters or date range.'
                    }
                  />
                ) : (
                  <>
                    <Box
                      display={{ base: 'block', lg: 'none' }}
                      w='100%'
                      minW={0}
                    >
                      <VStack spacing={3} align='stretch'>
                        {filtered.map(ev => renderMobileAuditCard(ev))}
                      </VStack>
                    </Box>

                    <Box
                      overflowX='auto'
                      w='100%'
                      minW={0}
                      display={{ base: 'none', lg: 'block' }}
                    >
                      <Table size='sm' variant='simple' w='100%' layout='fixed'>
                        <Thead bg={tableHeaderBg}>
                          <Tr>
                            <Th
                              w={AUDIT_TABLE_COLUMN_WIDTHS.time}
                              textAlign='left'
                            >
                              Time
                            </Th>
                            <Th
                              w={AUDIT_TABLE_COLUMN_WIDTHS.action}
                              textAlign='left'
                            >
                              Action
                            </Th>
                            <Th
                              w={AUDIT_TABLE_COLUMN_WIDTHS.user}
                              textAlign='left'
                            >
                              User
                            </Th>
                            <Th
                              w={AUDIT_TABLE_COLUMN_WIDTHS.workspace}
                              textAlign='left'
                            >
                              Workspace
                            </Th>
                            <Th
                              w={AUDIT_TABLE_COLUMN_WIDTHS.metadata}
                              textAlign='left'
                            >
                              Metadata
                            </Th>
                          </Tr>
                        </Thead>
                        <Tbody>
                          {filtered.map(ev => (
                            <Tr key={ev.id} _hover={{ bg: panelHoverBg }}>
                              <Td
                                w={AUDIT_TABLE_COLUMN_WIDTHS.time}
                                whiteSpace='normal'
                                overflowWrap='anywhere'
                                sx={{ textWrap: 'balance' }}
                                py={3}
                              >
                                {formatDateTime(ev.occurred_at)}
                              </Td>
                              <Td
                                w={AUDIT_TABLE_COLUMN_WIDTHS.action}
                                minW={0}
                                py={3}
                              >
                                <AuditActionBadge event={ev} />
                              </Td>
                              <Td
                                w={AUDIT_TABLE_COLUMN_WIDTHS.user}
                                textOverflow='ellipsis'
                                overflow='hidden'
                                whiteSpace='nowrap'
                                py={3}
                              >
                                {ev.actor_display_name ||
                                  ev.metadata?.automation_token_name ||
                                  ''}
                              </Td>
                              <Td
                                w={AUDIT_TABLE_COLUMN_WIDTHS.workspace}
                                textOverflow='ellipsis'
                                overflow='hidden'
                                whiteSpace='nowrap'
                                py={3}
                              >
                                {ev.workspace_name || ev.workspace_id || ''}
                              </Td>
                              <Td
                                w={AUDIT_TABLE_COLUMN_WIDTHS.metadata}
                                wordBreak='break-word'
                                py={3}
                              >
                                <TruncatedText
                                  text={formatMetadata(ev)}
                                  maxLines={3}
                                />
                                {renderHiddenDetailsNotice(ev)}
                                <Box as='details' mt={2}>
                                  <Box
                                    as='summary'
                                    cursor='pointer'
                                    fontSize='sm'
                                  >
                                    View event details
                                  </Box>
                                  <VStack align='stretch' spacing={2} mt={2}>
                                    <Text fontSize='sm'>
                                      Time: {formatDateTime(ev.occurred_at)}
                                    </Text>
                                    <Text fontSize='sm' wordBreak='break-word'>
                                      Action: {ev.action}
                                    </Text>
                                    {getMetadataEntries(ev).map(
                                      (entry, index) => (
                                        <Text
                                          key={index}
                                          fontSize='sm'
                                          wordBreak='break-word'
                                        >
                                          {entry.label}: {entry.value}
                                        </Text>
                                      )
                                    )}
                                  </VStack>
                                </Box>
                              </Td>
                            </Tr>
                          ))}
                        </Tbody>
                      </Table>
                    </Box>
                  </>
                )}
              </Box>
            </Box>
          </Box>
        </DashboardShell>
      </Box>
    </>
  );
}
