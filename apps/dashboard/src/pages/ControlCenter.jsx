import { useCallback, useEffect, useMemo, useRef, useState } from 'react';
import { Link as RouterLink, useLocation } from 'react-router';
import {
  Alert,
  AlertDescription,
  AlertIcon,
  Badge,
  Box,
  Circle,
  Flex,
  HStack,
  Stack,
  Link,
  SimpleGrid,
  Spinner,
  Tab,
  TabList,
  TabPanel,
  TabPanels,
  Tabs,
  Table,
  Tbody,
  Td,
  Text,
  Th,
  Thead,
  Tooltip,
  Tr,
  VStack,
  useColorMode,
  useColorModeValue,
} from '@chakra-ui/react';
import {
  AlertTriangle,
  CalendarClock,
  Clock3,
  ArrowDownUp,
  Infinity,
  KeyRound,
  Layers,
  PlugZap,
  RefreshCw,
  Shield,
  ShieldAlert,
} from 'lucide-react';
import DashboardShell from '../components/DashboardShell';
import {
  useCertOpsAvailability,
  useWorkspaceCertOps,
} from '../components/certops/useCertOps.js';
import {
  RENEWAL_STATES,
  expiryDescriptor,
  keyModeLabel,
  renewalDescriptor,
  statusLabel,
  statusScheme,
  summarizeManagedCertificates,
} from '../components/certops/certopsFormat.js';
import {
  DashboardActionButton,
  DashboardPanel as SharedDashboardPanel,
  DashboardPanelHeader,
  DashboardState,
} from '../components/DashboardPrimitives';
import SEO from '../components/SEO.jsx';
import TruncatedText from '../components/TruncatedText';
import { resolveCategoryVisual } from '../components/AssetInventoryTable';
import { AlertEligibilityOverview } from '../components/AlertStateDisplay.jsx';
import { AlertLifecycleEventRow } from '../components/AlertLifecycleTimeline.jsx';
import DashboardPagination from '../components/DashboardPagination.jsx';
import {
  ALERT_ELIGIBILITY_PAGE_SIZE_OPTIONS,
  useControlCenterData,
} from '../hooks/useControlCenterData';
import {
  useControlCenterStats,
  useControlCenterListPage,
} from '../hooks/useControlCenterStats';
import { useDashboardTheme } from '../hooks/useDashboardTheme';
import { useDashboardShellProps } from '../hooks/useDashboardShellProps';
import { formatDate, API_ENDPOINTS } from '../utils/apiClient';
import { formatProviderLabel } from '../utils/formatProviderLabel.js';

const EMPTY_BUCKETS = Object.freeze({});
const EMPTY_LIST = Object.freeze([]);

const PRIVILEGE_LEVEL_TOOLTIP =
  'Heuristic ranking for review priority, not provider-native scope analysis. ' +
  'Score starts at 2 points per scope, then adds weight for keywords like admin (+50), ' +
  'owner (+40), delete (+25), write/manage (+20), full (+15), and wildcards or "all" (+30). ' +
  'High: score 40+, medium: 15-39, low: below 15.';

function buildImportAutoSyncManagePath(provider, workspaceId, configId) {
  const params = new URLSearchParams();
  if (workspaceId) params.set('workspace', workspaceId);
  if (provider) params.set('import', provider);
  if (configId) params.set('autoSyncConfigId', configId);
  params.set('autoSyncManage', '1');
  return `/dashboard?${params.toString()}`;
}

function buildDashboardTokenPath(tokenId, workspaceId) {
  if (tokenId == null || tokenId === '') return null;
  const params = new URLSearchParams();
  if (workspaceId) params.set('workspace', workspaceId);
  params.set('token-id', String(tokenId));
  return `/dashboard?${params.toString()}`;
}

function formatPercent(count, total) {
  if (!total) return '0.0%';
  return `${((count / total) * 100).toFixed(1)}%`;
}

function buildHealthChartGradient(totalAssets, buckets) {
  const total = Math.max(totalAssets, 1);
  const healthyPercent = ((buckets.healthy || 0) / total) * 100;
  const duePercent = ((buckets.expiring8To30 || 0) / total) * 100;
  const criticalCount = Math.max(
    (buckets.critical || 0) - (buckets.expired || 0),
    0
  );
  const criticalPercent = (criticalCount / total) * 100;
  return `conic-gradient(#22c55e 0 ${healthyPercent}%, #f97316 ${healthyPercent}% ${
    healthyPercent + duePercent
  }%, #ef4444 ${healthyPercent + duePercent}% ${
    healthyPercent + duePercent + criticalPercent
  }%, #64748b ${healthyPercent + duePercent + criticalPercent}% 100%)`;
}

const HEALTH_LEGEND_ROWS = buckets => [
  ['Healthy', buckets.healthy || 0, '#22c55e'],
  ['Due soon', buckets.expiring8To30 || 0, '#f97316'],
  [
    'Critical',
    Math.max((buckets.critical || 0) - (buckets.expired || 0), 0),
    '#ef4444',
  ],
  ['Expired', buckets.expired || 0, '#64748b'],
];

function formatAttentionDays(daysLeft) {
  if (daysLeft == null) return 'No expiry';
  if (daysLeft < 0) return `${Math.abs(daysLeft)} days overdue`;
  if (daysLeft === 0) return 'Due today';
  return `${daysLeft} days`;
}

function getAttentionMeta(bucket, daysLeft) {
  if (bucket === 'expired' || daysLeft < 0) {
    return {
      Icon: AlertTriangle,
      color: '#f43f5e',
      bg: 'rgba(244, 63, 94, 0.14)',
    };
  }
  if (bucket === 'expiring7' || (daysLeft != null && daysLeft <= 7)) {
    return {
      Icon: AlertTriangle,
      color: '#ef4444',
      bg: 'rgba(239, 68, 68, 0.14)',
    };
  }
  return {
    Icon: Clock3,
    color: '#f97316',
    bg: 'rgba(249, 115, 22, 0.14)',
  };
}

function getStatusBadge(status) {
  const colorMap = {
    pending: 'yellow',
    failed: 'red',
    blocked: 'orange',
    limit_exceeded: 'orange',
    partial: 'orange',
    sent: 'green',
  };
  let label = status.replace('_', ' ');
  if (status === 'limit_exceeded') label = 'Limit exceeded';
  else if (status === 'blocked') label = 'Blocked';
  else if (status === 'partial') label = 'Partial';
  return (
    <Badge colorScheme={colorMap[status] || 'gray'} textTransform='capitalize'>
      {label}
    </Badge>
  );
}

function friendlyErrorMessage(errorMsg) {
  if (!errorMsg) return '';
  const msg = String(errorMsg);
  if (msg === 'OUT_OF_WINDOW') return 'Waiting for delivery window to open';
  if (msg.includes('MAX_ATTEMPTS')) return 'Max retry attempts exceeded';
  if (msg.includes('NO_CONTACTS_DEFINED')) return 'No contacts configured';
  return msg;
}

function getPrivilegeLevelBadge(level) {
  const map = {
    high: { label: 'High', colorScheme: 'red' },
    medium: { label: 'Medium', colorScheme: 'orange' },
    low: { label: 'Low', colorScheme: 'gray' },
  };
  const meta = map[level] || map.low;
  return (
    <Tooltip label={PRIVILEGE_LEVEL_TOOLTIP} fontSize='xs' maxW='320px'>
      <Badge
        colorScheme={meta.colorScheme}
        textTransform='capitalize'
        cursor='help'
      >
        {meta.label}
      </Badge>
    </Tooltip>
  );
}

function getPrivilegeAccent(level) {
  const map = {
    high: '#ef4444',
    medium: '#f97316',
    low: '#64748b',
  };
  return map[level] || '#64748b';
}

function getAutoSyncHealthBadge(health) {
  const map = {
    healthy: { label: 'Healthy', colorScheme: 'green' },
    failed: { label: 'Failed', colorScheme: 'red' },
    paused: { label: 'Paused', colorScheme: 'gray' },
    scheduled: { label: 'Scheduled', colorScheme: 'yellow' },
    overdue: { label: 'Overdue', colorScheme: 'orange' },
  };
  const meta = map[health] || map.scheduled;
  return (
    <Badge colorScheme={meta.colorScheme} textTransform='capitalize'>
      {meta.label}
    </Badge>
  );
}

function getAutoSyncAccent(health) {
  const map = {
    healthy: '#22c55e',
    failed: '#ef4444',
    paused: '#64748b',
    scheduled: '#eab308',
    overdue: '#f97316',
  };
  return map[health] || '#64748b';
}

function CompactEmptyState({ children }) {
  const { muted } = useDashboardTheme();
  return (
    <Text color={muted} fontSize='sm'>
      {children}
    </Text>
  );
}

function formatRelativeTime(dateStr) {
  const date = new Date(dateStr);
  const now = new Date();
  const diffMs = now - date;
  const diffMins = Math.floor(diffMs / (1000 * 60));
  const diffHours = Math.floor(diffMs / (1000 * 60 * 60));
  const diffDays = Math.floor(diffMs / (1000 * 60 * 60 * 24));

  if (diffMins < 1) return 'Just now';
  if (diffMins < 60) return `${diffMins}m ago`;
  if (diffHours < 24) return `${diffHours}h ago`;
  if (diffDays < 7) return `${diffDays}d ago`;
  return date.toLocaleDateString();
}

function getAlertChannelAttempts(alert) {
  if (alert.channel === 'email') {
    return typeof alert.attempts_email === 'number'
      ? alert.attempts_email
      : alert.attempts;
  }
  if (alert.channel === 'webhooks') {
    return typeof alert.attempts_webhooks === 'number'
      ? alert.attempts_webhooks
      : alert.attempts;
  }
  return alert.attempts;
}

function ControlCenterPanel({
  title,
  description,
  action,
  children,
  bodyProps,
  ...props
}) {
  const { border } = useDashboardTheme();

  return (
    <SharedDashboardPanel
      p={0}
      h='100%'
      display='flex'
      flexDirection='column'
      {...props}
    >
      {(title || description || action) && (
        <Box
          px={{ base: 4, md: 5 }}
          py={3}
          borderBottom='1px solid'
          borderColor={border}
        >
          <DashboardPanelHeader
            title={title}
            description={description}
            action={action}
            mb={0}
          />
        </Box>
      )}
      <Box
        p={{ base: 4, md: 5 }}
        flex='1'
        display='flex'
        flexDirection='column'
        minH={0}
        {...bodyProps}
      >
        {children}
      </Box>
    </SharedDashboardPanel>
  );
}

function InsightPanelSummary({ icon: Icon, accent, label, value, detail }) {
  const { text, muted, border } = useDashboardTheme();
  const summaryBg = useColorModeValue('gray.50', 'rgba(8, 13, 22, 0.58)');

  return (
    <Flex
      align='center'
      gap={3}
      px={3}
      py={2.5}
      flexShrink={0}
      borderRadius='md'
      border='1px solid'
      borderColor={border}
      bg={summaryBg}
    >
      <Circle size='34px' bg={`${accent}22`} color={accent} flex='0 0 auto'>
        <Icon size={16} strokeWidth={2} />
      </Circle>
      <Box minW={0} flex='1'>
        <Text
          color={muted}
          fontSize='xs'
          textTransform='uppercase'
          letterSpacing='0.04em'
        >
          {label}
        </Text>
        <Text color={text} fontSize='xl' fontWeight='bold' lineHeight='1.1'>
          {value}
        </Text>
        {detail ? (
          <Text color={muted} fontSize='xs' mt={0.5}>
            {detail}
          </Text>
        ) : null}
      </Box>
    </Flex>
  );
}

const INSIGHT_LIST_VISIBLE_ROWS = 6;
const INSIGHT_LIST_MAX_H = `${INSIGHT_LIST_VISIBLE_ROWS * 64}px`;
const INSIGHT_LIST_LOAD_MORE_THRESHOLD_PX = 48;

function InsightListShell({
  children,
  emptyMessage,
  onLoadMore,
  hasMore,
  isLoadingMore,
}) {
  const { border, muted } = useDashboardTheme();
  const listBg = useColorModeValue(
    'rgba(248, 250, 252, 0.72)',
    'rgba(8, 13, 22, 0.42)'
  );

  const handleScroll = useCallback(
    e => {
      if (!onLoadMore || !hasMore || isLoadingMore) return;
      const el = e.currentTarget;
      const distanceFromBottom =
        el.scrollHeight - el.scrollTop - el.clientHeight;
      if (distanceFromBottom <= INSIGHT_LIST_LOAD_MORE_THRESHOLD_PX) {
        onLoadMore();
      }
    },
    [onLoadMore, hasMore, isLoadingMore]
  );

  if (!children) {
    return <CompactEmptyState>{emptyMessage}</CompactEmptyState>;
  }

  return (
    <Box
      border='1px solid'
      borderColor={border}
      borderRadius='md'
      bg={listBg}
      overflow='hidden'
      w='100%'
      maxH={INSIGHT_LIST_MAX_H}
      overflowY='auto'
      flexShrink={0}
      onScroll={onLoadMore ? handleScroll : undefined}
    >
      <VStack align='stretch' spacing={0} divider={<Box h='1px' bg={border} />}>
        {children}
        {onLoadMore && isLoadingMore ? (
          <Flex align='center' justify='center' py={2}>
            <Spinner size='xs' color={muted} />
          </Flex>
        ) : null}
      </VStack>
    </Box>
  );
}

function InsightPanelBody({ children }) {
  return (
    <Box display='flex' flexDirection='column' w='100%' flex='0 0 auto' gap={3}>
      {children}
    </Box>
  );
}

function InsightSectionLabel({ children }) {
  const { muted } = useDashboardTheme();

  return (
    <Text
      color={muted}
      fontSize='xs'
      fontWeight='semibold'
      textTransform='uppercase'
      letterSpacing='0.04em'
      flexShrink={0}
    >
      {children}
    </Text>
  );
}

function InsightPanelFooterLink({ to, children, ...props }) {
  return (
    <Link
      as={RouterLink}
      to={to}
      fontSize='xs'
      fontWeight='semibold'
      color='#0ea5e9'
      flexShrink={0}
      display='inline-block'
      _hover={{ textDecoration: 'underline' }}
      {...props}
    >
      {children}
    </Link>
  );
}

function InsightListRow({
  accent,
  icon: Icon,
  iconVisual,
  title,
  titleTo,
  subtitle,
  meta,
  trailing,
  children,
}) {
  const { text, muted } = useDashboardTheme();
  const hoverBg = useColorModeValue(
    'rgba(255, 255, 255, 0.92)',
    'rgba(30, 41, 59, 0.38)'
  );
  const titleNode = titleTo ? (
    <Link
      as={RouterLink}
      to={titleTo}
      color={text}
      fontSize='sm'
      fontWeight='semibold'
      noOfLines={1}
      _hover={{ color: accent, textDecoration: 'underline' }}
    >
      {title}
    </Link>
  ) : (
    <Text color={text} fontSize='sm' fontWeight='semibold' noOfLines={1}>
      {title}
    </Text>
  );

  return (
    <Flex
      align='start'
      gap={3}
      px={3}
      py={3}
      borderLeft='3px solid'
      borderLeftColor={accent}
      _hover={{ bg: hoverBg }}
      transition='background 0.15s ease'
    >
      {Icon ? (
        <Circle
          size='32px'
          bg={iconVisual?.bg ?? `${accent}18`}
          color={iconVisual?.color ?? accent}
          border={iconVisual?.border ? '1px solid' : undefined}
          borderColor={iconVisual?.border}
          flex='0 0 auto'
          mt={0.5}
        >
          <Icon size={15} strokeWidth={2} />
        </Circle>
      ) : null}
      <Box minW={0} flex='1'>
        <Flex justify='space-between' align='start' gap={2} flexWrap='wrap'>
          <Box minW='140px' flex='1'>
            {titleNode}
            {subtitle ? (
              <Text color={muted} fontSize='xs' mt={0.5} noOfLines={1}>
                {subtitle}
              </Text>
            ) : null}
          </Box>
          {trailing ? (
            <Box flexShrink={0} sx={{ '& > *': { flexWrap: 'wrap' } }}>
              {trailing}
            </Box>
          ) : null}
        </Flex>
        {meta ? (
          <Text color={muted} fontSize='xs' mt={1.5} noOfLines={1}>
            {meta}
          </Text>
        ) : null}
        {children}
      </Box>
    </Flex>
  );
}

function AssetHealthPieChart({ totalAssets, buckets, chartInnerBg }) {
  const { text, muted } = useDashboardTheme();

  return (
    <Stack
      spacing={5}
      align='center'
      flexShrink={0}
      direction={{ base: 'column', sm: 'row' }}
    >
      <Circle
        size='112px'
        bg={buildHealthChartGradient(totalAssets, buckets)}
        boxShadow='0 0 0 1px rgba(148, 163, 184, 0.12) inset'
        flex='0 0 auto'
      >
        <Circle size='64px' bg={chartInnerBg}>
          <Text color={text} fontWeight='bold'>
            {totalAssets}
          </Text>
        </Circle>
      </Circle>
      <VStack align='stretch' spacing={2} flex='1' w='100%'>
        {HEALTH_LEGEND_ROWS(buckets).map(([label, count, color]) => (
          <Flex key={label} justify='space-between' gap={3} fontSize='sm'>
            <HStack spacing={2} minW={0}>
              <Circle size='8px' bg={color} flexShrink={0} />
              <Text color={muted}>{label}</Text>
            </HStack>
            <Text color={text} fontWeight='medium' whiteSpace='nowrap'>
              {count} ({formatPercent(count, totalAssets)})
            </Text>
          </Flex>
        ))}
      </VStack>
    </Stack>
  );
}

function InventorySnapshotPanel({ totalAssets, buckets, sources }) {
  const { text, muted, surface } = useDashboardTheme();
  const { colorMode } = useColorMode();
  const hasCategories = sources.length > 0;

  return (
    <InsightPanelBody>
      <AssetHealthPieChart
        totalAssets={totalAssets}
        buckets={buckets}
        chartInnerBg={surface}
      />

      <Box display='flex' flexDirection='column' gap={2}>
        <InsightSectionLabel>By category</InsightSectionLabel>
        <InsightListShell emptyMessage='No categories reporting assets yet.'>
          {hasCategories
            ? sources.slice(0, 5).map(source => {
                const categoryKey = source.key || 'general';
                const visual = resolveCategoryVisual(
                  categoryKey,
                  colorMode === 'light'
                );
                const chip = getCategoryChipProps(categoryKey);
                const CategoryIcon = visual.icon;
                return (
                  <InsightListRow
                    key={source.key || source.name}
                    accent={visual.color}
                    icon={CategoryIcon}
                    iconVisual={visual}
                    title={source.name}
                    subtitle={chip.label}
                    trailing={
                      <VStack spacing={0} align='flex-end'>
                        <Text color={text} fontSize='sm' fontWeight='semibold'>
                          {source.count}
                        </Text>
                        <Text color={muted} fontSize='xs'>
                          {formatPercent(source.count, totalAssets)}
                        </Text>
                      </VStack>
                    }
                  />
                );
              })
            : null}
        </InsightListShell>
      </Box>
    </InsightPanelBody>
  );
}

function getCategoryChipProps(category) {
  const map = {
    cert: { label: 'Certificate', colorScheme: 'blue' },
    key_secret: { label: 'Key/Secret', colorScheme: 'green' },
    license: { label: 'License', colorScheme: 'purple' },
    general: { label: 'General', colorScheme: 'gray' },
  };
  return map[category] || { label: category || 'Asset', colorScheme: 'gray' };
}

function PrivilegeScopePreview({ text }) {
  const previewBg = useColorModeValue(
    'rgba(139, 92, 246, 0.08)',
    'rgba(139, 92, 246, 0.14)'
  );

  return (
    <Box mt={2} px={2.5} py={1.5} borderRadius='md' bg={previewBg}>
      <TruncatedText text={text} maxLines={2} maxWidth='100%' />
    </Box>
  );
}

function MetricCard({ icon: Icon, label, value, detail, accent }) {
  const { text, muted } = useDashboardTheme();

  return (
    <SharedDashboardPanel p={4} minH='96px'>
      <HStack align='center' spacing={3}>
        <Circle size='38px' bg={`${accent}22`} color={accent} flex='0 0 auto'>
          <Icon size={19} strokeWidth={2} />
        </Circle>
        <Box minW={0}>
          <Text color={muted} fontSize='sm' lineHeight='1.25'>
            {label}
          </Text>
          <Text color={text} fontSize='2xl' fontWeight='bold' lineHeight='1.1'>
            {value}
          </Text>
          <Text color={muted} fontSize='xs' mt={1}>
            {detail}
          </Text>
        </Box>
      </HStack>
    </SharedDashboardPanel>
  );
}

function ControlStatCard({ label, value, help, color }) {
  const { text, muted } = useDashboardTheme();
  const valueColor = color || text;

  return (
    <SharedDashboardPanel p={4} minH='108px'>
      <VStack align='stretch' spacing={1}>
        <Text color={muted} fontSize='sm' lineHeight='1.25'>
          {label}
        </Text>
        <Text
          color={valueColor}
          style={{ color: valueColor }}
          fontSize='2xl'
          fontWeight='bold'
        >
          {value}
        </Text>
        {help ? (
          <Text color={muted} fontSize='xs'>
            {help}
          </Text>
        ) : null}
      </VStack>
    </SharedDashboardPanel>
  );
}

function AlertQueueReference({ alert }) {
  if (
    !alert.id ||
    !['failed', 'blocked', 'limit_exceeded', 'partial'].includes(alert.status)
  ) {
    return null;
  }
  return (
    <Text fontSize='xs' overflowWrap='anywhere' userSelect='all'>
      Alert reference: {alert.id}
    </Text>
  );
}

function AlertQueueMobileCard({ alert, channelAttempts }) {
  const { text, muted, border, dashboard } = useDashboardTheme();
  const cardBg = useColorModeValue('white', dashboard.bg.panelHover);
  const detailBg = useColorModeValue('gray.50', 'rgba(8, 13, 22, 0.58)');
  const channelLabel = alert.channel_display || alert.channel || 'None';
  const errorMessage = friendlyErrorMessage(
    alert.channel_error_message || alert.error_message || ''
  );

  return (
    <Box
      bg={cardBg}
      border='1px solid'
      borderColor={border}
      borderRadius='md'
      p={4}
    >
      <VStack align='stretch' spacing={3}>
        <Flex align='start' justify='space-between' gap={3}>
          <Box minW={0}>
            <Text
              color={text}
              fontSize='sm'
              fontWeight='semibold'
              noOfLines={2}
            >
              {alert.token_name || `Token #${alert.token_id}`}
            </Text>
            <Text color={muted} fontSize='xs' noOfLines={1}>
              {alert.token_type || 'Unknown'}
            </Text>
            <AlertQueueReference alert={alert} />
          </Box>
          {getStatusBadge(alert.status)}
        </Flex>

        <SimpleGrid columns={2} spacing={3}>
          <Box>
            <Text color={muted} fontSize='xs'>
              Days
            </Text>
            <Text color={text} fontSize='sm' fontWeight='medium'>
              {alert.threshold_days}
            </Text>
          </Box>
          <Box>
            <Text color={muted} fontSize='xs'>
              Due
            </Text>
            <Text color={text} fontSize='sm' fontWeight='medium'>
              {alert.due_date
                ? new Date(alert.due_date).toISOString().slice(0, 10)
                : '-'}
            </Text>
          </Box>
          <Box>
            <Text color={muted} fontSize='xs'>
              Channel
            </Text>
            <Badge colorScheme={alert.channel === 'email' ? 'green' : 'blue'}>
              {channelLabel}
            </Badge>
          </Box>
          <Box>
            <Text color={muted} fontSize='xs'>
              Attempts
            </Text>
            <Text color={text} fontSize='sm' fontWeight='medium'>
              {channelAttempts}
            </Text>
          </Box>
        </SimpleGrid>

        {errorMessage ? (
          <Box bg={detailBg} border='1px solid' borderColor={border} p={3}>
            <Text color={muted} fontSize='xs' mb={1}>
              Error
            </Text>
            <Text color={text} fontSize='sm' wordBreak='break-word'>
              {errorMessage}
            </Text>
          </Box>
        ) : null}

        <Text color={muted} fontSize='xs'>
          Updated {formatRelativeTime(alert.updated_at)}
        </Text>
      </VStack>
    </Box>
  );
}

function SectionState({
  status,
  error,
  emptyTitle,
  emptyDetail,
  unauthorizedTitle = 'Access restricted',
  unauthorizedDetail = 'You need manager or admin access to view this section.',
  children,
}) {
  const { muted } = useDashboardTheme();

  if (status === 'loading' || status === 'refreshing') {
    return (
      <Flex flex='1' align='center' justify='center' py={4} minH='12rem'>
        <HStack spacing={3}>
          <Spinner size='sm' color='blue.300' />
          <Text color={muted} fontSize='sm'>
            {status === 'refreshing' ? 'Refreshing…' : 'Loading…'}
          </Text>
        </HStack>
      </Flex>
    );
  }

  if (status === 'unauthorized') {
    return (
      <Alert status='warning' variant='left-accent'>
        <AlertIcon />
        <Box>
          <AlertDescription fontWeight='medium'>
            {unauthorizedTitle}
          </AlertDescription>
          <Text color={muted} fontSize='sm' mt={1}>
            {unauthorizedDetail}
          </Text>
        </Box>
      </Alert>
    );
  }

  if (status === 'error') {
    return (
      <Alert status='error' variant='left-accent'>
        <AlertIcon />
        <AlertDescription>
          {error || 'Failed to load this section.'}
        </AlertDescription>
      </Alert>
    );
  }

  if (status === 'empty') {
    return (
      <Flex flex='1' align='center' justify='center' minH='12rem'>
        <DashboardState title={emptyTitle} description={emptyDetail} py={6} />
      </Flex>
    );
  }

  return (
    <VStack align='stretch' spacing={3} flex='1'>
      {status === 'partial' ? (
        <Alert status='warning' variant='left-accent'>
          <AlertIcon />
          <AlertDescription>
            Some data could not be loaded. Showing the latest available results.
          </AlertDescription>
        </Alert>
      ) : null}
      {children}
    </VStack>
  );
}

const CONTROL_CENTER_PAGE_LAYOUT = {
  variant: 'wide',
  contentProps: {
    px: { base: 4, lg: 4, '2xl': 5 },
    py: { base: 5, lg: 3 },
  },
};

function useControlCenterShellProps({
  theme,
  location,
  session,
  alertData,
  selectedWorkspace,
  dashboardCanSeeManagerNav,
  onLogout,
  onAccountClick,
}) {
  const { workspaces, setSelectedWorkspaceId } = alertData;
  const notificationProps = useDashboardShellProps({
    session,
    dashboardWorkspaces: workspaces,
    dashboardWorkspace: selectedWorkspace,
    onWorkspaceSelect: workspace => {
      if (workspace?.id) setSelectedWorkspaceId(workspace.id);
    },
  });

  return useMemo(() => {
    const sessionName =
      session?.displayName || session?.name || session?.email || 'User';
    const sessionEmail = session?.email || '';
    const sessionInitials = String(sessionName)
      .split(/\s+/)
      .filter(Boolean)
      .slice(0, 2)
      .map(part => part[0])
      .join('')
      .toUpperCase();

    return {
      dashboardColors: theme,
      currentPath: location.pathname,
      sessionName,
      sessionEmail,
      sessionInitials,
      dashboardWorkspaces: workspaces,
      dashboardWorkspace: selectedWorkspace,
      workspaceLabel: selectedWorkspace?.name || 'Current workspace',
      onWorkspaceSelect: workspace => {
        if (workspace?.id) {
          setSelectedWorkspaceId(workspace.id);
        }
      },
      dashboardNotifications: notificationProps.dashboardNotifications,
      dashboardUnreadCount: notificationProps.dashboardUnreadCount,
      onNotificationClick: notificationProps.onNotificationClick,
      onMarkAllNotificationsRead: notificationProps.onMarkAllNotificationsRead,
      onLogout,
      onAccountClick,
      dashboardCanSeeManagerNav,
      isSystemAdmin: session?.isAdmin === true,
      pageTitle: 'Control center',
    };
  }, [
    theme,
    location.pathname,
    session,
    workspaces,
    setSelectedWorkspaceId,
    selectedWorkspace,
    onLogout,
    onAccountClick,
    dashboardCanSeeManagerNav,
    notificationProps.dashboardNotifications,
    notificationProps.dashboardUnreadCount,
    notificationProps.onNotificationClick,
    notificationProps.onMarkAllNotificationsRead,
  ]);
}

export default function ControlCenter({ session, onLogout, onAccountClick }) {
  const location = useLocation();
  const theme = useDashboardTheme();
  const { pageBg, surface, text, muted, border } = theme;
  const { colorMode } = useColorMode();

  const tableHeadBg = useColorModeValue('gray.50', 'rgba(8, 13, 22, 0.84)');
  const tableHeadColor = useColorModeValue(
    'gray.600',
    'rgba(148, 163, 184, 0.92)'
  );
  const tableCellColor = useColorModeValue(
    'gray.800',
    'rgba(226, 232, 240, 0.94)'
  );
  const successValueColor = useColorModeValue('#15803d', '#22c55e');
  const cautionValueColor = useColorModeValue('#c2410c', '#fb923c');
  const pendingValueColor = useColorModeValue('#b45309', '#facc15');
  const blockedValueColor = useColorModeValue('#b91c1c', '#f87171');

  const assetStats = useControlCenterStats();
  const alertData = useControlCenterData();
  const alertActivity = alertData.alertActivity || EMPTY_LIST;
  const workspaceAlertingPanelRef = useRef(null);
  // Keep Queue / Eligibility / Activity panes a stable height so empty states
  // center inside the panel instead of collapsing into the page middle.
  const WORKSPACE_ALERT_TAB_MIN_H = '20rem';

  const preserveWorkspaceAlertingScroll = useCallback(() => {
    const y = window.scrollY;
    const x = window.scrollX;
    requestAnimationFrame(() => {
      window.scrollTo(x, y);
      workspaceAlertingPanelRef.current?.scrollIntoView({
        block: 'nearest',
        inline: 'nearest',
      });
    });
  }, []);

  const selectedWorkspace = useMemo(
    () =>
      alertData.workspaces.find(
        workspace => workspace.id === alertData.selectedWorkspaceId
      ) ||
      alertData.eligibleWorkspaces.find(
        workspace => workspace.id === alertData.selectedWorkspaceId
      ) ||
      null,
    [
      alertData.workspaces,
      alertData.eligibleWorkspaces,
      alertData.selectedWorkspaceId,
    ]
  );

  const dashboardCanSeeManagerNav =
    alertData.isAdminAny ||
    alertData.eligibleWorkspaces.length > 0 ||
    alertData.workspaces.length <= 1;

  const statsData = assetStats.data;
  const statsRevision = assetStats.dataRevision || 0;
  const buckets = statsData?.buckets || EMPTY_BUCKETS;
  const totalAssets = statsData?.totalAssets || 0;
  const sources = statsData?.sources || EMPTY_LIST;
  const needsAttention = statsData?.needsAttention || EMPTY_LIST;
  const neverExpiresSeed = useMemo(
    () => ({
      items: statsData?.neverExpires || EMPTY_LIST,
      hasMore: Boolean(statsData?.neverExpiresHasMore),
      refreshToken: statsRevision,
    }),
    [statsData?.neverExpires, statsData?.neverExpiresHasMore, statsRevision]
  );
  const neverExpiresPage = useControlCenterListPage(
    API_ENDPOINTS.WORKSPACE_CONTROL_CENTER_NEVER_EXPIRES,
    neverExpiresSeed
  );
  const neverExpires = neverExpiresPage.items;
  const privilegeHighlightsSeed = useMemo(
    () => ({
      items: statsData?.privilegeHighlights || EMPTY_LIST,
      hasMore: Boolean(statsData?.privilegeHighlightsHasMore),
      refreshToken: statsRevision,
    }),
    [
      statsData?.privilegeHighlights,
      statsData?.privilegeHighlightsHasMore,
      statsRevision,
    ]
  );
  const privilegeHighlightsPage = useControlCenterListPage(
    API_ENDPOINTS.WORKSPACE_CONTROL_CENTER_PRIVILEGE_HIGHLIGHTS,
    privilegeHighlightsSeed
  );
  const privilegeHighlights = privilegeHighlightsPage.items;
  const autoSyncRows = Array.isArray(statsData?.autoSync)
    ? statsData.autoSync
    : EMPTY_LIST;
  const [privilegeSortDesc, setPrivilegeSortDesc] = useState(true);

  const sortedPrivilegeHighlights = useMemo(() => {
    const list = [...privilegeHighlights];
    list.sort((a, b) => {
      const diff = (a.score || 0) - (b.score || 0);
      if (diff !== 0) {
        return privilegeSortDesc ? -diff : diff;
      }
      return String(a.name || '').localeCompare(String(b.name || ''));
    });
    return list;
  }, [privilegeHighlights, privilegeSortDesc]);

  // Prefer the workspace-wide aggregate: privilegeHighlights is a preview
  // list loaded incrementally via infinite scroll, so its current length
  // undercounts workspaces with many scoped credentials until fully loaded.
  const privilegeHighlightsCount =
    statsData?.privilegeHighlightsTotal ?? privilegeHighlights.length ?? 0;
  const isPrivilegeListCapped =
    privilegeHighlightsCount > privilegeHighlights.length;

  const autoSyncHealthSummary = useMemo(() => {
    const healthy = autoSyncRows.filter(row => row.health === 'healthy').length;
    const failed = autoSyncRows.filter(row => row.health === 'failed').length;
    const paused = autoSyncRows.filter(row => row.health === 'paused').length;
    return { healthy, failed, paused };
  }, [autoSyncRows]);

  const { ready: certOpsReady, enabled: certOpsEnabled } =
    useCertOpsAvailability();
  const { items: managedCertItems, loading: certOpsLoading } =
    useWorkspaceCertOps();

  const {
    linked: linkedManagedCerts,
    linkedCount: managedCertCount,
    provisioningCount: provisioningCertCount,
    unlinkedCount: unlinkedCertCount,
  } = useMemo(
    () => summarizeManagedCertificates(managedCertItems),
    [managedCertItems]
  );

  // linkedManagedCerts is already fully loaded client-side (useWorkspaceCertOps
  // fetches the whole workspace inventory in one request), so "load more" here
  // just reveals more of what summarizeManagedCertificates already sorted by
  // soonest expiry, rather than making another network call.
  const [managedCertVisibleCount, setManagedCertVisibleCount] = useState(
    INSIGHT_LIST_VISIBLE_ROWS
  );
  useEffect(() => {
    setManagedCertVisibleCount(INSIGHT_LIST_VISIBLE_ROWS);
  }, [linkedManagedCerts]);
  const managedCertHighlights = useMemo(
    () =>
      summarizeManagedCertificates(managedCertItems, {
        highlightLimit: managedCertVisibleCount,
      }).highlights,
    [managedCertItems, managedCertVisibleCount]
  );
  const managedCertHasMore =
    managedCertVisibleCount < linkedManagedCerts.length;
  const loadMoreManagedCerts = useCallback(() => {
    setManagedCertVisibleCount(count =>
      Math.min(count + INSIGHT_LIST_VISIBLE_ROWS, linkedManagedCerts.length)
    );
  }, [linkedManagedCerts.length]);

  const managedCertSummaryDetail = useMemo(() => {
    if (certOpsLoading) return 'Loading inventory...';
    const urgent = linkedManagedCerts.filter(cert =>
      ['expiring', 'expired', 'renewing'].includes(
        String(cert.status || '').toLowerCase()
      )
    ).length;
    // Only the explicit not-configured state is counted, so an API build that
    // predates the renewal field cannot inflate this into a false alarm.
    const notAutoRenewed = linkedManagedCerts.filter(
      cert =>
        renewalDescriptor(cert.renewal).state === RENEWAL_STATES.notConfigured
    ).length;
    // Listed first when both apply: an expiring certificate is already visible
    // from its own badge, whereas a certificate that will never auto-renew
    // looks perfectly healthy right up until the day it expires.
    const signals = [];
    if (notAutoRenewed > 0) {
      signals.push(`${notAutoRenewed} without auto-renewal`);
    }
    if (urgent > 0) signals.push(`${urgent} expiring or expired`);
    if (provisioningCertCount > 0) {
      signals.push(`${provisioningCertCount} provisioning`);
    }
    if (unlinkedCertCount > 0) {
      signals.push(`${unlinkedCertCount} not linked to a token`);
    }
    if (signals.length === 0) return 'Registered in this workspace';
    return `${signals.join(' · ')} · ${managedCertCount} registered`;
  }, [
    certOpsLoading,
    linkedManagedCerts,
    managedCertCount,
    provisioningCertCount,
    unlinkedCertCount,
  ]);

  // Prefer the workspace-wide aggregate: neverExpires is a preview list capped
  // by the backend (LIMIT 12), so its length undercounts large inventories.
  const neverExpiresCount = buckets.neverExpires ?? neverExpires.length ?? 0;

  const usageRatio = alertData.planInfo.alertLimitMonth
    ? Math.min(
        1,
        (alertData.stats.monthUsage || 0) / alertData.planInfo.alertLimitMonth
      )
    : 0;
  const usageColor =
    usageRatio >= 0.9
      ? blockedValueColor
      : usageRatio >= 0.75
        ? cautionValueColor
        : successValueColor;

  const assetSectionStatus = assetStats.isUnauthorized
    ? 'unauthorized'
    : assetStats.isLoading
      ? 'loading'
      : assetStats.isRefreshing
        ? 'refreshing'
        : assetStats.isError
          ? 'error'
          : assetStats.isPartial
            ? 'partial'
            : !statsData
              ? 'empty'
              : 'ready';

  const alertSectionStatus = alertData.unauthorized
    ? 'unauthorized'
    : alertData.loading
      ? 'loading'
      : alertData.refreshing
        ? 'refreshing'
        : alertData.error
          ? 'error'
          : alertData.noEligibleAccess
            ? 'unauthorized'
            : alertData.partial
              ? 'partial'
              : 'ready';

  const alertActivityStatus = alertData.alertActivityLoading
    ? 'loading'
    : alertData.alertActivityError
      ? alertActivity.length > 0
        ? 'partial'
        : 'error'
      : alertActivity.length === 0
        ? 'empty'
        : 'ready';

  const handleRefreshAll = () => {
    assetStats.refetch();
    alertData.refresh();
  };

  const dashboardShellProps = useControlCenterShellProps({
    theme,
    location,
    session,
    alertData,
    selectedWorkspace,
    dashboardCanSeeManagerNav,
    onLogout,
    onAccountClick,
  });

  return (
    <>
      <SEO
        title='Control center'
        description='Asset health overview, alert delivery statistics, and alert queue'
        noindex
      />
      <Box
        color={text}
        minH='100vh'
        bg={pageBg}
        sx={{
          '.chakra-table th': {
            color: tableHeadColor,
            borderColor: border,
            background: tableHeadBg,
            fontSize: '0.72rem',
            letterSpacing: '0',
            textTransform: 'none',
          },
          '.chakra-table td': {
            color: tableCellColor,
            borderColor: border,
          },
        }}
      >
        <DashboardShell {...dashboardShellProps}>
          <Box
            {...CONTROL_CENTER_PAGE_LAYOUT.contentProps}
            data-tour='control-center-page'
          >
            <VStack spacing={6} align='stretch'>
              <Box>
                <SectionState
                  status={
                    assetSectionStatus === 'ready'
                      ? 'ready'
                      : assetSectionStatus
                  }
                  error={assetStats.error}
                  emptyTitle='No asset statistics yet'
                  emptyDetail='Add assets to your workspace to see health metrics here.'
                  unauthorizedDetail='Select a workspace where you have manager or admin access.'
                >
                  <Box data-tour='control-center-metrics'>
                    <SimpleGrid
                      columns={{ base: 1, sm: 2, xl: 5 }}
                      spacing={3}
                      mb={3}
                    >
                      <MetricCard
                        icon={Layers}
                        label='Total assets'
                        value={totalAssets}
                        detail='Across all sections'
                        accent='#3b82f6'
                      />
                      <MetricCard
                        icon={Clock3}
                        label='Expiring in 7 days'
                        value={buckets.expiring7 || 0}
                        detail={`${formatPercent(buckets.expiring7 || 0, totalAssets)} of total`}
                        accent='#f59e0b'
                      />
                      <MetricCard
                        icon={CalendarClock}
                        label='Expiring in 8–30 days'
                        value={buckets.expiring8To30 || 0}
                        detail={`${formatPercent(buckets.expiring8To30 || 0, totalAssets)} of total`}
                        accent='#f97316'
                      />
                      <MetricCard
                        icon={ShieldAlert}
                        label='Critical / expired'
                        value={buckets.critical || 0}
                        detail={`${formatPercent(buckets.critical || 0, totalAssets)} of total`}
                        accent='#ef4444'
                      />
                      <MetricCard
                        icon={PlugZap}
                        label='Asset categories'
                        value={sources.length}
                        detail={
                          sources.length > 0
                            ? 'Categories reporting assets'
                            : 'No categorized assets yet'
                        }
                        accent='#22c55e'
                      />
                    </SimpleGrid>

                    <SimpleGrid
                      spacing={3}
                      alignItems='stretch'
                      data-tour='control-center-overview'
                      templateColumns={{
                        base: 'minmax(0, 1fr)',
                        md: 'repeat(2, minmax(0, 1fr))',
                        xl: 'repeat(3, minmax(0, 1fr))',
                      }}
                    >
                      <ControlCenterPanel
                        gridColumn={{ md: '1 / -1', xl: 'auto' }}
                        title='Needs attention'
                      >
                        <InsightPanelBody>
                          {needsAttention.length === 0 ? (
                            <CompactEmptyState>
                              All clear. No assets are due soon.
                            </CompactEmptyState>
                          ) : (
                            <>
                              <InsightPanelSummary
                                icon={AlertTriangle}
                                accent='#f97316'
                                label='Due soon'
                                value={needsAttention.length}
                                detail='Sorted by nearest expiry'
                              />
                              <InsightListShell>
                                {needsAttention.map(item => {
                                  const meta = getAttentionMeta(
                                    item.bucket,
                                    item.daysLeft
                                  );
                                  const AttentionIcon = meta.Icon;
                                  return (
                                    <InsightListRow
                                      key={item.id}
                                      accent={meta.color}
                                      icon={AttentionIcon}
                                      title={item.name}
                                      titleTo={buildDashboardTokenPath(
                                        item.id,
                                        alertData.selectedWorkspaceId
                                      )}
                                      subtitle={
                                        [item.type, item.category]
                                          .filter(Boolean)
                                          .join(' · ') || 'Asset'
                                      }
                                      trailing={
                                        <Text
                                          color={meta.color}
                                          fontSize='xs'
                                          fontWeight='semibold'
                                          whiteSpace='nowrap'
                                        >
                                          {formatAttentionDays(item.daysLeft)}
                                        </Text>
                                      }
                                    />
                                  );
                                })}
                              </InsightListShell>
                            </>
                          )}
                        </InsightPanelBody>
                      </ControlCenterPanel>

                      <ControlCenterPanel
                        title='Inventory snapshot'
                        description='Expiry health and category mix'
                      >
                        <InventorySnapshotPanel
                          totalAssets={totalAssets}
                          buckets={buckets}
                          sources={sources}
                        />
                      </ControlCenterPanel>

                      <ControlCenterPanel
                        title='Never expires'
                        description='Perpetual assets with no expiry date'
                      >
                        <InsightPanelBody>
                          <InsightPanelSummary
                            icon={Infinity}
                            accent='#3b82f6'
                            label='Perpetual assets'
                            value={neverExpiresCount}
                            detail={
                              totalAssets
                                ? `${formatPercent(neverExpiresCount, totalAssets)} of workspace inventory`
                                : 'Across this workspace'
                            }
                          />
                          <InsightListShell
                            emptyMessage='No perpetual assets in this workspace.'
                            onLoadMore={neverExpiresPage.loadMore}
                            hasMore={neverExpiresPage.hasMore}
                            isLoadingMore={neverExpiresPage.isLoadingMore}
                          >
                            {neverExpires.length > 0
                              ? neverExpires.map(item => {
                                  const chip = getCategoryChipProps(
                                    item.category
                                  );
                                  const visual = resolveCategoryVisual(
                                    item.category,
                                    colorMode === 'light'
                                  );
                                  const CategoryIcon = visual.icon;
                                  return (
                                    <InsightListRow
                                      key={item.id}
                                      accent={visual.color}
                                      icon={CategoryIcon}
                                      iconVisual={visual}
                                      title={item.name}
                                      titleTo={buildDashboardTokenPath(
                                        item.id,
                                        alertData.selectedWorkspaceId
                                      )}
                                      subtitle={item.type || 'Asset'}
                                      trailing={
                                        <Badge
                                          colorScheme={chip.colorScheme}
                                          variant='subtle'
                                        >
                                          {item.categoryLabel || chip.label}
                                        </Badge>
                                      }
                                      meta={
                                        item.section
                                          ? `Section: ${item.section}`
                                          : 'No section assigned'
                                      }
                                    />
                                  );
                                })
                              : null}
                          </InsightListShell>
                        </InsightPanelBody>
                      </ControlCenterPanel>
                    </SimpleGrid>

                    <SimpleGrid
                      columns={{ base: 1, xl: 3 }}
                      spacing={3}
                      mt={3}
                      alignItems='stretch'
                      data-tour='control-center-insights'
                    >
                      <ControlCenterPanel
                        title='Scopes & privileges'
                        description={
                          <Tooltip
                            label={PRIVILEGE_LEVEL_TOOLTIP}
                            fontSize='xs'
                            maxW='320px'
                          >
                            <Text as='span' cursor='help'>
                              Credentials ranked by scope count and privilege
                              keywords
                            </Text>
                          </Tooltip>
                        }
                        action={
                          <DashboardActionButton
                            size='sm'
                            variant='outline'
                            borderColor={border}
                            leftIcon={<ArrowDownUp size={14} />}
                            onClick={() => setPrivilegeSortDesc(prev => !prev)}
                            isDisabled={privilegeHighlights.length === 0}
                          >
                            {privilegeSortDesc
                              ? 'Highest first'
                              : 'Lowest first'}
                          </DashboardActionButton>
                        }
                      >
                        <InsightPanelBody>
                          <InsightPanelSummary
                            icon={KeyRound}
                            accent='#8b5cf6'
                            label='Scoped credentials'
                            value={privilegeHighlightsCount}
                            detail={
                              privilegeHighlights.filter(
                                item => item.level === 'high'
                              ).length
                                ? `${
                                    privilegeHighlights.filter(
                                      item => item.level === 'high'
                                    ).length
                                  } high-privilege asset(s) need review`
                                : isPrivilegeListCapped
                                  ? `Loaded ${privilegeHighlights.length} of ${privilegeHighlightsCount}, scroll to load more`
                                  : 'Review API keys with the broadest scopes'
                            }
                          />
                          <InsightListShell
                            emptyMessage='No scopes or privileges recorded on assets yet.'
                            onLoadMore={privilegeHighlightsPage.loadMore}
                            hasMore={privilegeHighlightsPage.hasMore}
                            isLoadingMore={
                              privilegeHighlightsPage.isLoadingMore
                            }
                          >
                            {sortedPrivilegeHighlights.length > 0
                              ? sortedPrivilegeHighlights.map(item => (
                                  <InsightListRow
                                    key={item.id}
                                    accent={getPrivilegeAccent(item.level)}
                                    icon={KeyRound}
                                    title={item.name}
                                    titleTo={buildDashboardTokenPath(
                                      item.id,
                                      alertData.selectedWorkspaceId
                                    )}
                                    subtitle={item.type || 'Credential'}
                                    trailing={getPrivilegeLevelBadge(
                                      item.level
                                    )}
                                  >
                                    <PrivilegeScopePreview
                                      text={item.preview || item.privileges}
                                    />
                                    <HStack spacing={2} mt={2}>
                                      <Badge variant='subtle'>
                                        {item.scopeCount || 0} scope(s)
                                      </Badge>
                                      <Badge
                                        variant='subtle'
                                        colorScheme='purple'
                                      >
                                        Score {item.score || 0}
                                      </Badge>
                                    </HStack>
                                  </InsightListRow>
                                ))
                              : null}
                          </InsightListShell>
                        </InsightPanelBody>
                      </ControlCenterPanel>

                      <ControlCenterPanel
                        title='Auto-sync'
                        description='Integration schedules and last run health'
                      >
                        <InsightPanelBody>
                          <InsightPanelSummary
                            icon={RefreshCw}
                            accent='#22c55e'
                            label='Active jobs'
                            value={autoSyncRows.length}
                            detail={
                              autoSyncRows.length
                                ? `${autoSyncHealthSummary.healthy} healthy · ${autoSyncHealthSummary.failed} failed · ${autoSyncHealthSummary.paused} paused`
                                : 'Connect imports to keep inventory fresh'
                            }
                          />
                          <InsightListShell emptyMessage='No auto-sync jobs configured for this workspace.'>
                            {autoSyncRows.length > 0
                              ? autoSyncRows.map(row => (
                                  <InsightListRow
                                    key={row.id || row.provider}
                                    accent={getAutoSyncAccent(row.health)}
                                    icon={RefreshCw}
                                    title={
                                      row.name ||
                                      formatProviderLabel(row.provider)
                                    }
                                    subtitle={row.scheduleLabel}
                                    trailing={getAutoSyncHealthBadge(
                                      row.health
                                    )}
                                    meta={
                                      row.lastSyncAt
                                        ? `Last sync ${formatRelativeTime(row.lastSyncAt)}${
                                            row.lastSyncItemsCount != null
                                              ? ` · ${row.lastSyncItemsCount} item(s)`
                                              : ''
                                          }`
                                        : 'No successful sync yet'
                                    }
                                  >
                                    {row.nextSyncAt ? (
                                      <Text color={muted} fontSize='xs' mt={2}>
                                        Next run {formatDate(row.nextSyncAt)}
                                      </Text>
                                    ) : null}
                                    {row.lastSyncError &&
                                    row.health === 'failed' ? (
                                      <Text
                                        color={blockedValueColor}
                                        fontSize='xs'
                                        mt={1}
                                        noOfLines={2}
                                      >
                                        {row.lastSyncError}
                                      </Text>
                                    ) : null}
                                    {row.provider ? (
                                      <InsightPanelFooterLink
                                        to={buildImportAutoSyncManagePath(
                                          row.provider,
                                          alertData.selectedWorkspaceId,
                                          row.id
                                        )}
                                      >
                                        Manage auto-sync in Import tokens
                                      </InsightPanelFooterLink>
                                    ) : null}
                                  </InsightListRow>
                                ))
                              : null}
                          </InsightListShell>
                        </InsightPanelBody>
                      </ControlCenterPanel>

                      <ControlCenterPanel
                        title='Certificate Management'
                        description='Managed certificates linked to your token inventory'
                      >
                        {!certOpsReady ? (
                          <InsightPanelBody>
                            <CompactEmptyState>
                              Checking certificate operations availability...
                            </CompactEmptyState>
                          </InsightPanelBody>
                        ) : certOpsEnabled ? (
                          <InsightPanelBody>
                            <InsightPanelSummary
                              icon={Shield}
                              accent='#6366f1'
                              label='Managed certificates'
                              value={managedCertCount}
                              detail={managedCertSummaryDetail}
                            />
                            <InsightListShell
                              emptyMessage={
                                provisioningCertCount + unlinkedCertCount > 0
                                  ? `No managed certificates linked to a token yet. ${
                                      provisioningCertCount + unlinkedCertCount
                                    } not linked.`
                                  : 'No managed certificates registered in this workspace yet.'
                              }
                              onLoadMore={loadMoreManagedCerts}
                              hasMore={managedCertHasMore}
                            >
                              {managedCertHighlights.length > 0
                                ? managedCertHighlights.map(cert => {
                                    const expiry = expiryDescriptor(
                                      cert.notAfter
                                    );
                                    const renewal = renewalDescriptor(
                                      cert.renewal
                                    );
                                    return (
                                      <InsightListRow
                                        key={cert.id}
                                        accent='#6366f1'
                                        icon={Shield}
                                        title={cert.commonName || 'Certificate'}
                                        titleTo={
                                          cert.tokenId != null
                                            ? buildDashboardTokenPath(
                                                cert.tokenId,
                                                alertData.selectedWorkspaceId
                                              )
                                            : undefined
                                        }
                                        subtitle={
                                          keyModeLabel(cert.keyMode) ||
                                          cert.source ||
                                          'Managed certificate'
                                        }
                                        trailing={
                                          <HStack spacing={1}>
                                            <Badge
                                              colorScheme={statusScheme(
                                                cert.status
                                              )}
                                              variant='subtle'
                                              textTransform='capitalize'
                                            >
                                              {statusLabel(cert.status)}
                                            </Badge>
                                            <Badge
                                              colorScheme={expiry.scheme}
                                              variant='subtle'
                                            >
                                              {expiry.label}
                                            </Badge>
                                          </HStack>
                                        }
                                        meta={
                                          cert.notAfter
                                            ? `Expires ${formatDate(cert.notAfter)} · ${renewal.label}`
                                            : renewal.label
                                        }
                                      />
                                    );
                                  })
                                : null}
                            </InsightListShell>
                            <InsightPanelFooterLink to='/certops/jobs'>
                              View executor jobs
                            </InsightPanelFooterLink>
                          </InsightPanelBody>
                        ) : (
                          <InsightPanelBody>
                            <CompactEmptyState>
                              Certificate operations are not enabled for this
                              workspace yet.
                            </CompactEmptyState>
                          </InsightPanelBody>
                        )}
                      </ControlCenterPanel>
                    </SimpleGrid>
                  </Box>
                </SectionState>
              </Box>

              <SectionState
                status={
                  alertSectionStatus === 'ready' ? 'ready' : alertSectionStatus
                }
                error={alertData.error}
                emptyTitle='No alert delivery data'
                emptyDetail='Alert statistics appear when you have manager access to a workspace.'
                unauthorizedDetail='Alert delivery statistics require manager or admin access.'
              >
                {alertData.isAdminAny && !alertData.hasManagerOrViewerRole ? (
                  <ControlCenterPanel title='Organization (admin only)' mb={4}>
                    <SimpleGrid
                      columns={{ base: 1, sm: 2, md: 3, lg: 5 }}
                      spacing={3}
                    >
                      <ControlStatCard
                        label='Workspaces'
                        value={alertData.orgWorkspaceCount}
                        help='Across organization'
                      />
                      <ControlStatCard
                        label='Members'
                        value={alertData.planInfo.memberCount || 0}
                        help='Across organization'
                      />
                      <ControlStatCard
                        label='Tokens'
                        value={alertData.orgTokenCount || 0}
                        help='Across workspaces'
                      />
                      <ControlStatCard
                        label='Email/webhook deliveries'
                        value={alertData.orgStats.monthUsage}
                        help='This month, all workspaces'
                      />
                      {(alertData.stats.whatsappMonth || 0) > 0 ? (
                        <ControlStatCard
                          label='WhatsApp deliveries'
                          value={alertData.stats.whatsappMonth || 0}
                          help='This month, across organization'
                        />
                      ) : null}
                    </SimpleGrid>
                  </ControlCenterPanel>
                ) : null}

                {alertData.eligibleWorkspaces.length > 0 ? (
                  <ControlCenterPanel
                    title='Alert delivery (this month)'
                    mb={4}
                  >
                    <SimpleGrid
                      columns={{ base: 1, sm: 2, md: 3, lg: 5 }}
                      spacing={3}
                    >
                      <ControlStatCard
                        label='Successful deliveries'
                        value={
                          typeof alertData.stats.allMonthSuccesses ===
                            'number' && alertData.stats.allMonthSuccesses >= 0
                            ? alertData.stats.allMonthSuccesses
                            : alertData.stats.monthUsage
                        }
                        color={usageColor}
                      />
                      <ControlStatCard
                        label='Email successes'
                        value={alertData.stats.emailsMonth || 0}
                      />
                      <ControlStatCard
                        label='Webhook successes'
                        value={alertData.stats.webhooksMonth || 0}
                      />
                      {(alertData.stats.whatsappMonth || 0) > 0 ? (
                        <ControlStatCard
                          label='WhatsApp successes'
                          value={alertData.stats.whatsappMonth || 0}
                        />
                      ) : null}
                      <ControlStatCard
                        label='Tokens'
                        value={alertData.workspaceTokenCount}
                        help='In this workspace'
                      />
                    </SimpleGrid>
                  </ControlCenterPanel>
                ) : null}

                {alertData.eligibleWorkspaces.length > 0 ? (
                  <SimpleGrid columns={{ base: 1, md: 2 }} spacing={3} mb={4}>
                    <ControlStatCard
                      label='Pending'
                      value={alertData.queueSummary.pending || 0}
                      help='Awaiting delivery'
                      color={pendingValueColor}
                    />
                    <ControlStatCard
                      label='Blocked'
                      value={alertData.queueSummary.blocked || 0}
                      help='Delivery blocked'
                      color={blockedValueColor}
                    />
                  </SimpleGrid>
                ) : null}
              </SectionState>

              {alertData.eligibleWorkspaces.length > 0 ? (
                <Box ref={workspaceAlertingPanelRef}>
                  <ControlCenterPanel
                    title='Workspace alerting'
                    description='Eligibility, lifecycle activity, and queued delivery for the selected workspace'
                    mb={4}
                    action={
                      <DashboardActionButton
                        onClick={handleRefreshAll}
                        isLoading={
                          assetStats.isRefreshing || alertData.refreshing
                        }
                        variant='outline'
                        borderColor={border}
                      >
                        Refresh
                      </DashboardActionButton>
                    }
                  >
                    <Tabs
                      variant='unstyled'
                      defaultIndex={0}
                      isLazy
                      minW={0}
                      onChange={preserveWorkspaceAlertingScroll}
                    >
                      <TabList
                        w={{ base: '100%', md: 'fit-content' }}
                        overflowX='auto'
                        borderWidth='1px'
                        borderColor={border}
                        borderRadius='md'
                        bg={surface}
                        sx={{
                          scrollbarWidth: 'none',
                          '&::-webkit-scrollbar': { display: 'none' },
                        }}
                      >
                        {[
                          {
                            label: 'Queue',
                            accessibleName: 'Alert queue (workspace)',
                            tour: 'control-center-alert-queue',
                          },
                          {
                            label: 'Eligibility',
                            accessibleName: 'Alert eligibility (workspace)',
                          },
                          {
                            label: 'Activity',
                            accessibleName: 'Recent alert activity',
                          },
                        ].map((tab, index) => (
                          <Tab
                            key={tab.label}
                            aria-label={tab.accessibleName}
                            data-tour={tab.tour}
                            px={{ base: 1.5, sm: 3 }}
                            py={1.5}
                            flexShrink={0}
                            whiteSpace='nowrap'
                            fontSize={{ base: '2xs', sm: 'sm' }}
                            fontWeight='medium'
                            color={muted}
                            borderLeftWidth={index === 0 ? 0 : '1px'}
                            borderColor={border}
                            _hover={{ bg: theme.dashboard.bg.panelHover }}
                            _selected={{
                              bg: theme.dashboard.accent.interactiveSurface,
                              color: theme.dashboard.accent.navActive,
                            }}
                            _focusVisible={{ boxShadow: 'outline', zIndex: 1 }}
                            onFocus={preserveWorkspaceAlertingScroll}
                          >
                            {tab.label}
                          </Tab>
                        ))}
                      </TabList>
                      <TabPanels minH={WORKSPACE_ALERT_TAB_MIN_H}>
                        <TabPanel
                          px={0}
                          pt={4}
                          pb={0}
                          minH={WORKSPACE_ALERT_TAB_MIN_H}
                          display='flex'
                          flexDirection='column'
                        >
                          <SectionState
                            status={
                              alertSectionStatus === 'ready'
                                ? 'ready'
                                : alertSectionStatus
                            }
                            error={alertData.error}
                            emptyTitle='No pending or failed alerts'
                            emptyDetail='Alerts appear here when they are queued for delivery but have not been sent yet, or when delivery has failed.'
                            unauthorizedDetail='The alert queue requires manager or admin access.'
                          >
                            <VStack align='stretch' spacing={4}>
                              <VStack align='start' spacing={2}>
                                <Tooltip
                                  label={alertData.requeueDisabledReason}
                                  hasArrow
                                  placement='top'
                                >
                                  <Box as='span' display='inline-block'>
                                    <DashboardActionButton
                                      colorScheme='blue'
                                      variant='solid'
                                      onClick={() => alertData.requeueAlerts()}
                                      isDisabled={
                                        !alertData.canRequeue ||
                                        alertData.requeueState?.pending
                                      }
                                      isLoading={
                                        alertData.requeueState?.pending
                                      }
                                    >
                                      Requeue blocked/failed
                                    </DashboardActionButton>
                                  </Box>
                                </Tooltip>
                                <Text fontSize='xs' color={muted}>
                                  {alertData.canRequeue
                                    ? 'Workspace managers and admins can requeue eligible alerts in this workspace.'
                                    : alertData.requeueDisabledReason}
                                </Text>
                                {alertData.requeueState?.message && (
                                  <Text fontSize='sm' role='status'>
                                    {alertData.requeueState.message}
                                  </Text>
                                )}
                              </VStack>

                              <Alert status='info' variant='left-accent'>
                                <AlertIcon />
                                <AlertDescription>
                                  This shows alerts that are pending, blocked
                                  (failed), or exceeded limits. Each row
                                  represents one delivery channel (email or
                                  webhook). Successfully sent alerts are not
                                  shown here but are counted in the delivery
                                  statistics above.{' '}
                                  {alertData.retryHintDate &&
                                  alertData.planInfo.alertLimitMonth > 0
                                    ? `If you reached your monthly alerting limit, delivery will resume on ${formatDate(alertData.retryHintDate)} (start of next month).`
                                    : ''}
                                </AlertDescription>
                              </Alert>

                              {alertData.queue.length === 0 ? (
                                <DashboardState
                                  title='No pending or failed alerts'
                                  py={4}
                                />
                              ) : (
                                <>
                                  <Box display={{ base: 'block', lg: 'none' }}>
                                    <VStack align='stretch' spacing={3}>
                                      {alertData.queue.map(alert => (
                                        <AlertQueueMobileCard
                                          key={`${alert.id}-${alert.channel}-mobile`}
                                          alert={alert}
                                          channelAttempts={getAlertChannelAttempts(
                                            alert
                                          )}
                                        />
                                      ))}
                                    </VStack>
                                  </Box>

                                  <Box
                                    overflowX='auto'
                                    display={{ base: 'none', lg: 'block' }}
                                  >
                                    <Table size='sm' variant='simple'>
                                      <Thead>
                                        <Tr>
                                          <Th>Token</Th>
                                          <Th isNumeric width='80px'>
                                            Days
                                          </Th>
                                          <Th width='130px'>Due</Th>
                                          <Th>Status</Th>
                                          <Th>Channel</Th>
                                          <Th isNumeric>Attempts</Th>
                                          <Th>Error</Th>
                                          <Th>Updated</Th>
                                        </Tr>
                                      </Thead>
                                      <Tbody>
                                        {alertData.queue.map(alert => {
                                          const channelAttempts =
                                            getAlertChannelAttempts(alert);

                                          return (
                                            <Tr
                                              key={`${alert.id}-${alert.channel}`}
                                            >
                                              <Td>
                                                <VStack
                                                  align='start'
                                                  spacing={0}
                                                >
                                                  <Text fontWeight='medium'>
                                                    {alert.token_name ||
                                                      `Token #${alert.token_id}`}
                                                  </Text>
                                                  <Text
                                                    fontSize='sm'
                                                    color={muted}
                                                  >
                                                    {alert.token_type ||
                                                      'Unknown'}
                                                  </Text>
                                                  <AlertQueueReference
                                                    alert={alert}
                                                  />
                                                </VStack>
                                              </Td>
                                              <Td isNumeric>
                                                {alert.threshold_days}
                                              </Td>
                                              <Td>
                                                {alert.due_date
                                                  ? new Date(alert.due_date)
                                                      .toISOString()
                                                      .slice(0, 10)
                                                  : '-'}
                                              </Td>
                                              <Td>
                                                {getStatusBadge(alert.status)}
                                              </Td>
                                              <Td>
                                                <Badge
                                                  colorScheme={
                                                    alert.channel === 'email'
                                                      ? 'green'
                                                      : 'blue'
                                                  }
                                                  size='sm'
                                                >
                                                  {alert.channel_display ||
                                                    alert.channel ||
                                                    'None'}
                                                </Badge>
                                              </Td>
                                              <Td isNumeric>
                                                {channelAttempts}
                                              </Td>
                                              <Td maxW='200px'>
                                                <TruncatedText
                                                  text={friendlyErrorMessage(
                                                    alert.channel_error_message ||
                                                      alert.error_message ||
                                                      ''
                                                  )}
                                                  maxLines={3}
                                                  maxWidth='200px'
                                                />
                                              </Td>
                                              <Td>
                                                {formatRelativeTime(
                                                  alert.updated_at
                                                )}
                                              </Td>
                                            </Tr>
                                          );
                                        })}
                                      </Tbody>
                                    </Table>
                                  </Box>
                                </>
                              )}
                            </VStack>
                          </SectionState>
                        </TabPanel>
                        <TabPanel
                          px={0}
                          pt={4}
                          pb={0}
                          minH={WORKSPACE_ALERT_TAB_MIN_H}
                          display='flex'
                          flexDirection='column'
                        >
                          <Text fontSize='xs' color={muted} mb={3}>
                            Current asset eligibility, evaluated independently
                            from delivery state
                          </Text>
                          <SectionState
                            status={
                              alertSectionStatus === 'ready'
                                ? 'ready'
                                : alertSectionStatus
                            }
                            error={alertData.error}
                            emptyTitle='No asset eligibility data'
                            emptyDetail='Eligibility appears when assets are available in the selected workspace.'
                            unauthorizedDetail='Alert eligibility requires access to the selected workspace.'
                          >
                            <VStack align='stretch' spacing={4}>
                              <SimpleGrid
                                columns={{ base: 1, sm: 2, xl: 4 }}
                                spacing={3}
                              >
                                <ControlStatCard
                                  label='Outside threshold'
                                  value={
                                    alertData.eligibilitySummary
                                      .outside_threshold || 0
                                  }
                                  help='Not currently due'
                                />
                                <ControlStatCard
                                  label='Due'
                                  value={alertData.eligibilitySummary.due || 0}
                                  help='Eligible to generate an alert'
                                />
                                <ControlStatCard
                                  label='Blocked'
                                  value={
                                    alertData.eligibilitySummary.blocked || 0
                                  }
                                  help='Threshold reached, but nobody can be alerted'
                                  color={blockedValueColor}
                                />
                                <ControlStatCard
                                  label='Suppressed'
                                  value={
                                    alertData.eligibilitySummary.suppressed || 0
                                  }
                                  help='Threshold reached but intentionally quiet'
                                />
                              </SimpleGrid>
                              <Alert status='info' variant='left-accent'>
                                <AlertIcon />
                                <AlertDescription>
                                  Eligibility explains whether an asset should
                                  generate an alert now. Delivery separately
                                  shows what happened after an alert was queued,
                                  including windows, retries, and limits.
                                </AlertDescription>
                              </Alert>
                              {alertData.eligibilityLoading ? (
                                <HStack spacing={2}>
                                  <Spinner size='xs' />
                                  <Text fontSize='sm'>
                                    Loading eligibility page...
                                  </Text>
                                </HStack>
                              ) : alertData.eligibilityError ? (
                                <Text color='red.400' fontSize='sm'>
                                  {alertData.eligibilityError}
                                </Text>
                              ) : (
                                <AlertEligibilityOverview
                                  tokens={alertData.eligibilityAssets}
                                  workspaceId={alertData.selectedWorkspaceId}
                                />
                              )}
                              <DashboardPagination
                                limit={alertData.eligibilityLimit}
                                offset={alertData.eligibilityOffset}
                                total={alertData.eligibilityTotal}
                                pageSizeOptions={
                                  ALERT_ELIGIBILITY_PAGE_SIZE_OPTIONS
                                }
                                noun='assets'
                                onChange={alertData.changeEligibilityPage}
                              />
                            </VStack>
                          </SectionState>
                        </TabPanel>
                        <TabPanel
                          px={0}
                          pt={4}
                          pb={0}
                          minH={WORKSPACE_ALERT_TAB_MIN_H}
                          display='flex'
                          flexDirection='column'
                        >
                          <Text fontSize='xs' color={muted} mb={3}>
                            Newest alert lifecycle events across workspace
                            assets
                          </Text>
                          <SectionState
                            status={alertActivityStatus}
                            error={alertData.alertActivityError}
                            emptyTitle='No alert activity yet'
                            emptyDetail='Threshold, queue, delivery, and retry events will appear here.'
                            unauthorizedDetail='Recent alert activity requires manager or admin access.'
                          >
                            <InsightListShell
                              emptyMessage='No alert activity yet.'
                              onLoadMore={alertData.loadMoreAlertActivity}
                              hasMore={alertData.alertActivityHasMore}
                              isLoadingMore={alertData.alertActivityLoadingMore}
                            >
                              {alertActivity.length > 0
                                ? alertActivity.map(event => (
                                    <Box key={event.id} px={3}>
                                      <AlertLifecycleEventRow
                                        event={event}
                                        showAsset
                                        workspaceId={
                                          alertData.selectedWorkspaceId
                                        }
                                        relativeTime
                                      />
                                    </Box>
                                  ))
                                : null}
                            </InsightListShell>
                          </SectionState>
                        </TabPanel>
                      </TabPanels>
                    </Tabs>
                  </ControlCenterPanel>
                </Box>
              ) : null}
            </VStack>
          </Box>
        </DashboardShell>
      </Box>
    </>
  );
}
