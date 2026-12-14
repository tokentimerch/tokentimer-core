import { useEffect, useMemo, useRef, useState } from 'react';
import {
  Badge,
  Box,
  HStack,
  IconButton,
  Text,
  Tooltip,
  VStack,
} from '@chakra-ui/react';
import { FiCheck, FiChevronDown, FiChevronUp, FiCopy } from 'react-icons/fi';
import { useDashboardTheme } from '../../hooks/useDashboardTheme';
import { listAgentJobLog } from './certopsJobsApi';

const PAGE_LIMIT = 200;
const MAX_PAGES_PER_TICK = 5;
const VISIBLE_POLL_MS = 700;
const HIDDEN_POLL_MS = 5000;
const ERROR_POLL_MS = 10000;
// Completed output is still permission-sensitive. Revalidate the cursor at a
// lower rate while mounted so a later role/membership change clears cached text.
const COMPLETED_REVALIDATE_MS = 15000;

/** Always-dark terminal palette so light UI theme cannot wash out log text. */
const SHELL = {
  bg: '#0f172a',
  border: 'rgba(148, 163, 184, 0.28)',
  muted: '#94a3b8',
  body: '#e2e8f0',
  success: '#4ade80',
  danger: '#f87171',
  info: '#38bdf8',
};

const STATUS_LABEL = {
  connecting: 'Connecting',
  streaming: 'Streaming',
  retrying: 'Reconnecting',
  succeeded: 'Succeeded',
  failed: 'Failed',
  cancelled: 'Cancelled',
  rejected: 'Rejected',
  pending: 'Pending',
  claimed: 'Claimed',
  running: 'Running',
  complete: 'Complete',
  incomplete: 'Incomplete',
  disabled: 'Disabled',
  forbidden: 'Restricted',
  awaiting_issuer: 'Awaiting issuer',
  blocked: 'Blocked',
  dry_run_complete: 'Dry-run complete',
  merged: 'Merged',
};

/** Truncation / drop notices shown even when the shell already has lines. */
function deliveryLimitNotice(payload) {
  if (!payload) return null;
  const streams = payload.streams || [];
  const dropped = streamDroppedLines(streams);
  if (dropped > 0) return `Output incomplete: ${dropped} lines dropped`;
  if (streams.some(stream => stream.truncated)) return 'Log limit reached';
  return null;
}

function toneForStatus(status) {
  const s = String(status || '').toLowerCase();
  if (
    s.includes('fail') ||
    s.includes('error') ||
    s.includes('reject') ||
    s.includes('abandon') ||
    s === 'forbidden'
  ) {
    return 'danger';
  }
  if (s === 'incomplete') {
    return 'warning';
  }
  if (
    s.includes('succeed') ||
    s === 'completed' ||
    s === 'complete' ||
    s === 'final'
  ) {
    return 'success';
  }
  if (
    s.includes('running') ||
    s.includes('stream') ||
    s === 'claimed' ||
    s === 'connecting'
  ) {
    return 'info';
  }
  return 'neutral';
}

/** Strip logger chrome so phase heuristics see the bare agent message. */
function lineBodyText(line) {
  const raw = String(line?.msg || line?.message || '').trim();
  return raw
    .replace(/^\d{4}-\d{2}-\d{2}T\S+\s+/i, '')
    .replace(/^tokentimer-agent:\s*/i, '')
    .trim();
}

/**
 * POC shell tones: start white, execution blue, success green, failure red.
 * Prefer level + message phase over the stream status string (almost always "info").
 */
export function toneForLine(line) {
  const level = String(line?.status || line?.level || '').toLowerCase();
  const body = lineBodyText(line);

  if (
    level === 'error' ||
    level === 'warn' ||
    /\b(fail(?:ed|ure)?|error|reject(?:ed)?|abandon(?:ed)?)\b/i.test(body)
  ) {
    if (!/\bsucceed(?:ed|s)?\b/i.test(body)) return 'danger';
  }
  if (
    /\b(succeed(?:ed|s)?|success|completed?|dry[_\s-]?run)\b/i.test(body) ||
    level === 'success'
  ) {
    return 'success';
  }
  if (
    /^(Starting\b|lease claimed\b|claiming\b|Waiting\b|Queued\b|Connecting\b)/i.test(
      body
    ) ||
    level === 'claim'
  ) {
    return 'neutral';
  }
  // Execution / progress lines (level info and anything else).
  return 'info';
}

function streamDroppedLines(streams) {
  return (streams || []).reduce(
    (sum, stream) =>
      sum + (stream.serverDroppedLines || 0) + (stream.agentGapLines || 0),
    0
  );
}

function disabledStreamNotice(payload) {
  if (!payload || payload.storageEnabled === false) return null;
  const stream = payload.streams?.at(-1);
  if (stream?.status !== 'disabled' || stream.streamingEnabled !== false)
    return null;
  const attempt = Number.isInteger(stream.attempt)
    ? `Attempt ${stream.attempt}`
    : 'This attempt';
  if (stream.disabledReason === 'capability_stale')
    return `${attempt} has no live logs. No recent heartbeat confirmed streaming support when the agent claimed the job.`;
  if (stream.disabledReason === 'capability_not_declared')
    return `${attempt} has no live logs. The agent did not advertise log streaming. Check the agent version and TT_AGENT_LOG_STREAM.`;
  return null;
}

export function deliveryLabel(payload, failed = false) {
  if (failed) return 'Could not load agent output. Retrying.';
  if (!payload) return 'Waiting for output';
  if (payload.storageEnabled === false) return 'Agent log storage is disabled';
  const notice = disabledStreamNotice(payload);
  if (notice) return notice;
  const streams = payload.streams || [];
  if (streams.some(stream => stream.status === 'abandoned')) {
    return 'Agent stopped reporting';
  }
  if (
    streams.length > 0 &&
    streams.every(stream => stream.streamingEnabled === false)
  ) {
    return 'This agent did not stream logs for this attempt';
  }
  const dropped = streamDroppedLines(streams);
  if (dropped > 0) return `Output incomplete: ${dropped} lines dropped`;
  if (streams.some(stream => stream.truncated)) return 'Log limit reached';
  if (payload.logsComplete) {
    // Shown only in the empty shell. Closed stream rows without text mean
    // the attempt finished without retained output — not a successful replay.
    if (payload.linesVisible === false) {
      return 'No agent output recorded (log text requires manager access)';
    }
    return 'No agent output recorded';
  }
  if (
    streams.length > 0 &&
    streams.every(stream =>
      ['final', 'abandoned', 'disabled'].includes(stream.status)
    )
  ) {
    return 'Waiting for the next attempt';
  }
  if (payload.linesVisible === false) {
    return 'Output is streaming (log text requires manager access)';
  }
  return 'Waiting for output';
}

function statusHintFromPayload(payload, failed) {
  if (failed) return 'retrying';
  if (!payload) return 'connecting';
  if (payload.storageEnabled === false) return 'disabled';
  if (payload.streams?.at(-1)?.status === 'disabled') return 'disabled';
  const streams = payload.streams || [];
  const hasLiveStream = streams.some(
    stream => stream.status === 'streaming' || stream.status === 'open'
  );
  if (!hasLiveStream && streams.some(stream => stream.status === 'abandoned')) {
    const job = String(payload.jobStatus || '').toLowerCase();
    if (
      job === 'succeeded' ||
      job === 'success' ||
      job === 'dry_run_complete'
    ) {
      return 'incomplete';
    }
    if (job === 'failed' || job === 'orphaned_unknown_effect') return 'failed';
    if (job === 'cancelled') return 'cancelled';
    if (job === 'rejected') return 'rejected';
    if (job === 'awaiting_issuer') return 'awaiting_issuer';
    if (job === 'blocked') return 'blocked';
    return 'incomplete';
  }
  const dropped = streamDroppedLines(streams);
  if (payload.logsComplete) {
    if (dropped > 0) return 'incomplete';
    const job = String(payload.jobStatus || '').toLowerCase();
    if (job === 'succeeded' || job === 'success') return 'succeeded';
    if (job === 'failed' || job === 'orphaned_unknown_effect') return 'failed';
    if (job === 'cancelled') return 'cancelled';
    if (job === 'rejected') return 'rejected';
    if (job === 'awaiting_issuer') return 'awaiting_issuer';
    if (job === 'blocked') return 'blocked';
    if (job === 'dry_run_complete') return 'dry_run_complete';
    return 'complete';
  }
  if (streams.some(stream => stream.status === 'streaming')) return 'streaming';
  if (streams.some(stream => stream.status === 'open')) return 'running';
  if (streams.length > 0) return 'streaming';
  return 'connecting';
}

function pollDelay() {
  return typeof document !== 'undefined' &&
    document.visibilityState === 'hidden'
    ? HIDDEN_POLL_MS
    : VISIBLE_POLL_MS;
}

function entryTimeMs(entry) {
  const raw = entry?.ts || entry?.createdAt;
  if (!raw) return 0;
  const ms = new Date(raw).getTime();
  return Number.isFinite(ms) ? ms : 0;
}

/**
 * Render one line in packages/agent createAgentLogger shape:
 *   2026-10-06T08:43:53.806Z tokentimer-agent: lease claimed {...}
 */
export function formatConsoleLine(entry) {
  const ms = entryTimeMs(entry);
  const iso = ms > 0 ? new Date(ms).toISOString() : new Date(0).toISOString();

  let raw = String(entry?.message || entry?.eventType || '').trim();
  const agentMatch = raw.match(/^\[agent:([^\]]+)\]\s*/i);
  const agent = agentMatch?.[1] || entry?.metadata?.executorId || null;
  if (agentMatch) raw = raw.slice(agentMatch[0].length).trim();

  const level = String(entry?.level || entry?.status || 'info').toLowerCase();
  const id =
    entry?.id ||
    (entry?.claimId != null && entry?.seq != null
      ? `${entry.claimId}-${entry.seq}`
      : entry?.attempt != null && entry?.seq != null
        ? `attempt-${entry.attempt}-${entry.seq}`
        : `${iso}:${raw}`);

  if (/^\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}/.test(raw)) {
    return { ts: iso, agent, status: level, msg: raw, id, sortMs: ms };
  }
  if (/^tokentimer-agent:\s*/i.test(raw)) {
    const msg = `${iso} ${raw}`;
    return { ts: iso, agent, status: level, msg, id, sortMs: ms };
  }
  const msg = `${iso} tokentimer-agent: ${raw}`;
  return { ts: iso, agent, status: level, msg, id, sortMs: ms };
}

/**
 * Operator-facing agent console. Visual design matches the Enterprise demo
 * POC (dark terminal shell, status badge, live cursor). Lines use the
 * tokentimer-agent stderr/stdout shape and stream from the production
 * agent-log API (cursor polling).
 */
export default function AgentShellConsole({
  workspaceId,
  jobId,
  title = 'Agent output',
  seedLines = [],
  staticEntries = null,
  fetcher = listAgentJobLog,
  active = true,
  pollMs,
  maxHeight = '280px',
  onComplete,
  // Optional presentation and data hooks. All off by default so existing
  // callers render exactly as before.
  copyable = false,
  collapsible = false,
  lineNumbers = false,
  stopWhenComplete = false,
  onItems,
  lineGuard,
}) {
  const { muted, text, dashboard } = useDashboardTheme();
  // Keep the live cursor on the shell palette (theme accent fails contrast on #0f172a).
  const cursorColor = SHELL.info;

  const [payload, setPayload] = useState(null);
  const [items, setItems] = useState([]);
  const [failed, setFailed] = useState(false);
  const boxRef = useRef(null);
  // Follow new output only while the reader is at the bottom.
  const pinnedRef = useRef(true);
  const [copied, setCopied] = useState(false);
  const [collapsed, setCollapsed] = useState(false);
  const doneRef = useRef(false);
  const useStatic = Array.isArray(staticEntries);

  // Merged fleet view is not a single job status; avoid badging the last line level.
  const statusHint = useStatic
    ? staticEntries.length
      ? 'merged'
      : 'connecting'
    : statusHintFromPayload(payload, failed);
  const limitNotice = useStatic ? null : deliveryLimitNotice(payload);
  const disabledNotice =
    useStatic || failed ? null : disabledStreamNotice(payload);

  const displayLines = useMemo(() => {
    if (useStatic) {
      return staticEntries
        .map(formatConsoleLine)
        .filter(line => line.msg)
        .sort((a, b) => {
          if (a.sortMs !== b.sortMs) return a.sortMs - b.sortMs;
          return String(a.id).localeCompare(String(b.id));
        });
    }
    // A role change can withdraw text access while this console stays mounted.
    // Authoritative status-only responses must also hide previously cached text.
    if (payload?.linesVisible === false) return [];
    const fromApi = [...items]
      .sort((a, b) => {
        const aSeq = Number(a.seq) || 0;
        const bSeq = Number(b.seq) || 0;
        if (a.attempt !== b.attempt) {
          return (Number(a.attempt) || 0) - (Number(b.attempt) || 0);
        }
        if (aSeq !== bSeq) return aSeq - bSeq;
        return entryTimeMs(a) - entryTimeMs(b);
      })
      .map(formatConsoleLine)
      .filter(line => line.msg);
    if (fromApi.length) return fromApi;
    return seedLines.map((msg, i) => {
      const iso = new Date(
        Date.now() - (seedLines.length - i) * 400
      ).toISOString();
      const line = /^\d{4}-\d{2}-\d{2}T/.test(msg)
        ? msg
        : `${iso} tokentimer-agent: ${msg}`;
      return {
        ts: iso,
        agent: null,
        status: 'info',
        msg: line,
        id: `seed-${i}`,
        sortMs: Date.parse(iso) || 0,
      };
    });
  }, [items, seedLines, staticEntries, useStatic, payload?.linesVisible]);

  useEffect(() => {
    if (useStatic) return undefined;
    setPayload(null);
    setItems([]);
    setFailed(false);
    doneRef.current = false;
    if (!active || !workspaceId || !jobId) return undefined;
    let cancelled = false;
    let stopped = false;
    let timer;
    let cursor;
    const controller = new AbortController();

    const tick = async () => {
      let delay = pollMs ?? pollDelay();
      const fresh = [];
      try {
        let page;
        let pages = 0;
        do {
          page = await fetcher(workspaceId, jobId, {
            cursor,
            limit: PAGE_LIMIT,
            signal: controller.signal,
          });
          if (cancelled) return;
          fresh.push(...(page?.items || []));
          if (page?.nextCursor) cursor = page.nextCursor;
          pages += 1;
        } while (page?.hasMore && pages < MAX_PAGES_PER_TICK);
        if (page?.linesVisible === false) {
          setItems([]);
          // A later access restoration must reload retained history; the old
          // cursor describes text that has just been deliberately discarded.
          cursor = undefined;
        } else if (fresh.length > 0)
          setItems(current => [...current, ...fresh]);
        setPayload(page);
        setFailed(false);
        // Drain remaining pages even after the job finishes; logsComplete alone
        // must not stop while hasMore still points at unread ingest rows.
        if (page?.logsComplete && !page?.hasMore) {
          if (!doneRef.current) {
            doneRef.current = true;
            onComplete?.(page);
          }
          delay = COMPLETED_REVALIDATE_MS;
          // A finished job has nothing more to say. Opt-in: other screens keep
          // revalidating access to retained output.
          if (stopWhenComplete) stopped = true;
        } else if (page?.hasMore) delay = 0;
      } catch (error) {
        if (cancelled) return;
        // A later page in this tick failed. Keep the lines already read and
        // the cursor of the last complete page so the retry does not skip them.
        if (fresh.length > 0) setItems(current => [...current, ...fresh]);
        if ([401, 403].includes(error?.response?.status)) {
          setItems([]);
          cursor = undefined;
          setPayload({ linesVisible: false, streams: [], logsComplete: false });
        }
        setFailed(true);
        delay = ERROR_POLL_MS;
      }
      if (!cancelled && !stopped) {
        timer = setTimeout(tick, delay);
      }
    };
    tick();
    return () => {
      cancelled = true;
      controller.abort();
      clearTimeout(timer);
    };
  }, [
    active,
    workspaceId,
    jobId,
    fetcher,
    pollMs,
    onComplete,
    useStatic,
    stopWhenComplete,
  ]);

  useEffect(() => {
    if (!pinnedRef.current || collapsed) return;
    // Only follow inside the log viewport. scrollIntoView also moves every
    // scrollable ancestor, pulling the operator away from the setup form.
    const box = boxRef.current;
    if (box) box.scrollTop = box.scrollHeight;
  }, [
    displayLines.length,
    displayLines[displayLines.length - 1]?.id,
    collapsed,
  ]);

  useEffect(() => {
    if (onItems) onItems(items);
  }, [items, onItems]);

  const onScroll = event => {
    const el = event.currentTarget;
    pinnedRef.current = el.scrollHeight - el.scrollTop - el.clientHeight < 24;
  };

  const guarded = msg => (lineGuard ? lineGuard(msg) : msg);

  const copyAll = async () => {
    try {
      await navigator.clipboard.writeText(
        displayLines.map(line => guarded(line.msg)).join('\n')
      );
      setCopied(true);
      setTimeout(() => setCopied(false), 1800);
    } catch (_) {
      setCopied(false);
    }
  };

  const badgeTone = toneForStatus(statusHint);
  const badgeScheme =
    badgeTone === 'success'
      ? 'green'
      : badgeTone === 'danger'
        ? 'red'
        : badgeTone === 'info'
          ? 'blue'
          : badgeTone === 'warning'
            ? 'orange'
            : 'gray';

  const colorForLine = line => {
    const tone = toneForLine(line);
    if (tone === 'success') return SHELL.success;
    if (tone === 'danger') return SHELL.danger;
    if (tone === 'info') return SHELL.info;
    return SHELL.body;
  };

  const live =
    !useStatic &&
    ['streaming', 'running', 'connecting', 'claimed', 'pending'].includes(
      statusHint
    );

  return (
    <VStack
      align='stretch'
      spacing={2}
      w='100%'
      data-testid='agent-shell-console'
    >
      <HStack justify='space-between' align='center'>
        <HStack spacing={2} align='center'>
          <Box
            w='8px'
            h='8px'
            borderRadius='full'
            bg={
              badgeTone === 'success'
                ? SHELL.success
                : badgeTone === 'danger'
                  ? SHELL.danger
                  : cursorColor
            }
            boxShadow={live ? `0 0 0 3px ${cursorColor}33` : 'none'}
          />
          <Text fontSize='sm' fontWeight='semibold' color={text}>
            {title}
          </Text>
        </HStack>
        <HStack spacing={1}>
          {copyable && displayLines.length > 0 ? (
            <Tooltip label={copied ? 'Copied' : 'Copy output'}>
              <IconButton
                size='xs'
                variant='ghost'
                aria-label='Copy output'
                icon={copied ? <FiCheck /> : <FiCopy />}
                onClick={copyAll}
              />
            </Tooltip>
          ) : null}
          {collapsible ? (
            <IconButton
              size='xs'
              variant='ghost'
              aria-label={collapsed ? 'Expand output' : 'Collapse output'}
              aria-expanded={!collapsed}
              icon={collapsed ? <FiChevronDown /> : <FiChevronUp />}
              onClick={() => setCollapsed(c => !c)}
            />
          ) : null}
          <Badge
            colorScheme={badgeScheme}
            variant='subtle'
            fontSize='0.7em'
            role='status'
          >
            {STATUS_LABEL[statusHint] || statusHint}
          </Badge>
        </HStack>
      </HStack>
      <Box
        ref={boxRef}
        role='log'
        aria-label={title}
        aria-live='polite'
        aria-relevant='additions'
        tabIndex={0}
        onScroll={onScroll}
        hidden={collapsed}
        bg={SHELL.bg}
        color={SHELL.body}
        borderRadius='12px'
        border='1px solid'
        borderColor={SHELL.border}
        fontFamily='ui-monospace, SFMono-Regular, Menlo, Monaco, Consolas, monospace'
        fontSize='12px'
        lineHeight='1.7'
        px={3.5}
        py={3}
        maxH={maxHeight}
        overflowY='auto'
        whiteSpace='pre-wrap'
        position='relative'
        sx={{
          // Force shell palette over theme body text (light mode).
          color: `${SHELL.body} !important`,
          '& [data-shell-muted]': { color: `${SHELL.muted} !important` },
          '& [data-shell-line]': { color: 'inherit' },
        }}
      >
        <Text fontSize='10px' mb={2} letterSpacing='0.04em' data-shell-muted>
          {displayLines[0]?.agent
            ? `HOST  ${displayLines[0].agent}`
            : 'HOST  tokentimer-agent'}
        </Text>
        {displayLines.length === 0 ? (
          <Text role='status' data-shell-muted>
            {deliveryLabel(payload, failed) === 'Waiting for output'
              ? 'Waiting for agent output...'
              : deliveryLabel(payload, failed)}
          </Text>
        ) : (
          displayLines.map((line, index) => (
            <Box
              key={line.id}
              as='div'
              data-shell-line
              display={lineNumbers ? 'flex' : undefined}
              gap={lineNumbers ? 3 : undefined}
              wordBreak='break-word'
              sx={{ color: `${colorForLine(line)} !important` }}
            >
              {lineNumbers ? (
                <Box
                  as='span'
                  aria-hidden
                  data-shell-muted
                  data-testid='shell-line-number'
                  flexShrink={0}
                  minW='2ch'
                  textAlign='right'
                  userSelect='none'
                >
                  {index + 1}
                </Box>
              ) : null}
              <span>{guarded(line.msg)}</span>
            </Box>
          ))
        )}
        {live ? (
          <Box
            as='span'
            aria-hidden
            sx={{ color: `${cursorColor} !important` }}
          >
            ▍
          </Box>
        ) : null}
      </Box>
      {displayLines.length > 0 && disabledNotice ? (
        <Text fontSize='xs' color={muted} role='status'>
          {disabledNotice}
        </Text>
      ) : null}
      {limitNotice ? (
        <Text fontSize='xs' color={muted} role='status'>
          {limitNotice}
        </Text>
      ) : null}
      {!useStatic && items.some(item => item?.redacted === true) ? (
        <Text fontSize='xs' color={muted} data-testid='shell-redaction-note'>
          Sensitive values were removed before this output was stored.
        </Text>
      ) : null}
      {payload &&
      !disabledNotice &&
      (payload.storageEnabled === false || payload.linesVisible === false) ? (
        <Text fontSize='xs' color={muted}>
          {deliveryLabel(payload, false)}
        </Text>
      ) : null}
    </VStack>
  );
}
