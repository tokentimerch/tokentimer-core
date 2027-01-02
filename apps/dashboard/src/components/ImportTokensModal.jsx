import AutoSyncRecentRuns from './imports/AutoSyncRecentRuns.jsx';
import AutoSyncMetricSettings, {
  DEFAULT_METRIC_SETTINGS,
} from './imports/AutoSyncMetricSettings.jsx';
import { useScanVerification } from '../hooks/useScanVerification.js';
import React from 'react';
import {
  Modal,
  ModalOverlay,
  ModalHeader,
  ModalCloseButton,
  ModalBody,
  ModalFooter,
  Button,
  ButtonGroup,
  Box,
  VStack,
  HStack,
  Flex,
  Text,
  Alert,
  AlertIcon,
  Progress,
  Table,
  Thead,
  Tbody,
  Tr,
  Th,
  Td,
  Input,
  Badge,
  Checkbox,
  Tooltip,
  useColorMode,
  Link as ChakraLink,
  useDisclosure,
  Select,
  FormControl,
  FormLabel,
  Divider,
} from '@chakra-ui/react';
import { logger } from '../utils/logger';
import { integrationImportWarning } from '../utils/integrationImportWarning.js';
import { IMPORT_DOCS } from '../utils/docsUrls';
import LearnMorePanel from './LearnMorePanel';
import apiClient, {
  tokenAPI,
  workspaceAPI,
  authAPI,
  azureADAPI,
  integrationAPI,
  formatDate,
  getRequestReference,
  showSuccessMessage as showSuccess,
} from '../utils/apiClient';
import { showWarning } from '../utils/toast.js';
import { showAutoSyncEnableError } from '../utils/autoSyncActivation.jsx';
import { useWorkspace } from '../utils/WorkspaceContext.jsx';
import { useIsSystemAdmin } from '../utils/SessionContext.js';
import { FiDownload, FiShield, FiAlertTriangle } from 'react-icons/fi';
import IntegrationImportTable from './IntegrationImportTable';
import BulkIntegrationAssignment from './BulkIntegrationAssignment';
import {
  ImportSourceLogo,
  isSourceVisible,
  resolveStartSource,
} from './imports/importSources.jsx';
import { EmbeddedImportContext } from './imports/embeddedImportContext.js';
import { resolveImportWorkspaceId } from './imports/resolveImportWorkspaceId.js';
import {
  canonicalContactGroupFields,
  contactGroupFieldsForImportDefaults,
  hydrateContactGroupIds,
  normalizeContactGroupIds,
} from '../utils/contactGroupAssignment.js';
import AutoSyncGroupLine from './imports/AutoSyncGroupLine.jsx';
import { formatNextSync } from './imports/syncGroupLine.js';
import {
  autoSyncProgressText,
  autoSyncUnknownStateText,
  autoSyncWorkerAdvice,
  followAutoSyncRun,
  unfinishedAutoSyncRequest,
} from '../utils/autoSyncRun';
import CopyableCodeBlock from './CopyableCodeBlock';
import ImportVaultForm from './imports/ImportVaultForm';
import ImportGitLabForm from './imports/ImportGitLabForm';
import ImportGitHubForm from './imports/ImportGitHubForm';
import ImportAWSForm, {
  buildAwsAutoSyncPayload,
} from './imports/ImportAWSForm';
import ImportAzureForm from './imports/ImportAzureForm';
import FilterRulesEditor, {
  sanitizeFilterRules,
  FilterRulesSummary,
} from './FilterRulesEditor';
import AzureInventoryAuthFields from './imports/AzureInventoryAuthFields';
import {
  azureInventoryCredentialsHaveSecrets,
  azureInventoryScanAuthPayload,
  azureReplacementAuthError,
  buildAzureInventoryCredentials,
  validateAzureInventoryAuth,
} from './imports/azureInventoryAuth';
import ImportGCPForm from './imports/ImportGCPForm';
import { collapseScanSummaryByType } from './imports/collapseScanSummaryByType';
import ImportCertificateForm from './certops/ImportCertificateForm.jsx';
import { invalidateCertOpsInventoryCache } from './certops/certopsApi.js';
import { describeCertificateImportOutcome } from './certops/certopsFormat.js';
import {
  useCertOpsAvailability,
  useCertOpsCanManage,
} from './certops/useCertOps.js';
import { useDashboardTheme } from '../hooks/useDashboardTheme.js';
import {
  DashboardModalFrame,
  DashboardModalDescription,
  DashboardModalTitle,
  useDashboardModalProps,
} from './DashboardModalFrame.jsx';

function toKey(s) {
  try {
    return String(s || '')
      .toLowerCase()
      .replace(/[^a-z0-9]+/g, '')
      .trim();
  } catch (_) {
    return '';
  }
}

import { dashboardModalInlineActionButtonProps } from '../styles/theme.js';
import { displayDay, displayDayTime } from '../utils/displayDates.js';

// Parse error message and extract commands for copyable display
function parseErrorMessage(errorMsg) {
  if (!errorMsg) return null;

  const msg = String(errorMsg);

  // Extract CLI commands (az, gcloud, aws, etc.)
  const commands = [];
  const commandPatterns = [
    /az account (clear|get-access-token[^\n]+?)(?=\.|$)/g,
    /az login/g,
    /gcloud auth [^\n]+?(?=\.|$)/g,
    /aws [^\n]+?(?=\.|$)/g,
  ];

  commandPatterns.forEach(pattern => {
    const matches = msg.match(pattern);
    if (matches) {
      matches.forEach(cmd => {
        if (!commands.includes(cmd.trim())) {
          commands.push(cmd.trim());
        }
      });
    }
  });

  // Extract short message (first sentence or before first newline for multi-line errors)
  // For errors with bullet points or multiple lines, use the first line as the short message
  const lines = msg.split('\n');
  const firstLine = lines[0];
  let shortMsg;
  if (firstLine.includes(':')) {
    // If first line has a colon (e.g., "Connection timeout: ..."), use whole first line
    shortMsg = firstLine;
  } else {
    // Split on specific patterns and add period only if not already present
    const splitMsg = msg.split(
      /\. (Clear cache|Generate|If this persists|Reference:)/
    )[0];
    shortMsg = splitMsg.endsWith('.') ? splitMsg : `${splitMsg}.`;
  }

  return {
    shortMessage: shortMsg,
    fullMessage: msg,
    commands: commands.length > 0 ? commands : null,
  };
}

function coerceArray(value) {
  if (Array.isArray(value)) return value;
  if (value === null || value === undefined) return null;
  const str = String(value).trim();
  if (!str) return null;
  return str
    .split(',')
    .map(v => v.trim())
    .filter(Boolean);
}

// Arrays from json or a split csv cell; keep a separator between entries.
function formatSection(section) {
  if (Array.isArray(section)) return section.join(', ');
  return section || '';
}

function coerceIdList(value) {
  if (Array.isArray(value)) {
    return value.map(v => String(v).trim()).filter(Boolean);
  }
  if (value === null || value === undefined) return null;
  const str = String(value).trim();
  if (!str) return null;
  return str
    .split(/[;,]/)
    .map(v => v.trim())
    .filter(Boolean);
}

function coerceNumber(value) {
  if (value === null || value === undefined || value === '') return null;
  const n = Number(value);
  return Number.isFinite(n) ? n : null;
}

function coerceDateYmd(value) {
  if (value === null || value === undefined) return null;

  // Excel numeric serial (days since 1899-12-30) or JS timestamp
  const asNumber =
    typeof value === 'number'
      ? value
      : typeof value === 'string' && /^\d+(\.\d+)?$/.test(value.trim())
        ? Number(value.trim())
        : null;
  if (asNumber !== null && Number.isFinite(asNumber)) {
    // Heuristic: Excel date serials are typically < 1e6; JS ms timestamps are > 1e11
    if (asNumber > 1e11) {
      const d = new Date(asNumber);
      if (!Number.isNaN(d.getTime())) return ymdUtc(d);
    } else {
      // Treat as Excel serial days (1900 date system)
      const excelEpoch = new Date(Date.UTC(1899, 11, 30)); // 1899-12-30
      const ms = excelEpoch.getTime() + Math.round(asNumber * 86400 * 1000);
      const d = new Date(ms);
      if (!Number.isNaN(d.getTime())) return ymdUtc(d);
    }
  }

  const s = String(value).trim();
  if (!s) return null;
  // Already YYYY-MM-DD
  if (/^\d{4}-\d{2}-\d{2}$/.test(s)) return s;
  // YYYY/MM/DD or YYYY.MM.DD
  let m = s.match(/^\s*(\d{4})[./-](\d{1,2})[./-](\d{1,2})\s*$/);
  if (m) return padYmd(Number(m[1]), Number(m[2]), Number(m[3]));
  // DD/MM/YYYY or MM/DD/YYYY or with dashes
  m = s.match(/^\s*(\d{1,2})[./-](\d{1,2})[./-](\d{4})\s*$/);
  if (m) {
    const a = Number(m[1]);
    const b = Number(m[2]);
    const y = Number(m[3]);
    // Disambiguate: if a > 12 then it's DD/MM/YYYY; if b > 12 then MM/DD/YYYY; else default to DD/MM/YYYY
    if (a > 12 || (a <= 12 && b <= 12 && a >= b)) return padYmd(y, b, a);
    return padYmd(y, a, b);
  }
  // Fallback to Date parsing
  const d = new Date(s);
  if (!Number.isNaN(d.getTime())) return ymdUtc(d);
  // Give backend the original value (will error if invalid)
  return s;
}

function ymdUtc(d) {
  const yyyy = d.getUTCFullYear();
  const mm = String(d.getUTCMonth() + 1).padStart(2, '0');
  const dd = String(d.getUTCDate()).padStart(2, '0');
  return `${yyyy}-${mm}-${dd}`;
}

function padYmd(y, m, d) {
  const mm = String(Math.max(1, Math.min(12, m))).padStart(2, '0');
  const dd = String(Math.max(1, Math.min(31, d))).padStart(2, '0');
  return `${y}-${mm}-${dd}`;
}

function normalizeRow(raw) {
  // Build a normalized key map
  const map = {};
  try {
    Object.keys(raw || {}).forEach(k => {
      map[toKey(k)] = raw[k];
    });
  } catch (_) {}

  const pick = (...alts) => {
    for (const a of alts) {
      const v = map[toKey(a)];
      if (v !== undefined) return v;
    }
    return undefined;
  };

  const expiresAt = pick(
    'expiresAt',
    'expiry',
    'expiration',
    'expires_at',
    'expiredate'
  );
  const keySize = pick('keysize', 'key_size', 'bits');
  const cost = pick('cost', 'price', 'amount');

  const domains = pick('domains', 'domain', 'domainlist');

  const renewRaw = pick(
    'renewal_date',
    'renewdate',
    'renewaldate',
    'renewal-date',
    'renewal date'
  );
  const row = {
    name: pick('name', 'token', 'title'),
    type: pick('type'),
    category: pick('category', 'cat'),
    expiresAt: coerceDateYmd(expiresAt),
    section: coerceArray(pick('section', 'label', 'group')),
    domains: coerceArray(domains),
    location: pick('location', 'path', 'store'),
    used_by: pick('used_by', 'usedby', 'service', 'application'),
    issuer: pick('issuer', 'authority', 'ca'),
    serial_number: pick('serial_number', 'serial', 'sn'),
    subject: pick('subject', 'cn', 'subjectdn'),
    key_size: coerceNumber(keySize),
    algorithm: pick('algorithm', 'algo'),
    license_type: pick('license_type', 'licencetype', 'licensetype'),
    vendor: pick('vendor', 'provider'),
    cost: coerceNumber(cost),
    renewal_url: pick('renewal_url', 'renewurl'),
    renewal_date: coerceDateYmd(renewRaw),
    contacts: pick('contacts', 'contact'),
    description: pick('description', 'desc', 'notes_short'),
    notes: pick('notes', 'notes_long'),
    privileges: pick('privileges', 'scopes', 'permissions', 'rights'),
    last_used: coerceDateYmd(
      pick('last_used', 'lastused', 'last_used_at', 'lastusedat')
    ),
    imported_at: coerceDateYmd(pick('imported_at', 'imported', 'import_date')),
    created_at: coerceDateYmd(
      pick('created_at', 'created', 'creation_date', 'creationdate')
    ),
  };

  // Remove empty strings
  Object.keys(row).forEach(k => {
    if (row[k] === '') row[k] = null;
  });
  // Strictly nullify renewal_date if not YYYY-MM-DD
  if (
    typeof row.renewal_date === 'string' &&
    !/^\d{4}-\d{2}-\d{2}$/.test(row.renewal_date)
  ) {
    row.renewal_date = null;
  }

  const importedGroupIds = coerceIdList(
    pick('contact_group_ids', 'contactgroupids')
  );
  const importedGroupId = pick('contact_group_id', 'contactgroup', 'groupid');
  Object.assign(
    row,
    canonicalContactGroupFields(
      importedGroupIds ||
        (importedGroupId != null && String(importedGroupId).trim() !== ''
          ? [importedGroupId]
          : [])
    )
  );

  return row;
}

async function parseFile(file) {
  const name = (file && file.name) || '';
  const lower = name.toLowerCase();

  if (lower.endsWith('.csv')) {
    const papaparseMod = await import('papaparse');
    const Papa = papaparseMod.default ?? papaparseMod;
    return new Promise((resolve, reject) => {
      try {
        Papa.parse(file, {
          header: true,
          skipEmptyLines: true,
          complete: results => {
            try {
              const fields =
                results && results.meta && Array.isArray(results.meta.fields)
                  ? results.meta.fields.map(f =>
                      String(f || '')
                        .toLowerCase()
                        .trim()
                    )
                  : [];
              // Detect headerless CSV: required headers not present at all
              const requiredSynonyms = [
                ['name'],
                ['category'],
                ['type'],
                [
                  'expiresat',
                  'expiry',
                  'expiration',
                  'expires_at',
                  'expiredate',
                ],
              ];
              const hasAnyRequired = requiredSynonyms.every(group =>
                group.some(g => fields.includes(g))
              );

              if (hasAnyRequired) {
                return resolve(results.data || []);
              }

              // Fallback: parse again without headers and map first 4 columns
              Papa.parse(file, {
                header: false,
                skipEmptyLines: true,
                complete: r2 => {
                  try {
                    const rows = Array.isArray(r2.data) ? r2.data : [];
                    const mapped = rows
                      .map(row => (Array.isArray(row) ? row : []))
                      .map(cols => ({
                        name: cols[0],
                        category: cols[1],
                        type: cols[2],
                        expiresAt: cols[3],
                      }))
                      // Filter obviously empty rows
                      .filter(obj =>
                        Object.values(obj).some(
                          v => String(v || '').trim().length > 0
                        )
                      );
                    resolve(mapped);
                  } catch (e) {
                    resolve(results.data || []);
                  }
                },
                error: _err => resolve(results.data || []),
              });
            } catch (_) {
              resolve(results.data || []);
            }
          },
          error: err => reject(err),
        });
      } catch (e) {
        reject(e);
      }
    });
  }

  if (lower.endsWith('.xlsx') || lower.endsWith('.xls')) {
    const xlsxMod = await import('xlsx');
    const XLSX = xlsxMod.default ?? xlsxMod;
    const buf = await file.arrayBuffer();
    const wb = XLSX.read(buf, { type: 'array' });
    const sheetName = wb.SheetNames && wb.SheetNames[0];
    const ws = sheetName ? wb.Sheets[sheetName] : null;
    if (!ws) return [];
    return XLSX.utils.sheet_to_json(ws, { defval: '' });
  }

  if (lower.endsWith('.yaml') || lower.endsWith('.yml')) {
    const jsyamlMod = await import('js-yaml');
    const jsyaml = jsyamlMod.default ?? jsyamlMod;
    const text = await file.text();
    const doc = jsyaml.load(text);
    if (Array.isArray(doc)) return doc;
    if (doc && Array.isArray(doc.items)) return doc.items;
    if (doc && Array.isArray(doc.tokens)) return doc.tokens;
    return [];
  }

  if (lower.endsWith('.json')) {
    const text = await file.text();
    const data = JSON.parse(text);
    if (Array.isArray(data)) return data;
    if (data && Array.isArray(data.items)) return data.items;
    if (data && Array.isArray(data.tokens)) return data.tokens;
    return [];
  }

  throw new Error(
    'Unsupported file type. Use .csv, .xlsx, .json, .yaml, or .yml'
  );
}

// Files are parsed and previewed in the browser and created one request per
// row, so both limits protect the page. Split bigger inventories into files.
const MAX_IMPORT_FILE_BYTES = 5 * 1024 * 1024;
const MAX_IMPORT_ROWS = 5000;

// Keeps rows with all four required fields. Each kept row carries `line`, its
// spreadsheet line in the file, so errors point at the right row even when
// earlier rows were left out. Left-out rows are returned with what is missing.
function splitParsedRows(parsed, firstLine = 2) {
  const rows = [];
  const skipped = [];
  (parsed || []).forEach((raw, idx) => {
    const row = normalizeRow(raw);
    const missing = ['name', 'category', 'type', 'expiresAt'].filter(
      k => !(row && row[k])
    );
    if (missing.length === 0) rows.push({ ...row, line: idx + firstLine });
    else skipped.push({ line: idx + firstLine, missing });
  });
  return { rows, skipped };
}

// Memoized so a progress tick during a large import does not re-render
// every row of the preview.
const FilePreviewRow = React.memo(function FilePreviewRow({
  row,
  index,
  checked,
  duplicate,
  onToggle,
}) {
  return (
    <Tr>
      <Td>
        <HStack spacing={1}>
          <Checkbox isChecked={checked} onChange={() => onToggle(index)} />
          {duplicate && (
            <Tooltip
              label='This token already exists in this workspace. Importing will update the existing token with the new data.'
              hasArrow
              placement='top'
            >
              <Box as='span' color='orange.500' cursor='help'>
                <FiAlertTriangle size={14} />
              </Box>
            </Tooltip>
          )}
        </HStack>
      </Td>
      <Td>{row.name}</Td>
      <Td>{row.category}</Td>
      <Td>{row.type}</Td>
      <Td>{row.expiresAt}</Td>
      <Td>{formatSection(row.section)}</Td>
    </Tr>
  );
});

const FilePreviewTable = React.memo(function FilePreviewTable({
  rows,
  selected,
  duplicates,
  onToggle,
  borderColor,
}) {
  return (
    <Box
      maxH='260px'
      overflowY='auto'
      border='1px solid'
      borderColor={borderColor}
      borderRadius='md'
    >
      <Table size='sm' variant='simple'>
        <Thead>
          <Tr>
            <Th w='36px'></Th>
            <Th>Name</Th>
            <Th>Category</Th>
            <Th>Type</Th>
            <Th>Expires</Th>
            <Th>Section</Th>
          </Tr>
        </Thead>
        <Tbody>
          {rows.map((r, i) => (
            <FilePreviewRow
              key={i}
              row={r}
              index={i}
              checked={selected.has(i)}
              duplicate={duplicates.has(i)}
              onToggle={onToggle}
            />
          ))}
        </Tbody>
      </Table>
    </Box>
  );
});

async function importWithConcurrency(
  rows,
  workspaceId,
  onProgress,
  abortSignal,
  maxConcurrency = 4,
  defaultGroupId = null
) {
  const created = [];
  const updated = [];
  const errors = [];
  let index = 0;
  let running = 0;

  return await new Promise(resolve => {
    const launchNext = () => {
      if (abortSignal && abortSignal.aborted) return finalize();
      while (running < maxConcurrency && index < rows.length) {
        const currentIndex = index++;
        const raw = rows[currentIndex];
        const payload = normalizeRow(raw);
        payload.workspace_id = workspaceId;
        const assigned = hydrateContactGroupIds(payload);
        if (assigned.length === 0 && defaultGroupId) {
          Object.assign(payload, canonicalContactGroupFields([defaultGroupId]));
        } else {
          Object.assign(payload, canonicalContactGroupFields(assigned));
        }

        running++;
        // Rows the preview already flagged as existing skip the 409 round trip,
        // which halves requests and keeps big re-imports under API rate limits.
        const knownDuplicate = raw.knownDuplicate === true;
        if (knownDuplicate) payload.confirm_duplicate = true;
        tokenAPI
          .createToken(payload)
          .then(tok => {
            if (knownDuplicate) updated.push(tok);
            else created.push(tok);
            onProgress &&
              onProgress({
                done: created.length + updated.length + errors.length,
                total: rows.length,
              });
          })
          .catch(async err => {
            // Check if it's a duplicate token error
            // The error can be:
            // 1. A plain object with code === 'DUPLICATE_TOKEN' (thrown directly from API client)
            // 2. An Error object with code === 'DUPLICATE_TOKEN'
            // 3. An Error object with message containing duplicate indicators
            // 4. The error message format: "A token named X already exists...will be updated"
            const errorMessage = err?.message || err?.error || String(err);
            const errorCode = err?.code;
            const isDuplicateError =
              errorCode === 'DUPLICATE_TOKEN' ||
              (errorMessage &&
                typeof errorMessage === 'string' &&
                (errorMessage.includes('already exists') ||
                  errorMessage.includes('Creating this token will update') ||
                  errorMessage.includes('will be updated') ||
                  errorMessage.includes('already exists in this workspace')));

            if (isDuplicateError) {
              // Automatically update the existing token
              try {
                const updatedToken = await tokenAPI.createToken(
                  { ...payload, confirm_duplicate: true },
                  true
                );
                updated.push(updatedToken);
                onProgress &&
                  onProgress({
                    done: created.length + updated.length + errors.length,
                    total: rows.length,
                  });
              } catch (updateErr) {
                // If update also fails, add to errors
                errors.push({
                  index: currentIndex,
                  error:
                    updateErr?.message || updateErr?.error || String(updateErr),
                });
                onProgress &&
                  onProgress({
                    done: created.length + updated.length + errors.length,
                    total: rows.length,
                  });
              }
            } else {
              errors.push({ index: currentIndex, error: errorMessage });
              onProgress &&
                onProgress({
                  done: created.length + updated.length + errors.length,
                  total: rows.length,
                });
            }
          })
          .finally(() => {
            running--;
            if (
              created.length + updated.length + errors.length >=
              rows.length
            ) {
              finalize();
            } else {
              launchNext();
            }
          });
      }
    };

    const finalize = () => resolve({ created, updated, errors });
    launchNext();
  });
}

// Helper function to check duplicates for a list of items
async function checkDuplicatesForItems(items, workspaceId) {
  if (!workspaceId || !items || items.length === 0) return new Set();

  try {
    const checkItems = items.map(item => ({
      name: item.name,
      location: item.location || null,
    }));
    const duplicateCheck = await integrationAPI.checkDuplicates({
      workspaceId,
      items: checkItems,
    });

    if (duplicateCheck.duplicate_count > 0) {
      const duplicateSet = new Set();
      duplicateCheck.duplicates.forEach(dup => {
        items.forEach((item, idx) => {
          if (
            item.name === dup.name &&
            (item.location || null) === (dup.location || null)
          ) {
            duplicateSet.add(idx);
          }
        });
      });
      return duplicateSet;
    }
  } catch (e) {
    logger.error('Duplicate check failed:', e);
  }
  return new Set();
}

// Helper functions to get details for each integration type
function _getVaultItemDetails(item) {
  const details = [];
  if (item.mount || item.path) {
    details.push({
      label: 'Path',
      value: `${item.mount || ''}${item.path || ''}`,
    });
  }
  if (item.issuer) {
    details.push({ label: 'Issuer', value: item.issuer });
  }
  if (item.subject) {
    details.push({ label: 'Subject', value: item.subject, maxLines: 2 });
  }
  return details;
}

function _getGitLabItemDetails(item) {
  const details = [];
  if (item.project_name) {
    details.push({ label: 'Project', value: item.project_name });
  }
  if (item.scopes && item.scopes.length > 0) {
    const scopes = Array.isArray(item.scopes)
      ? item.scopes.join(', ')
      : item.scopes;
    details.push({ label: 'Scopes', value: scopes, maxLines: 2 });
  }
  if (item.last_used_at) {
    details.push({ label: 'Last Used', value: formatDate(item.last_used_at) });
  }
  if (item.created_at) {
    details.push({ label: 'Created', value: formatDate(item.created_at) });
  }
  if (item.location) {
    details.push({ label: 'Location', value: item.location });
  }
  return details;
}

function _getGitHubItemDetails(item) {
  const details = [];
  if (item.repository) {
    details.push({ label: 'Repository', value: item.repository });
  } else {
    details.push({
      label: 'Level',
      value: 'User-level',
      badge: true,
      badgeColor: 'purple',
    });
  }
  if (item.scopes && item.scopes.length > 0) {
    const scopes = Array.isArray(item.scopes)
      ? item.scopes.join(', ')
      : item.scopes;
    details.push({ label: 'Scopes', value: scopes, maxLines: 2 });
  }
  if (item.last_used_at) {
    details.push({ label: 'Last Used', value: formatDate(item.last_used_at) });
  }
  if (item.created_at) {
    details.push({ label: 'Created', value: formatDate(item.created_at) });
  }
  if (item.location) {
    details.push({ label: 'Location', value: item.location });
  }
  return details;
}

function _getAWSItemDetails(item) {
  const details = [];
  if (item.domains) {
    const domains = Array.isArray(item.domains)
      ? item.domains.join(', ')
      : item.domains;
    details.push({ label: 'Domains', value: domains, maxLines: 2 });
  }
  if (item.issuer) {
    details.push({ label: 'Issuer', value: item.issuer });
  }
  if (item.user_name) {
    details.push({ label: 'User', value: item.user_name });
  }
  if (item.last_used_at) {
    details.push({ label: 'Last Used', value: formatDate(item.last_used_at) });
  }
  if (item.created_at) {
    details.push({ label: 'Created', value: formatDate(item.created_at) });
  }
  if (item.description) {
    details.push({ label: 'Info', value: item.description, maxLines: 2 });
  }
  if (item.location) {
    details.push({ label: 'Location', value: item.location });
  }
  return details;
}

function _getAzureItemDetails(item) {
  const details = [];
  if (item.issuer) {
    details.push({ label: 'Issuer', value: item.issuer });
  }
  if (item.subject) {
    details.push({ label: 'Subject', value: item.subject, maxLines: 2 });
  }
  if (item.location) {
    details.push({ label: 'Location', value: item.location });
  }
  return details;
}

function getAzureADItemDetails(item) {
  const details = [];
  details.push({
    label: 'Identity',
    value:
      item.servicePrincipalType === 'ManagedIdentity'
        ? 'Managed identity'
        : item.servicePrincipalType || 'App registration / service principal',
  });
  if (item.app_id) {
    details.push({ label: 'App ID', value: item.app_id });
  }
  if (item.description) {
    details.push({ label: 'Info', value: item.description, maxLines: 2 });
  }
  if (item.location) {
    details.push({ label: 'Location', value: item.location });
  }
  return details;
}

function _getGCPItemDetails(item) {
  const details = [];
  if (item.description) {
    details.push({ label: 'Info', value: item.description, maxLines: 2 });
  }
  if (item.location) {
    details.push({ label: 'Location', value: item.location });
  }
  return details;
}

function dispatchNotificationsRefresh() {
  try {
    window.dispatchEvent(new CustomEvent('tt:notifications-refresh'));
  } catch (_) {
    /* ignore */
  }
}

function ImportTokensModalContent({
  isOpen,
  onClose,
  onImported,
  openRequest,
  onOpenRequestHandled,
  // The onboarding step already shows its own Learn more panel.
  hideDocs = false,
  // Source keys the dialog may show. Unset means every source.
  sourceChoices = null,
  // Source keys to hide, e.g. ['file', 'cert-pem'] for integrations only.
  hiddenSources: excludedSources = null,
  // Source the dialog opens on (and returns to after a reset). Default File.
  initialSource = null,
  // Workspace the setup guide is configuring; the URL may not carry it.
  embeddedWorkspaceId = null,
}) {
  const { workspaceId: contextWorkspaceId } = useWorkspace();
  // Forms and auto-sync get the same id the import handlers resolve.
  const workspaceId = resolveImportWorkspaceId({
    embeddedWorkspaceId,
    contextWorkspaceId,
  });
  const {
    ready: certOpsReady,
    enabled: certOpsEnabled,
    error: certOpsAvailabilityError,
  } = useCertOpsAvailability();
  const certOpsCanManage = useCertOpsCanManage();
  const { colorMode } = useColorMode();
  const isLight = colorMode === 'light';

  const { border, muted } = useDashboardTheme();
  const {
    overlayProps,
    headerProps,
    bodyProps,
    footerProps,
    closeButtonProps,
    fieldProps,
    outlineButtonProps,
    primaryButtonProps,
    dangerButtonProps,
    tokens: modalTokens,
  } = useDashboardModalProps();

  // Timezone list with fallback for older browsers missing Intl.supportedValuesOf
  const timezoneList = React.useMemo(() => {
    try {
      return Intl.supportedValuesOf('timeZone');
    } catch {
      return [
        'UTC',
        'America/New_York',
        'America/Chicago',
        'America/Denver',
        'America/Los_Angeles',
        'America/Sao_Paulo',
        'America/Toronto',
        'Europe/London',
        'Europe/Paris',
        'Europe/Berlin',
        'Europe/Zurich',
        'Europe/Amsterdam',
        'Europe/Madrid',
        'Europe/Rome',
        'Europe/Stockholm',
        'Europe/Warsaw',
        'Europe/Moscow',
        'Asia/Dubai',
        'Asia/Kolkata',
        'Asia/Shanghai',
        'Asia/Tokyo',
        'Asia/Singapore',
        'Asia/Hong_Kong',
        'Asia/Seoul',
        'Australia/Sydney',
        'Australia/Melbourne',
        'Pacific/Auckland',
        'Africa/Johannesburg',
        'Africa/Cairo',
      ];
    }
  }, []);

  const hiddenSources = excludedSources?.includes('vault')
    ? [...excludedSources, 'openbao']
    : excludedSources;
  const startSource = resolveStartSource({
    initialSource,
    sourceChoices,
    hiddenSources,
  });
  const [selectedSource, setSource] = React.useState(startSource);
  const isOpenBao = selectedSource === 'openbao';
  // OpenBao uses the Vault provider for requests and inventory identity.
  const source = isOpenBao ? 'vault' : selectedSource;
  const [isViewer, setIsViewer] = React.useState(false);
  const isSystemAdmin = useIsSystemAdmin();
  // Integration quota state
  const [integrationQuota, setIntegrationQuota] = React.useState({
    used: 0,
    limit: null,
    remaining: null,
  });
  const [_file, setFile] = React.useState(null);
  const [rows, setRows] = React.useState([]);
  const [selectedRowsFile, setSelectedRowsFile] = React.useState(new Set());
  const [parsing, setParsing] = React.useState(false);
  const [error, setError] = React.useState(null);
  const [failedRows, setFailedRows] = React.useState([]);
  const [isImporting, setIsImporting] = React.useState(false);
  const integrationImportRequest = React.useRef(null);
  const invalidateIntegrationImport = React.useCallback(() => {
    if (!integrationImportRequest.current) return;
    integrationImportRequest.current = null;
    setIsImporting(false);
  }, []);
  const [progress, setProgress] = React.useState({ done: 0, total: 0 });
  const abortRef = React.useRef(null);
  const fileInputRef = React.useRef(null);
  const vaultFormRef = React.useRef(null);
  const gitlabFormRef = React.useRef(null);
  const githubFormRef = React.useRef(null);
  const awsFormRef = React.useRef(null);
  const azureFormRef = React.useRef(null);
  const gcpFormRef = React.useRef(null);
  const certPemFormRef = React.useRef(null);
  const [fileName, setFileName] = React.useState('');
  const [noRowsRead, setNoRowsRead] = React.useState(false);
  const [skippedRows, setSkippedRows] = React.useState([]);
  const toggleFileRow = React.useCallback(i => {
    setSelectedRowsFile(prev => {
      const n = new Set(prev);
      n.has(i) ? n.delete(i) : n.add(i);
      return n;
    });
  }, []);
  // Vault integration state
  const [vaultAddress, setVaultAddress] = React.useState(() => {
    try {
      return localStorage.getItem('tt_vault_address') || '';
    } catch (_) {
      return '';
    }
  });
  const [vaultToken, setVaultToken] = React.useState('');
  const [includeKV, setIncludeKV] = React.useState(() => {
    try {
      return (localStorage.getItem('tt_vault_include_kv') || 'true') === 'true';
    } catch (_) {
      return true;
    }
  });
  const [includePKI, setIncludePKI] = React.useState(() => {
    try {
      return (
        (localStorage.getItem('tt_vault_include_pki') || 'true') === 'true'
      );
    } catch (_) {
      return true;
    }
  });
  const maxItemsPerMount = 1000; // Fixed high default to avoid limiting results
  const [pathPrefix, setPathPrefix] = React.useState(() => {
    try {
      return localStorage.getItem('tt_vault_path_prefix') || '';
    } catch (_) {
      return '';
    }
  });
  const [isScanning, setIsScanning] = React.useState(false);
  const [verifiedScanContext, setVerifiedScanContext] = React.useState(null);
  const [scanContextVersion, setScanContextVersion] = React.useState(0);
  const [_mounts, setMounts] = React.useState([]);
  const [_vaultItems, setVaultItems] = React.useState([]);
  const [_summary, setSummary] = React.useState([]);
  const [_vaultDefaults, setVaultDefaults] = React.useState({
    category: 'general',
    type: 'other',
  });
  const [contactGroups, setContactGroups] = React.useState([]);
  const [defaultContactGroupId, setDefaultContactGroupId] = React.useState('');
  // Groups for assets that scheduled syncs add. Starts from the import choice.
  const [autoSyncGroupIds, setAutoSyncGroupIds] = React.useState([]);

  // Shared bulk assignment state (used across all integrations)
  const [bulkSection, setBulkSection] = React.useState('');
  const [bulkContactGroupIds, setBulkContactGroupIds] = React.useState([]);

  const [_selectedRowsVault, setSelectedRowsVault] = React.useState(new Set());

  // GitLab integration state
  const [gitlabBaseUrl, setGitlabBaseUrl] = React.useState(() => {
    try {
      return localStorage.getItem('tt_gitlab_baseurl') || 'https://gitlab.com';
    } catch (_) {
      return 'https://gitlab.com';
    }
  });
  const [gitlabToken, _setGitlabToken] = React.useState('');
  const [_gitlabItems, _setGitlabItems] = React.useState([]);
  const [_gitlabSummary, _setGitlabSummary] = React.useState([]);
  // GitLab scan filters
  const [gitlabIncludePATs, setGitlabIncludePATs] = React.useState(true);
  const [gitlabIncludeProjectTokens, setGitlabIncludeProjectTokens] =
    React.useState(true);
  const [gitlabIncludeGroupTokens, setGitlabIncludeGroupTokens] =
    React.useState(true);
  const [gitlabIncludeDeployTokens, setGitlabIncludeDeployTokens] =
    React.useState(true);
  const [gitlabIncludeTriggerTokens, setGitlabIncludeTriggerTokens] =
    React.useState(false);
  const [gitlabIncludeSSHKeys, setGitlabIncludeSSHKeys] = React.useState(false);
  const [gitlabExcludeUserPATs, setGitlabExcludeUserPATs] =
    React.useState(true);
  const [gitlabIncludeExpired, setGitlabIncludeExpired] = React.useState(false);
  const [gitlabIncludeRevoked, setGitlabIncludeRevoked] = React.useState(false);
  const [_selectedRowsGitlab, setSelectedRowsGitlab] = React.useState(
    new Set()
  );

  // GitHub integration state
  const [githubBaseUrl, setGithubBaseUrl] = React.useState(() => {
    try {
      return (
        localStorage.getItem('tt_github_baseurl') || 'https://api.github.com'
      );
    } catch (_) {
      return 'https://api.github.com';
    }
  });
  const [githubToken, _setGithubToken] = React.useState('');
  const [_githubItems, _setGithubItems] = React.useState([]);
  const [_githubSummary, _setGithubSummary] = React.useState([]);
  // GitHub scan filters
  const [githubIncludeTokens, setGithubIncludeTokens] = React.useState(true);
  const [githubIncludeSSHKeys, setGithubIncludeSSHKeys] = React.useState(false);
  const [githubIncludeDeployKeys, setGithubIncludeDeployKeys] =
    React.useState(true);
  const [githubIncludeSecrets, setGithubIncludeSecrets] = React.useState(true);
  const [_selectedRowsGithub, setSelectedRowsGithub] = React.useState(
    new Set()
  );

  // AWS integration state
  const [awsAccessKeyId, _setAwsAccessKeyId] = React.useState('');
  const [awsSecretAccessKey, _setAwsSecretAccessKey] = React.useState('');
  const [awsRegion, setAwsRegion] = React.useState('us-east-1');
  const [_awsDetectedRegions, _setAwsDetectedRegions] = React.useState([]);
  const [awsAutoSyncScanParams, setAwsAutoSyncScanParams] =
    React.useState(null);
  const [_awsDetectionResults, _setAwsDetectionResults] = React.useState(null);
  const [_awsIamInfo, _setAwsIamInfo] = React.useState(null);
  const [_awsDetecting, _setAwsDetecting] = React.useState(false);
  const [_awsItems, _setAwsItems] = React.useState([]);
  const [_awsSummary, _setAwsSummary] = React.useState([]);
  const [_selectedRowsAws, setSelectedRowsAws] = React.useState(new Set());

  // Azure integration state
  const [azureVaultUrl, setAzureVaultUrl] = React.useState('');
  const [_azureToken, _setAzureToken] = React.useState('');
  const [_azureItems, _setAzureItems] = React.useState([]);
  const [_azureSummary, _setAzureSummary] = React.useState([]);
  const [_selectedRowsAzure, setSelectedRowsAzure] = React.useState(new Set());

  // GCP integration state
  const [gcpProjectId, setGcpProjectId] = React.useState('');
  const [gcpAccessToken, _setGcpAccessToken] = React.useState('');
  const [_gcpItems, _setGcpItems] = React.useState([]);
  const [_gcpSummary, _setGcpSummary] = React.useState([]);
  const [_selectedRowsGcp, setSelectedRowsGcp] = React.useState(new Set());

  // Microsoft Entra ID state
  const [azureADToken, setAzureADToken] = React.useState('');
  const [azureADAuthMethod, setAzureADAuthMethod] = React.useState('token');
  const [azureADTenantId, setAzureADTenantId] = React.useState('');
  const [azureADClientId, setAzureADClientId] = React.useState('');
  const [azureADClientSecret, setAzureADClientSecret] = React.useState('');
  const [replacingAzureAdCredentials, setReplacingAzureAdCredentials] =
    React.useState(false);
  const [managedIdentityMode, setManagedIdentityMode] = React.useState('all');
  const [azureADFilterRules, setAzureADFilterRules] = React.useState([]);
  const [azureADIncludeApps, setAzureADIncludeApps] = React.useState(true);
  const [azureADIncludeSPs, setAzureADIncludeSPs] = React.useState(true);
  const [azureADItems, setAzureADItems] = React.useState([]);
  const [azureADSummary, setAzureADSummary] = React.useState([]);
  const [azureADFilterSummary, setAzureADFilterSummary] = React.useState(null);
  const azureADSummaryRows = React.useMemo(
    () => collapseScanSummaryByType(azureADSummary),
    [azureADSummary]
  );
  const [selectedRowsAzureAD, setSelectedRowsAzureAD] = React.useState(
    new Set()
  );
  const [azureADCleanupObsolete, setAzureADCleanupObsolete] =
    React.useState(false);
  // The backend-authoritative scan record cleanup is driven from.
  const [azureADLastScanId, setAzureADLastScanId] = React.useState(null);

  // Show/hide toggle for secret fields
  const [showSecrets, setShowSecrets] = React.useState({});
  const toggleSecret = key =>
    setShowSecrets(prev => ({ ...prev, [key]: !prev[key] }));

  // Duplicate detection state for all imports
  const [fileDuplicates, setFileDuplicates] = React.useState(new Set()); // Set of row indices that are duplicates
  const [_vaultDuplicates, setVaultDuplicates] = React.useState(new Set());
  const [_gitlabDuplicates, setGitlabDuplicates] = React.useState(new Set());
  const [_githubDuplicates, setGithubDuplicates] = React.useState(new Set());
  const [_awsDuplicates, setAwsDuplicates] = React.useState(new Set());
  const [_azureDuplicates, setAzureDuplicates] = React.useState(new Set());
  const [_gcpDuplicates, setGcpDuplicates] = React.useState(new Set());
  const [azureADDuplicates, setAzureADDuplicates] = React.useState(new Set());

  // Auto-sync state
  const [autoSyncConfig, setAutoSyncConfig] = React.useState(null); // null = not loaded, false = not exists, object = exists
  const [autoSyncConfigs, setAutoSyncConfigs] = React.useState([]);
  const [autoSyncName, setAutoSyncName] = React.useState('');
  const [allowedExtraMetricLabels, setAllowedExtraMetricLabels] =
    React.useState([]);
  const [systemMetricPolicy, setSystemMetricPolicy] = React.useState({
    enabled: null,
    labels: ['configuration_name', 'monitoring_group', 'kind'],
  });
  const [autoSyncMetricSettings, setAutoSyncMetricSettings] = React.useState(
    DEFAULT_METRIC_SETTINGS
  );
  const [autoSyncRuns, setAutoSyncRuns] = React.useState([]);
  const [autoSyncRunsFor, setAutoSyncRunsFor] = React.useState(null);
  const [autoSyncRunsErrorFor, setAutoSyncRunsErrorFor] = React.useState(null);
  const [autoSyncRunsRetry, setAutoSyncRunsRetry] = React.useState(0);
  const renderAutoSyncMetrics = () => (
    <AutoSyncMetricSettings
      key={source + '/' + (autoSyncConfig?.id || 'new')}
      provider={source}
      value={autoSyncMetricSettings}
      allowedExtraLabels={allowedExtraMetricLabels}
      systemPolicy={systemMetricPolicy}
      onChange={setAutoSyncMetricSettings}
    />
  );
  const autoSyncHistoryKey = `${workspaceId}/${autoSyncConfig?.id}`;
  const visibleAutoSyncRuns =
    autoSyncRunsFor === autoSyncHistoryKey ? autoSyncRuns : [];
  const [autoSyncRunsCursor, setAutoSyncRunsCursor] = React.useState(null);
  const [loadingAutoSyncRuns, setLoadingAutoSyncRuns] = React.useState(false);
  const autoSyncHistoryConfigRef = React.useRef(null);
  const autoSyncHistoryGenerationRef = React.useRef(0);
  autoSyncHistoryConfigRef.current = autoSyncConfig?.id;
  const [requestedAutoSyncConfig, setRequestedAutoSyncConfig] =
    React.useState(null);
  const [restoredScanParams, setRestoredScanParams] = React.useState(null);
  // Provider the restored scan_params belong to. The GitLab/GitHub forms
  // mount before the auto-sync refetch for the new provider resolves, so
  // handing them untagged params would seed one provider's form with the
  // other's saved values (e.g. GitHub URL prefilled with gitlab.com).
  const [restoredScanParamsFor, setRestoredScanParamsFor] =
    React.useState(null);
  const [restoredFilterRules, setRestoredFilterRules] = React.useState(null);
  const [restoredCleanupObsolete, setRestoredCleanupObsolete] =
    React.useState(null);
  const [savingAutoSync, setSavingAutoSync] = React.useState(false);
  const [runningAutoSyncNow, setRunningAutoSyncNow] = React.useState(false);
  const [autoSyncProgress, setAutoSyncProgress] = React.useState(null);
  const shownAutoSyncProgress =
    autoSyncConfig?.id && autoSyncProgress?.configId === autoSyncConfig.id
      ? autoSyncProgress
      : null;
  const autoSyncMessageRef = React.useRef(null);
  const autoSyncActionsRef = React.useRef(null);
  const autoSyncMessageHeightRef = React.useRef(0);
  // The message grows above the buttons: scroll by the same height so that they
  // stay under the pointer.
  React.useLayoutEffect(() => {
    const message = autoSyncMessageRef.current;
    const actions = autoSyncActionsRef.current;
    const height =
      message && actions ? actions.offsetTop - message.offsetTop : 0;
    const added = height - autoSyncMessageHeightRef.current;
    autoSyncMessageHeightRef.current = height;
    const body = actions?.closest('.chakra-modal__body');
    if (added <= 0 || !body) return;
    const actionsTop = actions.getBoundingClientRect().top - added;
    if (actionsTop < body.getBoundingClientRect().bottom) {
      body.scrollTop += added;
    }
  }, [shownAutoSyncProgress]);
  const autoSyncPollCancelRef = React.useRef(false);
  const autoSyncPollTargetRef = React.useRef(null);
  const autoSyncPollTokenRef = React.useRef(null);
  const sourceRef = React.useRef(source);
  const requestedAutoSyncConfigRef = React.useRef(requestedAutoSyncConfig);
  sourceRef.current = source;
  requestedAutoSyncConfigRef.current = requestedAutoSyncConfig;
  const contextWorkspaceIdRef = React.useRef(contextWorkspaceId);
  contextWorkspaceIdRef.current = contextWorkspaceId;

  // Available providers in core
  const CORE_AUTO_SYNC_PROVIDERS = ['github', 'gitlab'];
  const isAutoSyncAllowed = CORE_AUTO_SYNC_PROVIDERS.includes(source);
  const hasAutoSync = autoSyncConfig && autoSyncConfig.id;
  const autoSyncTokenPlaceholder = hasAutoSync
    ? 'Credentials saved for auto-sync'
    : null;
  const [integrationSubTab, setIntegrationSubTab] = React.useState('scan');
  const [pendingManageTab, setPendingManageTab] = React.useState(false);
  const autoSyncManageMode =
    integrationSubTab === 'manage' && hasAutoSync && source !== 'file';

  React.useLayoutEffect(() => {
    invalidateIntegrationImport();
  }, [
    isOpen,
    selectedSource,
    workspaceId,
    autoSyncManageMode,
    invalidateIntegrationImport,
  ]);

  React.useEffect(
    () => () => {
      autoSyncPollCancelRef.current = true;
      integrationImportRequest.current = null;
    },
    []
  );

  React.useEffect(() => {
    if (isOpen) {
      autoSyncPollCancelRef.current = false;
      return undefined;
    }
    autoSyncPollCancelRef.current = true;
    autoSyncPollTargetRef.current = null;
    autoSyncPollTokenRef.current = null;
    setRequestedAutoSyncConfig(null);
    setRunningAutoSyncNow(false);
    setAutoSyncProgress(null);
    return undefined;
  }, [isOpen]);

  // A running manual scan must not pull the modal back to that configuration
  // after the operator selects another provider or configuration.
  React.useEffect(() => {
    const target = autoSyncPollTargetRef.current;
    if (!target) return undefined;
    const requested = requestedAutoSyncConfig;
    const leftSelection =
      source !== target.provider ||
      (requested?.provider && requested.provider !== target.provider) ||
      (requested?.provider === target.provider && requested.create) ||
      (requested?.provider === target.provider &&
        requested.id &&
        requested.id !== target.id);
    if (!leftSelection) return undefined;
    autoSyncPollCancelRef.current = true;
    autoSyncPollTargetRef.current = null;
    autoSyncPollTokenRef.current = null;
    setRunningAutoSyncNow(false);
    setAutoSyncProgress(null);
    return undefined;
  }, [source, requestedAutoSyncConfig]);

  // Load auto-sync config when source changes and restore form fields from scan_params
  React.useEffect(() => {
    if (!workspaceId || source === 'file' || source === 'cert-pem') {
      setAutoSyncConfig(null);
      return undefined;
    }
    let cancelled = false;
    (async () => {
      try {
        const res = await apiClient.get(
          `/api/v1/workspaces/${workspaceId}/auto-sync`
        );
        if (cancelled) return;
        const configs = res.data?.items || [];
        setAutoSyncConfigs(configs.filter(c => c.provider === source));
        const requestedId =
          requestedAutoSyncConfig?.provider === source
            ? requestedAutoSyncConfig.id
            : null;
        const creating =
          requestedAutoSyncConfig?.provider === source &&
          requestedAutoSyncConfig?.create;
        const existing = creating
          ? null
          : requestedId
            ? configs.find(c => c.provider === source && c.id === requestedId)
            : configs.find(c => c.provider === source);
        setAutoSyncConfig(existing || false);
        setAllowedExtraMetricLabels(
          Array.isArray(res.data?.metric_label_policy?.extra_labels)
            ? res.data.metric_label_policy.extra_labels
            : []
        );
        setAutoSyncMetricSettings(
          existing?.metrics_settings || DEFAULT_METRIC_SETTINGS
        );
        setSystemMetricPolicy(
          res.data?.metric_label_policy?.system || {
            enabled: null,
            labels: ['configuration_name', 'monitoring_group', 'kind'],
          }
        );
        setAutoSyncName(
          existing?.name || (creating ? requestedAutoSyncConfig.name : source)
        );

        // Restore non-secret form fields from scan_params when auto-sync is already configured
        if (existing && existing.scan_params) {
          const sp = existing.scan_params;
          setAutoSyncGroupIds(normalizeContactGroupIds(sp.contactGroupIds));
          // Forms (GitLab/GitHub) own their field state; hand them the full
          // saved scan_params so reopening the modal shows the configured
          // values instead of the defaults.
          setRestoredScanParams(sp);
          setRestoredScanParamsFor(source);
          setRestoredFilterRules(
            Array.isArray(sp.filterRules) ? sp.filterRules : null
          );
          setRestoredCleanupObsolete(
            typeof sp.cleanupObsolete === 'boolean'
              ? sp.cleanupObsolete
              : typeof existing.cleanup_obsolete === 'boolean'
                ? existing.cleanup_obsolete
                : null
          );
          switch (source) {
            case 'github':
              if (sp.baseUrl) setGithubBaseUrl(sp.baseUrl);
              if (sp.include) {
                if (sp.include.tokens !== undefined)
                  setGithubIncludeTokens(sp.include.tokens);
                if (sp.include.sshKeys !== undefined)
                  setGithubIncludeSSHKeys(sp.include.sshKeys);
                if (sp.include.deployKeys !== undefined)
                  setGithubIncludeDeployKeys(sp.include.deployKeys);
                if (sp.include.secrets !== undefined)
                  setGithubIncludeSecrets(sp.include.secrets);
              }
              break;
            case 'gitlab':
              if (sp.baseUrl) setGitlabBaseUrl(sp.baseUrl);
              if (sp.filters) {
                if (sp.filters.includePATs !== undefined)
                  setGitlabIncludePATs(sp.filters.includePATs);
                if (sp.filters.includeProjectTokens !== undefined)
                  setGitlabIncludeProjectTokens(
                    sp.filters.includeProjectTokens
                  );
                if (sp.filters.includeGroupTokens !== undefined)
                  setGitlabIncludeGroupTokens(sp.filters.includeGroupTokens);
                if (sp.filters.includeDeployTokens !== undefined)
                  setGitlabIncludeDeployTokens(sp.filters.includeDeployTokens);
                if (sp.filters.includeTriggerTokens !== undefined)
                  setGitlabIncludeTriggerTokens(
                    sp.filters.includeTriggerTokens
                  );
                if (sp.filters.includeSSHKeys !== undefined)
                  setGitlabIncludeSSHKeys(sp.filters.includeSSHKeys);
                if (sp.filters.excludeUserPATs !== undefined)
                  setGitlabExcludeUserPATs(sp.filters.excludeUserPATs);
                if (sp.filters.includeExpired !== undefined)
                  setGitlabIncludeExpired(sp.filters.includeExpired);
                if (sp.filters.includeRevoked !== undefined)
                  setGitlabIncludeRevoked(sp.filters.includeRevoked);
              }
              break;
            case 'vault':
              if (sp.address) setVaultAddress(sp.address);
              if (sp.include) {
                if (sp.include.kv !== undefined) setIncludeKV(sp.include.kv);
                if (sp.include.pki !== undefined) setIncludePKI(sp.include.pki);
              }
              if (sp.pathPrefix !== undefined) setPathPrefix(sp.pathPrefix);
              break;
            case 'aws':
              if (
                sp.scanMode === 'all-regions' ||
                sp.region === 'all-regions'
              ) {
                setAwsRegion('all-regions');
              } else if (sp.scanMode === 'global' || sp.region === 'global') {
                setAwsRegion('global');
              } else if (sp.region) {
                setAwsRegion(sp.region);
              }
              if (Array.isArray(sp.detectedRegions)) {
                _setAwsDetectedRegions(sp.detectedRegions);
              }
              setAwsAutoSyncScanParams(sp);
              break;
            case 'azure':
              if (sp.vaultUrl) setAzureVaultUrl(sp.vaultUrl);
              break;
            case 'azure-ad':
              setManagedIdentityMode(sp.managedIdentityMode || 'all');
              setAzureADFilterRules(
                Array.isArray(sp.filterRules) ? sp.filterRules : []
              );
              if (sp.include) {
                if (sp.include.applications !== undefined)
                  setAzureADIncludeApps(sp.include.applications);
                if (sp.include.servicePrincipals !== undefined)
                  setAzureADIncludeSPs(sp.include.servicePrincipals);
              }
              break;
            case 'gcp':
              if (sp.projectId) setGcpProjectId(sp.projectId);
              break;
          }
        } else if (source === 'aws') {
          setAwsAutoSyncScanParams(null);
          setRestoredScanParams(null);
          setRestoredScanParamsFor(null);
          setRestoredFilterRules(null);
          setRestoredCleanupObsolete(null);
        } else {
          setRestoredScanParams(null);
          setRestoredScanParamsFor(null);
          setRestoredFilterRules(null);
          setRestoredCleanupObsolete(null);
        }
      } catch (_) {
        if (!cancelled) setAutoSyncConfig(false);
      }
    })();
    return () => {
      cancelled = true;
    };
  }, [workspaceId, source, requestedAutoSyncConfig]);

  React.useEffect(() => {
    autoSyncHistoryGenerationRef.current += 1;
    setLoadingAutoSyncRuns(false);
    if (!workspaceId || !autoSyncConfig?.id) {
      setAutoSyncRuns([]);
      setAutoSyncRunsCursor(null);
      return undefined;
    }
    let cancelled = false;
    setAutoSyncRunsFor(null);
    setAutoSyncRunsErrorFor(null);
    setAutoSyncRunsCursor(null);
    apiClient
      .get(
        `/api/v1/workspaces/${workspaceId}/auto-sync/${autoSyncConfig.id}/runs?limit=5`
      )
      .then(res => {
        if (!cancelled) {
          setAutoSyncRunsFor(autoSyncHistoryKey);
          setAutoSyncRuns(res.data?.items || []);
          setAutoSyncRunsCursor(res.data?.next_cursor || null);
        }
      })
      .catch(() => {
        if (!cancelled) {
          setAutoSyncRunsFor(autoSyncHistoryKey);
          setAutoSyncRunsErrorFor(autoSyncHistoryKey);
          setAutoSyncRuns([]);
        }
      });
    return () => {
      cancelled = true;
      autoSyncHistoryGenerationRef.current += 1;
    };
  }, [
    workspaceId,
    autoSyncConfig?.id,
    autoSyncConfig?.last_sync_at,
    autoSyncHistoryKey,
    autoSyncRunsRetry,
  ]);

  const loadEarlierAutoSyncRuns = async () => {
    if (!autoSyncRunsCursor || !autoSyncConfig?.id) return false;
    const configId = autoSyncConfig.id;
    const generation = ++autoSyncHistoryGenerationRef.current;
    setLoadingAutoSyncRuns(true);
    try {
      const res = await apiClient.get(
        `/api/v1/workspaces/${workspaceId}/auto-sync/${configId}/runs?limit=5&cursor=${encodeURIComponent(autoSyncRunsCursor)}`
      );
      if (
        autoSyncHistoryGenerationRef.current === generation &&
        autoSyncHistoryConfigRef.current === configId
      ) {
        setAutoSyncRuns(previous => [...previous, ...(res.data?.items || [])]);
        setAutoSyncRunsCursor(res.data?.next_cursor || null);
        return (res.data?.items || []).length > 0;
      }
      return false;
    } finally {
      if (autoSyncHistoryGenerationRef.current === generation)
        setLoadingAutoSyncRuns(false);
    }
  };

  React.useEffect(() => {
    if (!isOpen || !openRequest?.provider) return;
    if (openRequest.integrationSubTab === 'manage') {
      setPendingManageTab(true);
    }
    setRequestedAutoSyncConfig(
      openRequest.autoSyncConfigId
        ? { provider: openRequest.provider, id: openRequest.autoSyncConfigId }
        : null
    );
    setSource(openRequest.provider);
    onOpenRequestHandled?.();
  }, [isOpen, openRequest, onOpenRequestHandled]);

  React.useEffect(() => {
    if (pendingManageTab) return;
    setIntegrationSubTab('scan');
    // Only reset when the provider changes, not when pendingManageTab clears after deep-link
  }, [source]);

  React.useEffect(() => {
    if (!pendingManageTab) return;
    if (autoSyncConfig === false) {
      setPendingManageTab(false);
      return;
    }
    if (!hasAutoSync) return;
    setIntegrationSubTab('manage');
    setPendingManageTab(false);
  }, [pendingManageTab, hasAutoSync, autoSyncConfig]);

  // Build credentials from current form state
  const getAutoSyncCredentials = () => {
    let credentials = {};
    let scanParams = {};
    switch (source) {
      case 'github': {
        const formCreds = githubFormRef.current?.getCredentials();
        credentials = formCreds?.credentials ?? {
          baseUrl: githubBaseUrl || 'https://api.github.com',
          token: githubToken,
        };
        scanParams = formCreds?.scanParams ?? {
          baseUrl: githubBaseUrl || 'https://api.github.com',
          include: {
            tokens: githubIncludeTokens,
            sshKeys: githubIncludeSSHKeys,
            deployKeys: githubIncludeDeployKeys,
            secrets: githubIncludeSecrets,
          },
        };
        break;
      }
      case 'gitlab': {
        const formCreds = gitlabFormRef.current?.getCredentials();
        credentials = formCreds?.credentials ?? {
          baseUrl: gitlabBaseUrl || 'https://gitlab.com',
          token: gitlabToken,
        };
        scanParams = formCreds?.scanParams ?? {
          baseUrl: gitlabBaseUrl || 'https://gitlab.com',
          include: { tokens: true, keys: true },
          filters: {
            includePATs: gitlabIncludePATs,
            includeProjectTokens: gitlabIncludeProjectTokens,
            includeGroupTokens: gitlabIncludeGroupTokens,
            includeDeployTokens: gitlabIncludeDeployTokens,
            includeTriggerTokens: gitlabIncludeTriggerTokens,
            includeSSHKeys: gitlabIncludeSSHKeys,
            excludeUserPATs: gitlabExcludeUserPATs,
            includeExpired: gitlabIncludeExpired,
            includeRevoked: gitlabIncludeRevoked,
          },
        };
        break;
      }
      case 'vault': {
        const formCreds = vaultFormRef.current?.getCredentials();
        credentials = formCreds?.credentials ?? {
          address: vaultAddress,
          token: vaultToken,
        };
        scanParams = formCreds?.scanParams ?? {
          address: vaultAddress,
          include: { kv: includeKV, pki: includePKI },
          pathPrefix: pathPrefix || '',
          maxItemsPerMount: maxItemsPerMount || 1000,
        };
        break;
      }
      case 'aws': {
        const formCreds = awsFormRef.current?.getCredentials();
        if (formCreds) {
          credentials = formCreds.credentials;
          scanParams = formCreds.scanParams;
        } else {
          ({ credentials, scanParams } = buildAwsAutoSyncPayload({
            accessKeyId: awsAccessKeyId,
            secretAccessKey: awsSecretAccessKey,
            awsRegion,
            awsDetectedRegions: _awsDetectedRegions,
          }));
        }
        break;
      }
      case 'azure': {
        const formCreds = azureFormRef.current?.getCredentials();
        credentials = formCreds?.credentials ?? {};
        scanParams = formCreds?.scanParams ?? {
          vaultUrl: azureVaultUrl,
          include: { secrets: true, certificates: true, keys: true },
        };
        break;
      }
      case 'azure-ad':
        scanParams = {
          managedIdentityMode,
          filterRules: sanitizeFilterRules(azureADFilterRules),
          include: {
            applications:
              managedIdentityMode === 'only' ? false : azureADIncludeApps,
            servicePrincipals:
              managedIdentityMode === 'only' ? true : azureADIncludeSPs,
          },
        };
        if (autoSyncManageMode && !replacingAzureAdCredentials) {
          credentials = {};
        } else {
          credentials = buildAzureInventoryCredentials({
            authMethod: azureADAuthMethod,
            token: azureADToken,
            tenantId: azureADTenantId,
            clientId: azureADClientId,
            clientSecret: azureADClientSecret,
          });
        }
        break;
      case 'gcp': {
        const formCreds = gcpFormRef.current?.getCredentials();
        credentials = formCreds?.credentials ?? {
          projectId: gcpProjectId,
          accessToken: gcpAccessToken,
        };
        scanParams = formCreds?.scanParams ?? {
          projectId: gcpProjectId,
          include: { secrets: true },
        };
        break;
      }
    }
    return { credentials, scanParams };
  };

  const [azureADPreviewReady, setAzureADPreviewReady] = React.useState(false);
  const {
    beginScanVerification: beginAzureADPreview,
    isScanCurrent: isAzureADPreviewCurrent,
  } = useScanVerification({
    identity: {
      isOpen,
      workspaceId,
      source,
      autoSyncConfigId: autoSyncConfig?.id,
      requestedAutoSyncConfig,
      integrationSubTab,
      managedIdentityMode,
      azureADFilterRules,
      azureADIncludeApps,
      azureADIncludeSPs,
      azureADAuthMethod,
      azureADToken,
      azureADTenantId,
      azureADClientId,
      azureADClientSecret,
    },
    provider: 'azure-ad',
    onScanInvalidated: () => {
      setAzureADPreviewReady(false);
      setIsScanning(false);
      setAzureADItems([]);
      setAzureADSummary([]);
      setAzureADFilterSummary(null);
      setSelectedRowsAzureAD(new Set());
      setAzureADDuplicates(new Set());
      setAzureADLastScanId(null);
    },
  });

  const scanContext = JSON.stringify([
    isOpen,
    workspaceId,
    selectedSource,
    integrationSubTab,
    autoSyncConfig?.id,
    requestedAutoSyncConfig,
    scanContextVersion,
  ]);
  const scanVerified = verifiedScanContext === scanContext;
  const invalidateScanVerification = React.useCallback(() => {
    invalidateIntegrationImport();
    setVerifiedScanContext(null);
  }, [invalidateIntegrationImport]);
  const markScanVerified = React.useCallback(
    () => setVerifiedScanContext(scanContext),
    [scanContext]
  );
  const { beginScanVerification, completeScanVerification } =
    useScanVerification({
      identity: {
        scanContext,
        payload: source === 'azure-ad' ? getAutoSyncCredentials() : null,
      },
      provider: 'azure-ad',
      onScanSuccess: markScanVerified,
      onScanInvalidated: invalidateScanVerification,
    });

  // Enable auto-sync confirmation modal
  const {
    isOpen: isEnableAutoSyncOpen,
    onOpen: onEnableAutoSyncOpen,
    onClose: onEnableAutoSyncClose,
  } = useDisclosure();
  const [enableSyncFrequency, setEnableSyncFrequency] = React.useState('daily');
  const [enableSyncTime, setEnableSyncTime] = React.useState('09:00');
  const [enableSyncTz, setEnableSyncTz] = React.useState(
    Intl.DateTimeFormat().resolvedOptions().timeZone || 'UTC'
  );

  React.useEffect(() => {
    if (integrationSubTab === 'manage' && autoSyncConfig?.id) {
      setEnableSyncFrequency(autoSyncConfig.frequency || 'daily');
      setEnableSyncTime(autoSyncConfig.schedule_time || '09:00');
      setEnableSyncTz(
        autoSyncConfig.schedule_tz ||
          Intl.DateTimeFormat().resolvedOptions().timeZone ||
          'UTC'
      );
    }
  }, [integrationSubTab, autoSyncConfig]);

  const credentialsHasSecrets = (credentials, providerName) => {
    if (!credentials || typeof credentials !== 'object') return false;
    switch (providerName) {
      case 'github':
      case 'gitlab':
      case 'vault':
      case 'gcp':
        return Boolean(
          String(credentials.token || credentials.accessToken || '').trim()
        );
      case 'azure':
      case 'azure-ad':
        return azureInventoryCredentialsHaveSecrets(credentials);
      case 'aws':
        return Boolean(
          String(
            credentials.secretAccessKey || credentials.secret_access_key || ''
          ).trim()
        );
      default:
        return Object.values(credentials).some(v =>
          Boolean(String(v || '').trim())
        );
    }
  };

  const openEnableAutoSyncModal = () => {
    setEnableSyncFrequency('daily');
    setEnableSyncTime('09:00');
    setEnableSyncTz(Intl.DateTimeFormat().resolvedOptions().timeZone || 'UTC');
    // The provider form owns the group picked for the import; start from it.
    const formRef =
      source === 'github'
        ? githubFormRef
        : source === 'gitlab'
          ? gitlabFormRef
          : null;
    setAutoSyncGroupIds(
      normalizeContactGroupIds(
        formRef?.current?.getContactGroupIds?.() ?? bulkContactGroupIds
      )
    );
    onEnableAutoSyncOpen();
  };

  const handleEnableAutoSync = () => {
    if (
      !workspaceId ||
      !scanVerified ||
      source === 'file' ||
      source === 'cert-pem'
    )
      return;
    openEnableAutoSyncModal();
  };

  const handleSaveAutoSyncChanges = async () => {
    if (!workspaceId || !autoSyncConfig?.id) return;
    if (autoSyncConfig.provider && autoSyncConfig.provider !== source) {
      showWarning(
        'That configuration is for another provider. Choose it again before saving.'
      );
      return;
    }
    if (
      requestedAutoSyncConfig?.provider === source &&
      requestedAutoSyncConfig.id &&
      !requestedAutoSyncConfig.create &&
      requestedAutoSyncConfig.id !== autoSyncConfig.id
    ) {
      showWarning('Wait for the selected configuration to load before saving.');
      return;
    }
    if (source === 'vault') {
      const selectionError = vaultFormRef.current?.validateSelection?.();
      if (selectionError) {
        showWarning(selectionError);
        return;
      }
    }
    if (source === 'azure') {
      const replacementError = azureFormRef.current?.validateReplacement?.();
      if (replacementError) {
        showWarning(replacementError);
        return;
      }
    }
    if (source === 'azure-ad') {
      const replacementError = azureReplacementAuthError({
        replacing: replacingAzureAdCredentials,
        authMethod: azureADAuthMethod,
        token: azureADToken,
        tenantId: azureADTenantId,
        clientId: azureADClientId,
        clientSecret: azureADClientSecret,
      });
      if (replacementError) {
        showWarning(replacementError);
        return;
      }
    }
    const { credentials, scanParams } = getAutoSyncCredentials();
    const payload = {
      name: autoSyncName,
      metrics_settings: autoSyncMetricSettings,
      frequency: enableSyncFrequency,
      schedule_time: enableSyncTime,
      schedule_tz: enableSyncTz,
      // scan_params (filters) never contain secrets, so they're always sent,
      // even if the user didn't re-enter the token.
      scan_params: { ...scanParams, contactGroupIds: autoSyncGroupIds },
      cleanup_obsolete: scanParams?.cleanupObsolete === true,
    };
    if (credentialsHasSecrets(credentials, source)) {
      payload.credentials = credentials;
    }
    setSavingAutoSync(true);
    try {
      await apiClient.put(
        `/api/v1/workspaces/${workspaceId}/auto-sync/${autoSyncConfig.id}`,
        payload,
        { _suppressLog: true }
      );
      if (source === 'azure') {
        azureFormRef.current?.resetReplacement?.();
      }
      if (source === 'azure-ad' && replacingAzureAdCredentials) {
        setReplacingAzureAdCredentials(false);
        setAzureADToken('');
        setAzureADTenantId('');
        setAzureADClientId('');
        setAzureADClientSecret('');
        setAzureADAuthMethod('token');
      }
      try {
        const res = await apiClient.get(
          `/api/v1/workspaces/${workspaceId}/auto-sync`
        );
        const configs = res.data?.items || [];
        setAutoSyncConfigs(configs.filter(c => c.provider === source));
        setAutoSyncConfig(
          configs.find(c => c.id === autoSyncConfig.id) || false
        );
        showSuccess(`Auto-sync settings updated for ${source}`);
      } catch (_refreshErr) {
        showWarning(
          'Settings saved, but the latest schedule could not be reloaded. Refresh the page.'
        );
      }
    } catch (e) {
      showWarning(
        e?.response?.data?.error || 'Failed to update auto-sync settings'
      );
    } finally {
      setSavingAutoSync(false);
    }
  };

  // `unfinished` is an earlier request that a reopened window follows again.
  const followAutoSync = async unfinished => {
    if (!workspaceId || !autoSyncConfig?.id) return;
    const runProvider = source;
    const runConfigId = autoSyncConfig.id;
    const runWorkspaceId = workspaceId;
    const runToken = {};
    autoSyncPollTokenRef.current = runToken;
    autoSyncPollTargetRef.current = { provider: runProvider, id: runConfigId };
    autoSyncPollCancelRef.current = false;
    setAutoSyncProgress(null);
    setRunningAutoSyncNow(!unfinished);
    const isCancelled = () =>
      autoSyncPollCancelRef.current ||
      autoSyncPollTokenRef.current !== runToken;
    // The user may have switched to another provider or configuration.
    const isRunConfigShown = () => {
      if (isCancelled() || sourceRef.current !== runProvider) return false;
      const requested = requestedAutoSyncConfigRef.current;
      if (!requested?.provider) return true;
      return (
        requested.provider === runProvider &&
        !requested.create &&
        (!requested.id || requested.id === runConfigId)
      );
    };
    const autoSyncUrl = `/api/v1/workspaces/${workspaceId}/auto-sync`;
    try {
      const fetchRuns = async () => {
        const res = await apiClient.get(
          `${autoSyncUrl}/${runConfigId}/runs?limit=5`
        );
        return res.data?.items || [];
      };
      let runRequest =
        unfinished ||
        (await apiClient.post(`${autoSyncUrl}/${runConfigId}/run`)).data;
      if (!runRequest.run_generation) {
        // During an upgrade, an older API does not say which run it requested.
        const [configs, runs] = await Promise.all([
          apiClient.get(autoSyncUrl),
          fetchRuns(),
        ]);
        const cfg =
          (configs.data?.items || []).find(c => c.id === runConfigId) || {};
        runRequest = unfinishedAutoSyncRequest(cfg, runs) || {
          run_generation: cfg.run_generation,
        };
      }
      const { outcome, run, phase, readFailed, response } =
        await followAutoSyncRun({
          request: runRequest,
          fetchRuns,
          onProgress: progress => {
            if (!isRunConfigShown()) return;
            setAutoSyncProgress({ ...progress, configId: runConfigId });
            if (!progress.run) return;
            setAutoSyncRuns(previous => [
              ...progress.runs,
              ...previous.filter(
                item => !progress.runs.some(r => r.run_id === item.run_id)
              ),
            ]);
          },
          isCancelled,
        });
      if (outcome === 'cancelled') return;
      // Refresh the list the way a manual import does, once per finished run.
      // Skip it when the dashboard shows another workspace than this run.
      if (
        (outcome === 'success' || outcome === 'partial') &&
        contextWorkspaceIdRef.current === runWorkspaceId
      ) {
        try {
          window.dispatchEvent(new CustomEvent('tt:tokens-imported'));
          window.dispatchEvent(new CustomEvent('tt:tokens-updated'));
        } catch (_) {
          /* ignore */
        }
      }
      if (outcome === 'unreadable') {
        showWarning(
          autoSyncUnknownStateText({
            accessMissing: true,
            requestReference: getRequestReference(response?.headers),
          })
        );
        return;
      }
      if (outcome === 'timeout') {
        showWarning(
          readFailed
            ? autoSyncUnknownStateText({ accessMissing: false })
            : phase === 'running'
              ? 'This sync is still running. Recent runs shows the result when it finishes.'
              : phase === 'queued'
                ? autoSyncProgressText({ phase })
                : `This sync has not started yet. Your request is saved. ${autoSyncWorkerAdvice(isSystemAdmin)}`
        );
        return;
      }
      if (outcome === 'missing') {
        showWarning('Auto-sync config is no longer available');
        return;
      }
      try {
        const res = await apiClient.get(autoSyncUrl);
        const cfg = (res.data?.items || []).find(c => c.id === runConfigId);
        if (cfg && isRunConfigShown()) setAutoSyncConfig(cfg);
        if (isRunConfigShown()) setAutoSyncRunsRetry(value => value + 1);
      } catch (_) {
        // The run result below is already known.
      }
      if (isCancelled()) return;
      if (outcome === 'success') {
        showSuccess(`Auto-sync completed (${outcome})`);
      } else if (outcome === 'partial') {
        showWarning(run.error || 'Auto-sync completed with issues');
      } else if (outcome === 'superseded') {
        showWarning(
          'This sync did not finish: its settings changed or the worker stopped. Its replacement appears in Recent runs when it starts.'
        );
      } else {
        showWarning(run.error || 'Auto-sync failed');
      }
      dispatchNotificationsRefresh();
    } catch (e) {
      showWarning(e?.response?.data?.error || 'Failed to request sync');
    } finally {
      if (autoSyncPollTokenRef.current === runToken) {
        autoSyncPollTokenRef.current = null;
        autoSyncPollTargetRef.current = null;
        setRunningAutoSyncNow(false);
        setAutoSyncProgress(null);
      }
    }
  };
  const handleRunAutoSyncNow = () => followAutoSync();

  React.useEffect(() => {
    if (!autoSyncManageMode || isViewer || autoSyncPollTokenRef.current) return;
    if (autoSyncRunsFor !== autoSyncHistoryKey) return;
    const unfinished = unfinishedAutoSyncRequest(autoSyncConfig, autoSyncRuns);
    if (unfinished) followAutoSync(unfinished);
  }, [autoSyncManageMode, isViewer, autoSyncRunsFor, autoSyncHistoryKey]);

  const confirmEnableAutoSync = async () => {
    if (!scanVerified) return;
    onEnableAutoSyncClose();
    setSavingAutoSync(true);
    try {
      const { credentials, scanParams } = getAutoSyncCredentials();
      const created = await apiClient.post(
        `/api/v1/workspaces/${workspaceId}/auto-sync`,
        {
          provider: source,
          name: autoSyncName,
          metrics_settings: autoSyncMetricSettings,
          credentials,
          scan_params: { ...scanParams, contactGroupIds: autoSyncGroupIds },
          frequency: enableSyncFrequency,
          schedule_time: enableSyncTime,
          schedule_tz: enableSyncTz,
          cleanup_obsolete: scanParams?.cleanupObsolete === true,
        }
      );
      const firstRun = formatNextSync(created.data?.next_sync_at);
      showSuccess(
        firstRun
          ? `Auto-sync enabled for ${source}. First scan: ${firstRun}. Use Sync now to run it immediately.`
          : `Auto-sync enabled for ${source}`
      );
      const res = await apiClient.get(
        `/api/v1/workspaces/${workspaceId}/auto-sync`
      );
      const configs = res.data?.items || [];
      setAutoSyncConfigs(configs.filter(c => c.provider === source));
      const createdId = created.data?.id;
      if (createdId)
        setRequestedAutoSyncConfig({ provider: source, id: createdId });
      setAutoSyncConfig(
        (createdId
          ? configs.find(c => c.id === createdId)
          : configs.find(c => c.provider === source)) || false
      );
      setIntegrationSubTab('manage');
    } catch (e) {
      showAutoSyncEnableError(e);
    } finally {
      setSavingAutoSync(false);
    }
  };

  // Disable auto-sync confirmation modal
  const {
    isOpen: isDisableAutoSyncOpen,
    onOpen: onDisableAutoSyncOpen,
    onClose: onDisableAutoSyncClose,
  } = useDisclosure();

  const handleDisableAutoSync = () => {
    if (!workspaceId || !autoSyncConfig?.id) return;
    onDisableAutoSyncOpen();
  };

  const confirmDisableAutoSync = async () => {
    onDisableAutoSyncClose();
    setSavingAutoSync(true);
    try {
      await apiClient.delete(
        `/api/v1/workspaces/${workspaceId}/auto-sync/${autoSyncConfig.id}`
      );
      const remainingConfigs = autoSyncConfigs.filter(
        config => config.id !== autoSyncConfig.id
      );
      const nextConfig = remainingConfigs[0] || null;
      setAutoSyncConfigs(remainingConfigs);
      setAutoSyncConfig(nextConfig || false);
      setAutoSyncName(nextConfig?.name || source);
      // Refetch and restore the remaining selection instead of requesting the deleted ID.
      setRequestedAutoSyncConfig({
        provider: source,
        id: nextConfig?.id || null,
      });
      setIntegrationSubTab('scan');
      setPendingManageTab(false);
      showSuccess(
        `Auto-sync removed for ${source}. Saved credentials were deleted; assets already imported were kept.`
      );
      dispatchNotificationsRefresh();
    } catch (e) {
      showWarning(e?.response?.data?.error || 'Failed to disable auto-sync');
    } finally {
      setSavingAutoSync(false);
    }
  };

  // Selected count for integration forms (reported by onSelectionChange)
  const [integrationSelectedCount, setIntegrationSelectedCount] =
    React.useState(0);
  const [gitlabCleanupOnly, setGitlabCleanupOnly] = React.useState(false);

  // Reset bulk section and integration count when source changes
  React.useEffect(() => {
    setError(null);
    setFailedRows([]);
    setBulkSection('');
    setBulkContactGroupIds([]);
    setIntegrationSelectedCount(0);
    setGitlabCleanupOnly(false);
  }, [selectedSource]);

  // Note: We no longer pre-fill bulkSection with generic integration names
  // This allows tokens to keep their granular source-based sections
  // (e.g., "gitlab-pat", "gitlab-project-token", "github-ssh-key", "aws-iam-key")
  // Users can still manually set a bulk section to override all selected tokens

  const reset = React.useCallback(() => {
    setSource(startSource);
    setFile(null);
    setRows([]);
    setParsing(false);
    setError(null);
    setFailedRows([]);
    setSkippedRows([]);
    setIsImporting(false);
    setProgress({ done: 0, total: 0 });
    abortRef.current = null;
    // Reset bulk assignment state
    setBulkSection('');
    setBulkContactGroupIds([]);
    // Reset vault state
    setVaultAddress('');
    setVaultToken('');
    setIncludeKV(true);
    setIncludePKI(true);
    setIsScanning(false);
    invalidateScanVerification();
    setMounts([]);
    setVaultItems([]);
    setSummary([]);
    setVaultDefaults({
      category: 'general',
      type: 'other',
      contact_group_id: '',
    });
    // Reset all selection states
    setSelectedRowsFile(new Set());
    setSelectedRowsVault(new Set());
    setSelectedRowsGitlab(new Set());
    setSelectedRowsGithub(new Set());
    setSelectedRowsAws(new Set());
    setSelectedRowsAzure(new Set());
    setSelectedRowsGcp(new Set());
    setSelectedRowsAzureAD(new Set());
    // Reset duplicate detection state
    setFileDuplicates(new Set());
    setVaultDuplicates(new Set());
    setGitlabDuplicates(new Set());
    setGithubDuplicates(new Set());
    setAwsDuplicates(new Set());
    setAzureDuplicates(new Set());
    setGcpDuplicates(new Set());
    setAzureADDuplicates(new Set());
    setIntegrationSubTab('scan');
    setPendingManageTab(false);
  }, [startSource, invalidateScanVerification]);

  const onSelectFile = async e => {
    const f = e?.target?.files?.[0];
    setError(null);
    setNoRowsRead(false);
    setRows([]);
    setSkippedRows([]);
    setFailedRows([]);
    setSelectedRowsFile(new Set());
    setFileDuplicates(new Set());
    if (!f) return;
    setFile(f);
    try {
      setFileName(f.name || '');
    } catch (_) {
      setFileName('');
    }
    if (f.size > MAX_IMPORT_FILE_BYTES) {
      setError(
        `This file is ${(f.size / 1048576).toFixed(1)} MB. The limit is ${MAX_IMPORT_FILE_BYTES / 1048576} MB. Split it into smaller files and import them one at a time.`
      );
      return;
    }
    setParsing(true);
    try {
      const parsed = await parseFile(f);
      if (parsed && parsed.length > MAX_IMPORT_ROWS) {
        setError(
          `This file has ${parsed.length} rows. The limit is ${MAX_IMPORT_ROWS} rows per file. Split it into smaller files and import them one at a time.`
        );
        return;
      }
      const { rows: normalized, skipped } = splitParsedRows(
        parsed,
        // Spreadsheet-style files have a header row; JSON and YAML do not.
        /\.(csv|xlsx|xls)$/i.test(f.name || '') ? 2 : 1
      );
      setRows(normalized);
      setSkippedRows(skipped);
      setNoRowsRead(normalized.length === 0);
      // Auto-select all rows
      setSelectedRowsFile(new Set(normalized.map((_, i) => i)));

      // Check for duplicates after parsing
      const workspaceId = getWorkspaceId();
      if (workspaceId && normalized.length > 0) {
        try {
          const items = normalized.map(r => ({
            name: r.name,
            location: r.location || null,
          }));
          const duplicateCheck = await integrationAPI.checkDuplicates({
            workspaceId,
            items,
          });
          if (duplicateCheck.duplicate_count > 0) {
            // Build a set of indices that are duplicates
            const duplicateSet = new Set();
            duplicateCheck.duplicates.forEach(dup => {
              // Find matching row by name and location
              normalized.forEach((row, idx) => {
                if (
                  row.name === dup.name &&
                  (row.location || null) === (dup.location || null)
                ) {
                  duplicateSet.add(idx);
                }
              });
            });
            setFileDuplicates(duplicateSet);
          }
        } catch (_) {
          // Silently ignore duplicate check errors
        }
      }
    } catch (err) {
      setError(err?.message || 'Failed to parse file');
    } finally {
      setParsing(false);
    }
  };

  const onStartImport = async () => {
    if (source !== 'file') return; // handled by vault import flow
    try {
      setError(null);
      setIsImporting(true);
      const selectedRows = rows
        .map((r, i) => ({ ...r, knownDuplicate: fileDuplicates.has(i) }))
        .filter((_, i) => selectedRowsFile.has(i));
      setProgress({ done: 0, total: selectedRows.length });
      const workspaceId = getWorkspaceId();
      if (!workspaceId) {
        setError('Please select a workspace first.');
        setIsImporting(false);
        return;
      }
      const controller = new AbortController();
      abortRef.current = controller;
      // Resolve default contact group id for workspace (if any)
      let defaultGroupId = null;
      try {
        const alertSettings = await workspaceAPI.getAlertSettings(workspaceId);
        if (alertSettings && alertSettings.default_contact_group_id) {
          defaultGroupId = String(alertSettings.default_contact_group_id);
        }
      } catch (_) {}
      const { created, updated, errors } = await importWithConcurrency(
        selectedRows,
        workspaceId,
        setProgress,
        controller.signal,
        4,
        defaultGroupId
      );
      if (errors.length > 0) {
        // Keep a sanitized, concise preview of errors
        const safeErrors = errors.map(e => ({
          index: e.index,
          line: selectedRows[e.index]?.line ?? e.index + 2,
          error: String(e.error || 'Unknown error').slice(0, 200),
        }));
        setFailedRows(safeErrors);
        if (updated && updated.length > 0) {
          setError(
            `Imported ${created.length} new items, updated ${updated.length} existing items, with ${errors.length} errors.`
          );
        } else {
          setError(`Imported ${created.length} with ${errors.length} errors.`);
        }
      } else if (updated && updated.length > 0) {
        // No errors, but some were updated
        setError(null); // Clear any previous errors
        // Show success message via the onImported callback or a success notification
      }
      if (created.length > 0 || (updated && updated.length > 0)) {
        onImported && onImported([...created, ...(updated || [])]);
      }
    } catch (e) {
      setError(e?.message || 'Import failed');
    } finally {
      setIsImporting(false);
    }
  };

  const onCancelImport = () => {
    try {
      abortRef.current && abortRef.current.abort();
    } catch (_) {}
    setIsImporting(false);
  };

  const onCloseInternal = () => {
    try {
      reset();
    } catch (err) {
      logger.error('[ImportModal] Reset failed during close', err);
    } finally {
      try {
        onEnableAutoSyncClose();
      } catch (_) {}
      try {
        onDisableAutoSyncClose();
      } catch (_) {}
      onClose && onClose();
    }
  };

  const handleCertPemImported = React.useCallback(
    (result, { existingCount = 0, newCount = 0 } = {}) => {
      invalidateCertOpsInventoryCache(workspaceId);
      const imported = Array.isArray(result?.items) ? result.items : [];
      const tokenRows = imported
        .filter(item => item?.tokenId != null)
        .map(item => ({
          id: item.tokenId,
          name: item.commonName || 'Certificate',
          category: 'cert',
          type: 'ssl_cert',
        }));
      if (tokenRows.length > 0) {
        onImported?.(tokenRows);
      } else {
        try {
          window.dispatchEvent(new CustomEvent('tt:tokens-updated'));
          window.dispatchEvent(new CustomEvent('tt:tokens-imported'));
        } catch (_) {
          /* ignore */
        }
      }

      showSuccess(
        describeCertificateImportOutcome({
          existingCount,
          newCount,
          totalCount: result?.count || imported.length || 0,
        })
      );
      onCloseInternal();
    },
    [workspaceId, onImported, onCloseInternal]
  );

  // Update quota from scan response
  const updateQuotaFromResponse = res => {
    if (res?.quota) {
      const { used, limit, remaining } = res.quota;
      logger.info('[UpdateQuota from response]', { used, limit, remaining });
      const newQuota = {
        used: typeof used === 'number' ? used : 0,
        limit,
        remaining:
          typeof remaining === 'number'
            ? remaining
            : limit !== null
              ? Math.max(0, limit - used)
              : null,
      };
      logger.info('[UpdateQuota] Setting new quota state:', newQuota);
      setIntegrationQuota(newQuota);
      return true;
    }
    logger.warn('[UpdateQuota] No quota in response, will refresh from API');
    return false;
  };

  // Refresh integration quota after a scan (fallback if response doesn't include quota)
  const refreshIntegrationQuota = async () => {
    const workspaceId = getWorkspaceId();
    if (!workspaceId) return;

    try {
      // No delay needed - database function is atomic and immediately consistent
      const planInfo = await authAPI.getPlan(workspaceId);
      logger.info('[RefreshQuota from API]', {
        used: planInfo.integrationScansUsed,
        limit: planInfo.integrationScansLimit,
        remaining: planInfo.integrationScansRemaining,
      });
      const used =
        typeof planInfo.integrationScansUsed === 'number'
          ? planInfo.integrationScansUsed
          : 0;
      const limit = planInfo.integrationScansLimit; // null for unlimited
      const remaining =
        typeof planInfo.integrationScansRemaining === 'number'
          ? planInfo.integrationScansRemaining
          : limit !== null
            ? Math.max(0, limit - used)
            : null;

      logger.info('[RefreshQuota] Setting quota state:', {
        used,
        limit,
        remaining,
      });
      setIntegrationQuota({ used, limit, remaining });
    } catch (err) {
      logger.error('[RefreshQuota] Failed:', err);
      // If refresh fails, show error to user (visible even in production)
      logger.error(
        'Failed to refresh integration quota. Please refresh the page.',
        err
      );
      // Try to force a re-render by setting to the same state (will trigger key change)
      setIntegrationQuota(prev => ({ ...prev }));
    }
  };

  // Handle quota exceeded error
  const isQuotaExceededError = error => {
    const errorCode = error?.code || error?.response?.data?.code;
    return errorCode === 'INTEGRATION_QUOTA_EXCEEDED';
  };

  const formatQuotaError = error => {
    const quota = error?.quota || error?.response?.data?.quota;
    if (quota) {
      // Update the quota state from the error response (most accurate data)
      setIntegrationQuota({
        used: quota.used,
        limit: quota.limit,
        remaining: quota.remaining,
      });
      const resetDate = quota.resetsAt
        ? displayDay(quota.resetsAt)
        : 'next month';
      return `Monthly scan limit reached (${quota.used}/${quota.limit}). Resets on ${resetDate}.`;
    }
    return error?.message || 'Integration scan limit reached.';
  };

  // Extract quota from any error response (not just quota-exceeded errors)
  const extractQuotaFromError = error => {
    const quota = error?.quota || error?.response?.data?.quota;
    if (quota && typeof quota.used === 'number') {
      logger.info('[ExtractQuota from error]', quota);
      setIntegrationQuota({
        used: quota.used,
        limit: quota.limit,
        remaining: quota.remaining,
      });
      return true; // Quota was extracted
    }
    return false; // No quota in error response
  };

  // Read live so a handler never acts on a stale render.
  const getWorkspaceId = () =>
    resolveImportWorkspaceId({ embeddedWorkspaceId, contextWorkspaceId });

  const updateAzureADItem = (index, updates) => {
    setAzureADItems(prev => {
      const updated = [...prev];
      updated[index] = { ...updated[index], ...updates };
      return updated;
    });
  };

  // Microsoft Entra ID scan and import
  const doAzureADScan = async () => {
    const previewTicket = beginAzureADPreview();
    const scanTicket = beginScanVerification();
    const workspaceId = getWorkspaceId();
    if (!workspaceId) {
      setError('Please select a workspace first.');
      return;
    }

    // Validate required fields BEFORE calling API to avoid consuming quota
    const authError = validateAzureInventoryAuth({
      authMethod: azureADAuthMethod,
      token: azureADToken,
      tenantId: azureADTenantId,
      clientId: azureADClientId,
      clientSecret: azureADClientSecret,
    });
    if (authError) {
      setError(authError);
      return;
    }

    setError(null);
    setIsScanning(true);
    setAzureADItems([]);
    setAzureADSummary([]);
    setAzureADFilterSummary(null);
    try {
      const credentials = buildAzureInventoryCredentials({
        authMethod: azureADAuthMethod,
        token: azureADToken,
        tenantId: azureADTenantId,
        clientId: azureADClientId,
        clientSecret: azureADClientSecret,
      });
      const res = await azureADAPI.scan({
        managedIdentityMode,
        filterRules: sanitizeFilterRules(azureADFilterRules),
        workspaceId,
        include: {
          applications:
            managedIdentityMode === 'only' ? false : azureADIncludeApps,
          servicePrincipals:
            managedIdentityMode === 'only' ? true : azureADIncludeSPs,
        },
        maxItems: 2000,
        ...azureInventoryScanAuthPayload(credentials),
      });
      if (!isAzureADPreviewCurrent(previewTicket)) return;
      const items = Array.isArray(res?.items) ? res.items : [];
      setAzureADItems(items);
      setAzureADSummary(Array.isArray(res?.summary) ? res.summary : []);
      setAzureADFilterSummary(res?.filterSummary || null);
      setAzureADLastScanId(res?.scan_id || null);

      // Update quota from response (if available) or refresh from API
      if (!updateQuotaFromResponse(res)) {
        await refreshIntegrationQuota();
      }

      // Check for duplicates
      const dups = await checkDuplicatesForItems(items, workspaceId);
      if (!isAzureADPreviewCurrent(previewTicket)) return;
      setAzureADDuplicates(dups);
      setAzureADPreviewReady(true);
      completeScanVerification(scanTicket);
    } catch (e) {
      if (!isAzureADPreviewCurrent(previewTicket)) return;
      // Clear summary on error to prevent showing partial/error data
      setAzureADItems([]);
      setAzureADSummary([]);
      setAzureADFilterSummary(null);
      setAzureADLastScanId(null);
      // Handle quota exceeded error
      if (isQuotaExceededError(e)) {
        setError(formatQuotaError(e));
      } else {
        setError(e?.message || 'Microsoft Entra ID scan failed');
      }
      // Extract quota from error response, or refresh if not present
      if (!extractQuotaFromError(e)) {
        await refreshIntegrationQuota();
      }
    } finally {
      if (isAzureADPreviewCurrent(previewTicket)) {
        setIsScanning(false);
      }
    }
  };

  const beginIntegrationImport = () => {
    const request = Symbol();
    integrationImportRequest.current = request;
    setError(null);
    setIsImporting(true);

    const settle = message => {
      if (integrationImportRequest.current !== request) return;
      integrationImportRequest.current = null;
      setError(message);
      setIsImporting(false);
    };

    return {
      onComplete: result => {
        const warning = integrationImportWarning(result);
        settle(warning ? `${warning.title}. ${warning.description}` : '');
        // The submitted import can still change inventory after the modal closes.
        onImported?.(
          [...(result?.created || []), ...(result?.updated || [])],
          result?.deleted_count ?? 0
        );
      },
      onFailure: settle,
    };
  };

  const importFromForm = form => {
    form?.importSelected(beginIntegrationImport());
  };

  const importAzureADSelected = async () => {
    if (!azureADPreviewReady || isScanning) {
      setError(
        'Run a scan with the current identity selection and filters before importing.'
      );
      return;
    }
    const { onComplete, onFailure } = beginIntegrationImport();
    try {
      const selected = azureADItems
        .filter((_, i) => selectedRowsAzureAD.has(i))
        .map(item => ({
          ...item,
          section: bulkSection || item.section || null,
          ...canonicalContactGroupFields(bulkContactGroupIds),
        }));
      const workspaceId = getWorkspaceId();
      if (!workspaceId) {
        onFailure('Please select a workspace first.');
        return;
      }

      const result = await integrationAPI.import({
        filterRules: sanitizeFilterRules(azureADFilterRules),
        workspaceId,
        items: selected,
        defaults: contactGroupFieldsForImportDefaults(bulkContactGroupIds),
        // scan_id is sent whenever this import followed a scan, regardless
        // of whether cleanup is enabled -- provenance attribution must not
        // depend on the cleanup toggle (see apiClient.js).
        scanId: azureADLastScanId || undefined,
        cleanup:
          azureADCleanupObsolete && azureADLastScanId
            ? {
                enabled: true,
                provider: 'azure-ad',
                scanId: azureADLastScanId,
              }
            : undefined,
      });
      onComplete(result);
    } catch (e) {
      onFailure(e?.message || 'Microsoft Entra ID import failed');
    }
  };

  // Check if workspace has a paid plan, user role, integration quota, and load contact groups
  React.useEffect(() => {
    logger.info('[ImportModal] useEffect triggered, isOpen:', isOpen);
    if (!isOpen) return;
    logger.info('[ImportModal] Workspace ID:', workspaceId);
    if (!workspaceId) {
      setIsViewer(false);
      setContactGroups([]);
      setIntegrationQuota({ used: 0, limit: null, remaining: null });
      return;
    }

    (async () => {
      logger.info(
        '[ImportModal] Starting async data fetch for workspace:',
        workspaceId
      );
      try {
        const ws = await workspaceAPI.get(workspaceId);
        logger.info('[ImportModal] Workspace fetched:', ws);
        const plan = String(ws?.plan || 'oss').toLowerCase();
        const role = String(ws?.role || '').toLowerCase();
        logger.info('[ImportModal] Plan:', plan, 'Role:', role);
        setIsViewer(role === 'viewer');

        // Set initial quota based on plan to avoid flash
        if (plan === 'pro' || plan === 'team') {
          setIntegrationQuota({ used: 0, limit: null, remaining: null });
        } else {
          setIntegrationQuota({ used: 0, limit: 3, remaining: 3 });
        }

        // Fetch account plan info for integration quota (per workspace)
        logger.info(
          '[ImportModal] About to fetch quota for workspace:',
          workspaceId
        );
        try {
          const planInfo = await authAPI.getPlan(workspaceId);
          logger.info('[ImportModal] Quota loaded from API:', {
            workspaceId,
            plan,
            used: planInfo.integrationScansUsed,
            limit: planInfo.integrationScansLimit,
            remaining: planInfo.integrationScansRemaining,
          });
          const used =
            typeof planInfo.integrationScansUsed === 'number'
              ? planInfo.integrationScansUsed
              : 0;
          const limit = planInfo.integrationScansLimit; // null for unlimited
          const remaining =
            typeof planInfo.integrationScansRemaining === 'number'
              ? planInfo.integrationScansRemaining
              : limit !== null
                ? Math.max(0, limit - used)
                : null;
          logger.info('[ImportModal] Setting quota state:', {
            used,
            limit,
            remaining,
          });
          setIntegrationQuota({ used, limit, remaining });
        } catch (err) {
          logger.error('[ImportModal] Failed to fetch quota:', err);
          logger.info('[ImportModal] Using default (unlimited)');
          setIntegrationQuota({ used: 0, limit: null, remaining: null });
        }

        // Load contact groups for this workspace
        try {
          const alertSettings =
            await workspaceAPI.getAlertSettings(workspaceId);
          const groups = Array.isArray(alertSettings?.contact_groups)
            ? alertSettings.contact_groups
            : [];
          setContactGroups(groups);
          setDefaultContactGroupId(
            String(alertSettings?.default_contact_group_id || '')
          );
        } catch (_) {
          setContactGroups([]);
        }
      } catch (err) {
        logger.error('[ImportModal] Failed to fetch workspace info:', err);
        setIsViewer(false);
        setContactGroups([]);
        // Try to get quota directly even if workspace fetch failed
        try {
          const planInfo = await authAPI.getPlan(workspaceId);
          const used =
            typeof planInfo.integrationScansUsed === 'number'
              ? planInfo.integrationScansUsed
              : 0;
          const limit = planInfo.integrationScansLimit;
          const remaining =
            typeof planInfo.integrationScansRemaining === 'number'
              ? planInfo.integrationScansRemaining
              : limit !== null
                ? Math.max(0, limit - used)
                : null;
          logger.info('[ImportModal] Quota loaded despite workspace error:', {
            used,
            limit,
            remaining,
          });
          setIntegrationQuota({ used, limit, remaining });
        } catch {
          logger.info(
            '[ImportModal] Complete failure, using unlimited default'
          );
          setIntegrationQuota({ used: 0, limit: null, remaining: null });
        }
      }
    })();
  }, [isOpen, workspaceId]);

  const renderErrorAlert = () =>
    error ? (
      <Alert status='error' minW={0} maxW='100%' alignItems='flex-start'>
        <AlertIcon flexShrink={0} />
        <VStack align='start' spacing={3} w='full' minW={0} maxW='100%'>
          {(() => {
            const parsed = parseErrorMessage(error);
            const errorTextColor = isLight ? 'red.800' : 'red.200';
            const helperTextColor = isLight ? 'gray.700' : 'gray.300';

            if (!parsed)
              return (
                <Text
                  fontSize='sm'
                  color={errorTextColor}
                  whiteSpace='normal'
                  overflowWrap='anywhere'
                  wordBreak='break-word'
                >
                  {error}
                </Text>
              );

            // For multi-line errors (with bullet points), show full message with formatting
            const isMultiLine = parsed.fullMessage.includes('\n');

            return (
              <>
                {!isMultiLine && (
                  <Text
                    fontSize='sm'
                    fontWeight='semibold'
                    color={errorTextColor}
                    whiteSpace='normal'
                    overflowWrap='anywhere'
                    wordBreak='break-word'
                  >
                    {parsed.shortMessage}
                  </Text>
                )}
                {parsed.commands && parsed.commands.length > 0 && (
                  <Box w='full'>
                    <Text fontSize='xs' mb={2} color={helperTextColor}>
                      Run these commands to fix:
                    </Text>
                    <VStack align='stretch' spacing={2}>
                      {parsed.commands.map((cmd, idx) => (
                        <CopyableCodeBlock key={idx} code={cmd} />
                      ))}
                    </VStack>
                  </Box>
                )}
                {isMultiLine ? (
                  <Text
                    fontSize='sm'
                    color={errorTextColor}
                    whiteSpace='pre-wrap'
                    overflowWrap='anywhere'
                    wordBreak='break-word'
                  >
                    {parsed.fullMessage}
                  </Text>
                ) : (
                  parsed.fullMessage !== parsed.shortMessage &&
                  !parsed.commands && (
                    <Text fontSize='xs' color={helperTextColor}>
                      {parsed.fullMessage}
                    </Text>
                  )
                )}
              </>
            );
          })()}
          {failedRows && failedRows.length > 0 ? (
            <Box maxH='120px' overflowY='auto' w='full'>
              <Table size='xs' variant='simple'>
                <Thead>
                  <Tr>
                    <Th>Row</Th>
                    <Th>Error</Th>
                  </Tr>
                </Thead>
                <Tbody>
                  {failedRows.slice(0, 10).map(fr => (
                    <Tr key={fr.index}>
                      <Td>{fr.line ?? fr.index + 2}</Td>
                      <Td>{fr.error}</Td>
                    </Tr>
                  ))}
                </Tbody>
              </Table>
              <HStack justify='space-between' mt={1}>
                {failedRows.length > 10 ? (
                  <Text fontSize='xs' color={muted}>
                    Showing first 10 of {failedRows.length} errors.
                  </Text>
                ) : (
                  <span />
                )}
                <Button
                  size='xs'
                  onClick={() => {
                    try {
                      const rows = [
                        ['row', 'error'],
                        ...failedRows.map(fr => [
                          String(fr.line ?? fr.index + 2),
                          String(fr.error),
                        ]),
                      ];
                      const csv = rows
                        .map(r =>
                          r
                            .map(v => `"${String(v).replace(/"/g, '""')}"`)
                            .join(',')
                        )
                        .join('\n');
                      const blob = new Blob([csv], {
                        type: 'text/csv;charset=utf-8;',
                      });
                      const url = URL.createObjectURL(blob);
                      const a = document.createElement('a');
                      a.href = url;
                      a.download = 'import-errors.csv';
                      a.click();
                      setTimeout(() => URL.revokeObjectURL(url), 1000);
                    } catch (_) {}
                  }}
                >
                  Download CSV
                </Button>
              </HStack>
            </Box>
          ) : null}
          {hideDocs ? null : (
            <Text fontSize='xs'>
              Need help? See{' '}
              <ChakraLink
                href={
                  source === 'file'
                    ? IMPORT_DOCS.file
                    : IMPORT_DOCS.integrations
                }
                textDecoration='underline'
                color='dashboard.accent.navActive'
                isExternal
              >
                import docs
              </ChakraLink>
              .
            </Text>
          )}
        </VStack>
      </Alert>
    ) : null;

  return (
    <>
      <Modal
        isOpen={isOpen}
        onClose={onCloseInternal}
        size='4xl'
        isCentered
        motionPreset='none'
        scrollBehavior='inside'
      >
        <ModalOverlay {...overlayProps} />
        <DashboardModalFrame maxW='960px'>
          <ModalHeader {...headerProps}>
            <DashboardModalTitle color={modalTokens.text}>
              {hideDocs ? 'Import assets' : 'Import tokens'}
            </DashboardModalTitle>
            <DashboardModalDescription>
              Import assets from files or connected infrastructure providers.
            </DashboardModalDescription>
          </ModalHeader>
          <ModalCloseButton {...closeButtonProps} />
          <ModalBody
            {...bodyProps}
            fontSize='sm'
            sx={{
              '& .chakra-form__label, & .chakra-checkbox__label, & .chakra-radio__label':
                { fontSize: 'sm', fontWeight: 'medium' },
              '& .chakra-input, & .chakra-select, & .chakra-textarea': {
                fontSize: 'sm',
              },
              '& .chakra-form__helper-text': { fontSize: 'xs' },
            }}
          >
            <VStack align='stretch' spacing={4}>
              {/* Source selector */}
              <Box>
                <Box
                  display='grid'
                  gridTemplateColumns={{
                    base: 'repeat(2, minmax(0, 1fr))',
                    md: 'repeat(4, 1fr)',
                  }}
                  gap={{ base: 2, sm: 4 }}
                >
                  {[
                    {
                      key: 'file',
                      label: 'File',
                      alt: 'File import',
                      type: 'icon',
                    },
                    {
                      key: 'vault',
                      label: 'HashiCorp Vault',
                      alt: 'HashiCorp Vault',
                    },
                    {
                      key: 'openbao',
                      label: 'OpenBao',
                      alt: 'OpenBao',
                    },
                    {
                      key: 'gitlab',
                      label: 'GitLab',
                      alt: 'GitLab',
                    },
                    {
                      key: 'github',
                      label: 'GitHub',
                      alt: 'GitHub',
                    },
                    {
                      key: 'aws',
                      label: 'AWS',
                      alt: 'AWS',
                    },
                    {
                      key: 'azure',
                      label: 'Azure KV',
                      alt: 'Azure Key Vault',
                    },
                    {
                      key: 'azure-ad',
                      label: 'Microsoft Entra ID',
                      alt: 'Microsoft Entra ID',
                    },
                    {
                      key: 'gcp',
                      label: 'GCP',
                      alt: 'Google Cloud',
                    },
                    {
                      key: 'cert-pem',
                      label: 'Certificate (PEM)',
                      alt: 'Public certificate PEM import',
                      type: 'icon',
                      icon: FiShield,
                    },
                  ]
                    .filter(card =>
                      isSourceVisible(card.key, {
                        sourceChoices,
                        hiddenSources,
                      })
                    )
                    .map(card => {
                      const isCertPemCard = card.key === 'cert-pem';
                      const isIntegration =
                        card.key !== 'file' && !isCertPemCard;
                      const hasQuotaRemaining =
                        integrationQuota.remaining === null ||
                        integrationQuota.remaining > 0;
                      const isCertPemDisabled =
                        isCertPemCard &&
                        certOpsReady &&
                        certOpsEnabled === false;
                      const isLocked = isCertPemCard
                        ? isViewer ||
                          !certOpsReady ||
                          isCertPemDisabled ||
                          certOpsAvailabilityError
                        : isIntegration && (isViewer || !hasQuotaRemaining);
                      const lockReason = isCertPemCard
                        ? isViewer
                          ? 'Viewers cannot import certificates'
                          : !certOpsReady
                            ? 'Checking certificate operations availability...'
                            : certOpsAvailabilityError
                              ? certOpsAvailabilityError
                              : certOpsEnabled === false
                                ? 'Certificate operations are not enabled for this workspace'
                                : ''
                        : isIntegration
                          ? isViewer
                            ? 'Viewers cannot use integrations'
                            : integrationQuota.remaining === 0
                              ? `Monthly scan limit reached (${integrationQuota.limit}/month).`
                              : ''
                          : '';
                      const selectCard = () => {
                        if (!isLocked) setSource(card.key);
                      };

                      const cardContent = (
                        <VStack
                          spacing={2}
                          align='center'
                          justify='center'
                          p={{ base: 2, sm: 3 }}
                          minH={{ base: 24, sm: '116px', md: '132px' }}
                          w='100%'
                          bg={modalTokens.fieldBg}
                          border='1px solid'
                          borderColor={
                            selectedSource === card.key
                              ? modalTokens.focusBorder
                              : modalTokens.border
                          }
                          borderRadius='12px'
                          boxShadow={
                            selectedSource === card.key
                              ? '0 0 0 1px rgba(59, 130, 246, 0.35)'
                              : 'none'
                          }
                          cursor={isLocked ? 'not-allowed' : 'pointer'}
                          opacity={isLocked ? 0.6 : 1}
                          onClick={selectCard}
                          onKeyDown={e => {
                            if (
                              !isLocked &&
                              (e.key === 'Enter' || e.key === ' ')
                            ) {
                              e.preventDefault();
                              selectCard();
                            }
                          }}
                          tabIndex={isLocked ? -1 : 0}
                          role='button'
                          aria-label={card.alt}
                          aria-disabled={isLocked}
                          aria-pressed={selectedSource === card.key}
                          transition='border-color 0.15s ease, box-shadow 0.15s ease'
                          _hover={
                            isLocked
                              ? undefined
                              : {
                                  borderColor: modalTokens.focusBorder,
                                  bg: modalTokens.fieldBg,
                                }
                          }
                          _focusVisible={{
                            outline: '2px solid',
                            outlineColor: modalTokens.focusBorder,
                            outlineOffset: '2px',
                          }}
                        >
                          <HStack
                            spacing={1}
                            flexWrap='wrap'
                            justify='center'
                            textAlign='center'
                          >
                            <Text
                              fontSize='sm'
                              fontWeight='semibold'
                              color={modalTokens.text}
                            >
                              {card.label}
                            </Text>
                            {isLocked ? (
                              <Badge colorScheme='orange'>
                                {isViewer ? 'ADMIN' : 'LIMIT'}
                              </Badge>
                            ) : null}
                          </HStack>
                          {card.type === 'icon' ? (
                            <Box p={2}>
                              <Box
                                as={card.icon || FiDownload}
                                boxSize={{ base: '40px', md: '56px' }}
                                color={
                                  selectedSource === card.key
                                    ? modalTokens.focusBorder
                                    : modalTokens.muted
                                }
                              />
                            </Box>
                          ) : (
                            <ImportSourceLogo
                              sourceKey={card.key}
                              dimmed={isLocked}
                            />
                          )}
                        </VStack>
                      );

                      return (
                        <Tooltip
                          key={card.key}
                          label={lockReason}
                          fontSize='xs'
                          isDisabled={!isLocked || !lockReason}
                        >
                          {cardContent}
                        </Tooltip>
                      );
                    })}
                </Box>
              </Box>

              {source !== 'file' &&
              source !== 'cert-pem' &&
              hasAutoSync &&
              !isViewer ? (
                <ButtonGroup size='sm' isAttached variant='outline'>
                  <Button
                    colorScheme={
                      integrationSubTab === 'scan' ? 'blue' : undefined
                    }
                    variant={integrationSubTab === 'scan' ? 'solid' : 'outline'}
                    onClick={() => setIntegrationSubTab('scan')}
                  >
                    Scan & Import
                  </Button>
                  <Button
                    colorScheme={
                      integrationSubTab === 'manage' ? 'blue' : undefined
                    }
                    variant={
                      integrationSubTab === 'manage' ? 'solid' : 'outline'
                    }
                    onClick={() => setIntegrationSubTab('manage')}
                  >
                    Manage auto-sync
                  </Button>
                </ButtonGroup>
              ) : null}

              {autoSyncManageMode ? (
                <Box
                  border='1px solid'
                  borderColor={border}
                  borderRadius='md'
                  p={4}
                >
                  <VStack align='stretch' spacing={4}>
                    <HStack
                      spacing={3}
                      align='flex-end'
                      flexWrap={{ base: 'wrap', sm: 'nowrap' }}
                    >
                      <FormControl minW={0}>
                        <FormLabel fontSize='sm'>Configuration</FormLabel>
                        <Select
                          size='sm'
                          value={autoSyncConfig.id}
                          onChange={e =>
                            setRequestedAutoSyncConfig({
                              provider: source,
                              id: e.target.value,
                            })
                          }
                        >
                          {autoSyncConfigs.map(config => (
                            <option key={config.id} value={config.id}>
                              {config.name ||
                                config.connection_key ||
                                config.provider}
                            </option>
                          ))}
                        </Select>
                      </FormControl>
                      <Button
                        size='sm'
                        flexShrink={0}
                        w={{ base: 'full', sm: 'auto' }}
                        variant='outline'
                        onClick={() => {
                          invalidateScanVerification();
                          setAutoSyncMetricSettings(DEFAULT_METRIC_SETTINGS);
                          setScanContextVersion(value => value + 1);
                          const normalizeName = value =>
                            String(value || '')
                              .trim()
                              .replace(/\s+/g, ' ')
                              .toLowerCase();
                          const names = new Set(
                            autoSyncConfigs.map(config =>
                              normalizeName(config.name)
                            )
                          );
                          let suffix = 2;
                          while (
                            names.has(normalizeName(`${source} ${suffix}`))
                          )
                            suffix += 1;
                          const name = `${source} ${suffix}`;
                          setRequestedAutoSyncConfig({
                            provider: source,
                            create: true,
                            name,
                          });
                          setAutoSyncConfig(false);
                          setAutoSyncName(name);
                          setIntegrationSubTab('scan');
                        }}
                      >
                        Add another
                      </Button>
                    </HStack>
                    <FormControl>
                      <FormLabel fontSize='sm'>Name</FormLabel>
                      <Input
                        size='sm'
                        value={autoSyncName}
                        onChange={e => setAutoSyncName(e.target.value)}
                        maxLength={255}
                      />
                    </FormControl>
                    {!shownAutoSyncProgress &&
                    (autoSyncConfig.last_sync_status === 'failed' ||
                      autoSyncConfig.last_sync_status === 'partial') ? (
                      <Alert
                        status={
                          autoSyncConfig.last_sync_status === 'failed'
                            ? 'error'
                            : 'warning'
                        }
                        borderRadius='md'
                      >
                        <AlertIcon />
                        <Box fontSize='sm'>
                          <Text fontWeight='semibold'>
                            {autoSyncConfig.last_sync_status === 'failed'
                              ? 'Last auto-sync failed'
                              : 'Last auto-sync completed with issues'}
                          </Text>
                          {autoSyncConfig.last_sync_error ? (
                            <Text mt={1}>{autoSyncConfig.last_sync_error}</Text>
                          ) : null}
                        </Box>
                      </Alert>
                    ) : null}
                    <Box>
                      <Text fontSize='sm' fontWeight='semibold' mb={2}>
                        Status
                      </Text>
                      <Text fontSize='sm'>
                        Provider: {autoSyncConfig.provider} ·{' '}
                        {autoSyncConfig.name}
                      </Text>
                      {autoSyncConfig.last_sync_at ? (
                        <Text fontSize='sm'>
                          Last sync:{' '}
                          {displayDayTime(autoSyncConfig.last_sync_at)}
                          {autoSyncConfig.last_sync_status
                            ? ` (${autoSyncConfig.last_sync_status})`
                            : ''}
                        </Text>
                      ) : (
                        <Text fontSize='sm' color={muted}>
                          No sync run yet
                        </Text>
                      )}
                      {autoSyncConfig.enabled === false ? (
                        <Text fontSize='sm' data-testid='auto-sync-disabled'>
                          Auto-sync is disabled. Scheduled scans and Sync now do
                          not run for this configuration.
                        </Text>
                      ) : null}
                      {autoSyncConfig.enabled && autoSyncConfig.next_sync_at ? (
                        <Text fontSize='sm' data-testid='next-sync'>
                          Next sync:{' '}
                          {formatNextSync(autoSyncConfig.next_sync_at)}
                        </Text>
                      ) : null}
                    </Box>
                    <AutoSyncGroupLine
                      groupIds={autoSyncGroupIds}
                      onChange={setAutoSyncGroupIds}
                      contactGroups={contactGroups}
                      defaultGroupId={defaultContactGroupId}
                    />
                    <AutoSyncRecentRuns
                      key={`${autoSyncHistoryKey}/${autoSyncConfig?.last_sync_at || ''}`}
                      runs={visibleAutoSyncRuns}
                      loading={autoSyncRunsFor !== autoSyncHistoryKey}
                      error={autoSyncRunsErrorFor === autoSyncHistoryKey}
                      onRetry={() => setAutoSyncRunsRetry(value => value + 1)}
                      hasEarlier={Boolean(autoSyncRunsCursor)}
                      loadingEarlier={loadingAutoSyncRuns}
                      onLoadEarlier={loadEarlierAutoSyncRuns}
                    />
                    <Divider />
                    <Box>
                      <Text fontSize='sm' fontWeight='semibold' mb={3}>
                        Schedule
                      </Text>
                      <VStack align='stretch' spacing={3}>
                        <HStack spacing={4} align='flex-end' flexWrap='wrap'>
                          <FormControl flex='1' minW='140px'>
                            <FormLabel fontSize='sm'>Frequency</FormLabel>
                            <Select
                              size='sm'
                              value={enableSyncFrequency}
                              onChange={e =>
                                setEnableSyncFrequency(e.target.value)
                              }
                            >
                              <option value='daily'>Daily</option>
                              <option value='weekly'>Weekly</option>
                              <option value='monthly'>Monthly</option>
                            </Select>
                          </FormControl>
                          <FormControl flex='1' minW='140px'>
                            <FormLabel fontSize='sm'>Time</FormLabel>
                            <Input
                              size='sm'
                              type='time'
                              value={enableSyncTime}
                              onChange={e => setEnableSyncTime(e.target.value)}
                            />
                          </FormControl>
                        </HStack>
                        <FormControl>
                          <FormLabel fontSize='sm'>Timezone</FormLabel>
                          <Select
                            size='sm'
                            value={enableSyncTz}
                            onChange={e => setEnableSyncTz(e.target.value)}
                          >
                            {timezoneList.map(tz => (
                              <option key={tz} value={tz}>
                                {tz.replace(/_/g, ' ')}
                              </option>
                            ))}
                          </Select>
                        </FormControl>
                      </VStack>
                    </Box>
                    <Divider />
                    <Box>
                      <Text fontSize='sm' fontWeight='semibold' mb={1}>
                        Credentials
                      </Text>
                      <Text fontSize='sm' color={muted}>
                        Enter a new token or API key to rotate stored
                        credentials. Leave blank to keep the current secret.
                      </Text>
                    </Box>
                  </VStack>
                </Box>
              ) : null}

              {source === 'file' ? (
                <>
                  <Box>
                    <VStack
                      align='stretch'
                      spacing={1}
                      fontSize='sm'
                      color={muted}
                    >
                      <Text>
                        <strong>Formats:</strong> CSV, XLSX, JSON or YAML.
                      </Text>
                      <Text>
                        <strong>Required fields:</strong> name, category, type
                        and expiresAt.
                      </Text>
                      <Text>
                        <strong>Preview:</strong> Review rows before importing;
                        incomplete rows are skipped.
                      </Text>
                    </VStack>
                    {hideDocs ? null : (
                      <LearnMorePanel
                        variant='compact'
                        mt={2}
                        links={[
                          {
                            label: 'Importing from files',
                            url: IMPORT_DOCS.file,
                          },
                        ]}
                      />
                    )}
                  </Box>
                  <Input
                    ref={fileInputRef}
                    type='file'
                    accept='.csv,.xlsx,.xls,.json,.yaml,.yml'
                    onChange={onSelectFile}
                    isDisabled={parsing || isImporting}
                    display='none'
                  />
                  <HStack justify='flex-start' spacing={3}>
                    <Button
                      onClick={() => fileInputRef.current?.click()}
                      isDisabled={parsing || isImporting}
                    >
                      Choose file
                    </Button>
                    <Text fontSize='sm' color={muted}>
                      {fileName ? fileName : 'No file chosen'}
                    </Text>
                  </HStack>
                </>
              ) : null}

              {source === 'cert-pem' ? (
                <>
                  {!certOpsReady ? (
                    <Text fontSize='sm' color={muted}>
                      Checking certificate operations availability...
                    </Text>
                  ) : certOpsAvailabilityError ? (
                    <Alert status='error' borderRadius='md'>
                      <AlertIcon />
                      <Text fontSize='sm'>{certOpsAvailabilityError}</Text>
                    </Alert>
                  ) : certOpsEnabled === false ? (
                    <Alert status='info' borderRadius='md'>
                      <AlertIcon />
                      <Text fontSize='sm'>
                        Certificate operations are not enabled for this
                        workspace yet.
                      </Text>
                    </Alert>
                  ) : !certOpsCanManage ? (
                    <Alert status='info' borderRadius='md'>
                      <AlertIcon />
                      <Text fontSize='sm'>
                        Importing requires a workspace manager or admin role.
                      </Text>
                    </Alert>
                  ) : (
                    <>
                      <Text fontSize='sm' color={muted} mb={3}>
                        Paste PEM public material. TokenTimer rejects private
                        keys at the boundary and never stores them.
                      </Text>
                      <ImportCertificateForm
                        ref={certPemFormRef}
                        workspaceId={workspaceId}
                        onImported={handleCertPemImported}
                      />
                    </>
                  )}
                </>
              ) : null}

              {source === 'vault' && !autoSyncManageMode ? (
                <ImportVaultForm
                  key={selectedSource}
                  isOpenBao={isOpenBao}
                  hideDocs={hideDocs}
                  errorContent={!autoSyncManageMode ? renderErrorAlert() : null}
                  ref={vaultFormRef}
                  initialScanParams={
                    !isOpenBao && restoredScanParamsFor === 'vault'
                      ? restoredScanParams
                      : null
                  }
                  workspaceId={workspaceId}
                  onError={setError}
                  onScanSuccess={markScanVerified}
                  onScanInvalidated={invalidateScanVerification}
                  scanContext={scanContext}
                  onSelectionChange={setIntegrationSelectedCount}
                  borderColor={border}
                  helpTextColor={muted}
                  autoSyncTokenPlaceholder={autoSyncTokenPlaceholder}
                  updateQuotaFromResponse={updateQuotaFromResponse}
                  refreshIntegrationQuota={refreshIntegrationQuota}
                  isQuotaExceededError={isQuotaExceededError}
                  formatQuotaError={formatQuotaError}
                  extractQuotaFromError={extractQuotaFromError}
                  contactGroups={contactGroups}
                />
              ) : null}

              {source === 'gitlab' ? (
                <ImportGitLabForm
                  afterFilterRules={
                    isAutoSyncAllowed ? renderAutoSyncMetrics() : null
                  }
                  hideDocs={hideDocs}
                  errorContent={!autoSyncManageMode ? renderErrorAlert() : null}
                  ref={gitlabFormRef}
                  onCleanupOnlyChange={setGitlabCleanupOnly}
                  workspaceId={workspaceId}
                  onError={setError}
                  onScanSuccess={markScanVerified}
                  onScanInvalidated={invalidateScanVerification}
                  scanContext={scanContext}
                  onSelectionChange={setIntegrationSelectedCount}
                  borderColor={border}
                  helpTextColor={muted}
                  autoSyncTokenPlaceholder={autoSyncTokenPlaceholder}
                  updateQuotaFromResponse={updateQuotaFromResponse}
                  refreshIntegrationQuota={refreshIntegrationQuota}
                  isQuotaExceededError={isQuotaExceededError}
                  formatQuotaError={formatQuotaError}
                  extractQuotaFromError={extractQuotaFromError}
                  autoSyncManageMode={autoSyncManageMode}
                  contactGroups={contactGroups}
                  initialScanParams={
                    restoredScanParamsFor === 'gitlab'
                      ? restoredScanParams
                      : null
                  }
                  initialFilterRules={
                    restoredScanParamsFor === 'gitlab'
                      ? restoredFilterRules
                      : null
                  }
                  initialCleanupObsolete={
                    restoredScanParamsFor === 'gitlab'
                      ? restoredCleanupObsolete
                      : null
                  }
                />
              ) : null}

              {source === 'github' ? (
                <ImportGitHubForm
                  afterFilterRules={
                    isAutoSyncAllowed ? renderAutoSyncMetrics() : null
                  }
                  hideDocs={hideDocs}
                  errorContent={!autoSyncManageMode ? renderErrorAlert() : null}
                  ref={githubFormRef}
                  workspaceId={workspaceId}
                  onError={setError}
                  onScanSuccess={markScanVerified}
                  onScanInvalidated={invalidateScanVerification}
                  scanContext={scanContext}
                  onSelectionChange={setIntegrationSelectedCount}
                  borderColor={border}
                  helpTextColor={muted}
                  autoSyncTokenPlaceholder={autoSyncTokenPlaceholder}
                  autoSyncManageMode={autoSyncManageMode}
                  updateQuotaFromResponse={updateQuotaFromResponse}
                  refreshIntegrationQuota={refreshIntegrationQuota}
                  isQuotaExceededError={isQuotaExceededError}
                  formatQuotaError={formatQuotaError}
                  extractQuotaFromError={extractQuotaFromError}
                  contactGroups={contactGroups}
                  initialScanParams={
                    restoredScanParamsFor === 'github'
                      ? restoredScanParams
                      : null
                  }
                  initialFilterRules={
                    restoredScanParamsFor === 'github'
                      ? restoredFilterRules
                      : null
                  }
                  initialCleanupObsolete={
                    restoredScanParamsFor === 'github'
                      ? restoredCleanupObsolete
                      : null
                  }
                />
              ) : null}

              {source === 'aws' && !autoSyncManageMode ? (
                <ImportAWSForm
                  hideDocs={hideDocs}
                  errorContent={!autoSyncManageMode ? renderErrorAlert() : null}
                  ref={awsFormRef}
                  initialAutoSyncScanParams={awsAutoSyncScanParams}
                  workspaceId={workspaceId}
                  onError={setError}
                  onScanSuccess={markScanVerified}
                  onScanInvalidated={invalidateScanVerification}
                  scanContext={scanContext}
                  onSelectionChange={setIntegrationSelectedCount}
                  borderColor={border}
                  helpTextColor={muted}
                  autoSyncTokenPlaceholder={autoSyncTokenPlaceholder}
                  updateQuotaFromResponse={updateQuotaFromResponse}
                  refreshIntegrationQuota={refreshIntegrationQuota}
                  isQuotaExceededError={isQuotaExceededError}
                  formatQuotaError={formatQuotaError}
                  extractQuotaFromError={extractQuotaFromError}
                  contactGroups={contactGroups}
                />
              ) : null}

              {source === 'azure' ? (
                <ImportAzureForm
                  hideDocs={hideDocs}
                  errorContent={!autoSyncManageMode ? renderErrorAlert() : null}
                  ref={azureFormRef}
                  initialScanParams={
                    restoredScanParamsFor === 'azure'
                      ? restoredScanParams
                      : null
                  }
                  workspaceId={workspaceId}
                  onError={setError}
                  onScanSuccess={markScanVerified}
                  onScanInvalidated={invalidateScanVerification}
                  scanContext={scanContext}
                  onSelectionChange={setIntegrationSelectedCount}
                  borderColor={border}
                  helpTextColor={muted}
                  autoSyncTokenPlaceholder={autoSyncTokenPlaceholder}
                  autoSyncManageMode={autoSyncManageMode}
                  initialVaultUrl={azureVaultUrl}
                  updateQuotaFromResponse={updateQuotaFromResponse}
                  refreshIntegrationQuota={refreshIntegrationQuota}
                  isQuotaExceededError={isQuotaExceededError}
                  formatQuotaError={formatQuotaError}
                  extractQuotaFromError={extractQuotaFromError}
                  contactGroups={contactGroups}
                />
              ) : null}

              {source === 'gcp' && !autoSyncManageMode ? (
                <ImportGCPForm
                  hideDocs={hideDocs}
                  errorContent={!autoSyncManageMode ? renderErrorAlert() : null}
                  ref={gcpFormRef}
                  initialScanParams={
                    restoredScanParamsFor === 'gcp' ? restoredScanParams : null
                  }
                  workspaceId={workspaceId}
                  onError={setError}
                  onScanSuccess={markScanVerified}
                  onScanInvalidated={invalidateScanVerification}
                  scanContext={scanContext}
                  onSelectionChange={setIntegrationSelectedCount}
                  borderColor={border}
                  helpTextColor={muted}
                  autoSyncTokenPlaceholder={autoSyncTokenPlaceholder}
                  updateQuotaFromResponse={updateQuotaFromResponse}
                  refreshIntegrationQuota={refreshIntegrationQuota}
                  isQuotaExceededError={isQuotaExceededError}
                  formatQuotaError={formatQuotaError}
                  extractQuotaFromError={extractQuotaFromError}
                  contactGroups={contactGroups}
                />
              ) : null}

              {source === 'azure-ad' ? (
                <VStack align='stretch' spacing={3}>
                  {!autoSyncManageMode ? (
                    <Box>
                      <Text fontSize='sm' color={muted}>
                        <strong>Scope:</strong> Scans Microsoft Entra ID for app
                        registrations and service principals with expiring
                        client secrets and certificates. <br />
                        <strong>Access:</strong> Application.Read.All is the
                        recommended Graph application permission. <br />
                        <strong>Credentials:</strong> Pasted Graph tokens and
                        Entra app client credentials are stored encrypted if
                        auto-sync is enabled.
                      </Text>
                      {hideDocs ? null : (
                        <LearnMorePanel
                          variant='compact'
                          mt={2}
                          links={[
                            {
                              label: 'Importing from Microsoft Entra ID',
                              url: IMPORT_DOCS.entraId,
                            },
                          ]}
                        />
                      )}
                    </Box>
                  ) : null}
                  <AzureInventoryAuthFields
                    audienceHint={{
                      prefix:
                        'Get a Graph token with Application.Read.All from Azure CLI:',
                      command:
                        'az account get-access-token --resource https://graph.microsoft.com',
                    }}
                    tokenPlaceholder={
                      autoSyncTokenPlaceholder || 'Paste access token'
                    }
                    helpTextColor={muted}
                    authMethod={azureADAuthMethod}
                    onAuthMethodChange={setAzureADAuthMethod}
                    token={azureADToken}
                    onTokenChange={setAzureADToken}
                    tenantId={azureADTenantId}
                    onTenantIdChange={setAzureADTenantId}
                    clientId={azureADClientId}
                    onClientIdChange={setAzureADClientId}
                    clientSecret={azureADClientSecret}
                    onClientSecretChange={setAzureADClientSecret}
                    showSecret={showSecrets.azureAD}
                    onToggleSecret={() => toggleSecret('azureAD')}
                    autoSyncManageMode={autoSyncManageMode}
                    replacingCredentials={replacingAzureAdCredentials}
                    onStartReplace={() => setReplacingAzureAdCredentials(true)}
                    onCancelReplace={() => {
                      setReplacingAzureAdCredentials(false);
                      setAzureADToken('');
                      setAzureADTenantId('');
                      setAzureADClientId('');
                      setAzureADClientSecret('');
                      setAzureADAuthMethod('token');
                    }}
                  />
                  {!autoSyncManageMode ? (
                    <Button
                      colorScheme='blue'
                      onClick={doAzureADScan}
                      isLoading={isScanning}
                      alignSelf='flex-start'
                    >
                      Scan
                    </Button>
                  ) : null}
                  <Box
                    border='1px solid'
                    borderColor={border}
                    borderRadius='md'
                    p={3}
                  >
                    <Text fontSize='sm' fontWeight='medium' mb={3}>
                      {autoSyncManageMode ? 'Sync filters' : 'Scan Filters'}
                    </Text>
                    <VStack align='stretch' spacing={2}>
                      <Checkbox
                        isChecked={
                          managedIdentityMode === 'only'
                            ? false
                            : azureADIncludeApps
                        }
                        isDisabled={managedIdentityMode === 'only'}
                        onChange={e => setAzureADIncludeApps(e.target.checked)}
                        size='sm'
                      >
                        Scan App Registrations
                      </Checkbox>
                      <Checkbox
                        isChecked={
                          managedIdentityMode === 'only'
                            ? true
                            : azureADIncludeSPs
                        }
                        isDisabled={managedIdentityMode === 'only'}
                        onChange={e => setAzureADIncludeSPs(e.target.checked)}
                        size='sm'
                      >
                        Scan Service Principals
                      </Checkbox>
                      <Box>
                        <Text fontSize='sm' mb={1}>
                          Identity selection
                        </Text>
                        <Select
                          aria-label='Identity selection'
                          size='sm'
                          value={managedIdentityMode}
                          onChange={e => setManagedIdentityMode(e.target.value)}
                        >
                          <option value='all'>All identities</option>
                          <option value='exclude'>
                            Exclude managed identities
                          </option>
                          <option value='only'>Managed identities only</option>
                        </Select>
                        <Text fontSize='xs' color={muted} mt={1}>
                          Managed identities only scans service principals and
                          ignores the checkboxes above. Name and location
                          filters do not turn existing alerts off. Cleanup can
                          still delete inventory those filters hide, so leave
                          cleanup off while you change them.
                        </Text>
                      </Box>
                    </VStack>
                  </Box>
                  <FilterRulesEditor
                    rules={azureADFilterRules}
                    onChange={setAzureADFilterRules}
                    borderColor={border}
                    helpTextColor={muted}
                  />
                  <FilterRulesSummary summary={azureADFilterSummary} />
                  {managedIdentityMode !== 'all' && (
                    <Text fontSize='xs' color={muted}>
                      Exclude managed identities and Managed identities only do
                      not delete previously imported service principals. Managed
                      identities only also leaves app registrations in place.
                      Choose All identities before cleanup if missing
                      credentials should be removed.
                    </Text>
                  )}
                  {!autoSyncManageMode ? renderErrorAlert() : null}
                  <Box
                    border='1px solid'
                    borderColor={border}
                    borderRadius='md'
                    p={3}
                  >
                    <VStack align='stretch' spacing={2}>
                      <Checkbox
                        isChecked={azureADCleanupObsolete}
                        onChange={e =>
                          setAzureADCleanupObsolete(e.target.checked)
                        }
                        size='sm'
                        colorScheme='red'
                        isDisabled={!azureADLastScanId}
                      >
                        Remove previously imported items missing from this scan,
                        including items excluded by filters
                      </Checkbox>
                      {!azureADLastScanId ? (
                        <Text fontSize='xs' color={muted} pl={6}>
                          Run a scan first; cleanup is driven by the backend's
                          record of what that scan covered.
                        </Text>
                      ) : azureADSummary.some(s => s.complete === false) ? (
                        <Text
                          fontSize='sm'
                          color='orange.400'
                          role='alert'
                          p={3}
                          borderWidth='1px'
                          borderRadius='md'
                          _light={{ color: 'orange.800', bg: 'orange.50' }}
                          _dark={{ color: 'orange.100', bg: 'orange.900' }}
                        >
                          <strong>Incomplete scan:</strong> Some item types did
                          not finish. Cleanup affects only fully scanned App
                          Registrations or Service Principals; incomplete or
                          failed types are excluded.
                        </Text>
                      ) : null}
                      {azureADCleanupObsolete ? (
                        <Text
                          fontSize='sm'
                          color='red.400'
                          role='alert'
                          p={3}
                          borderWidth='1px'
                          borderRadius='md'
                          _light={{ color: 'red.800', bg: 'red.50' }}
                          _dark={{ color: 'red.100', bg: 'red.900' }}
                        >
                          <strong>Permanent deletion:</strong> This runs when
                          you import, not when you scan. It deletes previously
                          imported secrets and certificates that a finished App
                          Registration or Service Principal scan did not find
                          again, including rows left unchecked in the table. A
                          type that failed or was cut short is left in place.
                          Exclude managed identities and Managed identities only
                          do not delete service principals, and Managed
                          identities only does not scan app registrations. This
                          cannot be undone.
                        </Text>
                      ) : null}
                    </VStack>
                  </Box>
                  {azureADSummary.length > 0 && !error && (
                    <Box
                      border='1px solid'
                      borderColor={border}
                      borderRadius='md'
                      p={3}
                    >
                      <VStack align='stretch' spacing={2}>
                        {azureADSummaryRows.map((s, i) => (
                          <HStack key={s.type || i} justify='space-between'>
                            <Text fontSize='sm'>{s.type}</Text>
                            {s.error ? (
                              <Badge colorScheme='red'>{s.error}</Badge>
                            ) : (
                              <HStack spacing={2}>
                                <Badge colorScheme='green'>
                                  found {s.found}
                                </Badge>
                                {s.secrets > 0 && (
                                  <Badge colorScheme='blue'>
                                    {s.secrets} secrets
                                  </Badge>
                                )}
                                {s.certificates > 0 && (
                                  <Badge colorScheme='purple'>
                                    {s.certificates} certs
                                  </Badge>
                                )}
                              </HStack>
                            )}
                          </HStack>
                        ))}
                      </VStack>
                    </Box>
                  )}
                  <IntegrationImportTable
                    items={azureADItems}
                    selectedRows={selectedRowsAzureAD}
                    onToggleRow={i =>
                      setSelectedRowsAzureAD(prev => {
                        const n = new Set(prev);
                        n.has(i) ? n.delete(i) : n.add(i);
                        return n;
                      })
                    }
                    onToggleAll={() => {
                      if (selectedRowsAzureAD.size === azureADItems.length) {
                        setSelectedRowsAzureAD(new Set());
                      } else {
                        setSelectedRowsAzureAD(
                          new Set(azureADItems.map((_, i) => i))
                        );
                      }
                    }}
                    borderColor={border}
                    getDetailsForItem={getAzureADItemDetails}
                    onUpdateItem={updateAzureADItem}
                    duplicateIndices={azureADDuplicates}
                  />
                  <BulkIntegrationAssignment
                    selectedCount={selectedRowsAzureAD.size}
                    section={bulkSection}
                    onSectionChange={setBulkSection}
                    contactGroupIds={bulkContactGroupIds}
                    onContactGroupChange={setBulkContactGroupIds}
                    contactGroups={contactGroups}
                    borderColor={border}
                  />
                </VStack>
              ) : null}

              {source === 'file' && noRowsRead && !parsing ? (
                <Alert status='warning' borderRadius='md' py={2}>
                  <AlertIcon />
                  <Text fontSize='sm'>
                    No rows could be read from this file. Check the columns
                    against the template.
                  </Text>
                </Alert>
              ) : null}

              {source === 'file' && parsing ? (
                <HStack>
                  <Text>Parsing…</Text>
                </HStack>
              ) : null}

              {autoSyncManageMode ||
              ![
                'vault',
                'gitlab',
                'github',
                'aws',
                'azure',
                'gcp',
                'azure-ad',
              ].includes(source)
                ? renderErrorAlert()
                : null}

              {source === 'file' && skippedRows.length > 0 ? (
                <Alert status='warning' borderRadius='md' py={2}>
                  <AlertIcon />
                  <Text fontSize='sm' data-testid='skipped-rows-note'>
                    {skippedRows.length} row
                    {skippedRows.length === 1 ? '' : 's'} left out because a
                    required field is empty:{' '}
                    {skippedRows
                      .slice(0, 5)
                      .map(s => `row ${s.line} (${s.missing.join(', ')})`)
                      .join('; ')}
                    {skippedRows.length > 5
                      ? `; and ${skippedRows.length - 5} more`
                      : ''}
                    . Add the missing values to the file to import them.
                  </Text>
                </Alert>
              ) : null}

              {source === 'file' && rows.length > 0 ? (
                <Box>
                  <HStack justify='space-between' mb={2}>
                    <Text fontSize='sm'>Detected {rows.length} valid rows</Text>
                    <Button
                      size='xs'
                      variant='outline'
                      onClick={() => {
                        if (selectedRowsFile.size === rows.length) {
                          setSelectedRowsFile(new Set());
                        } else {
                          setSelectedRowsFile(new Set(rows.map((_, i) => i)));
                        }
                      }}
                    >
                      {selectedRowsFile.size === rows.length
                        ? 'Deselect All'
                        : 'Select All'}
                    </Button>
                  </HStack>
                  {/* Warning banner for duplicates */}
                  {fileDuplicates.size > 0 &&
                    Array.from(selectedRowsFile).some(i =>
                      fileDuplicates.has(i)
                    ) && (
                      <Alert status='warning' borderRadius='md' mb={2} py={2}>
                        <AlertIcon />
                        <Text fontSize='sm'>
                          {(() => {
                            const selectedDuplicateCount = Array.from(
                              selectedRowsFile
                            ).filter(i => fileDuplicates.has(i)).length;
                            return `${selectedDuplicateCount} token${selectedDuplicateCount > 1 ? 's' : ''} already exist${selectedDuplicateCount === 1 ? 's' : ''} in this workspace. Importing will update the existing token${selectedDuplicateCount > 1 ? 's' : ''} with the new data.`;
                          })()}
                        </Text>
                      </Alert>
                    )}
                  <FilePreviewTable
                    rows={rows}
                    selected={selectedRowsFile}
                    duplicates={fileDuplicates}
                    onToggle={toggleFileRow}
                    borderColor={border}
                  />
                </Box>
              ) : null}

              {/* Next to the button: the status above is out of view from here. */}
              {autoSyncManageMode && !isViewer && shownAutoSyncProgress ? (
                <Alert
                  ref={autoSyncMessageRef}
                  status={shownAutoSyncProgress.delayed ? 'warning' : 'info'}
                  role='status'
                  borderRadius='md'
                >
                  <AlertIcon />
                  <Box fontSize='sm'>
                    <Text fontWeight='semibold'>
                      {autoSyncProgressText(
                        shownAutoSyncProgress,
                        isSystemAdmin
                      )}
                    </Text>
                    {shownAutoSyncProgress.run ? (
                      <Text mt={1} overflowWrap='anywhere'>
                        Run ID: {shownAutoSyncProgress.run.run_id}
                      </Text>
                    ) : null}
                  </Box>
                </Alert>
              ) : null}
              {autoSyncManageMode && !isViewer ? (
                <Flex
                  ref={autoSyncActionsRef}
                  direction={{ base: 'column', md: 'row' }}
                  gap={3}
                  pt={2}
                  justify={{ base: 'stretch', md: 'flex-end' }}
                  align={{ base: 'stretch', md: 'center' }}
                  flexWrap='wrap'
                >
                  {/* The request carries no form values. */}
                  <Text
                    id='auto-sync-now-hint'
                    flex={{ md: 1 }}
                    minW={{ md: '200px' }}
                    fontSize='sm'
                    color={muted}
                  >
                    Sync now uses the saved settings. Save your changes first.
                  </Text>
                  <Button
                    {...dashboardModalInlineActionButtonProps}
                    {...outlineButtonProps}
                    colorScheme='red'
                    onClick={handleDisableAutoSync}
                    isLoading={savingAutoSync}
                    isDisabled={savingAutoSync}
                  >
                    Disable auto-sync
                  </Button>
                  <Button
                    {...dashboardModalInlineActionButtonProps}
                    {...outlineButtonProps}
                    aria-describedby='auto-sync-now-hint'
                    onClick={handleRunAutoSyncNow}
                    isLoading={runningAutoSyncNow}
                    loadingText='Syncing...'
                    isDisabled={savingAutoSync || runningAutoSyncNow}
                  >
                    Sync now
                  </Button>
                  <Button
                    {...dashboardModalInlineActionButtonProps}
                    {...primaryButtonProps}
                    onClick={handleSaveAutoSyncChanges}
                    isLoading={savingAutoSync}
                    isDisabled={savingAutoSync}
                  >
                    Save changes
                  </Button>
                </Flex>
              ) : null}

              {isImporting ? (
                <Box>
                  <HStack justify='space-between' mb={1}>
                    <Text fontSize='sm'>
                      Importing… {progress.done}/{progress.total}
                    </Text>
                  </HStack>
                  <Progress
                    value={
                      progress.total
                        ? (progress.done / progress.total) * 100
                        : 0
                    }
                    size='sm'
                  />
                </Box>
              ) : null}
            </VStack>
          </ModalBody>
          <ModalFooter {...footerProps}>
            <Flex
              w='full'
              minW={0}
              direction={{ base: 'column', sm: 'row' }}
              gap={3}
              justify={{ base: 'stretch', sm: 'flex-end' }}
              align={{ base: 'stretch', sm: 'center' }}
              flexWrap='wrap'
            >
              {!autoSyncManageMode ? (
                source === 'file' ? (
                  !isImporting ? (
                    <Button
                      {...primaryButtonProps}
                      onClick={onStartImport}
                      isDisabled={selectedRowsFile.size === 0}
                    >
                      Import {selectedRowsFile.size} selected
                    </Button>
                  ) : (
                    <Button {...outlineButtonProps} onClick={onCancelImport}>
                      Cancel
                    </Button>
                  )
                ) : source === 'vault' ? (
                  <Button
                    onClick={() => importFromForm(vaultFormRef.current)}
                    {...primaryButtonProps}
                    colorScheme='green'
                    isDisabled={integrationSelectedCount === 0 || isImporting}
                    isLoading={isImporting}
                  >
                    Import selected
                  </Button>
                ) : source === 'gitlab' ? (
                  <Button
                    onClick={() => importFromForm(gitlabFormRef.current)}
                    {...primaryButtonProps}
                    colorScheme='green'
                    isDisabled={
                      (integrationSelectedCount === 0 && !gitlabCleanupOnly) ||
                      isImporting
                    }
                    isLoading={isImporting}
                  >
                    {gitlabCleanupOnly ? 'Run cleanup' : 'Import selected'}
                  </Button>
                ) : source === 'github' ? (
                  <Button
                    onClick={() => importFromForm(githubFormRef.current)}
                    {...primaryButtonProps}
                    colorScheme='green'
                    isDisabled={integrationSelectedCount === 0 || isImporting}
                    isLoading={isImporting}
                  >
                    Import selected
                  </Button>
                ) : source === 'aws' ? (
                  <Button
                    onClick={() => importFromForm(awsFormRef.current)}
                    {...primaryButtonProps}
                    colorScheme='green'
                    isDisabled={integrationSelectedCount === 0 || isImporting}
                    isLoading={isImporting}
                  >
                    Import selected
                  </Button>
                ) : source === 'azure' ? (
                  <Button
                    onClick={() => importFromForm(azureFormRef.current)}
                    {...primaryButtonProps}
                    colorScheme='green'
                    isDisabled={integrationSelectedCount === 0 || isImporting}
                    isLoading={isImporting}
                  >
                    Import selected
                  </Button>
                ) : source === 'azure-ad' ? (
                  <Button
                    onClick={importAzureADSelected}
                    {...primaryButtonProps}
                    colorScheme='green'
                    isDisabled={
                      !azureADPreviewReady ||
                      isScanning ||
                      selectedRowsAzureAD.size === 0 ||
                      isImporting
                    }
                    isLoading={isImporting}
                  >
                    Import selected
                  </Button>
                ) : source === 'gcp' ? (
                  <Button
                    onClick={() => importFromForm(gcpFormRef.current)}
                    {...primaryButtonProps}
                    colorScheme='green'
                    isDisabled={integrationSelectedCount === 0 || isImporting}
                    isLoading={isImporting}
                  >
                    Import selected
                  </Button>
                ) : source === 'cert-pem' &&
                  certOpsEnabled === true &&
                  certOpsCanManage ? (
                  <Button
                    onClick={async () => {
                      setIsImporting(true);
                      try {
                        await certPemFormRef.current?.submit();
                      } finally {
                        setIsImporting(false);
                      }
                    }}
                    {...primaryButtonProps}
                    colorScheme='green'
                    isLoading={isImporting}
                  >
                    Import certificate
                  </Button>
                ) : null
              ) : null}
              <Button {...outlineButtonProps} onClick={onCloseInternal}>
                Close
              </Button>
              {source !== 'file' &&
              source !== 'cert-pem' &&
              !isViewer &&
              !hasAutoSync ? (
                <Tooltip
                  label={
                    !isAutoSyncAllowed
                      ? 'Auto-sync for this provider is not available in this edition'
                      : !scanVerified
                        ? 'Run a successful scan first to enable auto-sync'
                        : 'Save current credentials for scheduled automatic scans'
                  }
                  fontSize='xs'
                  hasArrow
                  placement='top'
                >
                  <Box as='span' display='inline-block'>
                    <Button
                      {...outlineButtonProps}
                      colorScheme='blue'
                      w={{ base: 'full', sm: 'auto' }}
                      whiteSpace='normal'
                      minH={10}
                      h='auto'
                      py={2}
                      onClick={handleEnableAutoSync}
                      isLoading={savingAutoSync}
                      isDisabled={!isAutoSyncAllowed || !scanVerified}
                    >
                      Enable auto-sync
                      {!isAutoSyncAllowed && ' (unavailable)'}
                    </Button>
                  </Box>
                </Tooltip>
              ) : null}
            </Flex>
          </ModalFooter>
        </DashboardModalFrame>
      </Modal>

      {/* Enable auto-sync modal */}
      <Modal
        isOpen={isEnableAutoSyncOpen}
        onClose={onEnableAutoSyncClose}
        isCentered
        size='md'
        scrollBehavior='inside'
      >
        <ModalOverlay {...overlayProps} />
        <DashboardModalFrame maxW='520px'>
          <ModalHeader {...headerProps}>
            <DashboardModalTitle color={modalTokens.text}>
              Enable Auto-Sync
            </DashboardModalTitle>
            <DashboardModalDescription>
              Save credentials for scheduled infrastructure scans.
            </DashboardModalDescription>
          </ModalHeader>
          <ModalCloseButton {...closeButtonProps} />
          <ModalBody {...bodyProps}>
            <VStack spacing={4} align='stretch'>
              <Alert status='info' borderRadius='md'>
                <AlertIcon />
                <Text fontSize='sm'>
                  Your credentials will be encrypted and stored to run scheduled
                  scans automatically. You can change the schedule and
                  credentials later from the Manage auto-sync tab.
                </Text>
              </Alert>
              <Box {...fieldProps} p={3}>
                <Text fontSize='sm' fontWeight='semibold' mb={1}>
                  Provider: {source}
                </Text>
              </Box>
              <FormControl>
                <FormLabel fontSize='sm'>Configuration name</FormLabel>
                <Input
                  size='sm'
                  value={autoSyncName}
                  onChange={e => setAutoSyncName(e.target.value)}
                  maxLength={255}
                />
              </FormControl>
              <AutoSyncGroupLine
                groupIds={autoSyncGroupIds}
                onChange={setAutoSyncGroupIds}
                contactGroups={contactGroups}
                defaultGroupId={defaultContactGroupId}
              />
              <HStack spacing={4} align='flex-end'>
                <FormControl flex='1'>
                  <FormLabel fontSize='sm'>Frequency</FormLabel>
                  <Select
                    size='sm'
                    value={enableSyncFrequency}
                    onChange={e => setEnableSyncFrequency(e.target.value)}
                  >
                    <option value='daily'>Daily</option>
                    <option value='weekly'>Weekly</option>
                    <option value='monthly'>Monthly</option>
                  </Select>
                </FormControl>
                <FormControl flex='1'>
                  <FormLabel fontSize='sm'>Time</FormLabel>
                  <Input
                    size='sm'
                    type='time'
                    value={enableSyncTime}
                    onChange={e => setEnableSyncTime(e.target.value)}
                  />
                </FormControl>
              </HStack>
              <FormControl>
                <FormLabel fontSize='sm'>Timezone</FormLabel>
                <Select
                  size='sm'
                  value={enableSyncTz}
                  onChange={e => setEnableSyncTz(e.target.value)}
                >
                  {timezoneList.map(tz => (
                    <option key={tz} value={tz}>
                      {tz.replace(/_/g, ' ')}
                    </option>
                  ))}
                </Select>
              </FormControl>
            </VStack>
          </ModalBody>
          <ModalFooter {...footerProps} gap={3}>
            <Button {...outlineButtonProps} onClick={onEnableAutoSyncClose}>
              Cancel
            </Button>
            <Button
              {...primaryButtonProps}
              onClick={confirmEnableAutoSync}
              isLoading={savingAutoSync}
            >
              Enable Auto-Sync
            </Button>
          </ModalFooter>
        </DashboardModalFrame>
      </Modal>

      {/* Disable auto-sync confirmation modal */}
      <Modal
        isOpen={isDisableAutoSyncOpen}
        onClose={onDisableAutoSyncClose}
        isCentered
        size='sm'
        scrollBehavior='inside'
      >
        <ModalOverlay {...overlayProps} />
        <DashboardModalFrame maxW='460px'>
          <ModalHeader {...headerProps}>
            <DashboardModalTitle color={modalTokens.text}>
              Disable Auto-Sync
            </DashboardModalTitle>
            <DashboardModalDescription>
              Stop scheduled scans for this provider.
            </DashboardModalDescription>
          </ModalHeader>
          <ModalCloseButton {...closeButtonProps} />
          <ModalBody {...bodyProps}>
            <VStack spacing={3} align='stretch'>
              <Alert status='warning' borderRadius='md'>
                <AlertIcon />
                <Text fontSize='sm'>
                  This will stop scheduled scans and delete the saved
                  credentials for this integration.
                </Text>
              </Alert>
              {autoSyncConfig && (
                <Box {...fieldProps} p={3}>
                  <Text fontSize='sm'>
                    <Text as='span' fontWeight='semibold'>
                      Provider:
                    </Text>{' '}
                    {autoSyncConfig.provider}
                  </Text>
                  <Text fontSize='sm'>
                    <Text as='span' fontWeight='semibold'>
                      Schedule:
                    </Text>{' '}
                    {autoSyncConfig.frequency || 'daily'} at{' '}
                    {autoSyncConfig.schedule_time || '09:00'} (
                    {autoSyncConfig.schedule_tz || 'UTC'})
                  </Text>
                  {autoSyncConfig.last_sync_at && (
                    <Text fontSize='sm'>
                      <Text as='span' fontWeight='semibold'>
                        Last sync:
                      </Text>{' '}
                      {displayDayTime(autoSyncConfig.last_sync_at)}
                    </Text>
                  )}
                </Box>
              )}
            </VStack>
          </ModalBody>
          <ModalFooter {...footerProps} gap={3}>
            <Button {...outlineButtonProps} onClick={onDisableAutoSyncClose}>
              Cancel
            </Button>
            <Button {...dangerButtonProps} onClick={confirmDisableAutoSync}>
              Disable Auto-Sync
            </Button>
          </ModalFooter>
        </DashboardModalFrame>
      </Modal>
    </>
  );
}

// The setup guide opens this dialog with hideDocs. Fields that overlap with a
// later guide step read that flag through context to explain themselves.
export default function ImportTokensModal(props) {
  return (
    <EmbeddedImportContext.Provider value={Boolean(props.hideDocs)}>
      <ImportTokensModalContent {...props} />
    </EmbeddedImportContext.Provider>
  );
}
