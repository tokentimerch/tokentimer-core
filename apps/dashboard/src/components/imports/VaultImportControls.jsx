import React from 'react';
import {
  Badge,
  Box,
  Button,
  Code,
  Flex,
  HStack,
  IconButton,
  Input,
  Popover,
  PopoverArrow,
  PopoverBody,
  PopoverContent,
  PopoverTrigger,
  Select,
  SimpleGrid,
  Text,
  VStack,
  chakra,
  useColorModeValue,
} from '@chakra-ui/react';
import { FiHelpCircle, FiPlus, FiTrash2 } from 'react-icons/fi';
import { sanitizeFilterRules } from '../FilterRulesEditor';
import { ROTATION_DATE_LABELS } from '../../utils/vaultRotation.js';

const MODES = [
  {
    id: 'content',
    label: 'Read secret values',
    hint: 'Expiry fields and certificates',
    help: (
      <>
        Reads <Code fontSize='inherit'>expires_at</Code> and extracts{' '}
        <Code fontSize='inherit'>notAfter</Code> from TLS certificates stored in
        KV v2 secret fields, including Base64-encoded certificates.
      </>
    ),
  },
  {
    id: 'manual',
    label: 'Set dates manually',
    hint: 'Metadata only',
    help: 'List paths and read metadata. Open imported assets marked Date needed to set their expiration.',
    autoSyncHelp: (
      <>
        With auto-sync, new secrets are imported as <strong>Date needed</strong>
        . Existing expiration dates are preserved.
      </>
    ),
  },
  {
    id: 'rotation',
    label: 'Apply rotation rules',
    hint: 'Metadata only',
    help: 'Calculate a rotation deadline from metadata using a duration and date source for each path prefix.',
  },
];

export function VaultModeCards({
  mode,
  onChange,
  borderColor,
  autoSync = false,
}) {
  const fieldBg = useColorModeValue('gray.50', 'gray.900');
  const focusBorder = useColorModeValue('blue.600', 'blue.400');
  const groupId = React.useId();
  const selectedBg = useColorModeValue('blue.50', 'rgba(59, 130, 246, 0.16)');
  const disabled = mode === 'off';
  return (
    <VStack align='stretch' spacing={2}>
      <HStack spacing={1}>
        <Text id={groupId} fontSize='sm' fontWeight='semibold'>
          KV v2 import mode
        </Text>
        <Popover placement='bottom-start' isLazy>
          <PopoverTrigger>
            <IconButton
              aria-label='About the KV v2 import modes'
              size='xs'
              variant='ghost'
              icon={<FiHelpCircle />}
            />
          </PopoverTrigger>
          <PopoverContent maxW='calc(100vw - 40px)' w='400px' fontSize='xs'>
            <PopoverArrow />
            <PopoverBody py={3}>
              <VStack align='stretch' spacing={2}>
                {MODES.map(({ id, label, help, autoSyncHelp }) => (
                  <Box key={id}>
                    <Text fontWeight='bold'>{label}</Text>
                    <Text>{help}</Text>
                    {autoSync && autoSyncHelp && (
                      <Text mt={1}>{autoSyncHelp}</Text>
                    )}
                  </Box>
                ))}
                <Text>PKI scanning works with all three modes.</Text>
              </VStack>
            </PopoverBody>
          </PopoverContent>
        </Popover>
      </HStack>
      <SimpleGrid
        role='radiogroup'
        aria-labelledby={groupId}
        columns={{ base: 1, md: 3 }}
        spacing={2}
      >
        {MODES.map(({ id, label, hint }) => {
          const selected = mode === id;
          return (
            <Flex
              as='label'
              key={id}
              data-vault-mode={id}
              align='center'
              gap={2.5}
              minH='60px'
              py={2.5}
              px={3}
              border='1px solid'
              borderRadius='12px'
              borderColor={selected ? focusBorder : borderColor}
              bg={selected ? selectedBg : fieldBg}
              boxShadow={
                selected ? '0 0 0 1px rgba(59, 130, 246, 0.35)' : 'none'
              }
              cursor={disabled ? 'not-allowed' : 'pointer'}
              opacity={disabled ? 0.7 : 1}
              _hover={disabled ? undefined : { borderColor: focusBorder }}
              _focusWithin={{
                outline: '2px solid ' + focusBorder,
                outlineOffset: '2px',
              }}
            >
              <chakra.input
                type='radio'
                name={groupId}
                value={id}
                checked={selected}
                disabled={disabled}
                onChange={() => onChange(id)}
                boxSize={4}
                flexShrink={0}
                sx={{ accentColor: focusBorder }}
              />
              <Box as='span'>
                <Text
                  as='span'
                  display='block'
                  fontSize='sm'
                  fontWeight='semibold'
                  lineHeight='short'
                >
                  {label}
                </Text>
                <Text as='span' display='block' fontSize='xs' opacity={0.8}>
                  {hint}
                </Text>
              </Box>
            </Flex>
          );
        })}
      </SimpleGrid>
    </VStack>
  );
}

export function VaultAssetKinds({
  options,
  selected,
  onToggle,
  borderColor,
  helpTextColor,
}) {
  const fieldBg = useColorModeValue('gray.50', 'gray.900');
  return (
    <Box
      role='group'
      aria-label='Asset kinds to scan'
      border='1px solid'
      borderColor={borderColor}
      borderRadius='md'
      p={3}
    >
      <Flex justify='space-between' align='center' mb={2} gap={2}>
        <Text fontSize='sm' fontWeight='semibold'>
          Asset kinds to scan
        </Text>
        <Badge>
          {selected.size} of {options.length} selected
        </Badge>
      </Flex>
      <SimpleGrid columns={{ base: 1, sm: 2 }} spacing={2}>
        {options.map(({ value, label, hint }) => (
          <Flex
            as='label'
            key={value}
            align='center'
            gap={2.5}
            border='1px solid'
            borderColor={borderColor}
            borderRadius='8px'
            bg={fieldBg}
            p={2.5}
            cursor='pointer'
          >
            <chakra.input
              type='checkbox'
              boxSize={4}
              flexShrink={0}
              checked={selected.has(value)}
              onChange={() => onToggle(value)}
              sx={{ accentColor: '#2563eb' }}
            />
            <Box as='span'>
              <Text as='span' display='block' fontSize='sm' fontWeight='medium'>
                {label}
              </Text>
              <Text
                as='span'
                display='block'
                fontSize='xs'
                color={helpTextColor}
              >
                {hint}
              </Text>
            </Box>
          </Flex>
        ))}
      </SimpleGrid>
    </Box>
  );
}

const ROTATION_RULE_LIMIT = 50;

function loadVaultRotationRules(storagePrefix) {
  try {
    const rules = JSON.parse(
      localStorage.getItem(storagePrefix + '_rotation_rules') || '[]'
    );
    return Array.isArray(rules) ? rules : [];
  } catch (_) {
    return [];
  }
}

export function useVaultRotationRules(storagePrefix) {
  const [drafts, setDrafts] = React.useState({});
  const saved = React.useMemo(
    () => loadVaultRotationRules(storagePrefix),
    [storagePrefix]
  );
  const update = (rules, persist = false) => {
    setDrafts(previous => ({ ...previous, [storagePrefix]: rules }));
    if (persist) {
      try {
        localStorage.setItem(
          storagePrefix + '_rotation_rules',
          JSON.stringify(rules)
        );
      } catch (_) {}
    }
  };
  return [drafts[storagePrefix] ?? saved, update];
}

export function vaultMetadataMode(mode) {
  return mode === 'manual' || mode === 'rotation';
}

export function vaultScanInclude(mode, includePKI, rules) {
  return {
    kv: mode === 'content',
    pki: includePKI,
    ...(vaultMetadataMode(mode)
      ? {
          kvMetadata: {
            mode,
            ...(mode === 'rotation'
              ? {
                  rules: rules.map(({ prefix, months, dateSource }) => ({
                    prefix,
                    months: Number(months),
                    dateSource,
                  })),
                }
              : {}),
          },
        }
      : {}),
  };
}

export function VaultRotationRules({
  rules,
  onChange,
  borderColor,
  helpTextColor,
}) {
  const change = (index, values) =>
    onChange(
      rules.map((rule, position) =>
        position === index ? { ...rule, ...values } : rule
      ),
      true
    );
  return (
    <VStack
      role='group'
      aria-label='Rules by path prefix'
      align='stretch'
      spacing={2}
      p={3}
      borderWidth='1px'
      borderColor={borderColor}
      borderRadius='md'
    >
      <Flex align='center' justify='space-between' gap={2} wrap='wrap'>
        <Text fontSize='sm' fontWeight='semibold'>
          Rules by path prefix
        </Text>
        <Button
          size='xs'
          variant='outline'
          leftIcon={<FiPlus />}
          isDisabled={rules.length >= ROTATION_RULE_LIMIT}
          onClick={() =>
            onChange(
              [
                ...rules,
                {
                  prefix: '',
                  months: 3,
                  dateSource: 'custom_metadata.last_rotated_at',
                },
              ],
              true
            )
          }
        >
          Add rule
        </Button>
      </Flex>
      {rules.map((rule, index) => (
        <SimpleGrid
          key={index}
          templateColumns={{
            base: 'minmax(0, 1fr) auto',
            md: 'minmax(0, 1fr) 80px minmax(0, 1.25fr) auto',
          }}
          alignItems='end'
          borderTop={index ? '1px solid' : undefined}
          borderColor={borderColor}
          pt={index ? 2 : 0}
          gap={2}
        >
          <Box
            as='label'
            fontSize='xs'
            fontWeight='semibold'
            minW={0}
            gridColumn={{ base: '1 / -1', md: 'auto' }}
          >
            Path prefix
            <Input
              size='sm'
              aria-label={'Rotation rule ' + (index + 1) + ' path prefix'}
              placeholder='secret/production'
              value={rule.prefix}
              onChange={e => change(index, { prefix: e.target.value })}
            />
          </Box>
          <Box as='label' fontSize='xs' fontWeight='semibold' minW={0}>
            Months
            <Input
              size='sm'
              aria-label={'Rotation rule ' + (index + 1) + ' months'}
              type='number'
              min={1}
              max={120}
              value={rule.months}
              onChange={e => change(index, { months: e.target.value })}
            />
          </Box>
          <Box
            as='label'
            fontSize='xs'
            fontWeight='semibold'
            minW={0}
            gridColumn={{ base: '1 / -1', md: 'auto' }}
          >
            Date source
            <Select
              size='sm'
              aria-label={'Rotation rule ' + (index + 1) + ' date source'}
              value={rule.dateSource}
              onChange={e => change(index, { dateSource: e.target.value })}
            >
              {Object.entries(ROTATION_DATE_LABELS).map(([source, label]) => (
                <option key={source} value={source}>
                  {label}
                </option>
              ))}
            </Select>
          </Box>
          <IconButton
            size='sm'
            variant='ghost'
            gridRow={{ base: 2, md: 'auto' }}
            gridColumn={{ base: 2, md: 'auto' }}
            aria-label={'Remove rotation rule ' + (index + 1)}
            icon={<FiTrash2 />}
            onClick={() =>
              onChange(
                rules.filter((_, position) => position !== index),
                true
              )
            }
          />
        </SimpleGrid>
      ))}
      <VStack
        align='stretch'
        spacing={1}
        fontSize='xs'
        color={helpTextColor}
        overflowWrap='anywhere'
      >
        <Text>
          The first matching prefix wins. Add specific prefixes first.
        </Text>
        <Text>
          KV version created uses the current version’s creation date. Writing a
          new version changes this date even if the credential stays the same.
          Metadata edits alone keep the date.
        </Text>
        <Text>
          To track actual rotations, choose Last recorded rotation and set{' '}
          <Code fontSize='inherit'>custom_metadata.last_rotated_at</Code> each
          time you rotate the credential. Use YYYY-MM-DD or an ISO 8601
          timestamp with seconds and a time zone. Future dates are invalid.
          TokenTimer uses the UTC date.
        </Text>
      </VStack>
    </VStack>
  );
}

export function vaultRotationReviewDetail(rotation) {
  if (!rotation) return null;
  if (rotation.reason === 'no_rule') return 'No matching rotation rule';
  const source = ROTATION_DATE_LABELS[rotation.dateSource] || 'Source date';
  if (rotation.reason === 'missing_date') return `${source} · Not recorded`;
  if (rotation.reason === 'invalid_date') return `${source} · Invalid date`;
  return `${source} · ${rotation.referenceDate} · ${rotation.months} mo`;
}

const VAULT_PATH_SCHEME = 'vault:';
const VAULT_PREFIX_START = '^' + VAULT_PATH_SCHEME;
const VAULT_PREFIX_END = '(?:/|$)';

export function vaultFiltersForScan(rules) {
  if (!Array.isArray(rules)) return [];
  const normalizedRules = rules.flatMap(rule => {
    if (
      rule?.field !== 'location' ||
      typeof rule.value !== 'string' ||
      rule.matchType === 'regex'
    )
      return [rule];
    const path = rule.value.trim().replace(/^vault:/, '');
    if (rule.matchType === 'exact') {
      const saved = rule.savedLocationValue;
      if (
        typeof saved === 'string' &&
        rule.value === saved.replace(/^vault:/, '')
      )
        return [{ ...rule, value: saved }];
      return path ? [{ ...rule, value: VAULT_PATH_SCHEME + path }] : [];
    }
    const prefix = path.replace(/\/+$/, '');
    if (!prefix) return [];
    const escaped = prefix.replace(/[.*+?^$(){}|[\]\\]/g, '\\$&');
    return [
      {
        ...rule,
        matchType: 'regex',
        value: VAULT_PREFIX_START + escaped + VAULT_PREFIX_END,
      },
    ];
  });
  return sanitizeFilterRules(normalizedRules);
}

export function restoreVaultFilters(rules) {
  if (!Array.isArray(rules)) return [];
  return rules.map(rule => {
    if (rule?.field !== 'location' || typeof rule.value !== 'string')
      return rule;
    if (rule.matchType === 'exact')
      return {
        ...rule,
        value: rule.value.replace(/^vault:/, ''),
        savedLocationValue: rule.value,
      };
    if (
      rule.matchType !== 'regex' ||
      !rule.value.startsWith(VAULT_PREFIX_START) ||
      !rule.value.endsWith(VAULT_PREFIX_END)
    ) {
      return rule;
    }
    const body = rule.value.slice(
      VAULT_PREFIX_START.length,
      -VAULT_PREFIX_END.length
    );
    const prefix = body.replace(/\\([.*+?^$(){}|[\]\\])/g, '$1');
    const candidate = { ...rule, matchType: 'prefix', value: prefix };
    return vaultFiltersForScan([candidate])[0]?.value === rule.value
      ? candidate
      : rule;
  });
}
