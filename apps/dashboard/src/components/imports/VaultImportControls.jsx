import React from 'react';
import {
  Badge,
  Box,
  Code,
  Flex,
  HStack,
  IconButton,
  Popover,
  PopoverArrow,
  PopoverBody,
  PopoverContent,
  PopoverTrigger,
  SimpleGrid,
  Text,
  VStack,
  chakra,
  useColorModeValue,
} from '@chakra-ui/react';
import { FiHelpCircle } from 'react-icons/fi';
import { sanitizeFilterRules } from '../FilterRulesEditor';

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
                <Text>PKI scanning works with either mode.</Text>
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

const VAULT_PATH_SCHEME = 'vault:';
const VAULT_PREFIX_START = '^' + VAULT_PATH_SCHEME;
const VAULT_PREFIX_END = '(?:/|$)';

export function vaultFiltersForScan(rules) {
  return sanitizeFilterRules(rules).flatMap(rule => {
    if (
      rule?.field !== 'location' ||
      typeof rule.value !== 'string' ||
      rule.matchType === 'regex'
    )
      return [rule];
    const path = rule.value.trim().replace(/^vault:/, '');
    if (rule.matchType === 'exact') {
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
}

export function restoreVaultFilters(rules) {
  if (!Array.isArray(rules)) return [];
  return rules.map(rule => {
    if (rule?.field !== 'location' || typeof rule.value !== 'string')
      return rule;
    if (rule.matchType === 'exact')
      return { ...rule, value: rule.value.replace(/^vault:/, '') };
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
