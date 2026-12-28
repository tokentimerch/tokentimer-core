import { useContext, useId } from 'react';
import {
  Box,
  VStack,
  HStack,
  Text,
  Input,
  useColorModeValue,
} from '@chakra-ui/react';
import ContactGroupCheckboxGroup from './ContactGroupCheckboxGroup.jsx';
import {
  EMBEDDED_GROUPS_NOTE,
  EmbeddedImportContext,
} from './imports/embeddedImportContext.js';

/**
 * Reusable component for bulk assignment of section and contact groups
 * to selected integration items before import
 */
export default function BulkIntegrationAssignment({
  selectedCount = 0,
  section = '',
  onSectionChange,
  contactGroupIds = [],
  onContactGroupChange,
  contactGroups = [],
  borderColor,
}) {
  const panelBg = useColorModeValue('blue.50', 'blue.900');
  const inputBg = useColorModeValue('white', 'gray.800');
  const sectionId = useId();
  const helperTextColor = 'dashboard.modal.subtleText';
  const embedded = useContext(EmbeddedImportContext);
  if (selectedCount === 0) return null;

  return (
    <Box
      border='1px solid'
      borderColor={borderColor}
      borderRadius='md'
      p={3}
      bg={panelBg}
    >
      <VStack align='stretch' spacing={3}>
        <Text fontSize='sm' fontWeight='semibold'>
          Assign to {selectedCount} selected item
          {selectedCount !== 1 ? 's' : ''}:
        </Text>

        <HStack spacing={3} flexWrap='wrap' align='flex-start'>
          <Box minW={0} flex='1 1 200px'>
            <Text
              as='label'
              htmlFor={sectionId}
              display='block'
              fontSize='xs'
              mb={1}
              fontWeight='medium'
            >
              Section (optional)
            </Text>
            <Input
              id={sectionId}
              aria-describedby={`${sectionId}-help`}
              placeholder='e.g., production, AWS, team-api'
              value={section}
              onChange={e => onSectionChange(e.target.value)}
              size='sm'
              bg={inputBg}
              maxLength={120}
              isInvalid={section.length > 120}
            />
            <Text
              id={`${sectionId}-help`}
              fontSize='xs'
              color={
                section.length > 108
                  ? 'dashboard.callout.warningText'
                  : helperTextColor
              }
              mt={1}
              whiteSpace='pre-wrap'
            >
              {section.length > 108
                ? `${section.length}/120 characters`
                : 'Group tokens for better organization.\nDefaults to the import source, e.g. gitlab-pat.'}
            </Text>
          </Box>

          <Box minW={0} flex='1 1 220px' overflow='hidden'>
            <Text fontSize='xs' mb={1} fontWeight='medium'>
              Contact groups (optional)
            </Text>
            <ContactGroupCheckboxGroup
              contactGroups={contactGroups}
              value={contactGroupIds}
              onChange={onContactGroupChange}
              helperText=''
              maxH='140px'
            />
            <Text fontSize='xs' color={helperTextColor} mt={1}>
              Override alert recipients. Leave as workspace default when empty.
            </Text>
            {embedded ? (
              <Text
                fontSize='xs'
                color={helperTextColor}
                mt={1}
                data-testid='embedded-groups-note'
              >
                {EMBEDDED_GROUPS_NOTE}
              </Text>
            ) : null}
          </Box>
        </HStack>
      </VStack>
    </Box>
  );
}
