import { Text, VisuallyHidden, VStack } from '@chakra-ui/react';

// The rules the server applies to every new password (apps/api/routes/auth.js).
const RULES = [
  ['At least 12 characters', value => value.length >= 12],
  [
    'Uppercase and lowercase letters',
    value => /[a-z]/.test(value) && /[A-Z]/.test(value),
  ],
  ['A number', value => /[0-9]/.test(value)],
  [
    'A special character',
    value => /[!@#$%^&*()_+\-=[\]{};':"\\|,.<>/?]/.test(value),
  ],
];

/** The password rules, ticked off while the user types. */
export default function PasswordRules({ password = '' }) {
  return (
    <VStack
      as='ul'
      align='stretch'
      spacing={1}
      mt={2}
      fontSize='sm'
      listStyleType='none'
    >
      {RULES.map(([label, test]) => {
        const met = test(password);
        return (
          <Text
            as='li'
            key={label}
            color={met ? 'status.okText' : undefined}
            // The light theme sets its own text color, which wins over `color`.
            _light={met ? { color: 'status.okText' } : undefined}
          >
            <span aria-hidden='true'>{met ? '✓' : '○'}</span>{' '}
            <VisuallyHidden>{met ? 'Met: ' : 'Not yet met: '}</VisuallyHidden>
            {label}
          </Text>
        );
      })}
    </VStack>
  );
}
