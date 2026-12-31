import { ChakraProvider } from '@chakra-ui/react';
import { render, screen } from '@testing-library/react';
import { describe, expect, it } from 'vitest';
import PasswordRules from '../../src/components/PasswordRules.jsx';

const show = password =>
  render(
    <ChakraProvider>
      <PasswordRules password={password} />
    </ChakraProvider>
  );
const items = () =>
  screen.getAllByRole('listitem').map(item => item.textContent);

describe('PasswordRules', () => {
  it('lists the four server rules before anything is typed', () => {
    show('');
    expect(items()).toEqual([
      '○ Not yet met: At least 12 characters',
      '○ Not yet met: Uppercase and lowercase letters',
      '○ Not yet met: A number',
      '○ Not yet met: A special character',
    ]);
  });

  it('does not accept the eight characters the page used to promise', () => {
    show('Abcdef1!');
    expect(items()[0]).toBe('○ Not yet met: At least 12 characters');
    expect(
      items()
        .slice(1)
        .every(item => item.startsWith('✓ Met: '))
    ).toBe(true);
  });

  it('ticks every rule for a password the server accepts', () => {
    show('Correct-Horse-9');
    expect(items().every(item => item.startsWith('✓ Met: '))).toBe(true);
  });
});
