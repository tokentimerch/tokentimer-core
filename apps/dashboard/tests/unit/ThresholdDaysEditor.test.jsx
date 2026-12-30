import { it, expect, vi } from 'vitest';
import { render, screen, fireEvent } from '@testing-library/react';
import { ChakraProvider } from '@chakra-ui/react';
import ThresholdDaysEditor from '../../src/components/ThresholdDaysEditor.jsx';
import { DashboardThemeProvider } from '../../src/hooks/useDashboardTheme.js';

it('names the threshold field and keeps the day convention available while typing', () => {
  const onChange = vi.fn();
  render(
    <ChakraProvider>
      <DashboardThemeProvider>
        <ThresholdDaysEditor value={[30]} onChange={onChange} />
      </DashboardThemeProvider>
    </ChakraProvider>
  );

  const input = screen.getByRole('textbox', {
    name: 'Add days to alert thresholds',
  });
  fireEvent.change(input, { target: { value: '-7' } });
  expect(input).toHaveAccessibleDescription(
    /Negative = days after\. Press Enter to add\./
  );
  fireEvent.keyDown(input, { key: 'Enter' });
  expect(onChange).toHaveBeenCalledWith([30, -7]);
});
