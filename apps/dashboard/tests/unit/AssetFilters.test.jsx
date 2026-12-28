import { ChakraProvider } from '@chakra-ui/react';
import { act, fireEvent, render, screen } from '@testing-library/react';
import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest';

import AssetFilters, {
  ASSET_SEARCH_DEBOUNCE_MS,
  AssetSearchInput,
} from '../../src/components/AssetFilters.jsx';
import { DashboardThemeProvider } from '../../src/hooks/useDashboardTheme.js';

const originalMatchMedia = window.matchMedia;

function renderFilters(overrides = {}) {
  const props = {
    statusFilter: 'all',
    setStatusFilter: vi.fn(),
    selectedCategories: [],
    setSelectedCategories: vi.fn(),
    panelQueries: { __global: '', __section: '__all__' },
    setPanelQueries: vi.fn(),
    onGlobalSearchChange: vi.fn(),
    onFilterReset: vi.fn(),
    ...overrides,
  };

  render(
    <ChakraProvider>
      <DashboardThemeProvider>
        <AssetFilters {...props} />
      </DashboardThemeProvider>
    </ChakraProvider>
  );

  return props;
}

describe('AssetFilters search', () => {
  beforeEach(() => {
    vi.useFakeTimers();
    Object.defineProperty(window, 'matchMedia', {
      configurable: true,
      value: vi.fn().mockImplementation(query => ({
        matches: false,
        media: query,
        onchange: null,
        addListener: vi.fn(),
        removeListener: vi.fn(),
        addEventListener: vi.fn(),
        removeEventListener: vi.fn(),
        dispatchEvent: vi.fn(),
      })),
    });
  });

  afterEach(() => {
    vi.useRealTimers();
    Object.defineProperty(window, 'matchMedia', {
      configurable: true,
      value: originalMatchMedia,
    });
  });

  it('exposes the selected status, category and section to keyboard users', async () => {
    vi.useRealTimers();
    renderFilters({
      statusFilter: 'healthy',
      statusFilterOptions: [
        { value: 'all', label: 'All', count: 5 },
        { value: 'healthy', label: 'Healthy', count: 4 },
      ],
      categoryFilterOptions: [
        { value: 'certificate', label: 'Certificate', count: 3 },
      ],
      selectedCategories: ['certificate'],
      sectionFilterOptions: [
        { name: '__all__', label: 'All sections', count: 3 },
      ],
    });
    expect(
      screen.getByRole('button', { name: /^All/, pressed: false })
    ).toBeInTheDocument();
    fireEvent.click(screen.getByRole('button', { name: /^Sections/ }));
    for (const name of [/^Healthy/, /^Certificate/, /^All sections/]) {
      expect(
        await screen.findByRole('button', { name, pressed: true })
      ).toBeInTheDocument();
    }
  });

  it('keeps rapid typing local and commits one search update after the pause', () => {
    const props = renderFilters();
    const input = screen.getByRole('textbox', {
      name: 'Search assets, domains, owners...',
    });
    expect(input).toHaveAttribute('placeholder', 'Search');

    for (const value of ['t', 'to', 'tok', 'toke', 'token']) {
      fireEvent.change(input, { target: { value } });
      expect(input).toHaveValue(value);
    }

    expect(props.setPanelQueries).not.toHaveBeenCalled();
    expect(props.onGlobalSearchChange).not.toHaveBeenCalled();
    expect(props.onFilterReset).not.toHaveBeenCalled();

    act(() => {
      vi.advanceTimersByTime(ASSET_SEARCH_DEBOUNCE_MS);
    });

    expect(props.setPanelQueries).toHaveBeenCalledTimes(1);
    const update = props.setPanelQueries.mock.calls[0][0];
    expect(update(props.panelQueries)).toEqual({
      __global: 'token',
      __section: '__all__',
    });
    expect(props.onGlobalSearchChange).toHaveBeenCalledTimes(1);
    expect(props.onGlobalSearchChange).toHaveBeenCalledWith('token');
    expect(props.onFilterReset).toHaveBeenCalledTimes(1);
  });

  it('drops a pending search draft when resetSignal bumps before debounce', () => {
    const onCommit = vi.fn();
    const { rerender } = render(
      <ChakraProvider>
        <DashboardThemeProvider>
          <AssetSearchInput value='' onCommit={onCommit} resetSignal={0} />
        </DashboardThemeProvider>
      </ChakraProvider>
    );

    const input = screen.getByPlaceholderText(
      'Search assets, domains, owners...'
    );
    fireEvent.change(input, { target: { value: 'pending-query' } });
    expect(input).toHaveValue('pending-query');

    rerender(
      <ChakraProvider>
        <DashboardThemeProvider>
          <AssetSearchInput value='' onCommit={onCommit} resetSignal={1} />
        </DashboardThemeProvider>
      </ChakraProvider>
    );

    expect(input).toHaveValue('');
    act(() => {
      vi.advanceTimersByTime(ASSET_SEARCH_DEBOUNCE_MS);
    });
    expect(onCommit).not.toHaveBeenCalled();
  });
});
