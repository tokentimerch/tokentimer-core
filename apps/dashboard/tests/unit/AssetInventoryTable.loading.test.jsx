import { describe, it, expect, vi } from 'vitest';
import { render, screen } from '@testing-library/react';
import { ChakraProvider } from '@chakra-ui/react';
import AssetInventoryTable from '../../src/components/AssetInventoryTable.jsx';
import { DashboardThemeProvider } from '../../src/hooks/useDashboardTheme.js';

function renderEmpty(props) {
  render(
    <ChakraProvider>
      <DashboardThemeProvider>
        <AssetInventoryTable
          tokens={[]}
          selectedIds={[]}
          onToggleSelect={vi.fn()}
          onToggleSelectAll={vi.fn()}
          visibleCount={0}
          sortedVisibleCount={0}
          allTokensCount={0}
          inventoryMode='mixed'
          getStatusMeta={() => ({ key: 'healthy', label: 'Healthy' })}
          {...props}
        />
      </DashboardThemeProvider>
    </ChakraProvider>
  );
}

describe('inventory empty state while categories load', () => {
  it('shows a loading state, not the first-asset message, before categories answer', () => {
    renderEmpty({ tokensLoading: true });
    expect(screen.getByLabelText('Loading tokens')).toBeInTheDocument();
    expect(screen.queryByText('No assets yet')).not.toBeInTheDocument();
  });

  it('keeps the first-asset message for a confirmed empty answer', () => {
    renderEmpty({ tokensLoading: false });
    expect(screen.getByText('No assets yet')).toBeInTheDocument();
    expect(screen.queryByLabelText('Loading tokens')).not.toBeInTheDocument();
  });
});
