import { ChakraProvider } from '@chakra-ui/react';
import {
  cleanup,
  fireEvent,
  render,
  screen,
  waitFor,
} from '@testing-library/react';
import { afterEach, describe, expect, it, vi } from 'vitest';
import { ObjectiveStep } from '../../src/components/onboarding/certopsSetupSteps.jsx';
import { DashboardThemeProvider } from '../../src/hooks/useDashboardTheme.js';
import { materialContext } from './materialOnboardingFixtures.js';

const context = ({ ready = true, certops = {} } = {}) => {
  const ctx = materialContext();
  ctx.onDone = vi.fn();
  ctx.session.progress.certops = certops;
  if (ready)
    ctx.capabilities.items.push({
      id: 'certops.windows_material_store',
      qualified: true,
      authorized: true,
      state: 'ready',
    });
  return ctx;
};
const show = ctx =>
  render(
    <ChakraProvider>
      <DashboardThemeProvider>
        <ObjectiveStep ctx={ctx} />
      </DashboardThemeProvider>
    </ChakraProvider>
  );
const radio = name => screen.queryByRole('radio', { name });

describe('where a shared certificate is installed', () => {
  afterEach(cleanup);

  it('offers Windows Server directly and keeps a Linux issuer', async () => {
    const ctx = context();
    show(ctx);
    expect(document.body.textContent).not.toMatch(/two Linux hosts/);
    fireEvent.click(radio(/Windows Server/));
    expect(screen.getByTestId('shared-issuer-note').textContent).toMatch(
      /Linux issuing agent first/
    );
    fireEvent.click(screen.getByRole('button', { name: 'Continue' }));
    await waitFor(() => expect(ctx.onDone).toHaveBeenCalled());
    expect(ctx.session.progress.certops).toMatchObject({
      objective: 'vault',
      infrastructure: 'linux',
      materialDestination: 'windows-store',
    });
  });

  it('shows the saved destination again', () => {
    show(
      context({
        certops: {
          objective: 'vault',
          infrastructure: 'linux',
          materialDestination: 'windows-store',
        },
      })
    );
    expect(radio(/Windows Server/)).toBeChecked();
  });

  it('reads a session saved before this choice existed as Linux', () => {
    show(context({ certops: { objective: 'vault', infrastructure: 'linux' } }));
    expect(radio(/Linux server/)).toBeChecked();
  });

  it('does not offer Windows when the server does not support it', () => {
    show(context({ ready: false }));
    expect(radio(/Linux server/)).toBeInTheDocument();
    expect(radio(/Windows Server/)).toBeNull();
  });
});
