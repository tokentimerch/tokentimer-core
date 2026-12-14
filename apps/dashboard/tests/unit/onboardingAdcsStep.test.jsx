import { fireEvent, render, screen, waitFor } from '@testing-library/react';
import { ChakraProvider } from '@chakra-ui/react';
import { describe, expect, it, vi } from 'vitest';
import AdcsStep, {
  adcsStatus,
} from '../../src/components/onboarding/certopsAdcsStep.jsx';

vi.mock('../../src/hooks/useDashboardTheme', async importOriginal => ({
  ...(await importOriginal()),
  useDashboardTheme: () => ({ muted: 'gray.500' }),
}));

const agent = {
  livenessState: 'live',
  platform: 'win32',
  declaredCapabilities: ['adcs-enroll-v1'],
};
const safe = { id: 'i1', name: 'Corp CA', confirmed: true, safe: true };

function ctxWith({ adcs, agents = [agent], progress } = {}) {
  return {
    docs: () => [],
    refresh: vi.fn().mockResolvedValue(undefined),
    session: {
      progress: {
        certops: {
          objective: 'adcs',
          infrastructure: 'windows',
          caHost: 'ca01.corp.example.com',
          caName: 'Corp Issuing CA',
          template: 'WebServer',
          ...progress,
        },
      },
    },
    summary: { certops: { adcs, agents: { items: agents } } },
  };
}

const show = ctx =>
  render(
    <ChakraProvider>
      <AdcsStep ctx={ctx} />
    </ChakraProvider>
  );

describe('adcsStatus', () => {
  it('needs a live-agent flag, a confirmed safe issuer and a profile separately', () => {
    expect(adcsStatus({ adcs: undefined, agentDeclares: false })).toMatchObject(
      {
        agent: false,
        issuer: false,
        profile: false,
      }
    );
    expect(
      adcsStatus({
        adcs: { issuers: [safe], profiles: 2 },
        agentDeclares: true,
      })
    ).toMatchObject({ agent: true, issuer: true, profile: true });
  });

  it('does not count an unpinned or unsafe issuer', () => {
    const bad = { id: 'i2', name: 'Bad', confirmed: false, safe: false };
    const s = adcsStatus({
      adcs: { issuers: [bad], profiles: 0 },
      agentDeclares: true,
    });
    expect(s.issuer).toBe(false);
    expect(s.unsafe.map(i => i.name)).toEqual(['Bad']);
  });
});

describe('AdcsStep', () => {
  it('presents the store and IIS choices without claiming service activation', () => {
    show(ctxWith({ adcs: { issuers: [], profiles: 0 }, agents: [] }));
    expect(
      screen.getByText(/installation does not activate a service/i)
    ).toBeTruthy();
    expect(screen.queryByText(/Still to do on your side/i)).toBeNull();
    expect(screen.getAllByText('To do')).toHaveLength(3);
  });

  it('lets an operator confirm a reused Store issuer without a renewal profile', async () => {
    const ctx = ctxWith({
      adcs: { issuers: [safe], profiles: 0 },
      progress: { windowsDestination: 'store', chosenIssuerId: safe.id },
    });
    ctx.controller = {
      update: vi.fn(mutate =>
        Promise.resolve(Object.assign(ctx.session, mutate(ctx.session)))
      ),
    };
    ctx.session.intent = { goal: 'certops_adcs' };
    show(ctx);
    const continueWithIssuer = screen.getByTestId('adcs-use-issuer');
    expect(continueWithIssuer.disabled).toBe(false);
    fireEvent.click(continueWithIssuer);
    await waitFor(() =>
      expect(ctx.session.progress.certops.chosenIssuerConfirmed).toBe(safe.id)
    );
    expect(screen.queryByText('AD CS renewal profile created')).toBeNull();
  });

  it('shows the exact CA and template the issuer must match', () => {
    show(ctxWith({ adcs: { issuers: [], profiles: 0 } }));
    expect(
      screen.getByText(/ca01\.corp\.example\.com\\Corp Issuing CA/)
    ).toBeTruthy();
  });

  it('marks each part done only from what the server reports', () => {
    show(ctxWith({ adcs: { issuers: [safe], profiles: 1 } }));
    expect(screen.queryAllByText('To do')).toHaveLength(0);
    expect(screen.getAllByText('Done')).toHaveLength(3);
    // Even with everything present it must not claim enrollment works.
    expect(
      screen.getByText(/installation does not activate a service/i)
    ).toBeTruthy();
  });

  it('keeps the agent row open when the agent lacks the capability', () => {
    show(
      ctxWith({
        adcs: { issuers: [safe], profiles: 1 },
        agents: [
          {
            livenessState: 'live',
            platform: 'win32',
            declaredCapabilities: [],
          },
        ],
      })
    );
    expect(screen.getAllByText('To do')).toHaveLength(1);
  });

  it('names an issuer that failed its check', () => {
    show(
      ctxWith({
        adcs: {
          issuers: [{ id: 'x', name: 'Old CA', confirmed: false, safe: false }],
          profiles: 0,
        },
      })
    );
    expect(screen.getByText(/Old CA did not pass the check/)).toBeTruthy();
  });
});
