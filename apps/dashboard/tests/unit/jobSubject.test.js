import { describe, expect, it } from 'vitest';
import {
  agentShortName,
  decisionOutcomeText,
  jobSubjectText,
} from '../../src/components/certops/jobSubject.js';

const ID = '4a30d1e2-0000-4000-8000-000000009f0c';

describe('job subject', () => {
  it('shows the certificate name instead of its id', () => {
    expect(
      jobSubjectText({
        subjectType: 'managed_certificate',
        subjectId: ID,
        subjectName: 'api.example.com',
      })
    ).toBe('api.example.com');
  });

  it('shortens a generated id and keeps an id chosen by the caller', () => {
    expect(
      jobSubjectText({ subjectType: 'managed_certificate', subjectId: ID })
    ).toBe('Managed certificate: 4a30d1e2...9f0c');
    expect(
      jobSubjectText({
        subjectType: 'external',
        subjectId: 'edge-lb-frankfurt-01',
      })
    ).toBe('External: edge-lb-frankfurt-01');
    expect(jobSubjectText({})).toBe('');
  });

  it('names the agent without its id', () => {
    const agents = new Map([[ID, { id: ID, hostname: 'web-01' }]]);
    expect(agentShortName(ID, agents)).toBe('web-01');
    expect(agentShortName(ID, new Map())).toBe('4a30d1e2...9f0c');
    expect(agentShortName(null, agents)).toBe('');
  });

  it('says what the decision leads to', () => {
    expect(decisionOutcomeText({ approving: true, agentLabel: 'web-01' })).toBe(
      'Once approved, web-01 runs this job at its next check-in.'
    );
    expect(decisionOutcomeText({ approving: true, confirming: true })).toMatch(
      /^Once you confirm, the first agent/
    );
    expect(decisionOutcomeText({ approving: false })).toMatch(/never runs/);
  });

  it('does not promise a run while certificate operations are paused', () => {
    const paused = decisionOutcomeText({
      approving: true,
      agentLabel: 'web-01',
      paused: true,
    });
    expect(paused).toBe(
      'Once approved, this job waits. Certificate operations are paused for this workspace, so web-01 runs it only after someone resumes them.'
    );
    expect(decisionOutcomeText({ approving: true, paused: true })).toContain(
      'so an agent runs it only after'
    );
    expect(decisionOutcomeText({ approving: false, paused: true })).toMatch(
      /never runs/
    );
  });
});
