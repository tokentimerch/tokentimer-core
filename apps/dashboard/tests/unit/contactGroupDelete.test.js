import { describe, expect, it } from 'vitest';
import { describeGroupDelete } from '../../src/pages/contactGroupDelete.js';

const platform = { id: 'g1', name: 'Platform', email_contact_ids: ['c1'] };
const network = { id: 'g2', name: 'Network', webhook_names: ['noc'] };
const empty = { id: 'g3', name: 'Empty' };

describe('describeGroupDelete', () => {
  it('names the group and the default that takes over', () => {
    const plan = describeGroupDelete({
      groupId: 'g2',
      groups: [platform, network],
      defaultId: 'g1',
    });
    expect(plan.name).toBe('Network');
    expect(plan.isDefault).toBe(false);
    expect(plan.effect).toContain('will alert the default group "Platform"');
  });

  it('names the next default, which must have a recipient', () => {
    const plan = describeGroupDelete({
      groupId: 'g1',
      groups: [platform, empty, network],
      defaultId: 'g1',
    });
    expect(plan.isDefault).toBe(true);
    expect(plan.effect).toMatch(/^"Network" becomes the default\./);
  });

  it('says when nobody is left to alert', () => {
    for (const groups of [[platform], [platform, empty]]) {
      expect(
        describeGroupDelete({ groupId: 'g1', groups, defaultId: 'g1' }).effect
      ).toContain('will alert nobody');
    }
  });
});
