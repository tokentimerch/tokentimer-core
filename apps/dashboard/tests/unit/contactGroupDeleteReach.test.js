import { describe, expect, it } from 'vitest';
import { describeGroupDelete } from '../../src/pages/contactGroupDelete.js';

const platform = { id: 'g1', name: 'Platform', email_contact_ids: ['c1'] };
const network = { id: 'g2', name: 'Network', webhook_names: ['noc'] };
const whatsappOnly = {
  id: 'g4',
  name: 'Field',
  whatsapp_contact_ids: ['c9'],
};
const empty = { id: 'g3', name: 'Empty' };

const AGENTS_NOBODY =
  'Agents and failed renewals will alert nobody: "Field" has no email or webhook.';

describe('describeGroupDelete for alert kinds that never use WhatsApp', () => {
  it('says assets still reach a WhatsApp-only default, and agents do not', () => {
    const plan = describeGroupDelete({
      groupId: 'g2',
      groups: [platform, network, whatsappOnly],
      defaultId: 'g4',
    });
    expect(plan.effect).toBe(
      `Assets and websites that use only this group will alert the default group "Field". ${AGENTS_NOBODY}`
    );
  });

  it('keeps the agent promise when the default has an email address', () => {
    const plan = describeGroupDelete({
      groupId: 'g2',
      groups: [platform, network],
      defaultId: 'g1',
    });
    expect(plan.effect).toBe(
      'Assets, websites and agents that use only this group will alert the default group "Platform".'
    );
  });

  it('warns when a deleted default hands over to a WhatsApp-only group', () => {
    const plan = describeGroupDelete({
      groupId: 'g1',
      groups: [platform, whatsappOnly],
      defaultId: 'g1',
    });
    expect(plan.effect).toBe(
      `"Field" becomes the default. Assets and websites that relied on this group will alert "Field". ${AGENTS_NOBODY}`
    );
  });

  it('says nobody is alerted when the default has no usable recipient', () => {
    const plan = describeGroupDelete({
      groupId: 'g2',
      groups: [platform, network, empty],
      defaultId: 'g3',
    });
    expect(plan.effect).toBe(
      'Assets, websites and agents that use only this group will alert nobody: "Empty" has no usable recipient.'
    );
  });

  it('treats a webhook name that no workspace webhook matches as no recipient', () => {
    const plan = describeGroupDelete({
      groupId: 'g3',
      groups: [empty, network],
      defaultId: 'g3',
      webhookNames: ['other'],
    });
    expect(plan.effect).toBe(
      '"Network" becomes the default. Assets, websites and agents that relied on this group will alert nobody: "Network" has no usable recipient.'
    );
  });

  describe('while email alerts are off', () => {
    const describeOff = (defaultId, groups) =>
      describeGroupDelete({
        groupId: 'g1',
        groups: [platform, ...groups],
        defaultId,
        webhookNames: ['noc'],
        emailEnabled: false,
      }).effect;
    const ops = { id: 'g5', name: 'Ops', email_contact_ids: ['c2'] };
    const opsPhone = { ...ops, whatsapp_contact_ids: ['c3'] };
    const OFF =
      'email alerts are off for this workspace, and "Ops" has no webhook.';

    it('warns that an email-only group alerts nobody', () => {
      expect(describeOff('g1', [ops])).toBe(
        `"Ops" becomes the default. Assets, websites and agents that relied on this group will alert nobody: ${OFF}`
      );
      expect(describeOff('g5', [ops])).toBe(
        `Assets, websites and agents that use only this group will alert nobody: ${OFF}`
      );
    });

    it('still counts WhatsApp for assets and webhooks for every alert', () => {
      expect(describeOff('g1', [opsPhone])).toBe(
        `"Ops" becomes the default. Assets and websites that relied on this group will alert "Ops". Agents and failed renewals will alert nobody: ${OFF}`
      );
      expect(describeOff('g1', [network])).toBe(
        '"Network" becomes the default. Assets, websites and agents that relied on this group will alert "Network".'
      );
    });
  });
});
