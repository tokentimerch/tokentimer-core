import { afterEach, expect, it, vi } from 'vitest';
import apiClient, { authAPI } from '../../src/utils/apiClient.js';
import {
  readAccessReview,
  saveAccessReview,
} from '../../src/utils/accessReview.js';

const notices = [{ id: 9, name: 'Pat', count: 2, shown: 'Alpha, Beta' }];

afterEach(() => {
  vi.restoreAllMocks();
  sessionStorage.clear();
});

it('clears the review on logout', async () => {
  vi.spyOn(apiClient, 'post').mockResolvedValue({});
  saveAccessReview(41, notices);
  expect(readAccessReview(41)).toEqual(notices);
  await authAPI.logout();
  expect(readAccessReview(41)).toEqual([]);
});

it('ignores malformed session data and tolerates blocked storage', () => {
  sessionStorage.setItem('tt_admin_access_review', '{');
  expect(readAccessReview(41)).toEqual([]);
  vi.spyOn(Storage.prototype, 'setItem').mockImplementation(() => {
    throw new Error('Unavailable');
  });
  expect(() => saveAccessReview(41, notices)).not.toThrow();
});
