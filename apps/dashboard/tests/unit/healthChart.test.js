import { describe, expect, it } from 'vitest';
import {
  healthChartGradient,
  healthSlices,
} from '../../src/utils/healthChart.js';

// 9 + 4 + (3 - 1) + 1 + 4 = 20 assets; the API counts expired ones as critical.
const buckets = {
  healthy: 9,
  expiring8To30: 4,
  critical: 3,
  expired: 1,
  neverExpires: 4,
};

describe('asset health chart', () => {
  it('names every asset once, those without an expiry included', () => {
    const slices = healthSlices(buckets);
    expect(slices.map(({ label, count }) => [label, count])).toEqual([
      ['Healthy', 9],
      ['Due soon', 4],
      ['Critical', 2],
      ['Expired', 1],
      ['No expiry', 4],
    ]);
    expect(slices.reduce((sum, slice) => sum + slice.count, 0)).toBe(20);
    expect(new Set(slices.map(slice => slice.color)).size).toBe(5);
  });

  it('paints only the expired share in the expired colour', () => {
    const slices = healthSlices(buckets);
    const expired = slices.find(slice => slice.label === 'Expired').color;
    const gradient = healthChartGradient(slices);
    expect(gradient).toContain(`${expired} 75.00% 80.00%`);
    expect(gradient.split(expired)).toHaveLength(2);
    expect(gradient).toMatch(/ 100\.00%\)$/);
  });

  it('claims nothing for an empty workspace', () => {
    expect(healthChartGradient(healthSlices())).not.toMatch(/conic|#64748b/);
  });
});
