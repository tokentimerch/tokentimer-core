/**
 * The asset health ring of the Control center. The ring and its legend come
 * from the same list, so a slice can never show without a line that names it.
 */
export function healthSlices(buckets = {}) {
  const count = key => Math.max(Number(buckets[key]) || 0, 0);
  return [
    { label: 'Healthy', count: count('healthy'), color: '#22c55e' },
    { label: 'Due soon', count: count('expiring8To30'), color: '#f97316' },
    {
      // The API counts expired assets as critical too.
      label: 'Critical',
      count: Math.max(count('critical') - count('expired'), 0),
      color: '#ef4444',
    },
    { label: 'Expired', count: count('expired'), color: '#64748b' },
    { label: 'No expiry', count: count('neverExpires'), color: '#3b82f6' },
  ];
}

export function healthChartGradient(slices) {
  const total = slices.reduce((sum, slice) => sum + slice.count, 0);
  if (!total) return 'rgba(148, 163, 184, 0.35)';
  let end = 0;
  const stops = slices
    .filter(slice => slice.count > 0)
    .map(slice => {
      const start = end;
      end += (slice.count / total) * 100;
      return `${slice.color} ${start.toFixed(2)}% ${end.toFixed(2)}%`;
    });
  return `conic-gradient(${stops.join(', ')})`;
}
