import { readdirSync, readFileSync } from 'node:fs';
import { join } from 'node:path';
import { describe, expect, it } from 'vitest';
import {
  displayCalendarDay,
  displayDay,
  displayDayTime,
  displayTime,
} from '../../src/utils/displayDates.js';
import { formatDate, formatDateTime } from '../../src/utils/apiClient';
import {
  formatDate as formatCertDate,
  formatDateTime as formatCertDateTime,
} from '../../src/components/certops/certopsFormat.js';
import { formatExpirationDate } from '../../src/utils/dateUtils.js';

const SRC = join(import.meta.dirname, '../../src');
const LOCAL = new Date(2027, 3, 3, 21, 5, 7);

describe('displayDates', () => {
  it('writes the month in letters', () => {
    expect(displayDay(LOCAL)).toBe('Apr 3, 2027');
    expect(displayDayTime(LOCAL)).toBe('Apr 3, 2027, 09:05 PM');
    expect(displayDayTime(LOCAL, { seconds: true })).toBe(
      'Apr 3, 2027, 09:05:07 PM'
    );
    expect(displayTime(LOCAL)).toBe('09:05:07 PM');
  });

  // A bare toLocaleString() follows the browser's language, so a French or a
  // German browser would mix its own dates into the English interface.
  it('is the only place that turns a date into text', () => {
    const bare =
      /toLocale(?:Date|Time)String\(|new Date\([^()]*\)\s*\.toLocaleString\(/;
    const offenders = readdirSync(SRC, { recursive: true })
      .filter(file => /\.jsx?$/.test(file))
      .filter(file => bare.test(readFileSync(join(SRC, file), 'utf8')));
    expect(offenders).toEqual([]);
  });

  it('keeps a calendar day in every time zone', () => {
    expect(displayDay('2027-04-03')).toBe('Apr 3, 2027');
    expect(displayCalendarDay('2027-04-03')).toBe('Apr 3, 2027');
    expect(displayCalendarDay('2027-04-03T00:00:00.000Z')).toBe('Apr 3, 2027');
  });

  it.each([null, undefined, '', 'not a date'])(
    'returns nothing for %s',
    value => {
      expect(displayDay(value)).toBe('');
      expect(displayCalendarDay(value)).toBe('');
      expect(displayDayTime(value)).toBe('');
      expect(displayTime(value)).toBe('');
    }
  );

  it('gives the older helpers the same format', () => {
    const iso = LOCAL.toISOString();
    expect(formatDate(iso)).toBe(displayDay(iso));
    expect(formatCertDate(iso)).toBe(displayDay(iso));
    expect(formatExpirationDate(iso)).toBe(displayDay(iso));
    expect(formatDateTime(iso)).toBe(displayDayTime(iso));
    expect(formatCertDateTime(iso)).toBe(
      displayDayTime(iso, { seconds: true })
    );
  });
});
