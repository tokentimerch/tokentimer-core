/**
 * The one date format of the dashboard: English, with the month in letters
 * ("Dec 31, 2026"). The interface is in English, and an all-digit date such as
 * 03/04/2027 names a different day depending on the reader's country.
 *
 * Every function returns '' for a missing or invalid value, so callers keep
 * their own fallback text.
 */

const LOCALE = 'en-US';
const DAY = { year: 'numeric', month: 'short', day: 'numeric' };
const TIME = { hour: '2-digit', minute: '2-digit' };
const SECOND = { second: '2-digit' };
const CALENDAR_DAY = /^(\d{4})-(\d{2})-(\d{2})$/;

function parse(value) {
  if (value === null || value === undefined || value === '') return null;
  // A date without a time is a calendar day, not midnight UTC.
  const day = typeof value === 'string' && CALENDAR_DAY.exec(value);
  const date = day
    ? new Date(Number(day[1]), Number(day[2]) - 1, Number(day[3]))
    : new Date(value);
  return Number.isNaN(date.getTime()) ? null : date;
}

function format(value, options) {
  const date = parse(value);
  return date ? new Intl.DateTimeFormat(LOCALE, options).format(date) : '';
}

/** "Dec 31, 2026" */
export function displayDay(value) {
  return format(value, DAY);
}

/**
 * "Dec 31, 2026" for a calendar day that the API sends as midnight UTC, such
 * as an alert's due date. The reader's time zone must not move it by a day.
 */
export function displayCalendarDay(value) {
  const date = parse(value);
  if (!date) return '';
  return typeof value === 'string' && CALENDAR_DAY.test(value)
    ? displayDay(value)
    : format(value, { ...DAY, timeZone: 'UTC' });
}

/** "Dec 31, 2026, 09:41 PM", with seconds where the order of events matters. */
export function displayDayTime(value, { seconds = false } = {}) {
  return format(value, { ...DAY, ...TIME, ...(seconds ? SECOND : {}) });
}

/** "09:41:05 PM" */
export function displayTime(value) {
  return format(value, { ...TIME, ...SECOND });
}
