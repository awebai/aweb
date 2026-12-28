/**
 * A day argument: `YYYY-MM-DD`, or one of `today`, `yesterday`, `tomorrow` by `dayOf(now)`.
 */
import { dayOf } from './day.ts';
import { UsageError } from './client.ts';
import { isValidIsoDate } from './work-write.ts';

export type DayKeyword = 'today' | 'yesterday' | 'tomorrow';

/** Shift a valid YYYY-MM-DD calendar date by `deltaDays` using DST-safe UTC math. */
export function shiftIsoDay(isoDay: string, deltaDays: number): string {
  const parts = isoDay.split('-');
  const y = Number(parts[0]);
  const m = Number(parts[1]);
  const d = Number(parts[2]);
  const dt = new Date(Date.UTC(y, m - 1, d + deltaDays));
  const yy = String(dt.getUTCFullYear()).padStart(4, '0');
  const mm = String(dt.getUTCMonth() + 1).padStart(2, '0');
  const dd = String(dt.getUTCDate()).padStart(2, '0');
  return `${yy}-${mm}-${dd}`;
}

/**
 * Resolve a day argument (`YYYY-MM-DD` or one of `allowedKeywords`) using
 * `dayOf(now)` for relative keywords.
 */
export function resolveDayArg(
  raw: string,
  now: Date,
  opts: {
    verbLabel: string;
    flagName: string;
    allowedKeywords: readonly DayKeyword[];
    usage: string;
  },
): string {
  const value = raw.trim();
  if (!value) {
    throw new UsageError(`${opts.verbLabel}: ${opts.flagName} requires a date (${opts.usage})`);
  }
  const lower = value.toLowerCase();
  if (lower === 'today' && opts.allowedKeywords.includes('today')) {
    return dayOf(now);
  }
  if (lower === 'yesterday' && opts.allowedKeywords.includes('yesterday')) {
    return shiftIsoDay(dayOf(now), -1);
  }
  if (lower === 'tomorrow' && opts.allowedKeywords.includes('tomorrow')) {
    return shiftIsoDay(dayOf(now), 1);
  }
  if (isValidIsoDate(value)) {
    return value;
  }
  const expected = ['YYYY-MM-DD', ...opts.allowedKeywords].join('|');
  throw new UsageError(
    `${opts.verbLabel}: invalid ${opts.flagName} "${raw}" (expected ${expected}).`,
  );
}
