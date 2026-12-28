/**
 * The one definition of "which day is this" for every write. The persons are in more than one
 * place, so a day is a UTC day: the same moment is the same day on every machine.
 */
export function dayOf(instant: Date): string {
  if (Number.isNaN(instant.getTime())) throw new RangeError('dayOf: invalid date');
  return instant.toISOString().slice(0, 10);
}
