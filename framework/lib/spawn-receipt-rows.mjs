/** Which capability rows carry a spawn receipt, and which homes bear one. A row is a record's or a
 *  marker's `capabilityRuntime` entry. Every writer of those rows (spawn, its marker, an upgrade)
 *  takes the member from here, and every writer that decides durability by them asks here. */

/** A row's `spawnReceipt` member: `{ spawnReceipt: true }` for a capability that publishes its spawn
 *  receipt, and nothing for any other, whose row is as it always was. */
export const spawnReceiptMember = (cap) => (cap.spawnReceipt === true ? { spawnReceipt: true } : {});

/** Whether a home bears a spawn receipt: `rows`, its capability rows (a record's or a marker's),
 *  name a capability that publishes one. Every write of such a home's marker and record is durable
 *  (writeQuarantineMarkerAt, writeHomeRecord, an upgrade's swap of the record), decided from what
 *  is written, never by the caller. */
export function bearsSpawnReceipt(rows) {
  return Array.isArray(rows) && rows.some((row) => row?.spawnReceipt === true);
}
