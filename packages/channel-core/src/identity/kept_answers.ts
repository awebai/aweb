const KEPT_MAX_BYTES = 16 * 1024 * 1024;

interface Slot { bytes: number; drop(): void }

/**
 * What is remembered of registries' answers. Strangers choose what is asked and
 * what is answered, so all the maps of one KeptAnswers have one bound together,
 * in number and in bytes; the oldest goes first, and is asked for again.
 */
export class KeptAnswers {
  private readonly slots = new Set<Slot>();
  private bytes = 0;

  constructor(private readonly most = 4_000) {}

  map<V>(bytesOf: (value: V) => number = (value) => JSON.stringify(value)?.length ?? 0): Map<string, V> {
    return new KeptMap<V>(this, bytesOf);
  }

  add(slot: Slot): void {
    this.slots.add(slot);
    this.bytes += slot.bytes;
    while (this.slots.size > this.most || this.bytes > KEPT_MAX_BYTES) this.slots.values().next().value!.drop();
  }

  remove(slot: Slot): void {
    if (this.slots.delete(slot)) this.bytes -= slot.bytes;
  }
}

class KeptMap<V> extends Map<string, V> {
  private readonly slotOf = new Map<string, Slot>();

  constructor(private readonly kept: KeptAnswers, private readonly bytesOf: (value: V) => number) {
    super();
  }

  override set(key: string, value: V): this {
    this.delete(key);
    const slot = { bytes: key.length + this.bytesOf(value), drop: () => { this.delete(key); } };
    super.set(key, value);
    this.slotOf.set(key, slot);
    this.kept.add(slot);
    return this;
  }

  override delete(key: string): boolean {
    const slot = this.slotOf.get(key);
    if (slot) this.kept.remove(slot);
    this.slotOf.delete(key);
    return super.delete(key);
  }
}
