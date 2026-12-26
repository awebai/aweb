const TICK_MS = 100;

/**
 * How long this process was held up, by its own work, a busy machine or one that
 * slept, while a question was open: the sum of what each tick came late, since
 * many short stops keep an answer out as well as a long one. Who was held up
 * cannot say that another was silent. One timer for all, and none when no
 * question is open.
 */
export class Listening {
  private open = 0;
  private timer: ReturnType<typeof setInterval> | undefined;
  private last = 0;
  private lost = 0;

  /** Watch from now until end; heldUp says for how long, of that time, nobody was listening. */
  begin(): { heldUp(): number; end(): void } {
    if (this.open++ === 0) {
      this.last = Date.now();
      this.timer = setInterval(() => this.look(true), TICK_MS);
      this.timer.unref?.();
    }
    this.look();
    const before = this.lost;
    return {
      heldUp: () => { this.look(); return this.lost - before; },
      end: () => { if (--this.open === 0) clearInterval(this.timer); },
    };
  }

  private look(tick = false): void {
    const now = Date.now(), late = now - this.last - TICK_MS;
    if (late > 0) this.lost += late;
    if (tick || late > 0) this.last = now;
  }
}

// Taken before a test puts another in its place.
const nextTurn = setImmediate;

/**
 * Long work in pieces, one piece in a turn of the event loop for the whole
 * process, whoever's it is. The work with the least left goes first: what is
 * short waits for one piece, and no more, behind any number of long ones.
 */
export class Pieces {
  private readonly waiting: Array<{ left: number; go: () => void }> = [];
  private going = false;

  /** Resolves when the next piece of a work with so much left may be done, at once and without a pause in it. */
  turn(left: number): Promise<void> {
    return new Promise((go) => {
      this.waiting.push({ left, go });
      if (!this.going) this.next();
    });
  }

  private next(): void {
    this.going = this.waiting.length > 0;
    if (!this.going) return;
    nextTurn(() => {
      let least = 0;
      this.waiting.forEach(({ left }, i) => { if (left < this.waiting[least].left) least = i; });
      this.waiting.splice(least, 1)[0].go();
      // After the piece, which runs before the next turn begins.
      this.next();
    });
  }
}
