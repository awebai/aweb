import { createHash, randomUUID } from "node:crypto";
import { mkdir, open, readFile, rename, rm } from "node:fs/promises";
import { dirname } from "node:path";
import { lock } from "proper-lockfile";

export const MAX_EVENT_CURSOR_LENGTH = 8192;

export class EventCursor {
  private path = "";
  private current = "";
  private applied = Promise.resolve(true);
  private writing = Promise.resolve();
  private stream = new AbortController();

  constructor(
    private readonly deliveryPath: string,
    private readonly scope: () => string,
    private readonly log: (message: string) => void,
  ) {}

  /**
   * Aborts when the next connection is about to open. The replay brings back
   * what this connection's deliveries leave, so none of them waits past this.
   */
  get streamEnd(): AbortSignal {
    return this.stream.signal;
  }

  async resume(signal: AbortSignal): Promise<string> {
    // Finish the previous connection's deliveries before requesting a replay.
    this.stream.abort();
    this.stream = new AbortController();
    await this.applied;
    await this.writing;
    signal.throwIfAborted();
    const suffix = createHash("sha256").update(this.scope()).digest("hex");
    const path = `${this.deliveryPath}.cursor-${suffix}`;
    const current = await this.read(path);
    signal.throwIfAborted();
    this.applied = Promise.resolve(true);
    this.path = path;
    this.current = current;
    return current;
  }

  track(delivery: Promise<boolean>): void {
    this.applied = Promise.all([this.applied, delivery]).then(
      ([previous, delivered]) => previous && delivered,
    );
  }

  checkpoint(cursor: string): void {
    // The server's opaque position covers the whole prefix, including frames
    // still running in other delivery lanes and snapshot frames without IDs.
    const prefix = this.applied;
    this.writing = this.writing.then(async () => {
      if (!await prefix || cursor === this.current) return;
      const saved = await this.write(cursor);
      if (saved) this.current = cursor;
    }).catch(() => {
      this.log("aweb: could not save the event cursor; the last saved position will be replayed");
    });
  }

  flush(): Promise<void> {
    return this.writing;
  }

  private async read(path: string): Promise<string> {
    let value: string;
    try {
      value = await readFile(path, "utf-8");
    } catch (error) {
      if ((error as NodeJS.ErrnoException).code === "ENOENT") return "";
      throw error;
    }
    if (value.length > 0 && value.length <= MAX_EVENT_CURSOR_LENGTH) return value;
    this.log("aweb: invalid saved event cursor; requesting a fresh snapshot");
    return "";
  }

  private async write(cursor: string): Promise<boolean> {
    await mkdir(dirname(this.path), { recursive: true, mode: 0o700 });
    const release = await lock(this.path, { realpath: false, retries: 2 });
    try {
      // Opaque cursors cannot be ordered here. A second process may have
      // advanced this presentation since we opened, so compare before replacing.
      if (await this.read(this.path) !== this.current) return false;
      const temporary = `${this.path}.${randomUUID()}.tmp`;
      const file = await open(temporary, "wx", 0o600);
      try {
        try {
          await file.writeFile(cursor, "utf-8");
          await file.sync();
        } finally {
          await file.close();
        }
        await rename(temporary, this.path);
        if (process.platform !== "win32") {
          const parent = await open(dirname(this.path), "r");
          try {
            await parent.sync();
          } finally {
            await parent.close();
          }
        }
      } catch (error) {
        await rm(temporary, { force: true }).catch(() => {});
        throw error;
      }
      return true;
    } finally {
      await release();
    }
  }
}
