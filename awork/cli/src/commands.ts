/** What each command gives back to the CLI. */
export interface CommandOutput {
  text: string;
  json: unknown;
  exitCode: number;
  /** Safe log target (a known verb, a slug that was written, or '-'). */
  logTarget: string;
  /** When true and `text` is empty, emit zero bytes on stdout in plain-text mode. */
  silentWhenEmpty?: boolean;
}
