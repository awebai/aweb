import { expect, test } from "vitest";
import { Pieces } from "../src/identity/listening.js";

test("one piece in a turn of the loop, and what has the least left goes first", async () => {
  const pieces = new Pieces(), done: string[] = [];
  let turn = 0;
  const turns: number[] = [];
  const count = () => { turn += 1; if (turn < 200) setImmediate(count); };
  setImmediate(count);
  const work = async (name: string, length: number) => {
    for (let left = length; left > 0; left--) { await pieces.turn(left); turns.push(turn); }
    done.push(name);
  };
  const long = [work("long", 20), work("longer", 30)];
  await new Promise((resolve) => setImmediate(resolve));
  const short = work("short", 2);
  await Promise.all([...long, short]);
  expect(done).toEqual(["short", "long", "longer"]);
  expect(new Set(turns).size).toBe(52);
});
