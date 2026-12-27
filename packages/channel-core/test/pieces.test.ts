import { expect, test } from "vitest";
import { Pieces } from "../src/identity/listening.js";

test("one piece in a turn of the loop, and what has the least left goes first", async () => {
  const pieces = new Pieces(), done: string[] = [], order: string[] = [];
  let turn = 0;
  const turns: number[] = [];
  const count = () => { turn += 1; if (turn < 200) setImmediate(count); };
  setImmediate(count);
  const work = async (name: string, length: number) => {
    for (let left = length; left > 0; left--) { await pieces.turn(left); turns.push(turn); order.push(name); }
    done.push(name);
  };
  const long = [work("long", 20), work("longer", 30)];
  await new Promise((resolve) => setImmediate(resolve));
  const short = work("short", 2);
  await Promise.all([...long, short]);
  expect(done).toEqual(["short", "long", "longer"]);
  // Not by turns: the short one waits for a piece or two, and the long ones do not all end late together.
  expect(order.lastIndexOf("short")).toBeLessThan(5);
  expect(order.indexOf("longer", 3)).toBeGreaterThan(order.lastIndexOf("long"));
  expect(new Set(turns).size).toBe(52);
});
