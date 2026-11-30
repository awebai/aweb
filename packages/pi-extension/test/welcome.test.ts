import assert from "node:assert/strict";
import test from "node:test";
import { welcomeMessage } from "../src/index.js";

test("the first-session welcome teaches only aw commands that exist", () => {
  const message = welcomeMessage("alice", "backend:acme.com");
  const taught = [...message.matchAll(/`(aw [a-z-]+(?: [a-z-]+)?)`/g)].map((match) => match[1]);
  assert.deepEqual(taught, ["aw workspace status", "aw mail inbox", "aw chat pending"]);
  assert.match(message, /\n3\. Use mail for handoffs/);
});
