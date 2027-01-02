import test from "node:test";
import assert from "node:assert/strict";
import { teamPrice } from "./pricing.ts";
test("monthly and annual licenses", () => {
  for (const [count, m, y] of [
    [1, 19, 180],
    [10, 19, 180],
    [15, 39, 372],
    [25, 79, 756],
    [50, 154, 1476],
    [51, null, null],
    [0, null, null],
  ]) {
    assert.equal(teamPrice(count, false), m);
    assert.equal(teamPrice(count, true), y);
  }
});
