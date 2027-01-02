import test from "node:test";
import assert from "node:assert/strict";
import { decode, integer } from "./machine-protocol.ts";
import { stringify, LosslessNumber } from "lossless-json";
test("sequence IDs and u64 values survive the JSON boundary", () => {
  const max = "18446744073709551615";
  const value = decode(`{"seq":1,"generation":${max},"size_bytes":${max}}`);
  assert.equal(value.seq, "1");
  assert.equal(value.generation, max);
  assert.equal(value.size_bytes, max);
  assert.equal(
    stringify(new LosslessNumber(integer.parse(value.generation))),
    max,
  );
  assert.equal(integer.safeParse(Number(max)).success, false);
});
