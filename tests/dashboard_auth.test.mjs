// Run with node --test tests/dashboard_auth.test.mjs. No browser or network required.
import assert from "node:assert/strict";
import { readFileSync } from "node:fs";
import test from "node:test";
import { runInNewContext } from "node:vm";

const html = readFileSync(new URL("../crates/runner-enterprise/src/control_plane/dashboard.html", import.meta.url), "utf8");
const scripts = [...html.matchAll(/<script>([\s\S]*?)<\/script>/g)];

function boot(hash = "") {
  const calls = [];
  const location = { hash, pathname: "/dashboard", search: "?view=fleet" };
  const nodes = new Map([...html.matchAll(/\bid="([^"]+)"/g)].map(([, id]) =>
    [id, { value: "", setAttribute() {}, addEventListener(type, cb) { this[type] = cb; } }]));
  const context = {
    URLSearchParams, AbortController, setTimeout, clearTimeout, setInterval() {},
    window: { location }, location,
    history: { replaceState(_, title, url) {
      assert.equal(calls.length, 0);
      assert.equal(url, "/dashboard?view=fleet");
      location.hash = "";
    } },
    document: {
      documentElement: { classList: { contains: () => false, toggle() {} } },
      getElementById: id => nodes.get(id), querySelectorAll: () => [], addEventListener() {},
    },
    async fetch(path, options) {
      calls.push([path, options?.headers.Authorization]);
      if (path === "/health") return Response.json({status: "healthy", version: "test"});
      return new Response(null, {status: 401});
    },
  };
  runInNewContext(scripts[1][1], context);
  return { calls, location, nodes, context };
}

test("a fragment is removed before the first request and decoded for stream auth", async () => {
  const { calls, location, nodes } = boot("#token=a%2Bb%26c");
  assert.equal(location.hash, "");
  assert.deepEqual(calls.find(([path]) => path === "/api/v1/stream"), ["/api/v1/stream", "Bearer a+b&c"]);
  await new Promise(setImmediate);
  assert.equal(nodes.get("token").value, "a+b&c");
  assert.match(nodes.get("conn").textContent, /Token not accepted .*Trimmed length: 5/);
});

test("disconnected refresh polls only public health and a rejected submission stays editable", async () => {
  const { calls, nodes, context } = boot();
  await context.refresh();
  assert.deepEqual(calls.map(([path]) => path), ["/health", "/health"]);
  const field = nodes.get("token");
  field.value = "  short ";
  nodes.get("connect").click();
  assert.equal(field.value, "  short ");
  await new Promise(setImmediate);
  assert.equal(field.value, "  short ");
  assert.match(nodes.get("conn").textContent, /Trimmed length: 5/);
  calls.length = 0;
  await context.refresh();
  assert.deepEqual(calls.map(([path]) => path), ["/health"]);
});
