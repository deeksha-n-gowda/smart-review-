/**
 * frontend/tests/api_errors.test.mjs — API error handling unit tests
 * ==================================================================
 * Tests the pure error-shaping logic of api.js (describeBodyError) plus the
 * backend health probe (probeBackend) with a stubbed fetch.
 *
 * NOTE: these are unit tests with a stubbed `fetch` — no network and no
 * Django server is involved. The real end-to-end coverage lives in
 * backend/tests/.
 *
 * Run:  npm run test:frontend   (node --test frontend/tests)
 */

import test from "node:test";
import assert from "node:assert/strict";

// api.js reads window.location.origin at module scope and document.cookie
// inside readCookie(), so both must exist before it is imported.
globalThis.window = {
  location: { origin: "http://unit.test" },
  addEventListener() {},
  removeEventListener() {},
  dispatchEvent() {},
};
globalThis.document = { cookie: "" };

const api = await import("../js/api.js");
const { describeBodyError, readCookie, probeBackend, ApiError } = api;

// ── describeBodyError: every DRF error shape becomes one readable line ────

test("detail-shaped errors pass through verbatim", () => {
  assert.equal(describeBodyError({ detail: "Not found." }), "Not found.");
});

test("error-shaped errors pass through verbatim", () => {
  assert.equal(describeBodyError({ error: "Server exploded" }), "Server exploded");
});

test("field-array errors are joined (no more \"Unknown error\")", () => {
  assert.equal(
    describeBodyError({ file: ["The submitted file is empty."] }),
    "file: The submitted file is empty.",
  );
});

test("multiple field errors are all reported", () => {
  const msg = describeBodyError({ name: ["This field is required."], file: ["Empty."] });
  assert.equal(msg, "name: This field is required. file: Empty.");
});

test("nested serializer errors are flattened with their key path", () => {
  const msg = describeBodyError({ owner: { email: ["Enter a valid email."] } });
  assert.equal(msg, "owner: email: Enter a valid email.");
});

test("an empty body yields null (caller shows a generic message)", () => {
  assert.equal(describeBodyError(null), null);
  assert.equal(describeBodyError(undefined), null);
  assert.equal(describeBodyError({}), null);
  assert.equal(describeBodyError("   "), null);
});

test("non-object scalars are stringified rather than dropped", () => {
  assert.equal(describeBodyError(42), "42");
  // falsy bodies short-circuit to null — the caller shows a generic message
  assert.equal(describeBodyError(false), null);
});

test("HTML error pages are summarised, never dumped as markup", () => {
  const html = "<!DOCTYPE html>\n<html><body>Traceback (most recent call last)…secret</body></html>";
  assert.equal(
    describeBodyError(html),
    "The server returned an unexpected response instead of JSON.",
  );
  assert.equal(
    describeBodyError("<html><body>502 Bad Gateway</body></html>"),
    "The server returned an unexpected response instead of JSON.",
  );
});

test("a long plain-text message is truncated for the toast", () => {
  const long = "x".repeat(500);
  const msg = describeBodyError(long);
  assert.equal(msg.length, 301); // 300 chars + ellipsis
  assert.ok(msg.endsWith("…"));
});

// ── readCookie ────────────────────────────────────────────────────────────

test("readCookie finds and decodes a value", () => {
  globalThis.document.cookie = "other=1; csrftoken=abc%20def";
  assert.equal(readCookie("csrftoken"), "abc def");
});

test("readCookie returns null when the cookie is absent or empty", () => {
  globalThis.document.cookie = "";
  assert.equal(readCookie("csrftoken"), null);
  globalThis.document.cookie = "a=1";
  assert.equal(readCookie("csrftoken"), null);
});

// ── probeBackend: distinguish ok / error / timeout / offline ─────────────

function stubFetch(fn) {
  const original = globalThis.fetch;
  globalThis.fetch = fn;
  return () => { globalThis.fetch = original; };
}

test("probeBackend reports ok on a healthy 200", async () => {
  const restore = stubFetch(async () => ({
    ok: true,
    json: async () => ({ status: "ok" }),
  }));
  try {
    const out = await probeBackend(500);
    assert.deepEqual(out, { state: "ok", payload: { status: "ok" } });
  } finally { restore(); }
});

test("probeBackend reports error (not ok) on a non-2xx answer", async () => {
  const restore = stubFetch(async () => ({
    ok: false,
    json: async () => ({ detail: "unhealthy" }),
  }));
  try {
    const out = await probeBackend(500);
    assert.equal(out.state, "error");
    assert.deepEqual(out.payload, { detail: "unhealthy" });
  } finally { restore(); }
});

test("probeBackend reports offline when nothing is listening", async () => {
  const restore = stubFetch(async () => { throw new TypeError("fetch failed"); });
  try {
    const out = await probeBackend(500);
    assert.deepEqual(out, { state: "offline", payload: null });
  } finally { restore(); }
});

test("probeBackend reports timeout when the server never answers", async () => {
  const restore = stubFetch((url, opts) => new Promise((resolve, reject) => {
    opts.signal.addEventListener("abort", () => {
      const err = new Error("aborted");
      err.name = "AbortError";
      reject(err);
    });
  }));
  try {
    const out = await probeBackend(30);
    assert.deepEqual(out, { state: "timeout", payload: null });
  } finally { restore(); }
});

test("probeBackend survives an unparseable body", async () => {
  const restore = stubFetch(async () => ({
    ok: true,
    json: async () => { throw new Error("not json"); },
  }));
  try {
    const out = await probeBackend(500);
    assert.deepEqual(out, { state: "ok", payload: null });
  } finally { restore(); }
});

test("probeBackend hits the same-origin API health route", async () => {
  let seen = null;
  const restore = stubFetch(async (url) => {
    seen = url;
    return { ok: true, json: async () => ({}) };
  });
  try {
    await probeBackend(500);
    assert.equal(seen, "http://unit.test/api/v1/health/");
  } finally { restore(); }
});

// ── ApiError ──────────────────────────────────────────────────────────────

test("ApiError carries status and body for callers", () => {
  const err = new ApiError("Nope", 403, { detail: "Forbidden" });
  assert.equal(err.name, "ApiError");
  assert.equal(err.status, 403);
  assert.deepEqual(err.body, { detail: "Forbidden" });
  assert.ok(err instanceof Error);
});

// BASE_URL is module-private on purpose (it must be same-origin); assert it
// was never exported so nobody can re-introduce a hardcoded host.
test("BASE_URL is not exported from api.js", () => {
  assert.equal(api.BASE_URL, undefined);
});
