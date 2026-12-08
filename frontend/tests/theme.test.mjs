/**
 * frontend/tests/theme.test.mjs — light/dark theme controller unit tests
 * =====================================================================
 * Pure unit tests: no browser and no DOM library — every dependency of
 * theme.js is injectable, so a handful of small fakes is enough.
 *
 * Run:  npm run test:frontend   (node --test frontend/tests)
 */

import test from "node:test";
import assert from "node:assert/strict";

import {
  THEME_STORAGE_KEY,
  isTheme,
  systemPrefersLight,
  readStoredTheme,
  resolveTheme,
  storeTheme,
  applyTheme,
  nextTheme,
  initTheme,
  mountThemeToggle,
} from "../js/theme.js";

// ── Fakes ────────────────────────────────────────────────────────────────

function fakeStorage(initial = {}) {
  const map = new Map(Object.entries(initial));
  return {
    getItem: (k) => (map.has(k) ? map.get(k) : null),
    setItem: (k, v) => void map.set(k, String(v)),
    removeItem: (k) => void map.delete(k),
    _map: map,
  };
}

function throwingStorage() {
  return {
    getItem() { throw new Error("SecurityError: blocked"); },
    setItem() { throw new Error("SecurityError: blocked"); },
    removeItem() { throw new Error("SecurityError: blocked"); },
  };
}

function fakeDocument() {
  const meta = {
    attrs: {},
    setAttribute(n, v) { this.attrs[n] = v; },
    getAttribute(n) { return this.attrs[n]; },
  };
  return {
    documentElement: { dataset: {}, style: {} },
    querySelector(sel) { return sel === 'meta[name="theme-color"]' ? meta : null; },
    _meta: meta,
  };
}

function fakeWindow({ prefersLight = false, canMatchMedia = true } = {}) {
  const state = { matches: prefersLight };
  const listeners = [];
  const win = {};
  if (canMatchMedia) {
    // mql.matches must be a live getter: theme.js holds onto this object and
    // reads .matches when the OS scheme change event fires.
    win.matchMedia = () => ({
      get matches() { return state.matches; },
      addEventListener: (type, fn) => { if (type === "change") listeners.push(fn); },
      removeEventListener: (type, fn) => {
        const i = listeners.indexOf(fn);
        if (i >= 0) listeners.splice(i, 1);
      },
    });
  }
  win._emitSchemeChange = (next) => {
    state.matches = next;
    for (const fn of [...listeners]) fn();
  };
  win._listenerCount = () => listeners.length;
  return win;
}

function fakeButton() {
  const listeners = {};
  return {
    attrs: {},
    dataset: {},
    children: {},
    addEventListener(type, fn) { (listeners[type] ||= []).push(fn); },
    removeEventListener(type, fn) {
      listeners[type] = (listeners[type] || []).filter((f) => f !== fn);
    },
    setAttribute(n, v) { this.attrs[n] = v; },
    getAttribute(n) { return this.attrs[n]; },
    querySelector(sel) { return this.children[sel] || null; },
    click() { for (const fn of listeners.click || []) fn(); },
    _clickCount: () => (listeners.click || []).length,
  };
}

// ── isTheme / nextTheme ──────────────────────────────────────────────────

test("isTheme accepts only the two supported values", () => {
  assert.equal(isTheme("light"), true);
  assert.equal(isTheme("dark"), true);
  assert.equal(isTheme("LIGHT"), false);
  assert.equal(isTheme(""), false);
  assert.equal(isTheme(null), false);
  assert.equal(isTheme(undefined), false);
  assert.equal(isTheme(1), false);
});

test("nextTheme flips light ↔ dark", () => {
  assert.equal(nextTheme("light"), "dark");
  assert.equal(nextTheme("dark"), "light");
});

// ── resolveTheme ─────────────────────────────────────────────────────────

test("resolveTheme: an explicit stored choice always wins over the OS", () => {
  assert.equal(resolveTheme("light", false), "light");
  assert.equal(resolveTheme("dark", true), "dark");
});

test("resolveTheme: without a stored choice it follows the OS", () => {
  assert.equal(resolveTheme(null, true), "light");
  assert.equal(resolveTheme(null, false), "dark");
});

test("resolveTheme: a corrupt stored value is ignored, not propagated", () => {
  assert.equal(resolveTheme("purple", true), "light");
  assert.equal(resolveTheme("purple", false), "dark");
});

// ── systemPrefersLight ───────────────────────────────────────────────────

test("systemPrefersLight reports matchMedia truthfully", () => {
  assert.equal(systemPrefersLight(fakeWindow({ prefersLight: true })), true);
  assert.equal(systemPrefersLight(fakeWindow({ prefersLight: false })), false);
});

test("systemPrefersLight defaults to dark when matchMedia is unavailable", () => {
  assert.equal(systemPrefersLight(fakeWindow({ canMatchMedia: false })), false);
  assert.equal(systemPrefersLight(undefined), false);
  assert.equal(systemPrefersLight(null), false);
});

test("systemPrefersLight survives a throwing matchMedia", () => {
  const win = { matchMedia() { throw new Error("boom"); } };
  assert.equal(systemPrefersLight(win), false);
});

// ── readStoredTheme / storeTheme ─────────────────────────────────────────

test("readStoredTheme returns a saved value", () => {
  const s = fakeStorage({ [THEME_STORAGE_KEY]: "light" });
  assert.equal(readStoredTheme(s), "light");
});

test("readStoredTheme returns null when nothing is stored", () => {
  assert.equal(readStoredTheme(fakeStorage()), null);
});

test("readStoredTheme returns null for an invalid stored value", () => {
  const s = fakeStorage({ [THEME_STORAGE_KEY]: "neon" });
  assert.equal(readStoredTheme(s), null);
});

test("readStoredTheme returns null when storage itself throws", () => {
  assert.equal(readStoredTheme(throwingStorage()), null);
  assert.equal(readStoredTheme(null), null);
});

test("storeTheme persists the value", () => {
  const s = fakeStorage();
  storeTheme("light", s);
  assert.equal(s.getItem(THEME_STORAGE_KEY), "light");
});

test("storeTheme never throws when storage is blocked", () => {
  assert.doesNotThrow(() => storeTheme("dark", throwingStorage()));
  assert.doesNotThrow(() => storeTheme("dark", null));
});

// ── applyTheme ───────────────────────────────────────────────────────────

test("applyTheme sets data-theme, color-scheme and the theme-color meta", () => {
  const doc = fakeDocument();
  applyTheme("light", doc);
  assert.equal(doc.documentElement.dataset.theme, "light");
  assert.equal(doc.documentElement.style.colorScheme, "light");
  assert.equal(doc._meta.getAttribute("content"), "#f6f7f9");

  applyTheme("dark", doc);
  assert.equal(doc.documentElement.dataset.theme, "dark");
  assert.equal(doc._meta.getAttribute("content"), "#0b0d12");
});

test("applyTheme ignores invalid themes and missing documents", () => {
  const doc = fakeDocument();
  assert.equal(applyTheme("sepia", doc), "sepia");
  assert.equal(doc.documentElement.dataset.theme, undefined);
  assert.equal(applyTheme("light", null), "light");
  assert.equal(applyTheme("light", {}), "light");
});

// ── initTheme ────────────────────────────────────────────────────────────

test("initTheme: stored preference wins", () => {
  const doc = fakeDocument();
  const out = initTheme({
    doc,
    storage: fakeStorage({ [THEME_STORAGE_KEY]: "dark" }),
    win: fakeWindow({ prefersLight: true }),
  });
  assert.equal(out, "dark");
  assert.equal(doc.documentElement.dataset.theme, "dark");
});

test("initTheme: no stored preference → follow the OS", () => {
  const light = initTheme({ doc: fakeDocument(), storage: fakeStorage(), win: fakeWindow({ prefersLight: true }) });
  const dark = initTheme({ doc: fakeDocument(), storage: fakeStorage(), win: fakeWindow({ prefersLight: false }) });
  assert.equal(light, "light");
  assert.equal(dark, "dark");
});

test("initTheme is idempotent (head script + module boot agree)", () => {
  const doc = fakeDocument();
  const deps = { doc, storage: fakeStorage(), win: fakeWindow({ prefersLight: true }) };
  const first = initTheme(deps);
  const second = initTheme(deps);
  assert.equal(first, second);
  assert.equal(doc.documentElement.dataset.theme, first);
});

test("initTheme: blocked storage falls back to the OS without throwing", () => {
  const doc = fakeDocument();
  assert.doesNotThrow(() => {
    initTheme({ doc, storage: throwingStorage(), win: fakeWindow({ prefersLight: true }) });
  });
  assert.equal(doc.documentElement.dataset.theme, "light");
});

// ── mountThemeToggle ─────────────────────────────────────────────────────

function setupToggle({ stored = null, prefersLight = false } = {}) {
  const doc = fakeDocument();
  const storage = fakeStorage(stored ? { [THEME_STORAGE_KEY]: stored } : {});
  const win = fakeWindow({ prefersLight });
  const button = fakeButton();
  button.children["[data-theme-label]"] = { textContent: "" };
  const ctl = mountThemeToggle(button, { doc, storage, win });
  return { doc, storage, win, button, ctl, label: button.children["[data-theme-label]"] };
}

test("mountThemeToggle returns null for a missing button", () => {
  assert.equal(mountThemeToggle(null), null);
});

test("the initial label names the theme you would switch TO", () => {
  const a = setupToggle({ stored: "dark" });
  assert.equal(a.label.textContent, "Light");
  assert.equal(a.button.getAttribute("aria-label"), "Switch to light theme");
  assert.equal(a.button.dataset.theme, "dark");

  const b = setupToggle({ stored: "light" });
  assert.equal(b.label.textContent, "Dark");
  assert.equal(b.button.getAttribute("aria-label"), "Switch to dark theme");
});

test("click flips the theme, applies it and persists the choice", () => {
  const t = setupToggle({ stored: "dark" });
  t.button.click();

  assert.equal(t.doc.documentElement.dataset.theme, "light");
  assert.equal(t.storage.getItem(THEME_STORAGE_KEY), "light");
  assert.equal(t.label.textContent, "Dark");

  t.button.click();
  assert.equal(t.doc.documentElement.dataset.theme, "dark");
  assert.equal(t.storage.getItem(THEME_STORAGE_KEY), "dark");
  assert.equal(t.label.textContent, "Light");
});

test("click registers exactly one listener (no double-wiring)", () => {
  const t = setupToggle({ stored: "dark" });
  assert.equal(t.button._clickCount(), 1);
});

test("the accessible name contains the visible label (WCAG 2.5.3)", () => {
  // Label-in-Name requires the accessible name to CONTAIN the visible text,
  // so voice-control users can say what they see ("Light").
  for (const stored of ["dark", "light"]) {
    const t = setupToggle({ stored });
    const label = t.label.textContent;
    const aria = t.button.getAttribute("aria-label");
    assert.ok(
      aria.toLowerCase().includes(label.toLowerCase()),
      `aria-label "${aria}" must contain visible label "${label}"`,
    );
    assert.equal(t.button.getAttribute("title"), aria);
  }
});

test("OS changes are followed only while the user has chosen nothing", () => {
  // No stored preference → OS change is adopted live.
  // mountThemeToggle wires the button only; the document theme is applied by
  // the inline <head> script / initTheme() at boot.
  const t = setupToggle({ prefersLight: false });
  assert.equal(t.button.dataset.theme, "dark");
  assert.equal(t.label.textContent, "Light");
  t.win._emitSchemeChange(true);
  assert.equal(t.doc.documentElement.dataset.theme, "light");

  // User has chosen → OS change must NOT override it.
  const u = setupToggle({ prefersLight: false });
  u.button.click(); // dark → light, now stored
  assert.equal(u.storage.getItem(THEME_STORAGE_KEY), "light");
  u.win._emitSchemeChange(false);
  assert.equal(u.doc.documentElement.dataset.theme, "light", "explicit choice must not be overridden");
});

test("destroy() removes the click listener", () => {
  const t = setupToggle({ stored: "dark" });
  t.ctl.destroy();
  assert.equal(t.button._clickCount(), 0);
  t.button.click();
  assert.equal(t.button.dataset.theme, "dark", "no further changes after destroy");
});
