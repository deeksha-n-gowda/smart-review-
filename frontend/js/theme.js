/**
 * theme.js — light / dark theme controller
 * =========================================
 * One source of truth for the page theme, shared by every HTML page
 * (dashboard, review, guide, profile).
 *
 * Design notes
 * ------------
 * * The theme lives on `<html data-theme="light|dark">`; main.css defines the
 *   dark palette in `:root` and overrides it under `[data-theme="light"]`.
 *   Only tokens change — no stylesheet is duplicated per theme.
 * * A tiny inline script in each page's <head> applies the stored (or
 *   operating-system) preference *before* first paint, so there is no flash
 *   of the wrong theme. initTheme() below re-resolves the same way and is
 *   idempotent.
 * * Every dependency (document, storage, window) is injectable so the module
 *   can be unit-tested in Node without a browser.
 */

export const THEME_STORAGE_KEY = "smart-review-theme";
export const THEMES = Object.freeze(["light", "dark"]);

/** @param {any} value @returns {boolean} */
export function isTheme(value) {
  return typeof value === "string" && THEMES.includes(value);
}

/**
 * The operating system's preference. Defaults to dark when the browser
 * cannot answer (no matchMedia), which keeps the historic default.
 * @param {Window|object} [win]
 * @returns {boolean} true when the OS prefers a light interface
 */
export function systemPrefersLight(win = globalThis) {
  try {
    return !!(win && typeof win.matchMedia === "function" &&
              win.matchMedia("(prefers-color-scheme: light)").matches);
  } catch {
    return false;
  }
}

/**
 * The user's saved choice, or null when they never chose (or storage is
 * blocked — private mode / disabled cookies).
 * @param {Storage|null} [storage]
 * @returns {"light"|"dark"|null}
 */
export function readStoredTheme(storage = globalThis.localStorage) {
  try {
    const raw = storage && storage.getItem(THEME_STORAGE_KEY);
    return isTheme(raw) ? raw : null;
  } catch {
    return null;
  }
}

/**
 * Saved choice wins; otherwise follow the OS; otherwise dark.
 * @param {"light"|"dark"|null} stored
 * @param {boolean} prefersLight
 * @returns {"light"|"dark"}
 */
export function resolveTheme(stored, prefersLight) {
  if (isTheme(stored)) return stored;
  return prefersLight ? "light" : "dark";
}

/**
 * @param {Storage|null} [storage]
 * @param {"light"|"dark"} theme
 */
export function storeTheme(theme, storage = globalThis.localStorage) {
  try {
    if (storage) storage.setItem(THEME_STORAGE_KEY, theme);
  } catch {
    /* storage unavailable (private mode) — the theme still applies for
       this page view, it just will not persist. Never break the page. */
  }
}

/**
 * Put the theme on the document and keep the browser chrome (address bar)
 * and any theme-color meta tags in step.
 * @param {"light"|"dark"} theme
 * @param {Document} [doc]
 */
export function applyTheme(theme, doc = globalThis.document) {
  if (!doc || !doc.documentElement || !isTheme(theme)) return theme;
  doc.documentElement.dataset.theme = theme;
  doc.documentElement.style.colorScheme = theme;
  const meta = doc.querySelector('meta[name="theme-color"]');
  if (meta) meta.setAttribute("content", theme === "light" ? "#f6f7f9" : "#0b0d12");
  return theme;
}

/**
 * @param {"light"|"dark"} theme
 * @returns {"light"|"dark"} the other theme
 */
export function nextTheme(theme) {
  return theme === "light" ? "dark" : "light";
}

/**
 * Resolve + apply the theme at boot. Idempotent: calling it after the
 * inline <head> script yields the same result.
 * @param {{doc?: Document, storage?: Storage, win?: object}} [deps]
 * @returns {"light"|"dark"}
 */
export function initTheme({ doc = globalThis.document, storage = globalThis.localStorage, win = globalThis } = {}) {
  return applyTheme(resolveTheme(readStoredTheme(storage), systemPrefersLight(win)), doc);
}

/**
 * Wire a theme toggle button.
 *
 * - click → flip the theme, persist it, refresh the button's label
 * - while the user has NOT chosen, follow OS changes live
 * - the label always names the theme you would switch TO, and the button's
 *   accessible name contains that visible text (WCAG 2.5.3), so a
 *   screen-reader or voice-control user can say what they see.
 *
 * @param {HTMLElement|null} button
 * @param {{doc?: Document, storage?: Storage, win?: object}} [deps]
 * @returns {{ setTheme(t: string): void, destroy(): void }|null}
 */
export function mountThemeToggle(button, { doc = globalThis.document, storage = globalThis.localStorage, win = globalThis } = {}) {
  if (!button) return null;

  const labelEl = button.querySelector("[data-theme-label]");
  let theme = resolveTheme(readStoredTheme(storage), systemPrefersLight(win));

  const render = (t) => {
    const target = nextTheme(t);
    const name = target === "dark" ? "Dark" : "Light";
    if (labelEl) labelEl.textContent = name;
    // The accessible name contains the visible label (WCAG 2.5.3 Label in
    // Name) and describes the action — no aria-pressed, which would state the opposite
    // of what the label says ("switch to light" + pressed=true reads as
    // "light is on").
    button.setAttribute("aria-label", `Switch to ${target} theme`);
    button.setAttribute("title", `Switch to ${target} theme`);
    button.dataset.theme = t;
  };

  const setTheme = (t) => {
    if (!isTheme(t)) return;
    theme = applyTheme(t, doc);
    render(theme);
  };

  render(theme);

  const onClick = () => {
    theme = nextTheme(theme);
    storeTheme(theme, storage);
    setTheme(theme);
  };

  // Follow the OS only while the user has expressed no preference of their
  // own — an explicit choice must never be overridden.
  const mql = typeof win.matchMedia === "function"
    ? win.matchMedia("(prefers-color-scheme: light)") : null;
  const onSchemeChange = () => {
    if (readStoredTheme(storage)) return;
    setTheme(resolveTheme(null, mql.matches));
  };

  button.addEventListener("click", onClick);
  if (mql && typeof mql.addEventListener === "function") {
    mql.addEventListener("change", onSchemeChange);
  }

  return {
    setTheme,
    destroy() {
      button.removeEventListener("click", onClick);
      if (mql && typeof mql.removeEventListener === "function") {
        mql.removeEventListener("change", onSchemeChange);
      }
    },
  };
}
