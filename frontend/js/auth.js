/**
 * auth.js — Session authentication UI (shared by dashboard + review page)
 * =========================================================================
 * The API requires a logged-in user for every data endpoint. This module:
 *   1. Calls /auth/me/ once at boot to learn the session state.
 *   2. If signed out, shows a blocking sign-in / register modal.
 *   3. Renders a compact user badge + Sign out button in the topbar.
 *   4. Listens for the global `api:unauthorized` event (dispatched by
 *      api.js on any 401) so an expired session re-opens the modal.
 *
 * Usage (any page):
 *      import { initAuth } from "./auth.js";
 *      const user = await initAuth();   // resolves once signed in (blocks
 *                                       // behind the modal until then)
 *
 * The modal reuses the existing .modal / .form-* CSS classes, so no new
 * stylesheet is needed.
 */

import { api, ApiError, ensureCsrfToken } from "./api.js";

const MODAL_ID = "auth-modal";

/**
 * Wait until a username/password pair validates server-side.
 * Returns the user object on success; throws ApiError on failure.
 */
async function submitAuth(mode, username, password, email) {
  await ensureCsrfToken(); // guarantees the csrftoken cookie for the POST
  if (mode === "register") {
    return api.register(username, password, email);
  }
  return api.login(username, password);
}

function buildModal(existing) {
  if (existing) return existing;

  const backdrop = document.createElement("div");
  backdrop.id = MODAL_ID;
  backdrop.className = "modal-backdrop";
  backdrop.setAttribute("role", "dialog");
  backdrop.setAttribute("aria-modal", "true");
  backdrop.setAttribute("aria-labelledby", "auth-title");
  backdrop.innerHTML = `
    <div class="modal" style="max-width: 420px; width: 92%;">
      <div class="modal__header">
        <h2 class="modal__title" id="auth-title">Sign in to Smart Review</h2>
      </div>
      <div class="modal__body">
        <div style="display:flex; flex-direction:column; gap:var(--space-5);">

          <div style="display:flex; gap:var(--space-2);">
            <button type="button" class="btn btn-primary btn-sm" data-auth-tab="login" style="flex:1;">Sign in</button>
            <button type="button" class="btn btn-secondary btn-sm" data-auth-tab="register" style="flex:1;">Create account</button>
          </div>

          <p class="form-hint" style="margin:0;">
            Your uploaded code is private to your account — only you can view,
            re-analyze, or delete your projects.
          </p>

          <div class="form-group">
            <label class="form-label" for="auth-username">Username</label>
            <input type="text" id="auth-username" class="form-input"
                   autocomplete="username" maxlength="150" required />
          </div>

          <div class="form-group">
            <label class="form-label" for="auth-password">Password</label>
            <input type="password" id="auth-password" class="form-input"
                   autocomplete="current-password" required />
            <div class="form-hint" data-register-only hidden>
              At least 8 characters; not a common or purely numeric password.
            </div>
          </div>

          <div class="form-group" data-register-only hidden>
            <label class="form-label" for="auth-email">Email <span style="color:var(--text-muted); font-weight:300;">(optional)</span></label>
            <input type="email" id="auth-email" class="form-input"
                   autocomplete="email" />
          </div>

          <div id="auth-error" role="alert"
               style="display:none; color:var(--accent-danger, #ef4444); font-size:var(--text-sm);"></div>

        </div>
      </div>
      <div class="modal__footer">
        <button class="btn btn-primary" id="auth-submit" style="flex:1;">Sign in</button>
      </div>
    </div>
  `;
  document.body.appendChild(backdrop);
  return backdrop;
}

function wireModal(backdrop) {
  // Wire listeners exactly once per modal element — showAuthModal() can be
  // called repeatedly (initial 401, later session expiry), and stacking
  // duplicate click listeners would fire the login POST multiple times.
  if (backdrop.dataset.wired === "true") return;
  backdrop.dataset.wired = "true";

  let mode = "login";
  const title     = backdrop.querySelector("#auth-title");
  const submitBtn = backdrop.querySelector("#auth-submit");
  const errorBox  = backdrop.querySelector("#auth-error");
  const pwInput   = backdrop.querySelector("#auth-password");

  const setMode = (next) => {
    mode = next;
    const isRegister = mode === "register";
    title.textContent   = isRegister ? "Create your Smart Review account" : "Sign in to Smart Review";
    submitBtn.textContent = isRegister ? "Create account" : "Sign in";
    pwInput.autocomplete  = isRegister ? "new-password" : "current-password";
    errorBox.style.display = "none";
    backdrop.querySelectorAll("[data-register-only]")
        .forEach(el => { el.hidden = !isRegister; });
    backdrop.querySelectorAll("[data-auth-tab]").forEach(btn => {
      btn.classList.toggle("btn-primary",   btn.dataset.authTab === mode);
      btn.classList.toggle("btn-secondary", btn.dataset.authTab !== mode);
    });
  };

  backdrop.querySelectorAll("[data-auth-tab]").forEach(btn =>
    btn.addEventListener("click", () => setMode(btn.dataset.authTab)));

  const submit = async () => {
    const username = backdrop.querySelector("#auth-username").value.trim();
    const password = backdrop.querySelector("#auth-password").value;
    const email    = backdrop.querySelector("#auth-email")?.value.trim() || "";

    errorBox.style.display = "none";
    if (!username || !password) {
      errorBox.textContent = "Username and password are required.";
      errorBox.style.display = "block";
      return;
    }

    submitBtn.disabled = true;
    submitBtn.textContent = mode === "register" ? "Creating…" : "Signing in…";
    try {
      const user = await submitAuth(mode, username, password, email);
      // Success — reload so the page boots with the new session cookie.
      window.location.reload();
      return user;
    } catch (err) {
      const detail = (err instanceof ApiError && err.message) || "Sign-in failed.";
      errorBox.textContent = detail;
      errorBox.style.display = "block";
      submitBtn.disabled = false;
      submitBtn.textContent = mode === "register" ? "Create account" : "Sign in";
    }
  };

  submitBtn.addEventListener("click", submit);
  backdrop.addEventListener("keydown", (e) => {
    if (e.key === "Enter" && !submitBtn.disabled) submit();
  });
  // Focus the first field once the modal becomes visible.
  new MutationObserver(() => {
    if (!backdrop.classList.contains("hidden")) {
      backdrop.querySelector("#auth-username")?.focus();
    }
  }).observe(backdrop, { attributes: true, attributeFilter: ["class"] });

  setMode("login");
}

function showAuthModal() {
  const backdrop = buildModal(document.getElementById(MODAL_ID));
  wireModal(backdrop);
  backdrop.classList.remove("hidden");
  document.body.style.overflow = "hidden";
  backdrop.querySelector("#auth-username")?.focus();
}

/**
 * The account badge carries a Profile link only on pages that have no main
 * navigation (the review editor's topbar is breadcrumbs-only) — otherwise
 * every page would offer Profile twice.
 */
function renderProfileLink() {
  if (document.querySelector(".topbar__nav")) return "";
  const current = window.location.pathname.startsWith("/profile");
  return `<a class="btn btn-ghost btn-sm" id="auth-profile" href="/profile/"
             title="Your profile"${current ? ' aria-current="page"' : ""}>Profile</a>`;
}

/** Render the signed-in user badge + Sign out button in the page topbar. */
function renderUserBadge(user, onSignOut) {
  const right = document.querySelector(".topbar__right");
  if (!right || document.getElementById("auth-user-badge")) return;

  const badge = document.createElement("div");
  badge.id = "auth-user-badge";
  badge.style.cssText =
    "display:flex; align-items:center; gap:var(--space-2); font-size:var(--text-xs); color:var(--text-muted);";
  badge.innerHTML = `
    <span aria-hidden="true">👤</span>
    <span id="auth-username-label" style="color:var(--text-secondary);"></span>
    ${renderProfileLink()}
    <button class="btn btn-ghost btn-sm" id="auth-signout" title="Sign out">Sign out</button>
  `;
  // Place it first so it sits before the existing right-side controls.
  right.prepend(badge);
  badge.querySelector("#auth-username-label").textContent = user.username;
  const profileLink = badge.querySelector("#auth-profile");
  if (profileLink && window.location.pathname.startsWith("/profile")) {
    profileLink.style.color = "var(--amber-bright)";
  }
  badge.querySelector("#auth-signout").addEventListener("click", onSignOut);
}

/**
 * Initialise auth for the current page.
 *
 * @returns {Promise<object>} the signed-in user. If nobody is signed in,
 *   this promise does not resolve until the user signs in through the modal
 *   (the page then reloads with a fresh session, so callers can simply
 *   await this before loading any data).
 */
export async function initAuth() {
  try {
    const user = await api.me();
    // Registered only AFTER a successful me(): a later 401 then genuinely
    // means the session expired. (Registering up front would also catch
    // the initial me() 401 and double-open/double-wire the modal.)
    window.addEventListener("api:unauthorized", () => showAuthModal());
    renderUserBadge(user, async () => {
      try { await api.logout(); } finally { window.location.reload(); }
    });
    return user;
  } catch (err) {
    if (err instanceof ApiError && err.status === 401) {
      // Blocking gate: hold the page until sign-in succeeds.
      showAuthModal();
      return new Promise(() => {}); // never resolves — reload happens on success
    }
    // Backend down or network error — let the caller fall back (mock mode).
    throw err;
  }
}
