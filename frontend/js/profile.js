/**
 * profile.js — /profile/ page controller
 * =======================================
 * Loads the signed-in user's own profile and renders the account summary +
 * edit form. The page has exactly three terminal states — content, error,
 * or the blocking sign-in modal — so it can never sit on "Loading…".
 *
 * Data source: GET /api/v1/auth/profile/ (read) and PATCH (update).
 * The endpoint only ever reads and writes request.user; nothing on this
 * page can address another account, and only email / first name / last name
 * are accepted by the server.
 */

import { api, ApiError } from "./api.js";
import { initAuth } from "./auth.js";

const dom = {
  loading:   document.getElementById("profile-loading"),
  error:     document.getElementById("profile-error"),
  errorText: document.getElementById("profile-error-text"),
  content:   document.getElementById("profile-content"),
  retry:     document.getElementById("profile-retry"),
  form:      document.getElementById("profile-form"),
  save:      document.getElementById("profile-save"),
  reset:     document.getElementById("profile-reset"),
  status:    document.getElementById("profile-status"),
  signout:   document.getElementById("profile-signout"),
  avatar:    document.getElementById("profile-avatar"),
  name:      document.getElementById("profile-display-name"),
  username:  document.getElementById("profile-display-username"),
  fieldUser: document.getElementById("field-username"),
  fieldEmail:document.getElementById("field-email"),
  fieldJoin: document.getElementById("field-joined"),
  first:     document.getElementById("input-first-name"),
  last:      document.getElementById("input-last-name"),
  email:     document.getElementById("input-email"),
};

/** The profile we last fetched — used by Reset and for dirty checks. */
let loadedProfile = null;

// ── State transitions ────────────────────────────────────────────────────────

function showState(state, message = "") {
  dom.loading.hidden = state !== "loading";
  dom.error.hidden   = state !== "error";
  dom.content.hidden = state !== "content";
  if (state === "error") dom.errorText.textContent = message;
}

function setStatus(text, kind = "") {
  dom.status.textContent = text;
  dom.status.className = `profile-status${kind ? ` profile-status--${kind}` : ""}`;
}

function clearFieldErrors() {
  for (const field of ["first_name", "last_name", "email"]) {
    const box = document.getElementById(`error-${field}`);
    if (box) { box.hidden = true; box.textContent = ""; }
    const input = document.getElementById(
      `input-${field.replace("_", "-")}`);
    if (input) input.removeAttribute("aria-invalid");
  }
}

/** Show one server-side field error under its input. */
function setFieldError(field, message) {
  const box = document.getElementById(`error-${field}`);
  const input = document.getElementById(`input-${field.replace("_", "-")}`);
  if (box) { box.textContent = message; box.hidden = false; }
  if (input) input.setAttribute("aria-invalid", "true");
}

// ── Rendering ────────────────────────────────────────────────────────────────

function formatDate(iso) {
  const d = new Date(iso);
  if (Number.isNaN(d.getTime())) return "—";
  return d.toLocaleDateString(undefined, {
    year: "numeric", month: "long", day: "numeric",
  });
}

function render(profile) {
  loadedProfile = profile;

  const fullName = [profile.first_name, profile.last_name]
    .filter(Boolean).join(" ").trim();
  const initial = (fullName || profile.username || "?").charAt(0).toUpperCase();

  dom.avatar.textContent   = initial;
  dom.name.textContent     = fullName || profile.username;
  dom.username.textContent = fullName ? `@${profile.username}` : "Signed in";
  dom.fieldUser.textContent  = profile.username;
  dom.fieldEmail.textContent = profile.email || "Not set";
  dom.fieldJoin.textContent  = formatDate(profile.date_joined);

  dom.first.value = profile.first_name || "";
  dom.last.value  = profile.last_name || "";
  dom.email.value = profile.email || "";

  clearFieldErrors();
  setStatus("");
}

// ── Data loading ─────────────────────────────────────────────────────────────

async function load() {
  showState("loading");
  try {
    // Blocks behind the sign-in modal when signed out (the modal is this
    // app's login page); reloads the page on success.
    await initAuth();
    const profile = await api.getProfile();
    render(profile);
    showState("content");
  } catch (err) {
    console.error("Could not load profile:", err);
    if (err instanceof ApiError && err.status === 401) {
      // api.js already dispatched api:unauthorized, which re-opens the
      // sign-in modal; keep the page on a readable state until then.
      showState("error", "Your session has expired. Sign in to view your profile.");
      return;
    }
    showState("error",
      err instanceof ApiError && err.status === 0
        ? "Cannot reach the server. Check your connection and try again."
        : `Could not load your profile. ${err.message}`);
  }
}

// ── Saving ───────────────────────────────────────────────────────────────────

function validateClientSide() {
  clearFieldErrors();
  let ok = true;

  for (const [field, input] of [["first_name", dom.first], ["last_name", dom.last]]) {
    if (input.value.trim().length > 150) {
      setFieldError(field, "Must be 150 characters or fewer.");
      ok = false;
    }
  }

  // type=email + checkValidity keeps this consistent with the browser's own
  // message; an empty value is valid (email is optional).
  if (!dom.email.checkValidity()) {
    setFieldError("email", "Enter a valid email address.");
    ok = false;
  } else if (dom.email.value.trim().length > 254) {
    setFieldError("email", "Must be 254 characters or fewer.");
    ok = false;
  }
  return ok;
}

async function save(event) {
  event.preventDefault();
  if (dom.save.disabled) return;          // no duplicate submissions
  if (!validateClientSide()) {
    setStatus("Please fix the highlighted fields.", "err");
    return;
  }

  const payload = {
    first_name: dom.first.value.trim(),
    last_name:  dom.last.value.trim(),
    email:      dom.email.value.trim(),
  };

  dom.save.disabled = true;
  dom.save.textContent = "Saving…";
  setStatus("");

  try {
    const updated = await api.updateProfile(payload);
    render(updated);
    showState("content");
    setStatus("Profile updated.", "ok");
  } catch (err) {
    console.error("Profile update failed:", err);
    const body = err instanceof ApiError ? err.body : null;

    if (body && typeof body === "object" && !body.detail) {
      // Field-level validation errors: {"email": ["…"]}
      let any = false;
      for (const [field, value] of Object.entries(body)) {
        const msg = Array.isArray(value) ? value.join(" ") : String(value);
        setFieldError(field, msg);
        any = true;
      }
      if (any) {
        setStatus("Please fix the highlighted fields.", "err");
        return;
      }
    }

    setStatus(
      err instanceof ApiError && err.status === 401
        ? "Your session has expired. Sign in again to save changes."
        : err instanceof ApiError && err.status === 400
          ? `${err.message}`
          : `Could not save your profile. ${err.message}`,
      "err",
    );
  } finally {
    dom.save.disabled = false;
    dom.save.textContent = "Save changes";
  }
}

function resetForm() {
  if (!loadedProfile) return;
  render(loadedProfile);
  setStatus("Changes discarded.", "");
}

async function signOut() {
  try {
    await api.logout();
  } finally {
    window.location.href = "/";
  }
}

// ── Boot ───────────────────────────────────────────────────────────────

// Signed out (or session expired): never leave "Loading your profile…"
// spinning behind the sign-in modal — say what is happening instead.
window.addEventListener("api:unauthorized", () => {
  showState("error", "Sign in to view your profile. Your session may have expired.");
});

dom.form?.addEventListener("submit", save);
dom.reset?.addEventListener("click", resetForm);
dom.retry?.addEventListener("click", () => load());
dom.signout?.addEventListener("click", signOut);
// Clear a field's error as soon as the user starts fixing it.
for (const input of [dom.first, dom.last, dom.email]) {
  input?.addEventListener("input", () => {
    const field = input.name;
    const box = document.getElementById(`error-${field}`);
    if (box) { box.hidden = true; box.textContent = ""; }
    input.removeAttribute("aria-invalid");
    if (dom.status.classList.contains("profile-status--err")) setStatus("");
  });
}

load();
