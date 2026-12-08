/**
 * review.js — Review Page Controller
 * =====================================
 * Orchestrates the three-pane review interface:
 *   Left pane:   Vulnerability list (vuln-sidebar)
 *   Center pane: Code editor (editor-pane)
 *   Right pane:  XAI feedback panel (analysis-panel)
 *
 * Data flow:
 *   1. On load, reads ?file=<UUID>&project=<UUID> from URL query params.
 *   2. Fetches file data (vulnerabilities) from the API.
 *   3. Fetches decrypted source code from the API.
 *   4. Passes both to CodeEditor.loadFile().
 *   5. Renders the vulnerability list in the left sidebar.
 *   6. When user selects a vulnerability:
 *       a. Editor scrolls + highlights the line.
 *       b. Right panel shows detail card + SHAP/LIME chart.
 *       c. Fetches the XAI explanation from the API.
 */

import { api, ApiError, useMockData, probeBackend } from "./api.js";
import { initAuth }                            from "./auth.js";
import { CodeEditor }                          from "./editor.js";
import { createExplanationChart }              from "./shap_chart.js";

// ─── Toast Notification Helper ────────────────────────────────────────────────

const Toast = {
  container: null,

  init() {
    if (this.container) return;
    this.container = document.createElement("div");
    this.container.className = "toast-container";
    document.body.appendChild(this.container);
  },

  show(message, type = "info", duration = 4000) {
    this.init();
    const toast = document.createElement("div");
    const icons = { success: "✓", error: "✕", warning: "⚠", info: "ℹ" };
    toast.className = `toast toast--${type}`;
    toast.innerHTML = `<span style="flex-shrink:0">${icons[type] || "ℹ"}</span> <span>${message}</span>`;
    this.container.appendChild(toast);

    setTimeout(() => {
      toast.classList.add("toast-exit");
      toast.addEventListener("animationend", () => toast.remove(), { once: true });
    }, duration);
  },

  success: (m) => Toast.show(m, "success"),
  error:   (m) => Toast.show(m, "error", 6000),
  warning: (m) => Toast.show(m, "warning"),
  info:    (m) => Toast.show(m, "info"),
};


// ─── ReviewPage Controller ───────────────────────────────────────────────────

class ReviewPage {

  constructor() {
    // Parsed from URL
    this.fileId    = null;
    this.projectId = null;

    // Data
    this.fileData    = null;
    this.sourceCode  = null;
    this.activeVuln  = null;
    this.activeChart = null;

    // Multi-file support
    this.projectFiles = [];      // all files in the current project
    this.currentFileIndex = -1;  // index of currently loaded file

    // UI elements
    this.editor      = null;
    this.vulnFilter  = "all"; // current severity filter in left sidebar

    // Cache for explanation data (vulnId → explanation object)
    this._explanationCache = new Map();

    // AI review state (per file): null = never run, object = last attempt
    this.aiReview        = null;
    this.aiReviewFetched = false;
    this.aiRunning       = false;

    // Loading state machine — guards against duplicate/stale loads and
    // drives the "analysis still running" poll. Every request must end in
    // a rendered state; nothing may leave a spinner running indefinitely.
    this._loadingFile = null;   // file id whose load is in flight
    this._loadToken   = 0;      // incremented per load; stale responses drop
    this._pollTimer   = null;   // pending/analyzing poll timer
    this._serviceProbe = null;  // java/csharp compiler-service availability
  }

  // ── Initialization ─────────────────────────────────────────────────────

  async init() {
    // Parse URL params
    const params = new URLSearchParams(window.location.search);
    this.fileId    = params.get("file");
    this.projectId = params.get("project");

    // ── 1. Build the app shell BEFORE the first await ──────────────────
    // review.html shows a static "Loading code review…" spinner until the
    // layout exists. Building it first means every later failure has panes
    // to render into, so the spinner can never become permanent.
    try {
      this._buildLayout();
      this._initEditor();
      this._bindUI();
    } catch (err) {
      console.error("ReviewPage could not build its layout:", err);
      this._showFatal("Could not start the review page.", err);
      return;
    }

    this._setSidebarLoading("Connecting to the analysis server…");

    // ── 2. Session expiry while the page is open ────────────────────────
    // api.js dispatches this on every 401. Render a sign-in state instead
    // of leaving spinners running behind the auth modal.
    window.addEventListener("api:unauthorized", () => this._showSessionRequired());

    // ── 3. Backend probe ────────────────────────────────────────────────
    // Separates "nothing listens on this origin" (standalone preview →
    // loudly-labelled demo mode) from "the server answered but is unhealthy"
    // (real failure → visible error + retry). A live server that fails must
    // never silently be handed demo data.
    const probe = await this._probeBackend();
    if (probe === "offline") {
      useMockData();
      if (!this.fileId) this.fileId = "aaaaaaaa-aaaa-aaaa-aaaa-aaaaaaaaaaaa";
      this._showDemoMode();
    } else if (probe !== "ok") {
      this._showFatal(
        probe === "timeout"
          ? "The analysis server did not respond within 10 seconds."
          : "The analysis server reported a problem — it may still be starting up.",
        null,
      );
      return;
    }

    // ── 4. Authentication gate ─────────────────────────────────────────
    // Blocks behind the sign-in modal (the page reloads on success).
    // Any other failure is reported to the user, not swallowed.
    try {
      await initAuth();
    } catch (err) {
      console.error("Session check failed:", err);
      this._showFatal("Could not verify your session.", err);
      return;
    }

    // ── 5. Load data — every branch below ends in a rendered state ─────
    try {
      await this._loadInitial();
    } catch (err) {
      console.error("ReviewPage data load failed:", err);
      this._showFatal("Could not load the review.", err);
    }
  }

  /**
   * Resolve ?project= / ?file= into an open file, or a visible empty state.
   * Called from init() inside a try/catch so a rejection here surfaces as a
   * message with a retry button instead of an endless spinner.
   */
  async _loadInitial() {
    if (!this.fileId && this.projectId) {
      // Dashboard links carry only ?project= — resolve it to the project's
      // files, create tabs for all, and load the first analyzed file.
      try {
        const project = await api.getProject(this.projectId);
        this.projectFiles = project.code_files || project.files || [];
        if (this.projectFiles.length === 0) {
          this._showEditorEmpty("This project has no files yet. Upload one from the dashboard.");
          return;
        }

        // Build file tabs for ALL project files
        this._buildFileTabs();

        // Determine which file to load initially
        const chosen = this.projectFiles.find(f => f.status === "complete") || this.projectFiles[0];
        if (chosen && chosen.id) {
          this.fileId = chosen.id;
          this.currentFileIndex = this.projectFiles.findIndex(f => f.id === chosen.id);
          const url = new URL(window.location.href);
          url.searchParams.set("file", this.fileId);
          window.history.replaceState(null, "", url);
        }

        await this._loadFile(this.fileId);
      } catch (err) {
        console.warn("Could not load project files:", err);
        this._showEditorEmpty(
          `Could not load project: ${err.message}`,
          "Project unavailable",
          "⚠",
        );
      }
    } else if (this.fileId) {
      // Direct file link (?file=) - still need to load project to build tabs
      if (this.projectId) {
        try {
          const project = await api.getProject(this.projectId);
          this.projectFiles = project.code_files || project.files || [];
          this._buildFileTabs();
          this.currentFileIndex = this.projectFiles.findIndex(f => f.id === this.fileId);
        } catch (err) {
          console.warn("Could not load project files for tabs:", err);
        }
      }
      await this._loadFile(this.fileId);
    } else {
      this._showEditorEmpty("No file selected. Open a project from the dashboard.");
    }
  }

  // ── Loading / failure states ─────────────────────────────────────────

  /**
   * Probe the backend via the shared helper (api.js) so "nothing listens on
   * this origin" stays distinguishable from "the server answered but is
   * unhealthy". See probeBackend() for the four possible states.
   *
   * @returns {Promise<"ok"|"offline"|"timeout"|"error">}
   */
  async _probeBackend() {
    try {
      const { state } = await probeBackend();
      return state;
    } catch {
      return "error";
    }
  }

  /** Spinner + caption inside the vulnerability sidebar. */
  _setSidebarLoading(text) {
    const listEl = document.getElementById("vuln-list");
    if (!listEl) return;
    listEl.innerHTML = `
      <div class="empty-state" style="padding: 2rem 1rem;">
        <div class="spinner spinner--sm"></div>
        <div class="empty-state__desc font-serif" style="margin-top: var(--space-3);">${this._esc(text)}</div>
      </div>`;
  }

  /** Non-spinning sidebar message (icon + title + description). */
  _setSidebarState(icon, title, desc) {
    const listEl = document.getElementById("vuln-list");
    if (!listEl) return;
    listEl.innerHTML = `
      <div class="empty-state" style="padding: 2rem 1rem;">
        <div class="empty-state__icon">${icon}</div>
        <div class="empty-state__title">${this._esc(title)}</div>
        <div class="empty-state__desc font-serif">${this._esc(desc)}</div>
      </div>`;
  }

  /** Replace the file tab's "Loading…" label once a terminal state shows. */
  _clearFileTabLoading(label = "—") {
    const tab = document.getElementById("current-file-tab");
    if (tab && /Loading/.test(tab.textContent)) {
      tab.innerHTML = `
        <span class="file-tab__indicator" style="background: var(--status-pending);"></span>
        <span>${this._esc(label)}</span>`;
    }
  }

  /**
   * Last-resort state: nothing on this page may keep spinning forever.
   * Renders a readable error with Retry / Dashboard actions into whichever
   * container exists (the editor pane, or <main> if the layout itself failed).
   */
  _showFatal(message, err) {
    const detail = err?.message ? String(err.message) : "";
    const desc = [message, detail].filter(Boolean).join(" ");
    const html = `
      <div class="empty-state" style="flex:1; height:100%;">
        <div class="empty-state__icon">⚠</div>
        <div class="empty-state__title">Review unavailable</div>
        <div class="empty-state__desc font-serif">${this._esc(desc)}</div>
        <div style="display:flex; gap:var(--space-3); margin-top:var(--space-4); flex-wrap:wrap; justify-content:center;">
          <button class="btn btn-primary" id="review-retry-btn" type="button">↻ Try again</button>
          <a href="/" class="btn btn-secondary">← Back to Dashboard</a>
        </div>
      </div>`;

    if (!this._showEditorState(html)) {
      if (this.editorContainerEl) {
        this.editorContainerEl.innerHTML = html;
      } else {
        const main = document.querySelector("main") || document.getElementById("app-content") || document.body;
        main.innerHTML = html;
      }
    }
    this._setSidebarState("⚠", "Cannot load review", desc);
    this._clearFileTabLoading();
    document.getElementById("review-retry-btn")
      ?.addEventListener("click", () => window.location.reload());
    console.error("ReviewPage:", desc);
    Toast.error(desc);
  }

  /** Signed out / session expired: show why the page is not loading data. */
  _showSessionRequired() {
    const desc = "Sign in to load this review. Your session may have expired.";
    this._stopAnalysisPolling();
    this._setSidebarState("🔒", "Sign in required", desc);
    this._clearFileTabLoading();
    if (this._showEditorState(`
      <div class="empty-state" style="flex:1; height:100%;">
        <div class="empty-state__icon">🔒</div>
        <div class="empty-state__title">Sign in to continue</div>
        <div class="empty-state__desc font-serif">${this._esc(desc)}</div>
        <button class="btn btn-primary" id="review-signin-btn" type="button" style="margin-top:var(--space-4);">Sign in</button>
      </div>`)) {
      document.getElementById("review-signin-btn")
        ?.addEventListener("click", () => { initAuth().catch(() => {}); });
    }
  }

  /** Standalone preview (no backend on this origin): say so, persistently. */
  _showDemoMode() {
    const msg = "Demo mode — no analysis server on this origin. The findings shown are sample data, not a real analysis.";
    Toast.show(msg, "warning", 600_000);
    if (document.getElementById("demo-pill")) return;
    const pill = document.createElement("div");
    pill.id = "demo-pill";
    pill.className = "demo-pill";
    pill.setAttribute("role", "status");
    pill.textContent = "⚠ Demo mode — sample data, not a real analysis";
    document.body.appendChild(pill);
  }

  // ── Layout Construction ────────────────────────────────────────────────

  _buildLayout() {
    // The <main> element in review.html
    const main = document.querySelector("main") || document.body;
    main.innerHTML = "";
    main.className = "app-content";
    // The static markup ships aria-label="Loading" / aria-live for the
    // pre-JS spinner; once real content renders, screen readers must not
    // keep announcing a page that is still "Loading".
    main.removeAttribute("aria-label");
    main.removeAttribute("aria-live");
    main.removeAttribute("aria-busy");

    // ── Left: Vulnerability sidebar ──
    this.vulnSidebarEl = this._createElement("div", "vuln-sidebar");
    this.vulnSidebarEl.innerHTML = `
      <div class="vuln-sidebar__header">
        <div class="vuln-sidebar__title">Vulnerabilities</div>
        <div class="vuln-sidebar__filters" id="vuln-filters">
          <span class="filter-chip active" data-filter="all">All</span>
          <span class="filter-chip" data-filter="critical">Critical</span>
          <span class="filter-chip" data-filter="high">High</span>
          <span class="filter-chip" data-filter="medium">Medium</span>
          <span class="filter-chip" data-filter="low">Low</span>
        </div>
      </div>
      <div class="analyzer-note" id="analyzer-note" role="status" hidden></div>
      <div class="vuln-sidebar__list" id="vuln-list">
        <div class="empty-state">
          <div class="spinner spinner--sm"></div>
        </div>
      </div>
    `;

    // ── Center: Editor pane ──
    this.editorPaneEl = this._createElement("div", "editor-pane");
    const editorWrap = this._createElement("div", "");
    editorWrap.style.cssText = "display:flex; flex-direction:column; height:100%;";
    // File tabs — one per project file
    this.fileTabsEl = this._createElement("div", "file-tabs");
    this.fileTabsEl.innerHTML = `<div class="file-tab active" id="current-file-tab">
      <span class="file-tab__indicator" style="background: var(--amber-bright);"></span>
      <span>Loading…</span>
    </div>`;
    this.editorContainerEl = this._createElement("div", "");
    this.editorContainerEl.style.cssText = "flex:1; display:flex; flex-direction:column; overflow:hidden;";
    editorWrap.appendChild(this.fileTabsEl);
    editorWrap.appendChild(this.editorContainerEl);
    this.editorPaneEl.appendChild(editorWrap);

    // ── Right: Analysis panel ──
    this.analysisPanelEl = this._createElement("div", "analysis-panel");
    this.analysisPanelEl.innerHTML = `
      <div class="panel-header">
        <span class="panel-header__title">Analysis</span>
        <button class="btn btn-ghost btn-sm" id="panel-close-btn" title="Hide panel" style="font-size:16px; padding:0 4px;">⟩</button>
      </div>
      <div class="panel-tabs">
        <div class="panel-tab active" data-tab="detail">Detail</div>
        <div class="panel-tab" data-tab="shap">SHAP</div>
        <div class="panel-tab" data-tab="lime">LIME</div>
        <div class="panel-tab" data-tab="fix">Fix</div>
        <div class="panel-tab" data-tab="ai" title="AI review by the local model">AI</div>
      </div>
      <div class="panel-body" id="panel-body">
        <div class="empty-state">
          <div class="empty-state__icon">🔍</div>
          <div class="empty-state__title">Select a vulnerability</div>
          <div class="empty-state__desc font-serif">
            Click a highlighted line or an item in the left panel to see its analysis.
          </div>
        </div>
      </div>
    `;

    // Assemble layout
    const layout = this._createElement("div", "review-layout");
    layout.style.cssText = "width:100%; height:100%;";
    layout.appendChild(this.vulnSidebarEl);
    layout.appendChild(this.editorPaneEl);
    layout.appendChild(this.analysisPanelEl);
    main.appendChild(layout);
  }

  /**
   * Build file tabs for all project files.
   * Called after project files are loaded in init().
   */
  _buildFileTabs() {
    if (!this.projectFiles.length) return;

    this.fileTabsEl.innerHTML = "";
    this.projectFiles.forEach((file, idx) => {
      const tab = document.createElement("div");
      tab.className = "file-tab" + (idx === this.currentFileIndex ? " active" : "");
      tab.dataset.fileId = file.id;
      tab.dataset.index = idx;

      const severityClass = file.risk_score >= 0.7 ? "vuln-dot-critical" :
                           file.risk_score >= 0.4 ? "vuln-dot-high" :
                           file.risk_score >= 0.1 ? "vuln-dot-medium" : "vuln-dot-low";
      const langClass = file.language || "";

      tab.innerHTML = `
        <span class="file-tab__indicator ${severityClass}"></span>
        <span class="lang-tag ${langClass}" style="margin:0; border:none; background:none; font-size:11px;">${langClass}</span>
        ${this._esc(file.filename)}
      `;

      tab.addEventListener("click", () => this._switchFile(idx));
      this.fileTabsEl.appendChild(tab);
    });
  }

  /**
   * Switch to a different file by index.
   * Updates tabs, URL, and loads the new file's data.
   */
  async _switchFile(idx) {
    if (idx < 0 || idx >= this.projectFiles.length || idx === this.currentFileIndex) return;

    const file = this.projectFiles[idx];
    if (!file || !file.id) return;

    // Update UI tabs
    this.fileTabsEl.querySelectorAll(".file-tab").forEach((tab, i) => {
      tab.classList.toggle("active", i === idx);
    });

    this.currentFileIndex = idx;
    this.fileId = file.id;

    // Update URL without reload
    const url = new URL(window.location.href);
    url.searchParams.set("file", file.id);
    window.history.replaceState(null, "", url);

    // Load the new file
    await this._loadFile(file.id);
  }

  _initEditor() {
    // CodeEditor appends its toolbar/scroll shell to the element it is given
    // ONCE, at construction. State cards (empty, failure, fatal) therefore
    // render into a separate sibling layer: overwriting the editor's own
    // container used to destroy that shell, so loading another file after an
    // error left the error card on screen forever.
    this.editorHostEl  = document.createElement("div");
    this.editorHostEl.style.cssText =
      "flex:1; display:flex; flex-direction:column; overflow:hidden; min-height:0;";
    this.editorStateEl = document.createElement("div");
    this.editorStateEl.style.cssText =
      "flex:1; display:flex; flex-direction:column; overflow:auto; min-height:0;";
    this.editorStateEl.hidden = true;

    this.editorContainerEl.innerHTML = "";
    this.editorContainerEl.appendChild(this.editorHostEl);
    this.editorContainerEl.appendChild(this.editorStateEl);

    this.editor = new CodeEditor(this.editorHostEl);
    this.editor.onVulnerabilitySelect = (vuln) => this._onVulnSelected(vuln);
  }

  /** Render a full-pane state card (empty / error / sign-in) over the editor. */
  _showEditorState(html) {
    if (!this.editorStateEl || !this.editorHostEl) return false;
    this.editorStateEl.innerHTML = html;
    this.editorStateEl.hidden = false;
    this.editorHostEl.hidden = true;
    return true;
  }

  /** Remove any state card and bring the code editor back. */
  _hideEditorState() {
    if (!this.editorStateEl || !this.editorHostEl) return;
    this.editorStateEl.innerHTML = "";
    this.editorStateEl.hidden = true;
    this.editorHostEl.hidden = false;
  }

  _bindUI() {
    // Filter chips
    document.getElementById("vuln-filters")?.addEventListener("click", (e) => {
      const chip = e.target.closest(".filter-chip");
      if (!chip) return;
      document.querySelectorAll(".filter-chip").forEach(c => c.classList.remove("active"));
      chip.classList.add("active");
      this.vulnFilter = chip.dataset.filter;
      this._renderVulnList();
    });

    // Panel tabs
    this.analysisPanelEl.addEventListener("click", (e) => {
      const tab = e.target.closest(".panel-tab");
      if (!tab) return;
      this.analysisPanelEl.querySelectorAll(".panel-tab").forEach(t => t.classList.remove("active"));
      tab.classList.add("active");
      this._renderPanelTab(tab.dataset.tab);
    });

    // Panel close button (hides panel to give editor more room)
    document.getElementById("panel-close-btn")?.addEventListener("click", () => {
      this.analysisPanelEl.style.display =
        this.analysisPanelEl.style.display === "none" ? "" : "none";
    });

    // Alt+ArrowLeft/Right to navigate panel tabs
    document.addEventListener("keydown", (e) => {
      if (e.altKey && e.key === "ArrowLeft")  this._prevPanelTab();
      if (e.altKey && e.key === "ArrowRight") this._nextPanelTab();
    });
  }

  // ── Data Loading ───────────────────────────────────────────────────────

  async _loadFile(fileId) {
    if (!fileId) {
      this._showEditorEmpty("No file selected. Open a project from the dashboard.");
      return;
    }

    // Duplicate-submission guard: a second request for the file already in
    // flight is dropped, and a token makes any stale response harmless when
    // the user clicks through file tabs quickly.
    if (this._loadingFile === fileId) return;
    this._loadingFile = fileId;
    const token = ++this._loadToken;
    this._stopAnalysisPolling();
    this._setSidebarLoading("Loading analysis…");

    try {
      // Parallel fetch: file metadata + source code
      const [fileData, sourceData] = await Promise.all([
        api.getFile(fileId),
        api.getFileSource(fileId),
      ]);
      if (token !== this._loadToken) return;   // superseded — drop the result

      this.fileData   = fileData;
      this.sourceCode = (sourceData && typeof sourceData === "object"
        ? sourceData.source
        : sourceData) ?? "";

      // Update file tab label (the tab for the current file index)
      const currentTab = this.fileTabsEl.querySelector(`.file-tab[data-index="${this.currentFileIndex}"]`);
      if (currentTab) {
        const langClass = fileData.language || "";
        const severityClass = fileData.risk_score >= 0.7 ? "vuln-dot-critical" :
                             fileData.risk_score >= 0.4 ? "vuln-dot-high" :
                             fileData.risk_score >= 0.1 ? "vuln-dot-medium" : "vuln-dot-low";
        currentTab.innerHTML = `
          <span class="file-tab__indicator ${severityClass}"></span>
          <span class="lang-tag ${langClass}" style="margin:0; border:none; background:none; font-size:11px;">${langClass}</span>
          ${this._esc(fileData.filename)}
        `;
      }

      // Sync the topbar — updateTopbar() in review.html runs on page load and
      // may have executed before the file was resolved from the ?project= param.
      const nameEl = document.getElementById("topbar-file-name");
      if (nameEl) nameEl.textContent = fileData.filename || "";
      const riskEl = document.getElementById("topbar-risk-value");
      if (riskEl && fileData.risk_score != null) {
        const pct = Math.round(fileData.risk_score * 100);
        riskEl.style.color = pct >= 70 ? "var(--sev-critical)" : pct >= 40 ? "var(--sev-medium)" : "var(--sev-low)";
        riskEl.textContent = `${pct}%`;
      }
      document.title = `${fileData.filename} — CodeLens`;

      // Render editor — the source is real data in every state below.
      this._hideEditorState();
      this.editor.loadFile(fileData, this.sourceCode);

      // A new file means a new AI review context — clear the cached one.
      this.aiReview  = null;
      this.aiReviewFetched = false;
      this.aiRunning = false;

      // ── Terminal states, decided by the analysis status ──────────────
      // "complete" → findings (or an honest "no issues found").
      // "pending"/"analyzing" → keep the indicator visible and poll.
      // "failed" → show the server's real error, never an empty success.
      const analysisStatus = fileData.status;
      if (analysisStatus === "pending" || analysisStatus === "analyzing") {
        this._setSidebarLoading("Analysis is still running — results will appear automatically…");
        this._clearFileTabLoading("analyzing");
        this._pollAnalysis(fileId, token, 0);
        return;
      }
      if (analysisStatus === "failed") {
        this._showAnalysisFailed(fileData);
        return;
      }

      // Render vulnerability list
      this._renderVulnList();
      this._noteAnalyzerAvailability(fileData);

      if (!String(this.sourceCode).trim()) {
        this._setSidebarState("📄", "Empty file",
          "This file contains no code, so there is nothing to analyze.");
      }

      Toast.success(`Loaded ${fileData.filename} — ${fileData.vulnerabilities?.length || 0} issues found.`);

    } catch (err) {
      if (token !== this._loadToken) return;
      console.error("Failed to load file:", err);

      const status = err instanceof ApiError ? err.status : 0;
      const hint = status === 401
        ? "Your session has expired."
        : status === 404
          ? "This file does not exist, or it belongs to another account."
          : status === 0
            ? "Network error or timeout — check your connection and try again."
            : err.message;

      if (status === 401) {
        // api.js already dispatched api:unauthorized (modal opens); make the
        // page behind it say why instead of spinning.
        this._showSessionRequired();
        return;
      }

      this._showEditorEmpty(`Could not load this file. ${hint}`, "Load failed", "⚠");
      Toast.error(`Could not load file. ${hint}`);
    } finally {
      if (token === this._loadToken) this._loadingFile = null;
    }
  }

  /**
   * Poll a file whose analysis has not finished yet. The upload path runs
   * analysis synchronously, so this only matters for files left mid-run by a
   * dropped connection or a re-triggered analysis — the page must not present
   * that as either success or an endless spinner.
   */
  _pollAnalysis(fileId, token, attempt = 0) {
    if (token !== this._loadToken) return;
    if (attempt >= 20) {                       // ~60s of waiting
      this._setSidebarState("⏳", "Analysis not finished",
        "The analysis is still marked as in progress. Use ↺ Re-analyze to run it again.");
      return;
    }
    this._pollTimer = setTimeout(async () => {
      if (token !== this._loadToken) return;
      try {
        const fresh = await api.getFile(fileId);
        if (token !== this._loadToken) return;
        if (fresh.status === "complete" || fresh.status === "failed") {
          await this._loadFile(fileId);        // re-render the real outcome
        } else {
          this._pollAnalysis(fileId, token, attempt + 1);
        }
      } catch (err) {
        if (token !== this._loadToken) return;
        if (err instanceof ApiError && err.status === 401) {
          this._showSessionRequired();
          return;
        }
        console.warn("Analysis poll failed:", err);
        this._pollAnalysis(fileId, token, attempt + 1);
      }
    }, 3000);
  }

  _stopAnalysisPolling() {
    if (this._pollTimer) {
      clearTimeout(this._pollTimer);
      this._pollTimer = null;
    }
  }

  /**
   * Analysis finished badly. Show the server's own error message with a
   * retry, and keep the uploaded source reachable — never present a failed
   * analysis as a clean result.
   */
  _showAnalysisFailed(fileData) {
    const detail = fileData.error_message ||
      "The analyzer did not produce a result for this file.";
    this._setSidebarState("✕", "Analysis failed", detail);
    this._clearFileTabLoading("failed");
    Toast.error(`Analysis failed for ${fileData.filename}.`);

    const shown = this._showEditorState(`
      <div class="empty-state" style="flex:1; height:100%;">
        <div class="empty-state__icon">✕</div>
        <div class="empty-state__title">Analysis failed</div>
        <div class="empty-state__desc font-serif">${this._esc(detail)}</div>
        <div style="display:flex; gap:var(--space-3); margin-top:var(--space-4); flex-wrap:wrap; justify-content:center;">
          <button class="btn btn-primary" id="retry-analyze-btn" type="button">↺ Run analysis again</button>
          <button class="btn btn-secondary" id="show-source-btn" type="button">View source</button>
        </div>
      </div>`);
    if (!shown) return;

    document.getElementById("show-source-btn")?.addEventListener("click", () => {
      this._hideEditorState();
      this.editor.loadFile(fileData, this.sourceCode);
    });

    const retryBtn = document.getElementById("retry-analyze-btn");
    retryBtn?.addEventListener("click", async () => {
      if (retryBtn.disabled) return;                 // no duplicate submits
      retryBtn.disabled = true;
      retryBtn.textContent = "Analyzing…";
      try {
        await api.analyzeFile(fileData.id);
        Toast.info("Analysis restarted…");
        await this._loadFile(fileData.id);
      } catch (err) {
        const detail2 = err instanceof ApiError && err.status === 401
          ? "Your session has expired."
          : err.message;
        Toast.error(`Could not re-run analysis: ${detail2}`);
        retryBtn.disabled = false;
        retryBtn.textContent = "↺ Run analysis again";
      }
    });
  }

  /**
   * Java / C# compiler diagnostics need an optional analysis service. When
   * it is switched off or unreachable, say so next to the findings instead
   * of implying compiler-level results were produced.
   */
  _noteAnalyzerAvailability(fileData) {
    const note = document.getElementById("analyzer-note");
    const lang = String(fileData.language || "").toLowerCase();
    // Never carry the note over from a previous file — it names a specific
    // language's compiler, so showing it on a Python file would be wrong.
    if (note) note.hidden = true;
    if (lang !== "java" && lang !== "csharp") return;

    const render = (probe) => {
      if (!note) return;
      if (!probe || probe.unknown) { note.hidden = true; return; }
      const label = lang === "java" ? "Java compiler diagnostics" : "C# (Roslyn) diagnostics";
      if (probe.enabled === false) {
        note.hidden = false;
        note.textContent = `${label} are disabled on this server — the findings below come from the rule engine only.`;
      } else if (probe.up === false) {
        note.hidden = false;
        note.textContent = `${label} are unavailable right now — the findings below come from the rule engine only.`;
      } else {
        note.hidden = true;
      }
    };
    if (this._serviceProbe && this._serviceProbe !== "pending") {
      render(this._serviceProbe);
      return;
    }
    if (this._serviceProbe === "pending") return;

    this._serviceProbe = "pending";
    api.health({ services: "1" })
      .then((payload) => {
        const svc = payload?.microservices?.[lang === "java" ? "java" : "csharp"];
        const status = String(svc?.status || "").toLowerCase();
        this._serviceProbe = {
          enabled: typeof payload?.microservices_enabled === "boolean"
            ? payload.microservices_enabled : null,
          up: status ? !["unreachable", "error", "timeout", "down"].includes(status) : null,
          unknown: !status,
        };
        render(this._serviceProbe);
      })
      .catch(() => {
        // Unknown — show nothing rather than an unverified claim.
        this._serviceProbe = { unknown: true };
        render(this._serviceProbe);
      });
  }

  async _loadExplanation(vulnId) {
    if (this._explanationCache.has(vulnId)) {
      return this._explanationCache.get(vulnId);
    }
    try {
      const explanation = await api.getExplanation(vulnId);
      this._explanationCache.set(vulnId, explanation);
      return explanation;
    } catch (err) {
      console.warn("Could not load explanation:", err.message);
      return null;
    }
  }

  // ── Vulnerability List ─────────────────────────────────────────────────

  _renderVulnList() {
    const listEl = document.getElementById("vuln-list");
    if (!listEl) return;

    const vulns = this.fileData?.vulnerabilities || [];
    const order = { critical: 0, high: 1, medium: 2, low: 3, info: 4 };
    const filtered = vulns
      .filter(v => this.vulnFilter === "all" || v.severity === this.vulnFilter)
      .sort((a, b) => (order[a.severity] ?? 5) - (order[b.severity] ?? 5));

    if (filtered.length === 0) {
      listEl.innerHTML = `
        <div class="empty-state" style="padding: 3rem 1rem;">
          <div class="empty-state__icon">✓</div>
          <div class="empty-state__title">${vulns.length === 0 ? "No issues found" : "No matches"}</div>
          <div class="empty-state__desc font-serif">
            ${vulns.length === 0
              ? "This file looks clean for the selected filters."
              : "Try selecting a different severity filter."}
          </div>
        </div>`;
      return;
    }

    listEl.innerHTML = "";
    filtered.forEach((vuln, idx) => {
      const item = document.createElement("div");
      item.className = "vuln-list-item";
      if (vuln.id === this.activeVuln?.id) {
        item.classList.add("active", `active-${vuln.severity}`);
      }
      item.style.animationDelay = `${idx * 30}ms`;
      item.innerHTML = `
        <div class="vuln-list-item__top">
          <span class="vuln-dot vuln-dot-${vuln.severity}"></span>
          <span class="vuln-list-item__title">${this._esc(vuln.title)}</span>
          <span class="badge badge-${vuln.severity}" style="font-size:9px;">${vuln.severity}</span>
        </div>
        <div class="vuln-list-item__line">
          <span class="text-muted">Line ${vuln.line_start}${vuln.line_end && vuln.line_end !== vuln.line_start ? `–${vuln.line_end}` : ""}</span>
          ${vuln.rule_id ? `<span class="text-muted"> · ${this._esc(vuln.rule_id)}</span>` : ""}
          ${vuln.engine_source === "corroborated"
            ? `<span class="engine-badge engine-badge--corroborated" title="Static analysis and the AI review independently reported this">✓ AI</span>`
            : ""}
        </div>
      `;
      item.addEventListener("click", async () => {
        // Enrich first so the editor's inline annotation gets the
        // description (the list payload omits it).
        const full = await this._ensureVulnDetail(vuln);
        this.editor.selectVulnerability(full);
        this._onVulnSelected(full);
      });
      listEl.appendChild(item);
    });
  }

  // ── Vulnerability Selection ────────────────────────────────────────────

  /**
   * The file-detail payload's vulnerability list omits
   * description/recommendation/fixed_snippet (the export report handles
   * this the same way). Fetch the full record on demand so the inline
   * annotation and the Detail/Fix tabs have real content.
   */
  async _ensureVulnDetail(vuln) {
    if (!vuln || vuln.description !== undefined) return vuln;
    try {
      const full = await api.getVulnerability(vuln.id);
      if (full && full.description !== undefined) return full;
    } catch (err) {
      console.warn("Could not load vulnerability detail:", err);
    }
    return vuln;
  }

  async _onVulnSelected(vuln) {
    const full = await this._ensureVulnDetail(vuln);

    // The editor's line-click/keyboard path selects straight from the list
    // payload (no description) before the detail arrives — re-run the
    // selection once so the inline annotation shows it. The re-entrant
    // callback receives the enriched object (same reference), which
    // _ensureVulnDetail returns unchanged, so this runs at most once.
    if (full !== vuln) this.editor.selectVulnerability(full);

    vuln = full;
    this.activeVuln = vuln;

    // Update active state in list
    this.vulnSidebarEl.querySelectorAll(".vuln-list-item").forEach(item => {
      item.classList.remove("active", ...["critical","high","medium","low","info"].map(s => `active-${s}`));
    });
    const matchingItems = [...this.vulnSidebarEl.querySelectorAll(".vuln-list-item")]
      .filter(el => el.querySelector(".vuln-list-item__title")?.textContent === vuln.title);
    matchingItems.forEach(el => el.classList.add("active", `active-${vuln.severity}`));

    // Activate the Detail tab and render
    this.analysisPanelEl.querySelectorAll(".panel-tab").forEach(t => t.classList.remove("active"));
    this.analysisPanelEl.querySelector("[data-tab='detail']")?.classList.add("active");
    this._renderDetailTab(vuln);

    // Prefetch explanation in background
    this._loadExplanation(vuln.id);
  }

  // ── Panel Rendering ────────────────────────────────────────────────────

  _renderPanelTab(tabName) {
    // The AI tab is per-file, not per-finding — it must work even when
    // nothing is selected (including files with zero static findings).
    if (tabName === "ai") {
      this._renderAITab();
      return;
    }
    if (!this.activeVuln) return;
    switch (tabName) {
      case "detail": this._renderDetailTab(this.activeVuln); break;
      case "shap":   this._renderSHAPTab(this.activeVuln);  break;
      case "lime":   this._renderLIMETab(this.activeVuln);  break;
      case "fix":    this._renderFixTab(this.activeVuln);   break;
    }
  }

  _getPanelBody() {
    return document.getElementById("panel-body");
  }

  // ── AI review tab (local model — separate from static analysis) ───────

  /** Refresh file metadata after an AI review so engine badges update. */
  async _refreshFileData() {
    try {
      const fresh = await api.getFile(this.fileId);
      this.fileData = fresh;
      this._renderVulnList();
      if (this.activeVuln) {
        const updated = (fresh.vulnerabilities || [])
          .find(v => v.id === this.activeVuln.id);
        if (updated) this.activeVuln = { ...this.activeVuln, ...updated };
      }
    } catch (err) {
      console.warn("Could not refresh file data after AI review:", err);
    }
  }

  /**
   * Run an AI review for the current file.
   *
   * The server either returns real model findings or an honest failure
   * ("status":"failed" + reason). There is no path that invents results.
   */
  async _runAiReview() {
    if (this.aiRunning || !this.fileId) return;
    this.aiRunning = true;
    this._renderAITab();

    try {
      const result = await api.runAiReview(this.fileId);
      this.aiReview  = result;
      this.aiReviewFetched = true;
      this.aiRunning = false;

      const corroborated = result.merge?.counts?.corroborated || 0;
      Toast.success(
        `AI review complete — ${result.finding_count ?? (result.findings || []).length} suggestion(s)` +
        (corroborated ? `, ${corroborated} corroborated by static analysis.` : "."),
      );
      // Static findings may now carry the "✓ AI" badge.
      await this._refreshFileData();
    } catch (err) {
      // 400/502/503/504 from the server — render the failure, not guesses.
      this.aiRunning = false;
      this.aiReview = {
        status: "failed",
        error_message: (err.message || "AI review failed.").replace(/^\[\d+\]\s*/, ""),
        findings: [],
      };
      this.aiReviewFetched = true;
      Toast.error(`AI review failed — ${this.aiReview.error_message}`);
    }

    this._renderAITab();
  }

  async _renderAITab() {
    const body = this._getPanelBody();
    if (!body) return;

    if (this.aiRunning) {
      body.innerHTML = `
        <div class="xai-section">
          <div class="ai-header">
            <span class="panel-section__label" style="flex:0">AI Review</span>
            <span class="xai-method-badge" style="border-color:var(--amber-bright); color:var(--amber-bright);">local model</span>
          </div>
          <div class="empty-state" style="padding: 2.5rem 0;">
            <div class="spinner"></div>
            <div class="empty-state__title text-sm" style="margin-top:0.5rem;">Reviewing with the local model…</div>
            <div class="empty-state__desc font-serif" style="font-size:12px;">
              CPU inference usually takes 20–90 seconds per file. Static analysis results stay visible meanwhile.
            </div>
          </div>
        </div>`;
      return;
    }

    // Load the stored review once per file.
    if (!this.aiReviewFetched) {
      body.innerHTML = `
        <div class="empty-state" style="padding: 2rem 0;">
          <div class="spinner spinner--sm"></div>
        </div>`;
      try {
        this.aiReview = await api.getAiReview(this.fileId);
      } catch (err) {
        // 404 = never run; anything else = surface it as a failure.
        this.aiReview = err.status === 404 ? null : {
          status: "failed",
          error_message: (err.message || "Could not load the AI review.").replace(/^\[\d+\]\s*/, ""),
          findings: [],
        };
      }
      this.aiReviewFetched = true;
      if (!this._getPanelBody()) return;   // tab switched away
    }

    const review = this.aiReview;

    if (!review) {
      // ── Idle: never run ──
      body.innerHTML = `
        <div class="xai-section animate-fade-in">
          <div class="ai-header">
            <span class="panel-section__label" style="flex:0">AI Review</span>
            <span class="xai-method-badge" style="border-color:var(--amber-bright); color:var(--amber-bright);">local model</span>
          </div>
          <div class="panel-section">
            <p class="vuln-description font-serif" style="font-size:12.5px;">
              Run a second opinion from the local AI model over this file.
              Findings are <strong>suggestions</strong>, shown separately from the
              deterministic rules; where both agree the static finding is marked
              <em>✓ AI</em>. Nothing is sent to the internet — inference runs on
              this machine.
            </p>
          </div>
          <div class="panel-section">
            <button class="btn btn-primary w-full" id="ai-run-btn">Run AI review</button>
          </div>
        </div>`;
      body.querySelector("#ai-run-btn")?.addEventListener("click", () => this._runAiReview());
      return;
    }

    if (review.status === "failed") {
      // ── Failure: honest error, no fabricated findings ──
      body.innerHTML = `
        <div class="xai-section animate-fade-in">
          <div class="ai-header">
            <span class="panel-section__label" style="flex:0">AI Review</span>
            <span class="xai-method-badge" style="border-color:var(--sev-critical); color:var(--sev-critical);">failed</span>
          </div>
          <div class="ai-error" role="alert">
            <div class="ai-error__title">AI review could not run</div>
            <div class="ai-error__msg">${this._esc(review.error_message || "Unknown error.")}</div>
            <div class="ai-error__note font-serif">
              The deterministic analysis above is unaffected — its findings are
              shown regardless of the AI engine's availability.
            </div>
          </div>
          <div class="panel-section">
            <button class="btn btn-secondary w-full" id="ai-run-btn">Try again</button>
          </div>
        </div>`;
      body.querySelector("#ai-run-btn")?.addEventListener("click", () => this._runAiReview());
      return;
    }

    // ── Success: render the model's suggestions ──
    const findings   = review.findings || [];
    const merge      = review.merge || null;
    const aiLabels   = merge?.ai_labels || {};
    const counts     = merge?.counts || null;
    const order      = { critical: 0, high: 1, medium: 2, low: 3, info: 4 };
    const sorted     = findings
      .map((f, i) => ({ f, i }))
      .sort((a, b) => (order[a.f.severity] ?? 5) - (order[b.f.severity] ?? 5));

    const findingHtml = sorted.map(({ f, i }) => {
      const label = aiLabels[String(i)] || aiLabels[i] || "ai";
      const corroborated = label === "corroborated";
      const conf = Math.round((f.confidence ?? 0) * 100);
      return `
        <div class="ai-finding animate-fade-up">
          <div class="ai-finding__top">
            <span class="vuln-dot vuln-dot-${f.severity}"></span>
            <span class="ai-finding__title">${this._esc(f.title)}</span>
            <span class="badge badge-${f.severity}" style="font-size:9px;">${f.severity}</span>
          </div>
          <div class="ai-finding__badges">
            <span class="engine-badge ${corroborated ? "engine-badge--corroborated" : "engine-badge--ai"}">
              ${corroborated ? "✓ Corroborated by static analysis" : "AI suggestion · unverified"}
            </span>
            ${f.line_start ? `<span class="text-muted" style="font-size:10px;">Line ${f.line_start}</span>` : ""}
            <span class="text-muted" style="font-size:10px;">confidence ${conf}%</span>
          </div>
          <p class="ai-finding__desc font-serif">${this._esc(f.description || "")}</p>
          ${f.evidence ? `<pre class="ai-finding__evidence"><code>${this._esc(f.evidence)}</code></pre>` : ""}
          ${f.suggested_correction ? `
            <div class="recommendation-block">
              <div class="recommendation-block__label">✓ Suggested fix</div>
              <div class="recommendation-block__text">${this._esc(f.suggested_correction)}</div>
            </div>` : ""}
          ${f.uncertainty ? `
            <div class="ai-finding__uncertainty">⚠ ${this._esc(f.uncertainty)}</div>` : ""}
        </div>`;
    }).join("");

    body.innerHTML = `
      <div class="xai-section animate-fade-in">
        <div class="ai-header">
          <span class="panel-section__label" style="flex:0">AI Review</span>
          <span class="xai-method-badge" style="border-color:var(--amber-bright); color:var(--amber-bright);">${this._esc(review.model || "local model")}</span>
        </div>

        <div class="ai-summary">
          <span>${findings.length} suggestion(s)</span>
          ${counts ? `<span>${counts.corroborated} corroborated</span>` : ""}
          <span>${Math.round((review.duration_ms || 0) / 1000)}s</span>
          ${review.source_truncated
            ? `<span class="ai-summary__warn" title="The file exceeded the configured limit, so the model only saw the first part of it">partial file reviewed</span>`
            : ""}
        </div>

        ${findings.length === 0 ? `
          <div class="empty-state" style="padding: 2rem 0;">
            <div class="empty-state__icon">✓</div>
            <div class="empty-state__title text-sm">No suggestions from the model</div>
            <div class="empty-state__desc font-serif" style="font-size:12px;">
              The model reviewed this file and reported nothing notable. This is
              not a guarantee the file is clean — the rules above still apply.
            </div>
          </div>` : findingHtml}

        <div class="panel-section" style="margin-top: var(--space-3);">
          <button class="btn btn-ghost btn-sm w-full" id="ai-run-btn">Re-run AI review</button>
        </div>
      </div>`;

    body.querySelector("#ai-run-btn")?.addEventListener("click", () => this._runAiReview());
  }

  _renderDetailTab(vuln) {
    const body = this._getPanelBody();
    if (!body) return;

    const confPct = Math.round((vuln.confidence_score || 0) * 100);
    body.innerHTML = `
      <div class="vuln-detail-card animate-fade-up">
        <div class="vuln-detail-card__header">
          <div class="vuln-detail-card__top">
            <div class="vuln-detail-card__title">${this._esc(vuln.title)}</div>
            <span class="badge badge-${vuln.severity}">${vuln.severity}</span>
          </div>
          <div class="vuln-detail-card__meta">
            <span class="vuln-meta-item">
              <span class="meta-icon">📍</span> Line ${vuln.line_start}${vuln.line_end && vuln.line_end !== vuln.line_start ? `–${vuln.line_end}` : ""}
            </span>
            <span class="vuln-meta-item">
              <span class="meta-icon">📁</span> ${this._esc(vuln.category || "security")}
            </span>
            ${vuln.rule_id ? `<span class="vuln-meta-item"><span class="meta-icon">🔖</span>${this._esc(vuln.rule_id)}</span>` : ""}
          </div>
        </div>

        <div class="vuln-detail-card__body">

          <div class="panel-section">
            <div class="panel-section__label">Description</div>
            <p class="vuln-description font-serif">${this._esc(vuln.description || "Description unavailable.")}</p>
          </div>

          <div class="panel-section">
            <div class="panel-section__label">Confidence</div>
            <div class="confidence-meter">
              <div class="confidence-meter__label">
                <span>Model confidence</span>
                <span style="color: var(--amber-bright); font-weight: 500;">${confPct}%</span>
              </div>
              <div class="confidence-meter__bar">
                <div class="confidence-meter__fill" style="width: ${confPct}%;"></div>
              </div>
            </div>
          </div>

          ${(vuln.cwe_id || vuln.owasp_category) ? `
          <div class="panel-section">
            <div class="panel-section__label">References</div>
            <div class="ref-pills">
              ${vuln.cwe_id ? `<span class="ref-pill ref-pill--cwe">⚠ ${this._esc(vuln.cwe_id)}</span>` : ""}
              ${vuln.owasp_category ? `<span class="ref-pill ref-pill--owasp">🛡 ${this._esc(vuln.owasp_category)}</span>` : ""}
            </div>
          </div>` : ""}

          ${vuln.recommendation ? `
          <div class="panel-section">
            <div class="panel-section__label">Recommendation</div>
            <div class="recommendation-block">
              <div class="recommendation-block__label">✓ How to fix</div>
              <div class="recommendation-block__text">${this._esc(vuln.recommendation)}</div>
            </div>
          </div>` : ""}

          <div class="panel-section" style="margin-top: auto; padding-top: var(--space-2);">
            <button class="btn btn-secondary w-full" id="view-shap-btn">
              View SHAP Explanation →
            </button>
          </div>

        </div>
      </div>
    `;

    // Animate confidence bar after DOM render
    requestAnimationFrame(() => {
      const fill = body.querySelector(".confidence-meter__fill");
      if (fill) fill.style.width = `${confPct}%`;
    });

    // SHAP button
    body.querySelector("#view-shap-btn")?.addEventListener("click", () => {
      this.analysisPanelEl.querySelectorAll(".panel-tab").forEach(t => t.classList.remove("active"));
      this.analysisPanelEl.querySelector("[data-tab='shap']")?.classList.add("active");
      this._renderSHAPTab(this.activeVuln);
    });
  }

  async _renderSHAPTab(vuln) {
    const body = this._getPanelBody();
    if (!body) return;

    body.innerHTML = `
      <div class="xai-section">
        <div class="xai-header">
          <span class="panel-section__label" style="flex:0">Explainability</span>
          <span class="xai-method-badge">SHAP</span>
        </div>
        <div class="empty-state" style="padding: 2rem 0;">
          <div class="spinner"></div>
          <div class="empty-state__title text-sm" style="margin-top:0.5rem;">Loading explanation…</div>
        </div>
      </div>
    `;

    let explanation;
    try {
      explanation = await this._loadExplanation(vuln.id);
    } catch (err) {
      body.innerHTML = `<div class="empty-state"><div class="empty-state__icon">⚠</div><div class="empty-state__title">Explanation unavailable</div></div>`;
      return;
    }

    if (!explanation) {
      body.innerHTML = `<div class="empty-state"><div class="empty-state__icon">📊</div><div class="empty-state__title">No explanation generated</div><div class="empty-state__desc font-serif">Run analysis first to generate XAI explanations.</div></div>`;
      return;
    }

    const expData = explanation.explanation_data;

    body.innerHTML = `
      <div class="xai-section animate-fade-in">
        <div class="xai-header">
          <span class="panel-section__label" style="flex:0">Explainability</span>
          <span class="xai-method-badge">SHAP</span>
        </div>

        ${explanation.summary ? `
        <div class="panel-section">
          <div class="panel-section__label">Why was this flagged?</div>
          <div class="xai-summary">${this._esc(explanation.summary)}</div>
        </div>` : ""}

        <div class="panel-section">
          <div class="panel-section__label">Feature Importance</div>
          <canvas id="shap-canvas" style="border-radius: var(--radius-md);"></canvas>
        </div>

        ${explanation.top_feature_name ? `
        <div class="panel-section">
          <div class="panel-section__label">Top Contributing Factor</div>
          <div style="background: var(--bg-raised); border: 1px solid var(--border-default); border-radius: var(--radius-md); padding: var(--space-3) var(--space-4);">
            <div style="font-size: var(--text-xs); color: var(--text-muted); margin-bottom: 4px;">Highest SHAP value</div>
            <div style="font-family: var(--font-code); font-size: var(--text-sm); color: var(--amber-bright);">
              ${this._esc(explanation.top_feature_name)}
            </div>
            <div style="font-size: var(--text-xs); color: var(--text-muted); margin-top: 4px;">
              Importance: +${(explanation.top_feature_importance || 0).toFixed(3)}
            </div>
          </div>
        </div>` : ""}
      </div>
    `;

    // Destroy previous chart
    if (this.activeChart) {
      this.activeChart.destroy();
      this.activeChart = null;
    }

    // Render SHAP chart on canvas
    const canvas = body.querySelector("#shap-canvas");
    if (canvas && expData) {
      const { SHAPChart } = await import("./shap_chart.js");
      this.activeChart = new SHAPChart(canvas, expData);
      this.activeChart.render();
    }
  }

  async _renderLIMETab(vuln) {
    const body = this._getPanelBody();
    if (!body) return;

    body.innerHTML = `<div class="xai-section"><div class="xai-header"><span class="panel-section__label" style="flex:0">Explainability</span><span class="xai-method-badge" style="border-color:var(--sev-info); color:var(--sev-info); background:var(--sev-info-bg);">LIME</span></div><div class="empty-state" style="padding:2rem 0;"><div class="spinner"></div></div></div>`;

    let explanation;
    try {
      explanation = await this._loadExplanation(vuln.id);
    } catch { explanation = null; }

    if (!explanation) {
      body.innerHTML = `<div class="empty-state"><div class="empty-state__icon">📊</div><div class="empty-state__title">No LIME data</div><div class="empty-state__desc font-serif">LIME explanation not available for this finding.</div></div>`;
      return;
    }

    // Prefer the server-generated LIME data (explanation_data.lime).
    // Older records may not have it — fall back to a deterministic
    // derivation from the SHAP values (no Math.random: the same finding
    // always renders identical weights).
    const shapData = explanation.explanation_data || {};
    const limeData = shapData.lime || {
      method: "lime",
      prediction_proba: [1 - (shapData.prediction || 0.5), shapData.prediction || 0.5],
      intercept: shapData.base_value || 0.3,
      features: (shapData.features || []).map(f => ({
        name: f.name,
        weight: Math.round(f.shap_value * 0.9 * 10000) / 10000,
        display: f.display,
      })),
    };

    body.innerHTML = `
      <div class="xai-section animate-fade-in">
        <div class="xai-header">
          <span class="panel-section__label" style="flex:0">Explainability</span>
          <span class="xai-method-badge" style="border-color:var(--sev-info); color:var(--sev-info); background:var(--sev-info-bg);">LIME</span>
        </div>
        <div class="panel-section">
          <div class="panel-section__label">Local Feature Weights</div>
          <canvas id="lime-canvas" style="border-radius: var(--radius-md);"></canvas>
        </div>
        <div class="panel-section">
          <div class="panel-section__label">About LIME</div>
          <p class="vuln-description font-serif" style="font-size:12px;">
            LIME-style local weights approximate how each feature contributes to
            <em>this individual decision</em>. (In CodeLens these weights are
            generated from the same rule-weight model as the SHAP tab with
            LIME-style local jitter — illustrative, not a fitted surrogate model.)
          </p>
        </div>
      </div>
    `;

    if (this.activeChart) { this.activeChart.destroy(); this.activeChart = null; }
    const canvas = body.querySelector("#lime-canvas");
    if (canvas) {
      const { LIMEChart } = await import("./shap_chart.js");
      this.activeChart = new LIMEChart(canvas, limeData);
      this.activeChart.render();
    }
  }

  _renderFixTab(vuln) {
    const body = this._getPanelBody();
    if (!body) return;

    const hasSnippets = vuln.code_snippet || vuln.fixed_snippet;

    body.innerHTML = `
      <div class="panel-section animate-fade-up">
        <div class="panel-section__label">Recommendation</div>
        <div class="recommendation-block">
          <div class="recommendation-block__label">✓ How to fix</div>
          <div class="recommendation-block__text">${vuln.recommendation ? this._esc(vuln.recommendation) : "No specific recommendation available."}</div>
        </div>
      </div>

      ${hasSnippets ? `
      <div class="panel-section">
        <div class="panel-section__label">Code Diff</div>
        <div class="code-diff">
          <div class="code-diff__header">
            <span class="code-diff__tab active" data-diff-tab="before">Before</span>
            <span class="code-diff__tab" data-diff-tab="after">After</span>
            <span class="code-diff__tab" data-diff-tab="diff">Diff</span>
          </div>
          <div class="code-diff__body" id="diff-body">
            <span class="diff-line-removed">${this._esc(vuln.code_snippet || "")}</span>
          </div>
        </div>
      </div>` : ""}

      ${vuln.cwe_id ? `
      <div class="panel-section">
        <div class="panel-section__label">External References</div>
        <div class="ref-pills">
          <a href="https://cwe.mitre.org/data/definitions/${vuln.cwe_id.replace("CWE-","")}.html"
             target="_blank" rel="noopener" class="ref-pill ref-pill--cwe">
            ⚠ ${this._esc(vuln.cwe_id)} ↗
          </a>
          ${vuln.owasp_category ? `<span class="ref-pill ref-pill--owasp">🛡 ${this._esc(vuln.owasp_category)}</span>` : ""}
        </div>
      </div>` : ""}
    `;

    // Diff tab switching
    body.querySelectorAll("[data-diff-tab]").forEach(tab => {
      tab.addEventListener("click", () => {
        body.querySelectorAll("[data-diff-tab]").forEach(t => t.classList.remove("active"));
        tab.classList.add("active");
        const diffBody = body.querySelector("#diff-body");
        const tabName  = tab.dataset.diffTab;
        if (!diffBody) return;
        if (tabName === "before") {
          diffBody.innerHTML = `<span class="diff-line-removed">${this._esc(vuln.code_snippet || "—")}</span>`;
        } else if (tabName === "after") {
          diffBody.innerHTML = `<span class="diff-line-added">${this._esc(vuln.fixed_snippet || "—")}</span>`;
        } else {
          // Show unified diff
          const removed = (vuln.code_snippet || "").split("\n");
          const added   = (vuln.fixed_snippet || "").split("\n");
          const html = [
            ...removed.map(l => `<span class="diff-line-removed">${this._esc(l)}</span>`),
            ...added.map(l   => `<span class="diff-line-added">${this._esc(l)}</span>`),
          ].join("");
          diffBody.innerHTML = html || "—";
        }
      });
    });
  }

  // ── Panel Tab Navigation ──────────────────────────────────────────────

  _prevPanelTab() {
    const tabs = [...this.analysisPanelEl.querySelectorAll(".panel-tab")];
    const cur  = tabs.findIndex(t => t.classList.contains("active"));
    const prev = (cur - 1 + tabs.length) % tabs.length;
    tabs[prev].click();
  }

  _nextPanelTab() {
    const tabs = [...this.analysisPanelEl.querySelectorAll(".panel-tab")];
    const cur  = tabs.findIndex(t => t.classList.contains("active"));
    const next = (cur + 1) % tabs.length;
    tabs[next].click();
  }

  // ── PDF Export (print-to-PDF) ─────────────────────────────────────────

  /**
   * Builds a standalone report DOM node (#print-report), shows only it via
   * the body.printing class + @media print CSS, then opens the browser
   * print dialog — from which the user picks "Save as PDF".
   * Cleans up the node after the print dialog closes (afterprint).
   */
  async exportReport() {
    const data = this.fileData;
    if (!data) {
      Toast.warning("No file loaded — nothing to export.");
      return;
    }

    const btn = document.getElementById("export-btn");
    if (btn) { btn.disabled = true; btn.textContent = "⬇ Preparing…"; }

    try {
      const vulns = data.vulnerabilities || [];

      // The list payload omits description/recommendation. For small reports
      // fetch full details so the PDF is complete; the 15-finding cap keeps
      // us well under the anon API throttle (60 req/min).
      const details = new Map();
      if (vulns.length > 0 && vulns.length <= 15) {
        const fetched = await Promise.all(
          vulns.map(v => api.getVulnerability(v.id).catch(() => null)),
        );
        fetched.forEach(f => { if (f && f.id) details.set(f.id, f); });
      }

      const sevOrder = ["critical", "high", "medium", "low", "info"];
      const sevColor = {
        critical: "#f85149", high: "#db6d28", medium: "#d29922",
        low: "#58a6ff", info: "#8b949e",
      };
      const counts = {};
      sevOrder.forEach(s => { counts[s] = vulns.filter(v => v.severity === s).length; });

      const pct = data.risk_score != null ? Math.round(data.risk_score * 100) : null;
      const esc = s => this._esc(s);

      const sorted = [...vulns].sort((a, b) =>
        (sevOrder.indexOf(a.severity) - sevOrder.indexOf(b.severity)) ||
        ((a.line_start || 0) - (b.line_start || 0)),
      );

      const rows = sorted.map(v => {
        const full = details.get(v.id);
        const sev  = sevColor[v.severity] || "#8b949e";
        const detailHtml = full
          ? `<p class="r-desc">${esc(full.description)}</p>` +
            (full.recommendation
              ? `<p class="r-rec"><strong>Recommendation:</strong> ${esc(full.recommendation)}</p>`
              : "")
          : "";
        return `
          <div class="r-item">
            <div class="r-item__head">
              <span class="r-sev" style="background:${sev}">${esc((v.severity || "").toUpperCase())}</span>
              <strong>${esc(v.title)}</strong>
              <span class="r-meta">line ${esc(v.line_start)}${v.line_end ? "–" + esc(v.line_end) : ""} · ${esc(v.rule_id || "")}${v.cwe_id ? " · " + esc(v.cwe_id) : ""}</span>
            </div>
            ${detailHtml}
          </div>`;
      }).join("");

      const summaryRows = sevOrder
        .filter(s => counts[s] > 0)
        .map(s => `<tr><td><span class="r-sev" style="background:${sevColor[s]}">${s.toUpperCase()}</span></td><td>${counts[s]}</td></tr>`)
        .join("") || `<tr><td colspan="2">No findings — clean file.</td></tr>`;

      const html = `
        <div style="font-family:Georgia,'Times New Roman',serif; color:#111; padding:24px; max-width:800px; margin:0 auto;">
          <div style="border-bottom:3px solid #111; padding-bottom:12px; margin-bottom:16px;">
            <div style="font-size:11px; letter-spacing:2px; text-transform:uppercase; color:#555;">CodeLens — AI Code Review Assistant</div>
            <h1 style="font-size:24px; margin:6px 0 4px;">Analysis Report</h1>
            <div style="font-size:13px; color:#333;">
              <strong>File:</strong> ${esc(data.filename)} &nbsp;·&nbsp;
              <strong>Language:</strong> ${esc(data.language)} &nbsp;·&nbsp;
              <strong>Status:</strong> ${esc(data.status)}<br/>
              <strong>Generated:</strong> ${esc(new Date().toLocaleString())}
            </div>
          </div>

          <table style="width:100%; border-collapse:collapse; margin-bottom:18px; font-size:13px;">
            <tr>
              <td style="border:1px solid #ccc; padding:8px; width:33%;">
                <div style="font-size:11px; text-transform:uppercase; color:#555;">Risk Score</div>
                <div style="font-size:22px; font-weight:bold;">${pct != null ? pct + "%" : "—"}</div>
              </td>
              <td style="border:1px solid #ccc; padding:8px; width:33%;">
                <div style="font-size:11px; text-transform:uppercase; color:#555;">Total Findings</div>
                <div style="font-size:22px; font-weight:bold;">${vulns.length}</div>
              </td>
              <td style="border:1px solid #ccc; padding:8px; width:34%;">
                <div style="font-size:11px; text-transform:uppercase; color:#555;">By Severity</div>
                ${sevOrder.filter(s => counts[s]).map(s =>
                  `<span style="color:${sevColor[s]}; font-weight:bold;">${counts[s]}</span> ${s} `
                ).join("· ") || "—"}
              </td>
            </tr>
          </table>

          <h2 style="font-size:16px; margin:18px 0 8px;">Severity Summary</h2>
          <table style="width:100%; border-collapse:collapse; font-size:13px; margin-bottom:18px;">
            <thead>
              <tr style="background:#f0f0f0;">
                <th style="border:1px solid #ccc; padding:6px; text-align:left;">Severity</th>
                <th style="border:1px solid #ccc; padding:6px; text-align:left;">Count</th>
              </tr>
            </thead>
            <tbody>${summaryRows}</tbody>
          </table>

          <h2 style="font-size:16px; margin:18px 0 8px;">Findings${details.size < vulns.length && vulns.length ? " (summary only — full descriptions are included for reports of ≤15 findings)" : ""}</h2>
          ${rows || `<p style="font-size:13px; color:#555;">No findings.</p>`}

          <div style="margin-top:24px; padding-top:10px; border-top:1px solid #ccc; font-size:11px; color:#777;">
            Generated by CodeLens. Explanations are illustrative attributions from a rule-weight model.
            Exports via the browser print dialog — choose "Save as PDF".
          </div>
        </div>`;

      // Inject (or refresh) the print-only report node
      let reportEl = document.getElementById("print-report");
      if (!reportEl) {
        reportEl = document.createElement("div");
        reportEl.id = "print-report";
        document.body.appendChild(reportEl);
      }
      reportEl.innerHTML = html;

      // Hide the app, print only the report, then clean up
      const cleanup = () => {
        document.body.classList.remove("printing");
        reportEl.remove();
        window.removeEventListener("afterprint", cleanup);
      };
      window.addEventListener("afterprint", cleanup);
      document.body.classList.add("printing");
      window.print();

    } catch (err) {
      console.error("Export failed:", err);
      document.body.classList.remove("printing");
      Toast.error(`Export failed: ${err.message}`);
    } finally {
      if (btn) { btn.disabled = false; btn.textContent = "⬇ Export"; }
    }
  }

  // ── Utilities ─────────────────────────────────────────────────────────

  _showEditorEmpty(message, title = "No file loaded", icon = "📂") {
    if (!this._showEditorState(`
      <div class="empty-state" style="flex:1; height:100%;">
        <div class="empty-state__icon">${icon}</div>
        <div class="empty-state__title">${this._esc(title)}</div>
        <div class="empty-state__desc font-serif">${this._esc(message)}</div>
        <a href="/" class="btn btn-secondary" style="margin-top:1rem;">← Back to Dashboard</a>
      </div>
    `) && this.editorContainerEl) {
      // Layout exists but the editor layer does not (init failure path).
      this.editorContainerEl.innerHTML = `
        <div class="empty-state" style="flex:1; height:100%;">
          <div class="empty-state__icon">${icon}</div>
          <div class="empty-state__title">${this._esc(title)}</div>
          <div class="empty-state__desc font-serif">${this._esc(message)}</div>
          <a href="/" class="btn btn-secondary" style="margin-top:1rem;">← Back to Dashboard</a>
        </div>
      `;
    }
    // The left pane used to keep its spinner after every failure — that is
    // the "stuck loading" symptom. A terminal state clears all of them.
    this._setSidebarState(icon, title, message);
    this._clearFileTabLoading();
  }

  _riskColor(score) {
    if (score == null) return "info";
    if (score >= 0.7)  return "critical";
    if (score >= 0.4)  return "high";
    if (score >= 0.1)  return "medium";
    return "low";
  }

  _createElement(tag, className) {
    const el = document.createElement(tag);
    if (className) el.className = className;
    return el;
  }

  /** Safe HTML escape for user-provided content */
  _esc(str) {
    return String(str || "")
      .replace(/&/g, "&amp;")
      .replace(/</g, "&lt;")
      .replace(/>/g, "&gt;")
      .replace(/"/g, "&quot;")
      .replace(/'/g, "&#39;");
  }
}


// ─── Entry Point ─────────────────────────────────────────────────────────────

const reviewPage = new ReviewPage();
// Exposed so review.html's topbar controls (Export) can call into it.
window.reviewPage = reviewPage;
reviewPage.init().catch(err => {
  console.error("ReviewPage failed to initialize:", err);
});
