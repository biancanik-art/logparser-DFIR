"use strict";

const assert = require("node:assert/strict");
const fs = require("node:fs");
const path = require("node:path");
const test = require("node:test");
const vm = require("node:vm");

const APP_PATH = path.resolve(__dirname, "..", "app.js");
const APP_SOURCE = fs.readFileSync(APP_PATH, "utf8");

class FakeClassList {
  constructor(element) {
    this.element = element;
  }

  add(...names) {
    names.forEach((name) => this.element._classes.add(name));
  }

  remove(...names) {
    names.forEach((name) => this.element._classes.delete(name));
  }

  contains(name) {
    return this.element._classes.has(name);
  }

  toggle(name, force) {
    if (force === true) {
      this.add(name);
      return true;
    }
    if (force === false) {
      this.remove(name);
      return false;
    }
    if (this.contains(name)) {
      this.remove(name);
      return false;
    }
    this.add(name);
    return true;
  }
}

class FakeElement {
  constructor(tagName = "div", id = "") {
    this.tagName = tagName.toUpperCase();
    this.id = id;
    this._classes = new Set();
    this.classList = new FakeClassList(this);
    this._innerHTML = "";
    this.textContent = "";
    this.value = "";
    this.disabled = false;
    this.open = false;
    this.title = "";
    this.style = {};
    this.dataset = {};
    this.attributes = new Map();
    this.children = [];
    this.parentElement = null;
    this.isConnected = true;
    this.listeners = new Map();
    if (this.tagName === "TEMPLATE") {
      this.content = new FakeElement("fragment");
    }
  }

  get className() {
    return [...this._classes].join(" ");
  }

  set className(value) {
    this._classes = new Set(String(value || "").split(/\s+/).filter(Boolean));
  }

  get innerHTML() {
    return this._innerHTML;
  }

  set innerHTML(value) {
    this._innerHTML = String(value);
    this.children = [];
  }

  get firstElementChild() {
    return this.children[0] || null;
  }

  setAttribute(name, value) {
    this.attributes.set(name, String(value));
  }

  removeAttribute(name) {
    this.attributes.delete(name);
  }

  addEventListener(type, listener) {
    const listeners = this.listeners.get(type) || [];
    listeners.push(listener);
    this.listeners.set(type, listeners);
  }

  dispatchEvent(event) {
    event.target = event.target || this;
    for (const listener of this.listeners.get(event.type) || []) {
      listener.call(this, event);
    }
    return true;
  }

  appendChild(child) {
    if (child == null) return child;
    child.parentElement = this;
    child.isConnected = this.isConnected;
    this.children.push(child);
    return child;
  }

  append(...children) {
    children.forEach((child) => this.appendChild(child));
  }

  cloneNode(deep = false) {
    const clone = new FakeElement(this.tagName, this.id);
    clone.className = this.className;
    clone.textContent = this.textContent;
    clone.value = this.value;
    clone.disabled = this.disabled;
    clone._innerHTML = this._innerHTML;
    if (deep) this.children.forEach((child) => clone.appendChild(child.cloneNode(true)));
    return clone;
  }

  querySelector(selector) {
    return this.querySelectorAll(selector)[0] || null;
  }

  querySelectorAll(selector) {
    const matches = [];
    const visit = (element) => {
      for (const child of element.children) {
        const matchesClass = selector.startsWith(".") && child.classList.contains(selector.slice(1));
        const matchesId = selector.startsWith("#") && child.id === selector.slice(1);
        const matchesTag = !selector.startsWith(".") && !selector.startsWith("#") &&
          child.tagName.toLowerCase() === selector.toLowerCase();
        if (matchesClass || matchesId || matchesTag) matches.push(child);
        visit(child);
      }
    };
    visit(this);
    return matches;
  }
}

class FakeDocument {
  constructor() {
    this.elements = new Map();
  }

  getElementById(id) {
    if (!this.elements.has(id)) {
      const tagName = id === "filter-row-template" ? "template" : "div";
      this.elements.set(id, new FakeElement(tagName, id));
    }
    return this.elements.get(id);
  }

  createElement(tagName) {
    return new FakeElement(tagName);
  }

  querySelector(selector) {
    return this.querySelectorAll(selector)[0] || null;
  }

  querySelectorAll(selector) {
    const matches = [];
    for (const el of this.elements.values()) {
      matches.push(...el.querySelectorAll(selector));
    }
    return matches;
  }

  addEventListener() {}
  removeEventListener() {}
}

class FakeTabulatorColumn {
  constructor(visible) {
    this.visible = visible;
  }

  show() {
    this.visible = true;
  }

  hide() {
    this.visible = false;
  }

  isVisible() {
    return this.visible;
  }
}

class FakeTabulator {
  constructor(_selector, options) {
    this.data = [...(options.data || [])];
    this.destroyed = false;
    this.columns = new Map(
      (options.columns || []).map((column) => [
        column.field,
        new FakeTabulatorColumn(column.visible !== false),
      ])
    );
  }

  on(eventName, listener) {
    if (eventName === "tableBuilt") {
      queueMicrotask(() => {
        if (!this.destroyed) listener();
      });
    }
  }

  async replaceData(rows) {
    this.data = [...rows];
  }

  getData() {
    return this.data;
  }

  getDataCount() {
    return this.data.length;
  }

  getColumn(field) {
    return this.columns.get(field) || null;
  }

  getColumns() {
    return Array.from(this.columns.entries()).map(([field, col]) => ({
      getField: () => field,
      getElement: () => null,
      isVisible: () => col.isVisible(),
    }));
  }

  setColumns(columns) {
    this.columns = new Map(
      (columns || []).map((column) => [
        column.field,
        new FakeTabulatorColumn(column.visible !== false),
      ])
    );
  }

  getSelectedData() {
    return [];
  }

  destroy() {
    this.destroyed = true;
  }
}

const BASELINE_ROW = { row_num: 1, commandline: "cmd.exe /c echo baseline" };
const EVIDENCE_ROW = {
  row_num: 9,
  commandline: "powershell.exe -enc AAAA",
  __aiMatch: ["CommandLine contains powershell"],
};
const EXACT_ROW = {
  row_num: 10,
  commandline: "powershell.exe exact lexical match",
  __aiMatch: ["Exact match for powershell"],
};
const SEMANTIC_ROW = {
  row_num: 11,
  commandline: "encoded script interpreter activity",
  __aiMatch: ["Semantically similar to PowerShell activity"],
};
const REPLACEMENT_ROW = {
  row_num: 12,
  commandline: "rundll32.exe javascript:replacement",
  __aiMatch: ["CommandLine contains rundll32"],
};
const NORMAL_FILTER_ROW = {
  row_num: 13,
  commandline: "ordinary table filter result",
};

function page(rows) {
  return { rows, nextCursor: null, hasMore: false };
}

function validAiPreview(overrides = {}) {
  return {
    intentToken: '{"intent":"rawEvidenceSearch","terms":["powershell"]}',
    previewText: "Search every imported row for PowerShell evidence.",
    needsClarification: false,
    clarificationMessage: null,
    aiAssisted: true,
    auditId: 7,
    reviewStatus: "unreviewed",
    validationStatus: "validated",
    querySpec: {
      search: "powershell",
      filters: [],
      expression: null,
      sort: null,
      cursor: null,
      limit: 300,
    },
    matchExplanation: ["Any searchable column contains powershell."],
    ...overrides,
  };
}

function clarificationPreview() {
  return {
    intentToken: '{"intent":"unknown"}',
    previewText: "No evidence search was run.",
    needsClarification: true,
    clarificationMessage: "Say which activity, account, host, or value to find.",
    aiAssisted: false,
    auditId: null,
    reviewStatus: "not_applicable",
    validationStatus: null,
    querySpec: null,
    matchExplanation: [],
  };
}

function deterministicPreview() {
  return {
    intentToken: '{"intent":"rawEvidenceSearch","terms":["powershell"]}',
    previewText: "Search every imported row for PowerShell evidence.",
    needsClarification: false,
    clarificationMessage: null,
    aiAssisted: false,
    auditId: null,
    reviewStatus: "not_applicable",
    validationStatus: null,
    querySpec: {
      search: "powershell",
      filters: [],
      expression: null,
      sort: null,
      cursor: null,
      limit: 300,
    },
    matchExplanation: ["Any searchable column contains powershell."],
  };
}

function semanticAppliedPreview() {
  return validAiPreview({
    intentToken: '{"intent":"semanticEvidenceSearch","terms":["powershell"]}',
    auditId: 8,
    semanticStatus: "applied",
    querySpec: {
      search: null,
      filters: [],
      expression: {
        type: "semanticSelection",
        selectionId: "a".repeat(64),
      },
      sort: null,
      cursor: null,
      limit: 300,
    },
    matchExplanation: ["Semantic matching was used: similar script-interpreter activity."],
  });
}

function semanticPendingMatchNonePreview() {
  return validAiPreview({
    semanticStatus: "index_not_ready",
    querySpec: {
      search: null,
      filters: [],
      expression: { type: "matchNone" },
      sort: null,
      cursor: null,
      limit: 300,
    },
    matchExplanation: ["Semantic matching was not used: the index is still preparing."],
  });
}

function semanticIndexSummary() {
  return {
    cancelled: false,
    rowsIndexed: 1,
    documentsIndexed: 1,
    documentsMapped: 1,
    mappingsWritten: 1,
    documentsSkipped: 0,
    mappingsSkipped: 0,
    cellsTruncated: 0,
    columnsOmitted: 0,
    chunksOmitted: 0,
    resumed: false,
  };
}

function deferred() {
  let resolve;
  let reject;
  const promise = new Promise((resolvePromise, rejectPromise) => {
    resolve = resolvePromise;
    reject = rejectPromise;
  });
  return { promise, resolve, reject };
}

function bootApp({ commandHandlers = {} } = {}) {
  const calls = [];
  const document = new FakeDocument();

  const defaults = {
    import_sheet: async () => ({
      rowCount: 1,
      fromCache: false,
      columns: [{ originalName: "CommandLine", sqlName: "commandline" }],
    }),
    semantic_index_status: async () => ({ ready: true, rowsIndexed: 1 }),
    detect_column_roles: async () => [],
    query_rows: async () => page([BASELINE_ROW]),
    count_rows: async () => 1,
    accept_guided_query: async () => null,
    run_guided_query: async () => page([EVIDENCE_ROW]),
    set_guided_parse_decision: async () => null,
    "plugin:dialog|save": async () => "C:\\exports\\unified_multisheet.xlsx",
    batch_ensure_cached: async (args) => {
      return (args.files || []).map((f) => ({
        path: f.path,
        sheet: f.sheet || "Sheet1",
        file_name: f.path.split(/[\\/]/).pop(),
        row_count: 50,
        columns: [{ originalName: "Raw", sqlName: "raw" }],
        cache_db_path: `${f.path}.db`,
        from_cache: false,
        warning: null,
        error: null,
      }));
    },
    export_unified_multisheet_xlsx: async () => ({
      sheetsWritten: ["Unified Timeline", "activity_log_a", "activity_log_b"],
      totalEvents: 2,
      destPath: "C:\\exports\\unified_multisheet.xlsx",
    }),
    export_text_file: async () => true,
    get_row_raw_details: async () => ({
      fileName: "activity_log_a.xlsx",
      filePath: "/data/activity_log_a.xlsx",
      rowNum: 10,
      fields: [
        { columnName: "UserPrincipalName", value: "user_a@domain.local", inferredType: "text" },
        { columnName: "Action", value: "UserLoggedIn", inferredType: "text" },
      ],
    }),
  };

  const eventListeners = new Map();
  const listen = async (eventName, callback) => {
    if (!eventListeners.has(eventName)) {
      eventListeners.set(eventName, []);
    }
    eventListeners.get(eventName).push(callback);
    return () => {
      const arr = eventListeners.get(eventName) || [];
      const idx = arr.indexOf(callback);
      if (idx !== -1) arr.splice(idx, 1);
    };
  };

  const emitEvent = (eventName, payload) => {
    const arr = eventListeners.get(eventName) || [];
    arr.forEach((cb) => cb({ payload }));
  };

  const invoke = async (command, args = {}) => {
    calls.push({ command, args });
    const handler = commandHandlers[command] || defaults[command];
    if (!handler) throw new Error(`Unexpected Tauri command in frontend test: ${command}`);
    return handler(args, calls);
  };

  const window = {
    __TAURI__: {
      core: { invoke },
      event: { listen },
    },
    __logParserDebug: {},
    confirm: () => true,
    addEventListener: (type, listener) => {
      document.addEventListener(type, listener);
    },
    removeEventListener: (type, listener) => {
      document.removeEventListener?.(type, listener);
    },
    requestAnimationFrame: (cb) => setTimeout(cb, 0),
    cancelAnimationFrame: (id) => clearTimeout(id),
  };
  window.window = window;

  const sandbox = {
    window,
    document,
    Tabulator: FakeTabulator,
    alert: () => {},
    console: { error: () => {}, warn: () => {}, log: () => {} },
    setTimeout,
    clearTimeout,
    requestAnimationFrame: (cb) => setTimeout(cb, 0),
    cancelAnimationFrame: (id) => clearTimeout(id),
  };

  vm.runInNewContext(APP_SOURCE, sandbox, { filename: APP_PATH });
  return { calls, debug: window.__logParserDebug, document, emitEvent };
}

async function settleFrontend(turns = 8) {
  for (let turn = 0; turn < turns; turn += 1) {
    await new Promise((resolve) => setImmediate(resolve));
  }
}

async function waitForCommand(app, command, expectedCount = 1) {
  for (let attempt = 0; attempt < 20; attempt += 1) {
    const count = app.calls.filter((call) => call.command === command).length;
    if (count >= expectedCount) return;
    await settleFrontend(1);
  }
  assert.fail(`Timed out waiting for ${expectedCount} ${command} call(s)`);
}

async function loadFixture(app) {
  await app.debug.loadSheetForTest("C:\\fixtures\\events.csv", "events");
  await settleFrontend();
}

function guidedCommands(app) {
  return app.calls
    .map(({ command }) => command)
    .filter((command) => [
      "parse_guided_query",
      "accept_guided_query",
      "run_guided_query",
    ].includes(command));
}

test("one AI search call accepts and executes a valid plan, then shows its rows", async () => {
  const app = bootApp({
    commandHandlers: {
      parse_guided_query: async () => validAiPreview(),
    },
  });
  await loadFixture(app);

  await app.debug.searchAiEvidenceForTest("find PowerShell evidence");
  await settleFrontend();

  assert.deepEqual(guidedCommands(app), [
    "parse_guided_query",
    "accept_guided_query",
    "run_guided_query",
  ]);
  const state = app.debug.getAiSearchState();
  assert.equal(state.queryMode, "guided");
  assert.equal(state.guidedReviewStatus, "accepted");
  assert.equal(state.rows.length, 1);
  assert.equal(state.rows[0].row_num, EVIDENCE_ROW.row_num);
  assert.equal(state.rows[0].commandline, EVIDENCE_ROW.commandline);
});

test("a validated MITRE-mapping plan without a querySpec accepts and runs by intent token", async () => {
  const app = bootApp({
    commandHandlers: {
      parse_guided_query: async () =>
        validAiPreview({
          intentToken:
            '{"intent":"suspiciousScan","tacticIds":[],"techniqueIds":[],"sort":"chronological_asc"}',
          previewText:
            "Suspicious activity scan across all MITRE ATT&CK-style matches; sorted by normalized UTC timestamp.",
          querySpec: null,
          matchExplanation: [],
        }),
    },
  });
  await loadFixture(app);

  await app.debug.searchAiEvidenceForTest("find DFIR phases");
  await settleFrontend();

  assert.deepEqual(guidedCommands(app), [
    "parse_guided_query",
    "accept_guided_query",
    "run_guided_query",
  ]);
  const state = app.debug.getAiSearchState();
  assert.equal(state.queryMode, "guided");
  assert.equal(state.guidedReviewStatus, "accepted");
  assert.equal(state.guidedQuerySpec, null);
  assert.equal(state.rows.length, 1);
  assert.equal(state.rows[0].row_num, EVIDENCE_ROW.row_num);
});

test("a clarification response never accepts or executes a plan", async () => {
  const app = bootApp({
    commandHandlers: {
      parse_guided_query: async () => clarificationPreview(),
    },
  });
  await loadFixture(app);

  await app.debug.searchAiEvidenceForTest("find bad stuff");
  await settleFrontend();

  assert.deepEqual(guidedCommands(app), ["parse_guided_query"]);
  const state = app.debug.getAiSearchState();
  assert.equal(state.queryMode, "normal");
  assert.equal(state.rows[0].row_num, BASELINE_ROW.row_num);
});

test("a malformed backend plan is shown as clarification and never executes", async () => {
  const malformed = validAiPreview({
    querySpec: {
      search: null,
      filters: [],
      expression: { type: "sql", value: "DROP TABLE evidence" },
      sort: null,
      cursor: null,
      limit: 300,
    },
  });
  const app = bootApp({
    commandHandlers: {
      parse_guided_query: async () => malformed,
    },
  });
  await loadFixture(app);

  await app.debug.searchAiEvidenceForTest("run an unsafe plan");
  await settleFrontend();

  assert.deepEqual(guidedCommands(app), ["parse_guided_query"]);
  const state = app.debug.getAiSearchState();
  assert.equal(state.queryMode, "normal");
  assert.equal(state.guidedQuerySpec, null);
  assert.equal(state.guidedParseResult.needsClarification, true);
  assert.equal(state.rows[0].row_num, BASELINE_ROW.row_num);
});

test("a parse failure never accepts or executes a plan", async () => {
  const app = bootApp({
    commandHandlers: {
      parse_guided_query: async () => {
        throw new Error("model unavailable");
      },
    },
  });
  await loadFixture(app);

  await app.debug.searchAiEvidenceForTest("find PowerShell evidence").catch(() => null);
  await settleFrontend();

  assert.deepEqual(guidedCommands(app), ["parse_guided_query"]);
  const state = app.debug.getAiSearchState();
  assert.equal(state.queryMode, "normal");
  assert.equal(state.rows[0].row_num, BASELINE_ROW.row_num);
});

test("an acceptance failure never runs the query", async () => {
  const app = bootApp({
    commandHandlers: {
      parse_guided_query: async () => validAiPreview(),
      accept_guided_query: async () => {
        throw new Error("audit acceptance rejected");
      },
    },
  });
  await loadFixture(app);

  await app.debug.searchAiEvidenceForTest("find PowerShell evidence").catch(() => null);
  await settleFrontend();

  assert.deepEqual(guidedCommands(app), ["parse_guided_query", "accept_guided_query"]);
  const state = app.debug.getAiSearchState();
  assert.notEqual(state.guidedReviewStatus, "accepted");
  assert.equal(state.rows[0].row_num, BASELINE_ROW.row_num);
});

test("a deterministic non-AI plan executes through query_rows without acceptance", async () => {
  const app = bootApp({
    commandHandlers: {
      parse_guided_query: async () => deterministicPreview(),
      query_rows: async ({ spec }) =>
        spec.search === "powershell" ? page([EVIDENCE_ROW]) : page([BASELINE_ROW]),
    },
  });
  await loadFixture(app);

  await app.debug.searchAiEvidenceForTest("find PowerShell evidence");
  await settleFrontend();

  assert.deepEqual(guidedCommands(app), ["parse_guided_query"]);
  const queryCalls = app.calls.filter((call) => call.command === "query_rows");
  assert.equal(queryCalls.length, 2, "expected the initial table load and deterministic evidence query");
  assert.equal(queryCalls[1].args.spec.search, "powershell");
  const state = app.debug.getAiSearchState();
  assert.equal(state.queryMode, "querySpec");
  assert.equal(state.rows.length, 1);
  assert.equal(state.rows[0].row_num, EVIDENCE_ROW.row_num);
});

test("a superseded parse cannot accept a stale plan or publish stale rows", async () => {
  const firstParse = deferred();
  const app = bootApp({
    commandHandlers: {
      parse_guided_query: async ({ queryText }) =>
        queryText === "first request" ? firstParse.promise : clarificationPreview(),
    },
  });
  await loadFixture(app);

  const staleSearch = app.debug.searchAiEvidenceForTest("first request");
  await waitForCommand(app, "parse_guided_query");
  const searchBox = app.document.getElementById("guided-search-box");
  searchBox.value = "replacement request";
  searchBox.dispatchEvent({ type: "input" });
  firstParse.resolve(validAiPreview());
  await staleSearch;
  await settleFrontend();

  assert.deepEqual(guidedCommands(app), ["parse_guided_query"]);
  const retirement = app.calls.find((call) => call.command === "set_guided_parse_decision");
  assert.equal(retirement?.args.decision, "edited");
  const state = app.debug.getAiSearchState();
  assert.equal(state.queryMode, "normal");
  assert.equal(state.rows.length, 1);
  assert.equal(state.rows[0].row_num, BASELINE_ROW.row_num);
});

test("an edited completed preview retires cleanly before the replacement search runs", async () => {
  let parseCount = 0;
  const replacementPreview = validAiPreview({
    intentToken: '{"intent":"rawEvidenceSearch","terms":["rundll32"]}',
    auditId: 8,
    previewText: "Search every imported row for rundll32 evidence.",
    querySpec: {
      search: "rundll32",
      filters: [],
      expression: null,
      sort: null,
      cursor: null,
      limit: 300,
    },
    matchExplanation: ["Any searchable column contains rundll32."],
  });
  const app = bootApp({
    commandHandlers: {
      parse_guided_query: async ({ queryText }) => {
        parseCount += 1;
        return queryText === "first preview" ? validAiPreview() : replacementPreview;
      },
      run_guided_query: async ({ auditId }) => {
        assert.equal(auditId, 8, "only the replacement audit may execute");
        return page([REPLACEMENT_ROW]);
      },
    },
  });
  await loadFixture(app);

  await app.debug.previewAiEvidenceQueryForTest("first preview");
  let state = app.debug.getAiSearchState();
  assert.equal(state.guidedReviewStatus, "unreviewed");

  const searchBox = app.document.getElementById("guided-search-box");
  searchBox.value = "replacement search";
  searchBox.dispatchEvent({ type: "input" });
  await waitForCommand(app, "set_guided_parse_decision");
  await settleFrontend();

  const decisions = app.calls.filter((call) => call.command === "set_guided_parse_decision");
  assert.equal(decisions.length, 1);
  assert.equal(decisions[0].args.auditId, 7);
  assert.equal(decisions[0].args.decision, "edited");
  state = app.debug.getAiSearchState();
  assert.equal(state.guidedReviewStatus, "edited");
  assert.equal(state.actionInFlight, null);

  await app.debug.searchAiEvidenceForTest("replacement search");
  await settleFrontend();

  assert.equal(parseCount, 2);
  assert.deepEqual(guidedCommands(app), [
    "parse_guided_query",
    "parse_guided_query",
    "accept_guided_query",
    "run_guided_query",
  ]);
  const acceptance = app.calls.find((call) => call.command === "accept_guided_query");
  assert.equal(acceptance?.args.auditId, 8);
  state = app.debug.getAiSearchState();
  assert.equal(state.queryMode, "guided");
  assert.equal(state.guidedReviewStatus, "accepted");
  assert.equal(state.rows.length, 1);
  assert.equal(state.rows[0].row_num, REPLACEMENT_ROW.row_num);
});

test("semantic-index readiness during acceptance does not retire or block the direct search", async () => {
  const semanticBuild = deferred();
  const acceptance = deferred();
  const app = bootApp({
    commandHandlers: {
      semantic_index_status: async () => ({ ready: false, rowsIndexed: 0 }),
      build_semantic_index: async () => semanticBuild.promise,
      parse_guided_query: async () => validAiPreview(),
      accept_guided_query: async () => acceptance.promise,
    },
  });
  await loadFixture(app);

  const search = app.debug.searchAiEvidenceForTest("find PowerShell evidence");
  await waitForCommand(app, "accept_guided_query");
  semanticBuild.resolve({
    cancelled: false,
    rowsIndexed: 1,
    documentsIndexed: 1,
    documentsMapped: 1,
    mappingsWritten: 1,
    documentsSkipped: 0,
    mappingsSkipped: 0,
    cellsTruncated: 0,
    columnsOmitted: 0,
    chunksOmitted: 0,
    resumed: false,
  });
  await settleFrontend();
  acceptance.resolve(null);
  await search;
  await settleFrontend();

  assert.deepEqual(guidedCommands(app), [
    "parse_guided_query",
    "accept_guided_query",
    "run_guided_query",
  ]);
  assert.equal(
    app.calls.some((call) => call.command === "set_guided_parse_decision"),
    false,
    "semantic readiness must not retire the direct search plan"
  );
  const state = app.debug.getAiSearchState();
  assert.equal(state.queryMode, "guided");
  assert.equal(state.guidedReviewStatus, "accepted");
  assert.equal(state.rows.length, 1);
  assert.equal(state.rows[0].row_num, EVIDENCE_ROW.row_num);
});

test("a guided query failure preserves baseline rows and exposes a visible Retry action", async () => {
  const app = bootApp({
    commandHandlers: {
      parse_guided_query: async () => validAiPreview(),
      run_guided_query: async () => {
        throw new Error("database query failed");
      },
    },
  });
  await loadFixture(app);

  await app.debug.searchAiEvidenceForTest("find PowerShell evidence").catch(() => null);
  await settleFrontend();

  assert.deepEqual(guidedCommands(app), [
    "parse_guided_query",
    "accept_guided_query",
    "run_guided_query",
  ]);
  const state = app.debug.getAiSearchState();
  assert.equal(state.queryMode, "normal");
  assert.equal(state.rows.length, 1);
  assert.equal(state.rows[0].row_num, BASELINE_ROW.row_num);
  assert.equal(state.aiMatchColumnVisible, false);
  assert.equal(
    app.calls.filter((call) => call.command === "count_rows").length,
    1,
    "a failed plan must not start a new evidence count"
  );
  const panel = app.document.getElementById("guided-query-panel");
  const retry = app.document.getElementById("guided-run-btn");
  assert.equal(panel.classList.contains("hidden"), false, "the failure panel should be visible");
  assert.equal(retry.classList.contains("hidden"), false, "the Retry button should be visible");
  assert.match(retry.textContent, /Retry/i);
});

test("an index-not-ready parse reparses once when semantic readiness wins the race", async () => {
  const semanticBuild = deferred();
  let parseCount = 0;
  const app = bootApp({
    commandHandlers: {
      semantic_index_status: async () => ({ ready: false, rowsIndexed: 0 }),
      build_semantic_index: async () => semanticBuild.promise,
      parse_guided_query: async () => {
        parseCount += 1;
        if (parseCount === 1) {
          semanticBuild.resolve(semanticIndexSummary());
          await new Promise((resolve) => setImmediate(resolve));
          return validAiPreview({ semanticStatus: "index_not_ready" });
        }
        return semanticAppliedPreview();
      },
      run_guided_query: async () => page([SEMANTIC_ROW]),
    },
  });
  await loadFixture(app);

  await app.debug.searchAiEvidenceForTest("find related script activity");
  await settleFrontend();

  assert.equal(parseCount, 2);
  assert.deepEqual(guidedCommands(app), [
    "parse_guided_query",
    "parse_guided_query",
    "accept_guided_query",
    "run_guided_query",
  ]);
  const decisions = app.calls.filter((call) => call.command === "set_guided_parse_decision");
  assert.equal(decisions.length, 1);
  assert.equal(decisions[0].args.decision, "edited");
  const state = app.debug.getAiSearchState();
  assert.equal(state.queryMode, "guided");
  assert.equal(state.guidedParseResult.semanticStatus, "applied");
  assert.equal(state.rows.length, 1);
  assert.equal(state.rows[0].row_num, SEMANTIC_ROW.row_num);
});

test("building semantic search publishes exact rows, then automatically refreshes them", async () => {
  const semanticBuild = deferred();
  let parseCount = 0;
  const app = bootApp({
    commandHandlers: {
      semantic_index_status: async () => ({ ready: false, rowsIndexed: 0 }),
      build_semantic_index: async () => semanticBuild.promise,
      parse_guided_query: async () => {
        parseCount += 1;
        return parseCount === 1
          ? validAiPreview({ semanticStatus: "index_not_ready" })
          : semanticAppliedPreview();
      },
      run_guided_query: async ({ auditId }) =>
        auditId === 7 ? page([EXACT_ROW]) : page([SEMANTIC_ROW]),
    },
  });
  await loadFixture(app);

  await app.debug.searchAiEvidenceForTest("find related script activity");
  await settleFrontend();

  let state = app.debug.getAiSearchState();
  assert.equal(parseCount, 1);
  assert.equal(state.rows.length, 1);
  assert.equal(state.rows[0].row_num, EXACT_ROW.row_num);
  assert.match(
    app.document.getElementById("ai-search-availability").textContent,
    /refresh automatically/i
  );

  semanticBuild.resolve(semanticIndexSummary());
  await waitForCommand(app, "parse_guided_query", 2);
  await waitForCommand(app, "run_guided_query", 2);
  await settleFrontend();

  assert.equal(parseCount, 2);
  assert.deepEqual(guidedCommands(app), [
    "parse_guided_query",
    "accept_guided_query",
    "run_guided_query",
    "parse_guided_query",
    "accept_guided_query",
    "run_guided_query",
  ]);
  state = app.debug.getAiSearchState();
  assert.equal(state.queryMode, "guided");
  assert.equal(state.guidedParseResult.semanticStatus, "applied");
  assert.equal(state.rows.length, 1);
  assert.equal(state.rows[0].row_num, SEMANTIC_ROW.row_num);
  assert.doesNotMatch(
    app.document.getElementById("ai-search-availability").textContent,
    /refresh automatically/i
  );
});

test("semantic readiness stays pending during report export and refreshes afterward", async () => {
  const semanticBuild = deferred();
  const reportDestination = deferred();
  let parseCount = 0;
  const app = bootApp({
    commandHandlers: {
      semantic_index_status: async () => ({ ready: false, rowsIndexed: 0 }),
      build_semantic_index: async () => semanticBuild.promise,
      parse_guided_query: async () => {
        parseCount += 1;
        return parseCount === 1
          ? validAiPreview({ semanticStatus: "index_not_ready" })
          : semanticAppliedPreview();
      },
      run_guided_query: async ({ auditId }) =>
        auditId === 7 ? page([EXACT_ROW]) : page([SEMANTIC_ROW]),
      "plugin:dialog|save": async () => reportDestination.promise,
      export_report: async ({ destPath }) => ({
        rowCount: 1,
        destPath,
        sheetsWritten: ["General"],
      }),
    },
  });
  await loadFixture(app);

  await app.debug.searchAiEvidenceForTest("find related script activity");
  await settleFrontend();
  assert.equal(parseCount, 1);
  assert.equal(app.debug.getAiSearchState().rows[0].row_num, EXACT_ROW.row_num);

  app.document.getElementById("report-export-btn").dispatchEvent({ type: "click" });
  await waitForCommand(app, "plugin:dialog|save");
  for (const id of [
    "guided-search-submit",
    "guided-run-btn",
    "guided-reject-btn",
    "guided-reset-btn",
  ]) {
    assert.equal(app.document.getElementById(id).disabled, true, `${id} must be report-guarded`);
  }
  const blockedPreview = await app.debug.previewAiEvidenceQueryForTest("find related script activity");
  assert.equal(blockedPreview, null);
  assert.equal(parseCount, 1);

  semanticBuild.resolve(semanticIndexSummary());
  await settleFrontend();
  assert.equal(parseCount, 1, "semantic refresh must remain pending while report export is active");

  reportDestination.resolve("C:\\tmp\\report.xlsx");
  await waitForCommand(app, "export_report");
  await settleFrontend();
  await new Promise((resolve) => setTimeout(resolve, 320));
  await waitForCommand(app, "parse_guided_query", 2);
  await waitForCommand(app, "run_guided_query", 2);
  await settleFrontend();

  assert.equal(parseCount, 2);
  assert.deepEqual(guidedCommands(app), [
    "parse_guided_query",
    "accept_guided_query",
    "run_guided_query",
    "parse_guided_query",
    "accept_guided_query",
    "run_guided_query",
  ]);
  const state = app.debug.getAiSearchState();
  assert.equal(state.guidedParseResult.semanticStatus, "applied");
  assert.equal(state.rows.length, 1);
  assert.equal(state.rows[0].row_num, SEMANTIC_ROW.row_num);
});

test("readiness during first acceptance executes exact once, then semantic once", async () => {
  const semanticBuild = deferred();
  const firstAcceptance = deferred();
  let parseCount = 0;
  let acceptanceCount = 0;
  const app = bootApp({
    commandHandlers: {
      semantic_index_status: async () => ({ ready: false, rowsIndexed: 0 }),
      build_semantic_index: async () => semanticBuild.promise,
      parse_guided_query: async () => {
        parseCount += 1;
        return parseCount === 1
          ? validAiPreview({ semanticStatus: "index_not_ready" })
          : semanticAppliedPreview();
      },
      accept_guided_query: async () => {
        acceptanceCount += 1;
        return acceptanceCount === 1 ? firstAcceptance.promise : null;
      },
      run_guided_query: async ({ auditId }) =>
        auditId === 7 ? page([EXACT_ROW]) : page([SEMANTIC_ROW]),
    },
  });
  await loadFixture(app);

  const search = app.debug.searchAiEvidenceForTest("find related script activity");
  await waitForCommand(app, "accept_guided_query");
  semanticBuild.resolve(semanticIndexSummary());
  await settleFrontend();
  assert.equal(parseCount, 1, "readiness must wait for the accepted exact execution to finish");
  assert.equal(
    app.calls.some((call) => call.command === "set_guided_parse_decision"),
    false,
    "an audit already entering execution must not be retired as edited"
  );

  firstAcceptance.resolve(null);
  await search;
  await settleFrontend();

  assert.equal(parseCount, 2);
  assert.equal(acceptanceCount, 2);
  assert.deepEqual(guidedCommands(app), [
    "parse_guided_query",
    "accept_guided_query",
    "run_guided_query",
    "parse_guided_query",
    "accept_guided_query",
    "run_guided_query",
  ]);
  assert.equal(
    app.calls.some((call) => call.command === "set_guided_parse_decision"),
    false
  );
  const state = app.debug.getAiSearchState();
  assert.equal(state.guidedParseResult.semanticStatus, "applied");
  assert.equal(state.rows.length, 1);
  assert.equal(state.rows[0].row_num, SEMANTIC_ROW.row_num);
});

test("a semantic retry that is still not ready stops after two parses", async () => {
  let parseCount = 0;
  const app = bootApp({
    commandHandlers: {
      parse_guided_query: async () => {
        parseCount += 1;
        return validAiPreview({
          semanticStatus: "index_not_ready",
          auditId: parseCount === 1 ? 7 : 8,
          intentToken: parseCount === 1
            ? '{"intent":"rawEvidenceSearch","attempt":1}'
            : '{"intent":"rawEvidenceSearch","attempt":2}',
        });
      },
      run_guided_query: async () => page([EXACT_ROW]),
    },
  });
  await loadFixture(app);

  await app.debug.searchAiEvidenceForTest("find related script activity");
  await settleFrontend(20);

  assert.equal(parseCount, 2, "semantic retry must be bounded to one additional parse");
  assert.deepEqual(guidedCommands(app), [
    "parse_guided_query",
    "parse_guided_query",
    "accept_guided_query",
    "run_guided_query",
  ]);
  const decisions = app.calls.filter((call) => call.command === "set_guided_parse_decision");
  assert.equal(decisions.length, 1);
  assert.equal(decisions[0].args.auditId, 7);
  assert.equal(decisions[0].args.decision, "edited");
  const state = app.debug.getAiSearchState();
  assert.equal(state.guidedParseResult.semanticStatus, "index_not_ready");
  assert.equal(state.rows.length, 1);
  assert.equal(state.rows[0].row_num, EXACT_ROW.row_num);
  assert.doesNotMatch(
    app.document.getElementById("ai-search-availability").textContent,
    /refresh automatically/i,
    "a completed bounded retry must not queue another semantic refresh"
  );
});

test("matchNone safely publishes zero rows until semantic results automatically replace it", async () => {
  const semanticBuild = deferred();
  let parseCount = 0;
  const app = bootApp({
    commandHandlers: {
      semantic_index_status: async () => ({ ready: false, rowsIndexed: 0 }),
      build_semantic_index: async () => semanticBuild.promise,
      parse_guided_query: async () => {
        parseCount += 1;
        return parseCount === 1
          ? semanticPendingMatchNonePreview()
          : semanticAppliedPreview();
      },
      run_guided_query: async ({ auditId }) =>
        auditId === 7 ? page([]) : page([SEMANTIC_ROW]),
    },
  });
  await loadFixture(app);

  await app.debug.searchAiEvidenceForTest("find the attack path");
  await settleFrontend();

  let state = app.debug.getAiSearchState();
  assert.equal(parseCount, 1);
  assert.equal(state.queryMode, "guided");
  assert.equal(state.guidedQuerySpec.expression.type, "matchNone");
  assert.equal(state.rows.length, 0);
  assert.match(
    app.document.getElementById("ai-search-availability").textContent,
    /No exact rows matched yet.*refresh automatically/i
  );

  semanticBuild.resolve(semanticIndexSummary());
  await waitForCommand(app, "parse_guided_query", 2);
  await waitForCommand(app, "run_guided_query", 2);
  await settleFrontend();

  assert.equal(parseCount, 2);
  assert.deepEqual(guidedCommands(app), [
    "parse_guided_query",
    "accept_guided_query",
    "run_guided_query",
    "parse_guided_query",
    "accept_guided_query",
    "run_guided_query",
  ]);
  state = app.debug.getAiSearchState();
  assert.equal(state.guidedParseResult.semanticStatus, "applied");
  assert.equal(state.guidedQuerySpec.expression.type, "semanticSelection");
  assert.equal(state.rows.length, 1);
  assert.equal(state.rows[0].row_num, SEMANTIC_ROW.row_num);
});

test("manual guided reset preserves same-dataset semantic, role, and timestamp work", async () => {
  const semanticBuild = deferred();
  const refreshedRoles = deferred();
  const timestampCheck = deferred();
  let roleDetectionCount = 0;
  let attackPathParseCount = 0;
  const timestampSuggestion = {
    role: "timestamp",
    sqlName: "commandline",
    originalName: "CommandLine",
    confidence: 0.95,
    status: "suggested",
    reasons: ["test timestamp mapping"],
  };
  const hostSuggestion = {
    role: "host",
    sqlName: "commandline",
    originalName: "CommandLine",
    confidence: 0.8,
    status: "suggested",
    reasons: ["test host mapping"],
  };
  const pendingAttackPath = {
    ...semanticPendingMatchNonePreview(),
    auditId: 8,
    intentToken: '{"intent":"attackPath","attempt":1}',
  };
  const semanticAttackPath = {
    ...semanticAppliedPreview(),
    auditId: 9,
    intentToken: '{"intent":"attackPath","attempt":2}',
  };
  const app = bootApp({
    commandHandlers: {
      semantic_index_status: async () => ({ ready: false, rowsIndexed: 0 }),
      build_semantic_index: async () => semanticBuild.promise,
      detect_column_roles: async () => {
        roleDetectionCount += 1;
        return roleDetectionCount === 1
          ? [timestampSuggestion]
          : refreshedRoles.promise;
      },
      analyze_timestamp_column: async () => timestampCheck.promise,
      parse_guided_query: async ({ queryText }) => {
        if (queryText === "first evidence search") return validAiPreview();
        attackPathParseCount += 1;
        return attackPathParseCount === 1 ? pendingAttackPath : semanticAttackPath;
      },
      run_guided_query: async ({ auditId }) => {
        if (auditId === 7) return page([EVIDENCE_ROW]);
        if (auditId === 8) return page([]);
        return page([SEMANTIC_ROW]);
      },
    },
  });
  await loadFixture(app);
  await waitForCommand(app, "analyze_timestamp_column");

  await app.debug.searchAiEvidenceForTest("first evidence search");
  await settleFrontend();
  const reset = app.document.getElementById("guided-reset-btn");
  assert.equal(reset.classList.contains("hidden"), false);
  assert.equal(reset.disabled, false);

  const roleRequest = app.debug.detectRolesForTest();
  await waitForCommand(app, "detect_column_roles", 2);
  reset.dispatchEvent({ type: "click" });
  await waitForCommand(app, "query_rows", 2);
  await settleFrontend();
  let state = app.debug.getAiSearchState();
  assert.equal(state.queryMode, "normal");
  assert.equal(app.debug.getSemanticIndexState().status, "building");
  assert.equal(app.debug.getSemanticIndexState().inFlight, true);

  refreshedRoles.resolve([timestampSuggestion, hostSuggestion]);
  await roleRequest;
  timestampCheck.resolve({
    originalName: "CommandLine",
    needsTimezone: true,
    needsDateConvention: false,
    sampleNaiveValues: ["2026-07-17 10:00:00"],
    sampleAmbiguousDateValues: [],
  });
  await settleFrontend();
  const intelState = app.debug.getIntelState();
  assert.equal(intelState.columnRoleSuggestions.some((row) => row.role === "host"), true);
  assert.equal(intelState.timestampAnalysis?.needsTimezone, true);

  await app.debug.searchAiEvidenceForTest("find the attack path");
  await settleFrontend();
  state = app.debug.getAiSearchState();
  assert.equal(state.guidedQuerySpec.expression.type, "matchNone");
  assert.equal(state.rows.length, 0);

  semanticBuild.resolve(semanticIndexSummary());
  await waitForCommand(app, "parse_guided_query", 3);
  await waitForCommand(app, "run_guided_query", 3);
  await settleFrontend();

  assert.equal(attackPathParseCount, 2);
  assert.equal(app.debug.getSemanticIndexState().status, "ready");
  state = app.debug.getAiSearchState();
  assert.equal(state.guidedParseResult.semanticStatus, "applied");
  assert.equal(state.guidedQuerySpec.expression.type, "semanticSelection");
  assert.equal(state.rows.length, 1);
  assert.equal(state.rows[0].row_num, SEMANTIC_ROW.row_num);
});

test("text changed during deferred acceptance cannot publish the stale evidence page", async () => {
  const acceptance = deferred();
  const app = bootApp({
    commandHandlers: {
      parse_guided_query: async () => validAiPreview(),
      accept_guided_query: async () => acceptance.promise,
    },
  });
  await loadFixture(app);

  const search = app.debug.searchAiEvidenceForTest("find PowerShell evidence");
  await waitForCommand(app, "accept_guided_query");
  const searchBox = app.document.getElementById("guided-search-box");
  searchBox.value = "find a different account instead";
  searchBox.dispatchEvent({ type: "input" });
  acceptance.resolve(null);
  await search;
  await settleFrontend();

  assert.deepEqual(guidedCommands(app), ["parse_guided_query", "accept_guided_query"]);
  const state = app.debug.getAiSearchState();
  assert.equal(state.queryMode, "normal");
  assert.equal(state.rows.length, 1);
  assert.equal(state.rows[0].row_num, BASELINE_ROW.row_num);
  assert.equal(state.aiMatchColumnVisible, false);
  assert.equal(app.calls.filter((call) => call.command === "count_rows").length, 1);
});

test("Apply cannot interrupt acceptance or first-page publication", async () => {
  const firstPage = deferred();
  const app = bootApp({
    commandHandlers: {
      parse_guided_query: async () => validAiPreview(),
      run_guided_query: async () => firstPage.promise,
    },
  });
  await loadFixture(app);

  const search = app.debug.searchAiEvidenceForTest("find PowerShell evidence");
  await waitForCommand(app, "run_guided_query");

  const apply = app.document.getElementById("apply-btn");
  assert.equal(apply.disabled, true, "Apply should be disabled while the first evidence page is pending");
  for (const id of [
    "clear-btn",
    "search-box",
    "export-csv-btn",
    "export-xlsx-btn",
    "report-export-btn",
    "prev-page-btn",
    "next-page-btn",
  ]) {
    assert.equal(
      app.document.getElementById(id).disabled,
      true,
      `${id} should be disabled while the first evidence page is pending`
    );
  }
  const quickSearch = app.document.getElementById("search-box");
  quickSearch.value = "must not be cleared by a competing event";
  app.document.getElementById("clear-btn").dispatchEvent({ type: "click" });
  assert.equal(quickSearch.value, "must not be cleared by a competing event");
  apply.dispatchEvent({ type: "click" });
  await settleFrontend();
  assert.equal(
    app.calls.filter((call) => call.command === "query_rows").length,
    1,
    "a programmatic Apply event must not bypass the in-flight guard"
  );
  assert.equal(app.debug.getAiSearchState().actionInFlight, "run");

  firstPage.resolve(page([EVIDENCE_ROW]));
  await search;
  await settleFrontend();

  assert.deepEqual(guidedCommands(app), [
    "parse_guided_query",
    "accept_guided_query",
    "run_guided_query",
  ]);
  const state = app.debug.getAiSearchState();
  assert.equal(state.queryMode, "guided");
  assert.equal(state.rows.length, 1);
  assert.equal(state.rows[0].row_num, EVIDENCE_ROW.row_num);
});

test("an active ordinary page request blocks parsing until its table publication finishes", async () => {
  const ordinaryPage = deferred();
  let queryCallCount = 0;
  const app = bootApp({
    commandHandlers: {
      query_rows: async () => {
        queryCallCount += 1;
        return queryCallCount === 1 ? page([BASELINE_ROW]) : ordinaryPage.promise;
      },
      parse_guided_query: async () => validAiPreview(),
    },
  });
  await loadFixture(app);

  app.document.getElementById("search-box").value = "ordinary filter";
  app.document.getElementById("apply-btn").dispatchEvent({ type: "click" });
  await waitForCommand(app, "query_rows", 2);
  assert.equal(app.debug.getAiSearchState().dataRequestInFlight, true);
  assert.equal(app.document.getElementById("guided-search-submit").disabled, true);

  const blockedSearch = await app.debug.searchAiEvidenceForTest("find PowerShell evidence");
  assert.equal(blockedSearch, null);
  assert.equal(
    app.calls.filter((call) => call.command === "parse_guided_query").length,
    0,
    "AI parsing must not overlap an unpublished ordinary page"
  );

  ordinaryPage.resolve(page([NORMAL_FILTER_ROW]));
  await settleFrontend();
  let state = app.debug.getAiSearchState();
  assert.equal(state.dataRequestInFlight, false);
  assert.equal(state.queryMode, "normal");
  assert.equal(state.rows.length, 1);
  assert.equal(state.rows[0].row_num, NORMAL_FILTER_ROW.row_num);

  await app.debug.searchAiEvidenceForTest("find PowerShell evidence");
  await settleFrontend();
  assert.deepEqual(guidedCommands(app), [
    "parse_guided_query",
    "accept_guided_query",
    "run_guided_query",
  ]);
  state = app.debug.getAiSearchState();
  assert.equal(state.queryMode, "guided");
  assert.equal(state.rows.length, 1);
  assert.equal(state.rows[0].row_num, EVIDENCE_ROW.row_num);
});

test("active filter bar appears on filter and clearAllTableFilters resets all query modes", async () => {
  const app = bootApp({
    commandHandlers: {
      parse_guided_query: async () => validAiPreview(),
    },
  });
  await loadFixture(app);

  const filterBar = app.document.getElementById("grid-active-filter-bar");
  const clearBtn = app.document.getElementById("grid-clear-filter-btn");

  assert.equal(app.debug.isTableFilteredForTest(), false);
  assert.equal(filterBar.classList.contains("hidden"), true);

  // Apply a search box filter
  app.document.getElementById("search-box").value = "test search";
  app.document.getElementById("apply-btn").dispatchEvent({ type: "click" });
  await settleFrontend();

  assert.equal(app.debug.isTableFilteredForTest(), true);
  assert.equal(filterBar.classList.contains("hidden"), false);

  // Clear filters via debug method (same as clicking clearBtn or Escape)
  app.debug.clearAllTableFiltersForTest();
  await settleFrontend();

  assert.equal(app.debug.isTableFilteredForTest(), false);
  assert.equal(filterBar.classList.contains("hidden"), true);
  assert.equal(app.document.getElementById("search-box").value, "");
});

test("unified correlated grid displays events across multiple files and exits cleanly", async () => {
  const app = bootApp();
  await loadFixture(app);

  const filterBar = app.document.getElementById("grid-active-filter-bar");
  const filterLabel = app.document.getElementById("grid-active-filter-label");
  const rowCount = app.document.getElementById("row-count-label");

  assert.equal(app.debug.isUnifiedCorrelatedModeForTest(), false);

  const mockEvents = [
    {
      fileName: "activity_log_a.xlsx",
      path: "/data/activity_log_a.xlsx",
      rowNum: 10,
      epochMs: 1773055300000,
      utcText: "2026-03-09 11:21:40 UTC",
      user: "user_a@domain.local",
      host: "10.0.0.5",
      action: "UserLoggedIn",
      mitreTags: ["T1078 Valid Accounts"],
    },
    {
      fileName: "activity_log_b.csv",
      path: "/data/activity_log_b.csv",
      rowNum: 25,
      epochMs: 1773055400000,
      utcText: "2026-03-09 11:23:20 UTC",
      user: "user_a@domain.local",
      host: "192.168.1.100",
      action: "New-InboxRule",
      mitreTags: ["T1114.003 Email Forwarding Rule"],
    },
  ];

  app.debug.renderUnifiedCorrelatedGridForTest(mockEvents, "Correlation: SESSION-123");
  await settleFrontend();

  assert.equal(app.debug.isUnifiedCorrelatedModeForTest(), true);
  assert.equal(app.debug.getUnifiedCorrelatedRowsForTest().length, 2);
  assert.equal(filterBar.classList.contains("hidden"), false);
  assert.ok(filterLabel.textContent.includes("SESSION-123"));
  assert.ok(rowCount.textContent.includes("2 correlated events (Unified View across 2 files)"));

  // Exiting unified mode restores normal state
  await app.debug.exitUnifiedCorrelatedGridForTest();
  await settleFrontend();

  assert.equal(app.debug.isUnifiedCorrelatedModeForTest(), false);
  assert.equal(app.debug.getUnifiedCorrelatedRowsForTest().length, 0);
});

test("unified correlated grid export calls export_unified_multisheet_xlsx for xlsx", async () => {
  const app = bootApp();
  await loadFixture(app);

  const mockEvents = [
    {
      fileName: "activity_log_a.xlsx",
      path: "/data/activity_log_a.xlsx",
      rowNum: 10,
      epochMs: 1773055300000,
      utcText: "2026-03-09 11:21:40 UTC",
      user: "user_a@domain.local",
      host: "10.0.0.5",
      action: "POST /upload.php",
      details: "[200 OK] | method=POST | path=/upload.php | query=cmd=whoami | bytes=5420",
      mitreTags: ["T1078 Valid Accounts"],
    },
    {
      fileName: "activity_log_b.csv",
      path: "/data/activity_log_b.csv",
      rowNum: 25,
      epochMs: 1773055400000,
      utcText: "2026-03-09 11:23:20 UTC",
      user: "user_a@domain.local",
      host: "192.168.1.100",
      action: "New-InboxRule",
      details: "rule=forward&dest=ext",
      mitreTags: ["T1114.003 Email Forwarding Rule"],
    },
  ];

  app.debug.renderUnifiedCorrelatedGridForTest(mockEvents, "Correlation: TEST-SESSION");
  await settleFrontend();

  await app.debug.exportUnifiedCorrelatedDataForTest("xlsx");
  await settleFrontend();

  const exportCall = app.calls.find((c) => c.command === "export_unified_multisheet_xlsx");
  assert.ok(exportCall, "export_unified_multisheet_xlsx must be invoked");
  assert.equal(exportCall.args.events.length, 2);
  assert.equal(exportCall.args.events[0].details, "[200 OK] | method=POST | path=/upload.php | query=cmd=whoami | bytes=5420");
  assert.equal(exportCall.args.destPath, "C:\\exports\\unified_multisheet.xlsx");

  await app.debug.exportUnifiedCorrelatedDataForTest("csv");
  await settleFrontend();

  const csvCall = app.calls.find((c) => c.command === "export_text_file");
  assert.ok(csvCall, "export_text_file must be invoked for CSV export");
  assert.ok(csvCall.args.content.includes("Details / Parameters"), "CSV header must include Details / Parameters");
  assert.ok(csvCall.args.content.includes("[200 OK] | method=POST"), "CSV row must include details value");
});

test("unified correlated grid row jump preserves context and allows instant return to initial position", async () => {
  const app = bootApp();
  await loadFixture(app);

  const mockEvents = [
    {
      fileName: "activity_log_a.xlsx",
      path: "/data/activity_log_a.xlsx",
      rowNum: 10,
      epochMs: 1773055300000,
      utcText: "2026-03-09 11:21:40 UTC",
      user: "user_a@domain.local",
      host: "10.0.0.5",
      action: "UserLoggedIn",
      mitreTags: ["T1078 Valid Accounts"],
    },
    {
      fileName: "activity_log_b.csv",
      path: "/data/activity_log_b.csv",
      rowNum: 25,
      epochMs: 1773055400000,
      utcText: "2026-03-09 11:23:20 UTC",
      user: "user_a@domain.local",
      host: "192.168.1.100",
      action: "New-InboxRule",
      mitreTags: ["T1114.003 Email Forwarding Rule"],
    },
  ];

  app.debug.renderUnifiedCorrelatedGridForTest(mockEvents, "Correlation: TEST-RETURN");
  await settleFrontend();

  assert.equal(app.debug.isUnifiedCorrelatedModeForTest(), true);
  const returnBtn = app.document.getElementById("grid-return-unified-btn");
  assert.equal(returnBtn.classList.contains("hidden"), true);

  // Jump to row 25 (originating unified index 2)
  await app.debug.jumpToNativeFileRowForTest("/data/activity_log_b.csv", 25, 2);
  await settleFrontend();

  // Mode is paused to view native row, but context is preserved
  assert.equal(app.debug.isUnifiedCorrelatedModeForTest(), false);
  const savedContext = app.debug.getSavedUnifiedContextForTest();
  assert.ok(savedContext, "savedUnifiedContext must be preserved");
  assert.equal(savedContext.jumpedIndex, 2);
  assert.equal(savedContext.jumpedRowNum, 25);
  assert.equal(returnBtn.classList.contains("hidden"), false);
  const returnIdx = app.document.getElementById("grid-return-unified-idx");
  assert.ok(returnIdx.textContent.includes("Row #2"));

  // Click return button -> restores unified grid and returns to initial position
  returnBtn.dispatchEvent({ type: "click" });
  await settleFrontend();

  assert.equal(app.debug.isUnifiedCorrelatedModeForTest(), true);
  assert.equal(app.debug.getUnifiedCorrelatedRowsForTest().length, 2);
  assert.equal(returnBtn.classList.contains("hidden"), true);
});

test("unified correlated grid row detail drawer inspects raw fields without leaving unified view", async () => {
  const app = bootApp();
  await loadFixture(app);

  const mockEvents = [
    {
      fileName: "activity_log_a.xlsx",
      path: "/data/activity_log_a.xlsx",
      rowNum: 10,
      epochMs: 1773055300000,
      utcText: "2026-03-09 11:21:40 UTC",
      user: "user_a@domain.local",
      host: "10.0.0.5",
      action: "UserLoggedIn",
      mitreTags: ["T1078 Valid Accounts"],
    },
  ];

  app.debug.renderUnifiedCorrelatedGridForTest(mockEvents, "Correlation: TEST-DRAWER");
  await settleFrontend();

  const drawer = app.document.getElementById("unified-detail-drawer");
  const backdrop = app.document.getElementById("unified-drawer-backdrop");
  assert.equal(drawer.classList.contains("hidden"), true);

  // Open drawer for event 1
  await app.debug.openUnifiedRowDetailDrawerForTest(mockEvents[0]);
  await settleFrontend();

  assert.equal(drawer.classList.contains("hidden"), false);
  assert.equal(backdrop.classList.contains("hidden"), false);
  assert.ok(app.document.getElementById("unified-drawer-title").textContent.includes("activity_log_a.xlsx"));

  const rawCall = app.calls.find((c) => c.command === "get_row_raw_details");
  assert.ok(rawCall, "get_row_raw_details must be invoked");
  assert.equal(rawCall.args.rowNum, 10);

  // Close drawer
  app.debug.closeUnifiedRowDetailDrawerForTest();
  assert.equal(drawer.classList.contains("hidden"), true);
  assert.equal(backdrop.classList.contains("hidden"), true);
  // Still in unified mode, unchanged position
  assert.equal(app.debug.isUnifiedCorrelatedModeForTest(), true);
});

test("unified correlated grid row jump from source file preserves context and allows instant return", async () => {
  const app = bootApp();
  await loadFixture(app);

  const mockEvents = [
    {
      fileName: "activity_log_a.xlsx",
      path: "/data/activity_log_a.xlsx",
      rowNum: 14,
      epochMs: 1773055300000,
      utcText: "2026-03-09 11:21:40 UTC",
      user: "user_a@domain.local",
      host: "10.0.0.5",
      action: "UserLoggedIn",
      mitreTags: ["T1078 Valid Accounts"],
    },
  ];

  app.debug.renderUnifiedCorrelatedGridForTest(mockEvents, "Correlation: TEST-MERGED-JUMP");
  await settleFrontend();

  assert.equal(app.debug.isUnifiedCorrelatedModeForTest(), true);

  // Jump from Source File
  await app.debug.jumpToNativeFileRowForTest("/data/activity_log_a.xlsx", 14, 1);
  await settleFrontend();

  assert.equal(app.debug.isUnifiedCorrelatedModeForTest(), false);
  const savedContext = app.debug.getSavedUnifiedContextForTest();
  assert.ok(savedContext, "savedUnifiedContext must be preserved");
  assert.equal(savedContext.jumpedIndex, 1);
  assert.equal(savedContext.jumpedRowNum, 14);

  const returnBtn = app.document.getElementById("grid-return-unified-btn");
  assert.equal(returnBtn.classList.contains("hidden"), false);

  returnBtn.dispatchEvent({ type: "click" });
  await settleFrontend();

  assert.equal(app.debug.isUnifiedCorrelatedModeForTest(), true);
  assert.equal(app.debug.getUnifiedCorrelatedRowsForTest().length, 1);
});

test("shortcuts modal opens and closes correctly via button and escape", async () => {
  const app = bootApp();
  await loadFixture(app);

  const modal = app.document.getElementById("shortcuts-modal");
  const backdrop = app.document.getElementById("shortcuts-modal-backdrop");
  const btn = app.document.getElementById("shortcuts-btn");
  const closeBtn = app.document.getElementById("shortcuts-modal-close-btn");

  assert.equal(modal.classList.contains("hidden"), true);
  assert.equal(backdrop.classList.contains("hidden"), true);

  // Click button to open
  btn.dispatchEvent({ type: "click" });
  await settleFrontend();

  assert.equal(modal.classList.contains("hidden"), false);
  assert.equal(backdrop.classList.contains("hidden"), false);

  // Click close button
  closeBtn.dispatchEvent({ type: "click" });
  await settleFrontend();

  assert.equal(modal.classList.contains("hidden"), true);
  assert.equal(backdrop.classList.contains("hidden"), true);
});

test("getActiveDataset returns active dataset metadata with cacheDbPath and warning", async () => {
  const app = bootApp();
  await loadFixture(app);

  const dataset = app.debug.getActiveDatasetForTest();
  assert.equal(dataset.path, "C:\\fixtures\\events.csv");
  assert.equal(dataset.sheet, "events");
  assert.equal(dataset.rowCount, 1);
  assert.equal(Array.isArray(dataset.columns), true);
});

test("batchEnsureCached invokes batch_ensure_cached and populates loadedFiles metadata", async () => {
  const app = bootApp({
    commandHandlers: {
      batch_ensure_cached: async (args) => {
        return (args.files || []).map((f) => ({
          path: f.path,
          sheet: "Sheet1",
          file_name: f.path.split(/[\\/]/).pop(),
          row_count: 120,
          columns: [{ originalName: "Raw", sqlName: "raw" }],
          cache_db_path: `C:\\cache\\${f.path.split(/[\\/]/).pop()}.db`,
          from_cache: false,
          warning: "Synthetic columns assigned (Column 1)",
          error: null,
        }));
      },
    },
  });
  await loadFixture(app);

  const testPaths = ["C:\\evidence\\log1.csv", "C:\\evidence\\log2.csv"];
  // Seed loaded files
  const loaded = app.debug.getLoadedFilesForTest();
  testPaths.forEach((p) => {
    loaded.push({ path: p, sheet: null, name: p.split(/[\\/]/).pop(), rowCount: null });
  });

  const results = await app.debug.batchEnsureCachedForTest(testPaths);
  await settleFrontend();

  assert.equal(results.length, 2);
  assert.equal(results[0].row_count, 120);
  assert.equal(results[0].warning, "Synthetic columns assigned (Column 1)");

  const entry1 = loaded.find((f) => f.path === "C:\\evidence\\log1.csv");
  assert.ok(entry1);
  assert.equal(entry1.rowCount, 120);
  assert.equal(entry1.cacheDbPath, "C:\\cache\\log1.csv.db");
  assert.equal(entry1.warning, "Synthetic columns assigned (Column 1)");
});

test("batch-cache-progress listener dynamically updates file status and row count", async () => {
  const app = bootApp();
  await loadFixture(app);

  const loaded = app.debug.getLoadedFilesForTest();
  loaded.push({
    path: "C:\\evidence\\background.csv",
    sheet: null,
    name: "background.csv",
    rowCount: null,
    indexing: true,
  });

  app.emitEvent("batch-cache-progress", {
    path: "C:\\evidence\\background.csv",
    row_count: 9999,
    error: null,
  });
  await settleFrontend();

  const entry = loaded.find((f) => f.path === "C:\\evidence\\background.csv");
  assert.ok(entry);
  assert.equal(entry.rowCount, 9999);
  assert.equal(entry.indexing, false);
});

test("filterGridByIntel routes multi-file threat hits to unified correlated grid", async () => {
  const app = bootApp();
  await loadFixture(app);

  // Set up multi-file intel scan summary result
  app.debug.setIntelScanSummaryResultForTest({
    correlatedEvents: [
      {
        fileName: "file_a.xlsx",
        path: "C:\\data\\file_a.xlsx",
        rowNum: 5,
        mitreTags: ["Credential Access: T1110 Brute Force"],
      },
      {
        fileName: "file_b.csv",
        path: "C:\\data\\file_b.csv",
        rowNum: 18,
        mitreTags: ["Credential Access: T1110 Brute Force"],
      },
    ],
  });

  await app.debug.filterGridByIntelForTest("technique", "T1110", "Technique: T1110");
  await settleFrontend();

  assert.equal(app.debug.isUnifiedCorrelatedModeForTest(), true);
  const rows = app.debug.getUnifiedCorrelatedRowsForTest();
  assert.equal(rows.length, 2);
  assert.equal(rows[0].path, "C:\\data\\file_a.xlsx");
  assert.equal(rows[1].path, "C:\\data\\file_b.csv");
});

test("filterGridByIntel switches file when threat hits belong to another single loaded file", async () => {
  let switchedTo = null;
  const app = bootApp({
    commandHandlers: {
      import_sheet: async (args) => {
        switchedTo = args.path;
        return {
          rowCount: 42,
          fromCache: false,
          columns: [{ originalName: "Raw", sqlName: "raw" }],
        };
      },
    },
  });
  await loadFixture(app);

  const loaded = app.debug.getLoadedFilesForTest();
  loaded.push({
    path: "C:\\data\\other_file.csv",
    sheet: "other_file",
    name: "other_file.csv",
    rowCount: 42,
  });

  app.debug.setIntelScanSummaryResultForTest({
    correlatedEvents: [
      {
        fileName: "other_file.csv",
        path: "C:\\data\\other_file.csv",
        rowNum: 7,
        mitreTags: ["Persistence: T1078 Valid Accounts"],
      },
    ],
  });

  await app.debug.filterGridByIntelForTest("technique", "T1078", "Technique: T1078");
  await settleFrontend();

  // Single file hits should switch to that file
  assert.equal(switchedTo, "C:\\data\\other_file.csv");
});

test("hunt export buttons separate hunted timeline, searched IOCs, and full case workbook", async () => {
  let exportMultisheetCalls = [];
  let exportBatchIocsCalls = [];
  let exportForensicCalls = [];

  const app = bootApp({
    commandHandlers: {
      "plugin:dialog|save": async () => "C:\\exports\\output.xlsx",
      export_unified_multisheet_xlsx: async (payload) => {
        exportMultisheetCalls.push(payload);
        return {
          totalEvents: payload.events.length,
          sheetsWritten: ["Unified Timeline", "auth.log"],
        };
      },
      export_batch_iocs_file: async (payload) => {
        exportBatchIocsCalls.push(payload);
        return payload.results.length;
      },
      export_forensic_workbook: async (payload) => {
        exportForensicCalls.push(payload);
        return {
          xlsxPath: payload.destPath,
          csvTimelinePath: payload.destPath.replace(/\.xlsx$/, ".csv"),
          totalExported: 42,
        };
      },
    },
  });
  await loadFixture(app);

  const timelineBtn = app.document.getElementById("hunting-export-timeline-btn");
  const iocsBtn = app.document.getElementById("hunting-export-iocs-btn");
  const fullCaseBtn = app.document.getElementById("cross-batch-export-btn");

  assert.ok(timelineBtn, "hunting-export-timeline-btn exists");
  assert.ok(iocsBtn, "hunting-export-iocs-btn exists");
  assert.ok(fullCaseBtn, "cross-batch-export-btn exists");

  // Setup mock hunted events and searched IOCs
  const mockHuntedEvents = [
    {
      fileName: "auth.log",
      path: "C:\\logs\\auth.log",
      rowNum: 10,
      epochMs: 1600000000000,
      utcText: "2020-09-13 12:26:40",
      user: "alice",
      host: "DC01",
      action: "Logon",
      details: "4624 success",
      mitreTags: [],
      rawFields: {},
    },
  ];

  const mockBatchResults = [
    {
      indicator: "198.51.100.45",
      indicatorType: "ip",
      totalMatches: 5,
      fileHits: [{ fileName: "firewall.log", path: "C:\\logs\\firewall.log", sheet: "", matchCount: 5, sampleRowNums: [1] }],
    },
  ];

  app.debug.setLatestMasterTimelineEventsForTest(mockHuntedEvents);
  app.debug.setLatestBatchResultsForTest(mockBatchResults);

  // 1. Export Hunted Timeline
  await app.debug.exportHuntedTimelineForTest();
  assert.equal(exportMultisheetCalls.length, 1, "export_unified_multisheet_xlsx called");
  assert.equal(exportMultisheetCalls[0].events.length, 1);
  assert.equal(exportMultisheetCalls[0].events[0].user, "alice");

  // 2. Export Searched IOCs
  await app.debug.exportBatchIocsForTest();
  assert.equal(exportBatchIocsCalls.length, 1, "export_batch_iocs_file called");
  assert.equal(exportBatchIocsCalls[0].results.length, 1);
  assert.equal(exportBatchIocsCalls[0].results[0].indicator, "198.51.100.45");

  // 3. Export Full Case Workbook
  await app.debug.exportBatchForensicWorkbookForTest();
  assert.equal(exportForensicCalls.length, 1, "export_forensic_workbook called");
  assert.ok(exportForensicCalls[0].events && exportForensicCalls[0].events.length === 1, "export_forensic_workbook receives timeline events");
});

test("filterGridByIntel switches file and filters Evidence Grid when attack chain is clicked", async () => {
  let switchedTo = null;
  let queryRowsSpecs = [];
  const app = bootApp({
    commandHandlers: {
      import_sheet: async (args) => {
        switchedTo = args.path;
        return {
          rowCount: 25,
          fromCache: false,
          columns: [{ originalName: "Raw", sqlName: "raw" }],
        };
      },
      query_rows: async (args) => {
        queryRowsSpecs.push(args.spec);
        return {
          rows: [{ row_num: 10, raw: "evil command 1" }, { row_num: 12, raw: "evil command 2" }],
          totalRows: 2,
          hasMore: false,
        };
      },
    },
  });
  await loadFixture(app);

  const loaded = app.debug.getLoadedFilesForTest();
  loaded.push({
    path: "C:\\data\\compromised_host.evtx",
    sheet: "Events",
    name: "compromised_host.evtx",
    rowCount: 25,
  });

  const attackChain = {
    chainId: 1,
    filePath: "C:\\data\\compromised_host.evtx",
    fileName: "compromised_host.evtx",
    firstRow: 10,
    lastRow: 12,
    rowCount: 2,
    sampleRows: [10, 12],
    host: "WORKSTATION-01",
    user: "SYSTEM",
    tacticNames: ["Execution", "Persistence", "Privilege Escalation"],
    techniqueNames: ["T1059.001", "T1547.001"],
    score: 90,
  };

  await app.debug.filterGridByIntelForTest("chain", attackChain, "Attack Chain #1");
  await settleFrontend();

  console.log("queryRowsSpecs count:", queryRowsSpecs.length, JSON.stringify(queryRowsSpecs.map(s => s.expression)));
  assert.equal(switchedTo, "C:\\data\\compromised_host.evtx");
  const matchingSpec = queryRowsSpecs.find(s => s.expression && s.expression.type === "rowIds");
  assert.ok(matchingSpec, "query_rows was called with rowIds expression");
  assert.equal(matchingSpec.expression.type, "rowIds");
  assert.deepEqual([...matchingSpec.expression.values], [10, 12]);
});

test("filterGridByIntel resolves file from correlatedEvents when attack chain filePath is missing", async () => {
  let switchedTo = null;
  let queryRowsSpecs = [];
  const app = bootApp({
    commandHandlers: {
      import_sheet: async (args) => {
        switchedTo = args.path;
        return {
          rowCount: 50,
          fromCache: false,
          columns: [{ originalName: "Raw", sqlName: "raw" }],
        };
      },
      query_rows: async (args) => {
        queryRowsSpecs.push(args.spec);
        return {
          rows: [{ row_num: 100, raw: "chain row" }],
          totalRows: 1,
          hasMore: false,
        };
      },
    },
  });
  await loadFixture(app);

  const loaded = app.debug.getLoadedFilesForTest();
  loaded.push({
    path: "C:\\logs\\Security.evtx",
    sheet: "Events",
    name: "Security.evtx",
    rowCount: 50,
  });

  app.debug.setIntelScanSummaryResultForTest({
    correlatedEvents: [
      {
        fileName: "Security.evtx",
        path: "C:\\logs\\Security.evtx",
        rowNum: 100,
        mitreTags: ["Execution"],
      },
    ],
  });

  // Legacy call or chain object missing filePath
  const legacyChain = {
    sampleRows: [100],
    rowCount: 1,
  };

  await app.debug.filterGridByIntelForTest("chain", legacyChain, "Attack Chain #2");
  await settleFrontend();

  assert.equal(switchedTo, "C:\\logs\\Security.evtx");
  const matchingSpec = queryRowsSpecs.find(s => s.expression && s.expression.type === "rowIds");
  assert.ok(matchingSpec, "query_rows was called with rowIds expression");
  assert.equal(matchingSpec.expression.type, "rowIds");
  assert.deepEqual([...matchingSpec.expression.values], [100]);
});

test("targeted hunt passes full UTC day bounds to the backend and exports the exact session", async () => {
  const calls = [], exports = [];
  const app = bootApp({commandHandlers:{
    "plugin:dialog|save":async () => "C:\\exports\\hunted.xlsx",
    prepare_unified_timeline_query:async args => {
      calls.push(args);
      return {sessionId:"date_only_session",totalMatches:85000,undatedMatches:2,totalSources:1,successfulSources:1,coverageStatus:"complete",indicatorResults:[]};
    },
    query_unified_timeline_page:async args => ({sessionId:args.sessionId,page:args.page,totalCount:85000,events:[{fileName:"Security.evtx",path:"fixture",rowNum:42,epochMs:Date.parse("2026-11-26T14:22:00Z"),utcText:"2026-11-26T14:22:00Z",rawFields:{}}],hasMore:true}),
    export_unified_timeline_session_xlsx:async args => { exports.push(args); return {totalExported:85000,destPath:args.destPath}; }
  }});
  await loadFixture(app);
  app.document.getElementById("hunting-time-from").value="2026-11-26";
  app.document.getElementById("hunting-time-to").value="2026-11-26";
  app.document.getElementById("cross-batch-input").value="";
  app.document.getElementById("hunt-source-timezone").value="Europe/Berlin";
  app.document.getElementById("hunt-any-timestamp").checked=true;
  await app.debug.runCrossBatchSearchForTest();
  assert.equal(calls.length,1);
  assert.equal(calls[0].spec.fromEpoch,Date.parse("2026-11-26T00:00:00.000Z"));
  assert.equal(calls[0].spec.toEpoch,Date.parse("2026-11-26T23:59:59.999Z"));
  assert.equal(calls[0].spec.timeRule.timezone,"Europe/Berlin");
  assert.equal(calls[0].spec.matchAnyTimestampField,true);
  assert.equal(calls[0].spec.includeUndated,false);
  await app.debug.exportHuntedTimelineForTest();
  assert.equal(exports.length,1);
  assert.equal(exports[0].sessionId,"date_only_session");
});

test("restoreOrRunIntelScan restores persisted threat chains without forcing a destructive rescan", async () => {
  let cachedCalls = 0;
  let scanCalls = 0;

  const app = bootApp({
    commandHandlers: {
      load_cached_intel_matches: async () => {
        cachedCalls += 1;
        return {
          totalFilesScanned: 1,
          totalRowsScanned: 500,
          totalMatchCount: 12,
          totalMatchedRows: 6,
          rowsScanned: 500,
          matchCount: 12,
          matchedRows: 6,
          fileBreakdowns: [],
          tactics: [{ id: "TA0002", name: "Execution", matchCount: 4, rowCount: 2 }],
          techniques: [{ id: "T1059", name: "Command and Scripting Interpreter", matchCount: 4, rowCount: 2 }],
          chains: [
            {
              chainId: 1,
              host: "WS-01",
              user: "jdoe",
              tacticCount: 3,
              eventCount: 5,
              rowCount: 3,
              score: 90,
              tacticNames: ["Execution", "Persistence", "Discovery"],
              techniqueNames: ["PowerShell", "Registry Run Keys", "System Info"],
              sampleRows: [10, 20, 30],
              fileName: "Security.evtx",
              path: "C:\\logs\\Security.evtx",
            },
          ],
          correlatedEvents: [],
        };
      },
      scan_all_files_intel_matches: async () => {
        scanCalls += 1;
        throw new Error("should not rescan when cached summary is available");
      },
    },
  });
  await loadFixture(app);

  const restored = await app.debug.restoreOrRunIntelScanForTest();
  assert.equal(cachedCalls, 1, "must try load_cached_intel_matches first");
  assert.equal(scanCalls, 0, "must not rescan when cache is present");
  assert.equal(restored.chains.length, 1);
  assert.equal(restored.chains[0].host, "WS-01");
});

test("filterGridByIntel queries SQLite across all files for tactics and clears stale search/time filters", async () => {
  const acrossCalls = [];
  const app = bootApp({
    commandHandlers: {
      get_intel_events_across_files: async (payload) => {
        acrossCalls.push(payload);
        return {
          events: [
            {
              fileName: "RECmd_Output.csv",
              path: "C:\\logs\\RECmd_Output.csv",
              rowNum: 25207,
              epochMs: Date.parse("2016-09-12T11:33:33Z"),
              utcText: "2016-09-12T11:33:33Z",
              mitreTags: ["T1098.005 Device Registration [Persistence]"],
              rawFields: {},
            },
            {
              fileName: "Entra_Audit.csv",
              path: "C:\\logs\\Entra_Audit.csv",
              rowNum: 88,
              epochMs: Date.parse("2026-11-26T10:15:00Z"),
              utcText: "2026-11-26T10:15:00Z",
              mitreTags: ["T1098.005 Device Registration [Persistence]"],
              rawFields: {},
            },
          ],
          totalMatched: 1784,
          truncated: false,
          maxEvents: 25000,
          scannedFiles: 2,
        };
      },
    },
  });
  await loadFixture(app);

  // Simulate multi-file session where correlatedEvents was evicted by 39k C2 hits
  const loaded = app.debug.getLoadedFilesForTest();
  loaded.push({ path: "C:\\logs\\RECmd_Output.csv", sheet: "Sheet1", name: "RECmd_Output.csv", rowCount: 30337 });
  loaded.push({ path: "C:\\logs\\Entra_Audit.csv", sheet: "Sheet1", name: "Entra_Audit.csv", rowCount: 5000 });
  app.debug.setIntelScanSummaryResultForTest({ correlatedEvents: [] });

  // Leave a stale search term in searchBox before pivoting
  const searchBox = app.document.getElementById("search-box");
  if (searchBox) searchBox.value = "stale-previous-filter";

  await app.debug.filterGridByIntelForTest("tactic", "Persistence", "Persistence");
  await settleFrontend();

  assert.equal(acrossCalls.length, 1, "must query get_intel_events_across_files directly");
  assert.equal(acrossCalls[0].filterType, "tactic");
  assert.equal(acrossCalls[0].filterValue, "Persistence");
  if (searchBox) {
    assert.equal(searchBox.value, "", "stale search box filter must be cleared on pivot");
  }
  const unifiedCtx = app.debug.getSavedUnifiedContextForTest();
  assert.ok(unifiedCtx && unifiedCtx.events.length === 2, "must open multi-file Persistence rows in Unified Grid");
});

test("filterGridByIntel loads cross-file attack chains via get_intel_chain_events into Unified Grid", async () => {
  const chainCalls = [];
  const app = bootApp({
    commandHandlers: {
      get_intel_chain_events: async (payload) => {
        chainCalls.push(payload);
        return [
          {
            fileName: "RECmd_Output.csv",
            path: "C:\\logs\\RECmd_Output.csv",
            rowNum: 10,
            epochMs: Date.parse("2026-11-26T10:00:00Z"),
            utcText: "2026-11-26T10:00:00Z",
            mitreTags: ["T1071.001 [Command and Control]"],
            rawFields: {},
          },
          {
            fileName: "Entra_Audit.csv",
            path: "C:\\logs\\Entra_Audit.csv",
            rowNum: 42,
            epochMs: Date.parse("2026-11-26T10:30:00Z"),
            utcText: "2026-11-26T10:30:00Z",
            mitreTags: ["T1098.005 [Persistence]"],
            rawFields: {},
          },
        ];
      },
    },
  });
  await loadFixture(app);

  const crossFileChain = {
    chainId: 1,
    tacticCount: 4,
    rowCount: 2,
    sampleRows: [10, 42],
    sampleFileRows: [
      { path: "C:\\logs\\RECmd_Output.csv", fileName: "RECmd_Output.csv", rowNum: 10 },
      { path: "C:\\logs\\Entra_Audit.csv", fileName: "Entra_Audit.csv", rowNum: 42 },
    ],
  };

  await app.debug.filterGridByIntelForTest("chain", crossFileChain, "Attack Chain #1");
  await settleFrontend();

  assert.equal(chainCalls.length, 1, "must invoke get_intel_chain_events for cross-file chain");
  assert.equal(chainCalls[0].sampleFileRows.length, 2);
  const unifiedCtx = app.debug.getSavedUnifiedContextForTest();
  assert.ok(unifiedCtx && unifiedCtx.events.length === 2, "cross-file chain events must open in Unified Grid");
});

test("hunt time bounds and presets use true case bounds and parse UTC suffixes accurately", async () => {
  const minEpoch = Date.parse("2026-11-25T08:00:00.000Z");
  const maxEpoch = Date.parse("2026-11-28T22:15:30.000Z");

  const app = bootApp({
    commandHandlers: {
      get_case_time_bounds: async () => ({
        minEpochMs: minEpoch,
        maxEpochMs: maxEpoch,
        filesWithTimestamps: 3,
      }),
    },
  });
  await loadFixture(app);

  // Even if Unified Grid previously showed a narrow slice (e.g. truncated 25k view),
  // Hunt timeframe & presets must reflect true SQLite case bounds across all files.
  await app.debug.renderUnifiedCorrelatedGridForTest(
    [
      {
        fileName: "old.csv",
        path: "C:\\logs\\old.csv",
        rowNum: 1,
        epochMs: Date.parse("2026-11-26T00:00:00.000Z"),
        utcText: "2026-11-26 00:00:00",
        rawFields: {},
      },
      {
        fileName: "old.csv",
        path: "C:\\logs\\old.csv",
        rowNum: 2,
        epochMs: Date.parse("2026-11-26T01:43:08.000Z"),
        utcText: "2026-11-26 01:43:08",
        rawFields: {},
      },
    ],
    "Stale Unified View"
  );

  await app.debug.refreshCaseTimeBoundsForTest(true);
  const spanText = app.document.getElementById("hunting-time-span-text");
  assert.equal(spanText.textContent, "2026-11-25 08:00:00 to 2026-11-28 22:15:30 UTC");

  const presetFull = app.document.getElementById("hunting-preset-full");
  presetFull.dispatchEvent({ type: "click" });
  await settleFrontend();
  await new Promise((r) => setTimeout(r, 10));
  const fromInput = app.document.getElementById("hunting-time-from");
  const toInput = app.document.getElementById("hunting-time-to");
  assert.equal(fromInput.value, "2026-11-25 08:00:00");
  assert.equal(toInput.value, "2026-11-28 22:15:30");

  // Date/time parsing edge cases
  assert.equal(
    app.debug.parseUserDateTimeToEpochForTest("2026-11-26 23:59:59 UTC", true),
    Date.parse("2026-11-26T23:59:59.999Z")
  );
  assert.equal(
    app.debug.parseUserDateTimeToEpochForTest("2026-11-26 14:30", false),
    Date.parse("2026-11-26T14:30:00.000Z")
  );
});

test("Targeted Hunt options and Threat Enrichment platform/host filters work", async () => {
  let lastWindowedArgs = null;
  let sessionEvents = [];
  const app = bootApp({
    commandHandlers: {
      prepare_unified_timeline_query: async (args) => {
        lastWindowedArgs = args.spec;
        sessionEvents = [
            {
              fileName: "messages-20261201.xz",
              path: "C:\\cases\\messages-20261201.xz",
              rowNum: 1,
              epochMs: Date.parse("2026-11-30T14:00:00Z"),
              utcText: "2026-11-30T14:00:00Z",
              host: "linux-web-01",
              platform: "Linux",
              logSource: "syslog",
              rawFields: {},
            },
            {
              fileName: "cloudtrail.json",
              path: "C:\\cases\\cloudtrail.json",
              rowNum: 2,
              epochMs: Date.parse("2026-11-30T14:05:00Z"),
              utcText: "2026-11-30T14:05:00Z",
              host: "aws-prod",
              platform: "AWS",
              logSource: "cloudtrail",
              rawFields: {},
            },
          ];
        return {sessionId:"option_session",totalMatches:2,totalSources:2,successfulSources:2,coverageStatus:"complete",indicatorResults:[],heuristicallyFilteredRows:42};
      },
      query_unified_timeline_page: async args => ({sessionId:args.sessionId,page:args.page,totalCount:2,events:sessionEvents,hasMore:false}),
    },
  });
  await loadFixture(app);

  const hideNoiseChk = app.document.getElementById("hunting-hide-noise-chk");
  const atimeChk = app.document.getElementById("hunting-include-atime-chk");
  const highRiskChk = app.document.getElementById("hunting-fse-high-risk-chk");
  hideNoiseChk.checked = true;
  atimeChk.checked = false;
  highRiskChk.checked = false;

  highRiskChk.checked = true;
  app.debug.getLoadedFilesForTest().push({
    path: "C:\\cases\\messages-20261201.xz",
    sheet: null,
    name: "messages-20261201.xz",
  });

  app.document.getElementById("cross-batch-search-btn").dispatchEvent({ type: "click" });
  await settleFrontend();
  await new Promise((r) => setTimeout(r, 15));

  assert.equal(lastWindowedArgs.hideBenignNoise, true);
  assert.equal(lastWindowedArgs.includeAccessTime, false);
  assert.equal(lastWindowedArgs.fseHighRiskOnly, true);

  const platFilter = app.document.getElementById("hunting-platform-filter");
  const hostFilter = app.document.getElementById("hunting-host-filter");
  assert.ok(platFilter.innerHTML.includes("Linux"));
  assert.ok(platFilter.innerHTML.includes("AWS"));
  assert.ok(hostFilter.innerHTML.includes("linux-web-01"));

  const statusText = app.document.getElementById("hunting-findings-title").textContent;
  assert.ok(statusText.includes("42 rows excluded by explicitly selected date-only filters"));

  // Threat Enrichment chain filters
  app.debug.renderScanSummaryForTest({
    rowsScanned: 10,
    matchedRows: 2,
    matchCount: 2,
    tactics: [],
    techniques: [],
    chains: [
      {
        chainId: 1,
        host: "linux-web-01",
        platform: "Linux",
        firstRow: 1,
        lastRow: 4,
        tacticCount: 3,
        eventCount: 3,
        rowCount: 3,
        score: 85,
        tacticNames: ["Execution", "Persistence", "Defense Evasion"],
        techniqueNames: ["T1072", "T1136.001"],
        sampleRows: [1, 2, 3],
      },
      {
        chainId: 2,
        host: "aws-prod",
        platform: "AWS",
        firstRow: 10,
        lastRow: 15,
        tacticCount: 2,
        eventCount: 2,
        rowCount: 2,
        score: 80,
        tacticNames: ["Initial Access", "Persistence"],
        techniqueNames: ["T1078.004"],
        sampleRows: [10, 11],
      },
    ],
  });

  const chainPlat = app.document.querySelector("#intel-chain-platform-filter");
  const chainList = app.document.querySelector("#intel-chain-list");
  assert.ok(chainPlat);
  assert.equal(chainList.children.length, 2);

  chainPlat.value = "Linux";
  chainPlat.dispatchEvent({ type: "change" });
  assert.equal(chainList.children[0].style.display, "");
  assert.equal(chainList.children[1].style.display, "none");
});







test("typed hunt uses backend session and exports that exact session", async () => {
  const calls = [];
  const exports = [];
  const app = bootApp({commandHandlers: {
    prepare_unified_timeline_query: async (args) => {
      calls.push(args);
      return {sessionId:"session_test", totalMatches: 800, undatedMatches: 2, totalSources:1, successfulSources:1, coverageStatus:"partial", sourceErrors:[{sourcePath:"fixture",errorMessage:"raw-only"}], indicatorResults:[{indicator:"regex:token{1,2}", totalMatches:800}]};
    },
    query_unified_timeline_page: async (args) => ({sessionId:args.sessionId,page:args.page,totalCount:800,events:[{fileName:"fixture",path:"fixture",rowNum:1,epochMs:null,utcText:null,rawFields:{}}],hasMore:true,coverageStatus:"partial"}),
    "plugin:dialog|save": async () => "C:\\exports\\session.xlsx",
    export_unified_timeline_session_xlsx: async (args) => {exports.push(args);return {totalExported:800,destPath:args.destPath};},
  }});
  await loadFixture(app);
  app.document.getElementById("cross-batch-input").value = "regex:token{1,2}";
  await app.debug.runCrossBatchSearchForTest();
  assert.equal(calls.length,1);
  assert.deepEqual([...calls[0].spec.indicators],["regex:token{1,2}"]);
  assert.equal(calls[0].spec.includeUndated,true);
  await app.debug.exportHuntedTimelineForTest();
  assert.equal(exports.length,1);
  assert.equal(exports[0].sessionId,"session_test");
});

test("unified grid paginates hunt session, add buttons removed, and full case export uses hunted session", async () => {
  const html = fs.readFileSync(path.resolve(__dirname, "..", "index.html"), "utf8");
  assert.equal(html.includes("correlation-add-folder-btn"), false);
  assert.equal(html.includes("correlation-add-file-btn"), false);

  const pageCalls = [];
  const prepareCalls = [];
  const sessionExports = [];
  const app = bootApp({
    commandHandlers: {
      prepare_unified_timeline_query: async (args) => {
        prepareCalls.push(args);
        return {
          sessionId: `session_${prepareCalls.length}`,
          totalMatches: 1200,
          undatedMatches: 0,
          totalSources: 1,
          successfulSources: 1,
          coverageStatus: "complete",
          sourceErrors: [],
          indicatorResults: [],
        };
      },
      query_unified_timeline_page: async (args) => {
        pageCalls.push(args);
        return {
          sessionId: args.sessionId,
          page: args.page,
          totalCount: 1200,
          events: [{ fileName: "auth.log", path: "C:\\logs\\auth.log", rowNum: args.page, epochMs: 1700000000000, utcText: "2026-11-23T10:00:00Z", rawFields: {} }],
          hasMore: args.page * args.pageSize < 1200,
          coverageStatus: "complete",
        };
      },
      "plugin:dialog|save": async () => "C:\\exports\\full_case_hunted.xlsx",
      export_unified_timeline_session_xlsx: async (args) => {
        sessionExports.push(args);
        return { totalExported: 1200, destPath: args.destPath };
      },
    },
  });
  await loadFixture(app);

  // Run hunt and open page 1 in Unified Grid
  await app.debug.runCrossBatchSearchForTest();
  app.document.getElementById("batch-view-all-unified-btn").dispatchEvent({ type: "click" });
  await settleFrontend();

  assert.equal(pageCalls.at(-1).page, 1);
  assert.equal(pageCalls.at(-1).pageSize, 500);
  assert.equal(app.document.getElementById("unified-hunt-page-label").textContent, "Page 1 of 3");
  assert.equal(app.document.getElementById("unified-hunt-next-btn").disabled, false);

  // Page to next directly inside Unified Grid
  app.document.getElementById("unified-hunt-next-btn").dispatchEvent({ type: "click" });
  await settleFrontend();
  assert.equal(pageCalls.at(-1).page, 2);
  assert.equal(app.document.getElementById("unified-hunt-page-label").textContent, "Page 2 of 3");

  // Changing a hunt input marks session dirty so Export Full Case (.xlsx) rebuilds with the new filter
  const tzField = app.document.getElementById("hunt-source-timezone");
  tzField.value = "America/New_York";
  tzField.dispatchEvent({ type: "change" });
  await app.debug.exportBatchForensicWorkbookForTest();
  assert.equal(prepareCalls.length, 2);
  assert.equal(prepareCalls[1].spec.timeRule.timezone, "America/New_York");
  assert.equal(sessionExports.length, 1);
  assert.equal(sessionExports[0].sessionId, "session_2");
});

// Regression: do not invalidate a running import or recursively remove sources.
test("failed switch preserves workspace and ignores removal during import", async () => {
  let rejectImport, entered;
  const started = new Promise(resolve => { entered = resolve; });
  let calls = 0;
  const app = bootApp({commandHandlers:{
    import_sheet: async args => {
      if (args.path.endsWith("bad.csv")) {
        calls++;
        return new Promise((resolve,reject) => { rejectImport = reject; entered(); });
      }
      return {rowCount:1,fromCache:true,columns:[{originalName:"Raw",sqlName:"raw"}]};
    }
  }});
  await loadFixture(app);
  const loaded = app.debug.getLoadedFilesForTest();
  loaded.push({path:"C:/fixture/bad.csv",sheet:"bad",name:"bad.csv",rowCount:1});
  for(let i=0;i<767;i++) loaded.push({path:"C:/fixture/file"+i+".csv",sheet:"data",name:"file"+i+".csv"});
  const before=loaded.map(f=>f.path);
  const pending=app.debug.switchLoadedFileForTest(1);
  await started;
  await app.debug.removeFileForTest();
  await app.debug.switchLoadedFileForTest(2);
  assert.deepEqual([...app.debug.getLoadedFilesForTest().map(f=>f.path)], [...before]);
  rejectImport(new Error("Another file is already being imported"));
  await pending;
  assert.equal(calls,1);
  assert.equal(app.debug.getLoadedFilesForTest().length,769);
  assert.equal(app.debug.getGuidedState().sourceLoadInFlight,false);
  assert.ok(app.debug.getLoadedFilesForTest()[1].error);
});
