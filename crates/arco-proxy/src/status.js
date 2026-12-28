// Shows /status and fetches it again every 5 seconds. Names of databases and users are whatever someone chose: they
// reach the page as text nodes only.
"use strict";

const EVERY = 5000;
const FETCH_LIMIT = 10000;
const MAX_ROWS = 500;
const MAX_SLOTS = 100;
const NONE = "—";

const byId = (id) => document.getElementById(id);

function element(tag, className, ...content) {
  const e = document.createElement(tag);
  if (className) e.className = className;
  e.append(...content);
  return e;
}

/** Sets text only if it differs, so that a screen reader is not told the same again. */
function setText(e, text) {
  if (e.textContent !== text) e.textContent = text;
}

// One of each for the page: making them anew for every cell is what would take the time.
const numbers = new Intl.NumberFormat("en-US");
const collator = new Intl.Collator();

const count = (n) => numbers.format(n);
const some = (n, one, many) => `${count(n)} ${n === 1 ? one : many}`;

function duration(seconds) {
  if (seconds === 0) return "0 s";
  if (seconds < 1) return `${Math.max(1, Math.round(seconds * 1000))} ms`;
  const s = Math.floor(seconds);
  if (s < 60) return `${s} s`;
  if (s < 3600) return `${Math.floor(s / 60)} min ${s % 60} s`;
  if (s < 86400) return `${Math.floor(s / 3600)} h ${Math.floor((s % 3600) / 60)} min`;
  return `${Math.floor(s / 86400)} d ${Math.floor((s % 86400) / 3600)} h`;
}

function bytes(n) {
  const units = ["B", "KiB", "MiB", "GiB", "TiB"];
  let i = 0;
  while (n >= 1024 && i < units.length - 1) {
    n /= 1024;
    i += 1;
  }
  return `${i > 0 && n < 10 ? n.toFixed(1) : Math.round(n)} ${units[i]}`;
}

const clock = (date) =>
  [date.getHours(), date.getMinutes(), date.getSeconds()].map((n) => String(n).padStart(2, "0")).join(":");

// Wait times, from what the histogram of a pool gained between two fetches.

const poolId = (pool) => JSON.stringify([pool.database, pool.user]);

/** The bucket counts gained since `before`; null if there is nothing to compare or nothing came. */
function gained(now, before) {
  if (!before) return null;
  const counts = (h) => [...h.buckets.map((bucket) => bucket[1]), h.count];
  const old = counts(before);
  const gain = counts(now).map((n, i) => n - old[i]);
  // Less than before: the counters began anew.
  return gain[gain.length - 1] > 0 && gain.every((n) => n >= 0) ? gain : null;
}

/** The upper bound of the bucket that the quantile is in, in seconds; Infinity above the last one. */
function quantile(q, histogram, gain) {
  if (!gain) return null;
  const rank = q * gain[gain.length - 1];
  const at = histogram.buckets.findIndex((_, i) => gain[i] >= rank);
  return at < 0 ? Infinity : histogram.buckets[at][0];
}

function waitText(bound, pool) {
  if (bound === null) return NONE;
  if (bound === Infinity) return `> ${duration(pool.wait_seconds.buckets.at(-1)[0])}`;
  return `≤ ${duration(bound)}`;
}

// Tables.

/**
 * A table of at most `limit` rows whose header buttons sort it. A column: `title`, `value(row)` to sort by, and optionally `text(row)` to show,
 * `mark(row)`, a class for the cell, `words`, true if it is not a number, and `short`, true if those never wrap.
 */
class Table {
  constructor(table, limit, columns) {
    this.limit = limit;
    this.columns = columns;
    this.rows = [];
    this.sorted = null;
    this.descending = false;
    this.body = element("tbody");
    /** For each row on the page, its element and its cells. */
    this.drawn = [];
    this.heads = columns.map((column, i) => {
      const button = element("button", "", column.title, element("span", "arrow"));
      button.type = "button";
      button.lastChild.ariaHidden = "true";
      button.addEventListener("click", () => this.sortBy(i));
      const head = element("th", column.words ? "words" : "", button);
      head.scope = "col";
      return head;
    });
    table.append(element("thead", "", element("tr", "", ...this.heads)), this.body);
  }

  sortBy(i) {
    // Of a number, the largest is what one looks for.
    this.descending = this.sorted === i ? !this.descending : !this.columns[i].words;
    this.sorted = i;
    this.heads.forEach((head, at) => {
      const order = this.descending ? "descending" : "ascending";
      if (at === i) head.setAttribute("aria-sort", order);
      else head.removeAttribute("aria-sort");
      head.querySelector(".arrow").textContent = at === i ? (this.descending ? "▼" : "▲") : "";
    });
    this.draw();
  }

  show(rows) {
    this.rows = rows;
    this.draw();
  }

  draw() {
    let rows = this.rows;
    if (this.sorted !== null) {
      const { value } = this.columns[this.sorted];
      const sign = this.descending ? -1 : 1;
      rows = [...rows].sort((a, b) => {
        const [x, y] = [value(a), value(b)];
        // What there is no value for comes last either way.
        if (x === null || y === null) return (x === null) - (y === null);
        if (typeof x === "string") return sign * collator.compare(x, y);
        return x === y ? 0 : sign * (x < y ? -1 : 1);
      });
    }
    rows = rows.slice(0, this.limit);
    for (const { line } of this.drawn.splice(rows.length)) line.remove();
    rows.forEach((row, i) => {
      if (i === this.drawn.length) this.addLine();
      this.columns.forEach(({ value, text, mark, words, short }, at) => {
        const shown = text ? text(row) : words ? value(row) : count(value(row));
        const className = [words ? "words" : "", short ? "short" : "", (mark && mark(row)) || ""].filter(Boolean).join(" ");
        // With thousands of pools most cells say what they said before. Those are not touched: that is far less work,
        // and text someone has selected stays so.
        const cell = this.drawn[i].cells[at];
        if (cell.shown !== shown) cell.element.textContent = cell.shown = shown;
        if (cell.className !== className) cell.element.className = cell.className = className;
      });
    });
  }

  addLine() {
    const cells = this.columns.map(() => ({ element: element("td"), shown: "", className: "" }));
    const line = element("tr", "", ...cells.map((cell) => cell.element));
    this.drawn.push({ line, cells });
    this.body.append(line);
  }
}

const words = (title, value, more) => ({ title, value, words: true, ...more });
const number = (title, value, more) => ({ title, value, ...more });
const time = (title, value, more) => ({ title, value, text: (row) => duration(value(row)), ...more });
const alarm = (value) => (row) => (value(row) > 0 ? "warn" : "");

// All of them: one that is paused or has clients waiting must not be missing without a word.
const poolsTable = new Table(byId("pools"), Infinity, [
  words("Database", (p) => p.database),
  words("User", (p) => p.user),
  words("Upstream", (p) => p.upstream),
  words("State", (p) => (p.paused ? "Paused" : "Serving"), { mark: (p) => (p.paused ? "warn" : "") }),
  number("Clients", (p) => p.clients, {
    text: (p) => (p.max_clients === null ? count(p.clients) : `${count(p.clients)} of ${count(p.max_clients)}`),
    mark: (p) => (p.max_clients !== null && p.clients >= 0.9 * p.max_clients ? "warn" : ""),
  }),
  number("Clients active", (p) => p.clients_active),
  number("Clients waiting", (p) => p.clients_waiting, { mark: alarm((p) => p.clients_waiting) }),
  time("Oldest wait", (p) => p.oldest_wait_seconds, {
    text: (p) => (p.clients_waiting > 0 ? duration(p.oldest_wait_seconds) : NONE),
    mark: alarm((p) => p.clients_waiting),
  }),
  number("Clients idle", (p) => p.clients_idle),
  number("Servers in use", (p) => p.servers_active),
  number("Servers idle", (p) => p.servers_idle),
  number("Pool size", (p) => p.pool_size),
  number("Wait p50", (p) => p.p50, { text: (p) => waitText(p.p50, p) }),
  number("Wait p99", (p) => p.p99, { text: (p) => waitText(p.p99, p) }),
  number("Wait timeouts", (p) => p.wait_timeouts_total, { mark: alarm((p) => p.wait_timeouts_total) }),
  number("Login failures", (p) => p.login_failures_total, { mark: alarm((p) => p.login_failures_total) }),
  time("Oldest transaction", (p) => p.oldest_transaction_seconds, {
    text: (p) => (p.oldest_transaction_seconds > 0 ? duration(p.oldest_transaction_seconds) : NONE),
  }),
]);

const STATES = { idle: "Idle", active: "Active", closing: "Closing", waiting: "Waiting", in_transaction: "In transaction" };
const stateColumn = words("State", (row) => STATES[row.state] || row.state, {
  short: true,
  mark: (row) => (row.state === "waiting" ? "warn" : ""),
});

const clientsTable = new Table(byId("clients"), MAX_ROWS, [
  words("Database", (c) => c.database),
  words("User", (c) => c.user),
  words("Address", (c) => c.source, { short: true }),
  stateColumn,
  time("In this state", (c) => c.state_seconds),
  time("Connected", (c) => c.connected_seconds),
  words("TLS", (c) => (c.tls ? "Yes" : "No")),
  number("Process id", (c) => c.pid, { text: (c) => String(c.pid) }),
]);

const serversTable = new Table(byId("servers"), MAX_ROWS, [
  words("Database", (s) => s.pool.database),
  words("User", (s) => s.pool.user),
  stateColumn,
  time("Idle for", (s) => s.idle_seconds, { text: (s) => (s.state === "idle" ? duration(s.idle_seconds) : NONE) }),
  time("Open for", (s) => s.age_seconds),
  number("Statements", (s) => s.statements),
  number("Process id", (s) => s.backend_pid, { text: (s) => String(s.backend_pid) }),
]);

/** How many rows there are and which of them are shown. */
function rowsNote(total, sent, one, many, empty) {
  if (total === 0) return empty;
  const shown = Math.min(sent, MAX_ROWS);
  let text = `${some(total, one, many)}.`;
  if (shown < total) text += ` ${count(shown)} are shown, ${count(total - shown)} are not.`;
  if (sent < total) text += ` Sorting covers the first ${count(sent)}.`;
  return text;
}

// The node and its upstreams.

function figure(title, text, used, limit) {
  const value = element("dd", "", text);
  if (limit) {
    const meter = element("progress");
    meter.max = limit;
    meter.value = Math.min(used, limit);
    meter.setAttribute("aria-label", title);
    if (used >= 0.9 * limit) value.className = "warn";
    value.append(meter);
  }
  return element("div", "", element("dt", "", title), value);
}

function showNode(node) {
  byId("node").replaceChildren(
    figure("Clients", `${count(node.clients)} of ${count(node.max_clients)}`, node.clients, node.max_clients),
    figure("Memory for client data", `${bytes(node.memory_used)} of ${bytes(node.memory_limit)}`, node.memory_used, node.memory_limit),
    figure("Logging in", count(node.unauthenticated)),
    figure("Configuration", `Generation ${count(node.config_generation)}`),
  );
}

/** One slot for each connection the upstream may have, or for a few of them if there are many. */
function slots(busy, idle, max) {
  const each = Math.ceil(max / MAX_SLOTS);
  const upTo = (n) => Math.ceil(n / each);
  const strip = element("div", "slots");
  strip.setAttribute("aria-hidden", "true");
  for (let i = 0; i < upTo(max); i += 1) {
    strip.append(element("span", i < upTo(busy) ? "slot busy" : i < upTo(busy + idle) ? "slot idle" : "slot"));
  }
  return [strip, each];
}

function showUpstreams(upstreams, pools) {
  byId("upstreams").replaceChildren(
    ...upstreams.map((upstream) => {
      const mine = pools.filter((pool) => pool.upstream === upstream.name);
      const sum = (field) => mine.reduce((total, pool) => total + pool[field], 0);
      // What is open beyond the idle and closing ones is in use, whichever pool it belongs to by now.
      const idle = Math.min(sum("servers_idle"), upstream.servers);
      const taken = upstream.servers - idle;
      const closing = Math.min(sum("servers_closing"), taken);
      const waiting = sum("clients_waiting");
      const [strip, each] = slots(taken, idle, upstream.upstream_max);
      const leaving = closing > 0 ? `, ${count(closing)} closing` : "";
      const text = `${count(taken - closing)} in use, ${count(idle)} idle${leaving}, at most ${count(upstream.upstream_max)}.`;
      const line = element("p", "", text);
      if (each > 1) line.append(` Each square is ${count(each)} connections.`);
      if (waiting > 0) line.append(" ", element("strong", "warn", `${some(waiting, "client is", "clients are")} waiting.`));
      return element("article", "", element("h3", "", upstream.name), strip, line);
    }),
  );
}

// Fetching.

let last = null;
let lastAt = null;

function show(status) {
  const { node } = status;
  // A process that started anew has nothing in common with the one before.
  const before = last && last.node.started_at === node.started_at ? last.pools : [];
  const waits = new Map(before.map((pool) => [poolId(pool), pool.wait_seconds]));
  const pools = status.pools.map((pool) => {
    const gain = gained(pool.wait_seconds, waits.get(poolId(pool)));
    return { ...pool, p50: quantile(0.5, pool.wait_seconds, gain), p99: quantile(0.99, pool.wait_seconds, gain) };
  });

  const uptime = Math.max(0, (Date.parse(status.time) - Date.parse(node.started_at)) / 1000);
  setText(byId("summary"), `Version ${node.version}, running for ${duration(uptime)}. Updated at ${clock(new Date())}.`);
  const rejected = node.config_error !== null;
  if (rejected) {
    setText(byId("config-error"), node.config_error);
    setText(byId("config-kept"), `The proxy goes on with configuration ${count(node.config_generation)}. Correct the file and reload again.`);
  }
  byId("rejected").hidden = !rejected;
  showNode(node);
  showUpstreams(node.upstreams, pools);
  poolsTable.show(pools);
  clientsTable.show(status.clients);
  serversTable.show(status.servers);
  setText(byId("clients-note"), rowsNote(status.clients_total, status.clients.length, "client is logged in", "clients are logged in",
    "No client is logged in. One appears here once it connects to the proxy with the database, user and password of a pool."));
  setText(byId("servers-note"), rowsNote(status.servers_total, status.servers.length, "connection is open", "connections are open",
    "None is open. The proxy opens one when a client runs a statement."));
  byId("data").hidden = false;
  last = status;
}

function showStale(text) {
  setText(byId("stale"), text);
  byId("stale").hidden = false;
  document.body.classList.add("stale");
}

function showDisconnected(why) {
  const since = lastAt ? `No connection since ${clock(lastAt)}. What is shown below is from then.` : "No connection to the proxy yet.";
  showStale(`${since} ${why}`);
}

const REASONS = {
  401: "The proxy asks for the password: load the page again.",
  429: "Too many wrong passwords came from this address: wait a minute.",
  503: "The proxy is shutting down or has too many connections to this page.",
};

/** The status document; null, after saying why, if it could not be had. */
async function load() {
  try {
    // From the origin: a page address with a password in it cannot be fetched from.
    const response = await fetch(new URL("/status", location.origin), {
      cache: "no-store",
      signal: AbortSignal.timeout(FETCH_LIMIT),
    });
    if (response.ok) return await response.json();
    showDisconnected(REASONS[response.status] || `The proxy answered with status ${response.status}.`);
  } catch {
    showDisconnected("Trying again every 5 seconds.");
  }
  return null;
}

async function update() {
  const status = await load();
  if (status) {
    try {
      show(status);
      lastAt = new Date();
      byId("stale").hidden = true;
      document.body.classList.remove("stale");
    } catch (error) {
      console.error(error);
      showStale(`The proxy answers, but this page failed to show it: what is below may be old or incomplete. This is a fault of the page. ${error}`);
    }
  }
  setTimeout(update, EVERY);
}

update();
