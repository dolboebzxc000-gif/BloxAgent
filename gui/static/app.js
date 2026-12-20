"use strict";

/* BloxAgent dashboard: без сборки, без зависимостей.
   Сеть — api() с таймаутом/ретраем, состояние — App, всё остальное — рендер. */

const $ = (id) => document.getElementById(id);
const LAST_SCRIPT = "bloxagent.lastScript";
const DRAFT_PREFIX = "bloxagent.draft.";
const METHOD_KEY = "bloxagent.method";

const App = {
  online: true,
  attached: false,
  pid: null,
  method: null,
  methodNote: null,
  selectedPid: null,
  processes: [],
  scripts: [],
  executor: null,
  game: null,
  agent: null,
  lastError: null,
  mock: false,
  scriptsDir: "",
  filters: { print: true, warn: true, error: true, info: true, sys: true },
};

const Busy = { attach: false, detach: false, run: false, diag: false, save: false, refresh: false };
let current = null;
let savedSource = "";
let editorDirty = false;
let ringLines = [];
let localLines = [];
let consolePinned = true;
let consoleBusy = false;
let refreshTimer = null;
let refreshFailures = 0;
let draftTimer = null;
const clientRows = new Map();
const scriptRows = new Map();
const DEFAULT_SOURCE = "-- BloxAgent\n-- Ctrl+Enter — выполнить, Ctrl+S — сохранить\n\nprint(\"hello from BloxAgent\")\n";

/* ---------- сеть ---------- */
function sleep(ms) { return new Promise((resolve) => setTimeout(resolve, ms)); }

function markOnline(online, error) {
  const was = App.online;
  App.online = online;
  App.lastError = error || null;
  $("offlineBanner").classList.toggle("hidden", online);
  $("sbNet").textContent = online ? "online" : "offline";
  $("sbNet").classList.toggle("bad", !online);
  if (!online) {
    $("offlineText").textContent = "сервер недоступен: " + (error || "нет ответа");
    setStatus("dead");
    if (was) toast("нет связи с дашбордом — повторяю", "err");
  } else if (!was) {
    toast("связь с сервером восстановлена", "ok");
    setStatus(App.attached ? "on" : "offline");
  }
  if (was !== online) updateButtons();
}

async function api(path, options, cfg) {
  const opts = Object.assign({}, options || {});
  const method = (opts.method || "GET").toUpperCase();
  const conf = Object.assign({ timeout: 15000, retries: method === "GET" ? 1 : 0 }, cfg || {});
  opts.headers = Object.assign({}, opts.headers || {});
  if (opts.body !== undefined && !opts.headers["Content-Type"]) {
    opts.headers["Content-Type"] = "application/json";
  }
  let last = "неизвестная ошибка";
  for (let attempt = 0; attempt <= conf.retries; attempt++) {
    const ctrl = new AbortController();
    const timer = setTimeout(() => ctrl.abort(), conf.timeout);
    try {
      const res = await fetch(path, Object.assign({}, opts, { signal: ctrl.signal }));
      const text = await res.text();
      let data = null;
      try { data = JSON.parse(text); } catch (err) { data = null; }
      if (!data || typeof data !== "object") {
        data = { ok: false, error: "сервер вернул не JSON (HTTP " + res.status + ")" };
      }
      data.status = res.status;
      if (res.status >= 500 && attempt < conf.retries) {
        last = data.error || ("HTTP " + res.status);
        await sleep(250);
        continue;
      }
      markOnline(true);
      return data;
    } catch (err) {
      if (err && err.name === "AbortError") last = "таймаут запроса (" + Math.round(conf.timeout / 1000) + " c)";
      else last = "сеть: " + (err && err.message ? err.message : err);
      if (attempt < conf.retries) { await sleep(250); continue; }
    } finally {
      clearTimeout(timer);
    }
  }
  markOnline(false, last);
  return { ok: false, error: last, network: true };
}

/* ---------- мелочи ---------- */
const toastSeen = new Map();
function toast(text, kind) {
  const message = String(text || "ошибка");
  const key = (kind || "info") + "|" + message;
  const now = Date.now();
  if (toastSeen.has(key) && now - toastSeen.get(key) < 2500) return;
  toastSeen.set(key, now);
  for (const [k, ts] of toastSeen) if (now - ts > 10000) toastSeen.delete(k);
  const box = document.createElement("div");
  box.className = "toast " + (kind || "info");
  box.setAttribute("role", "status");
  const title = document.createElement("div");
  title.className = "tt";
  title.textContent = kind === "err" ? "ERROR" : kind === "ok" ? "OK" : kind === "warn" ? "WARN" : "INFO";
  const body = document.createElement("div");
  body.textContent = message;
  box.appendChild(title); box.appendChild(body);
  box.onclick = () => box.remove();
  $("toasts").appendChild(box);
  while ($("toasts").children.length > 5) $("toasts").firstChild.remove();
  setTimeout(() => { box.style.opacity = "0"; box.style.transition = "opacity .25s"; }, 4200);
  setTimeout(() => box.remove(), 4600);
}

function fmtTime(ms) {
  const d = new Date(ms || Date.now());
  return d.toTimeString().slice(0, 8);
}

function setStatus(mode) {
  const pill = $("statusPill");
  pill.classList.remove("on", "wait", "dead");
  const label = $("statusText");
  if (mode === "on") { pill.classList.add("on"); label.textContent = "ATTACHED"; }
  else if (mode === "wait") { pill.classList.add("wait"); label.textContent = "CONNECTING"; }
  else if (mode === "dead") { pill.classList.add("dead"); label.textContent = "NO SERVER"; }
  else { label.textContent = "OFFLINE"; }
}

function setRunHint(text) { $("execHint").textContent = text; }

function store(key, value) {
  try {
    if (value === null || value === undefined) localStorage.removeItem(key);
    else localStorage.setItem(key, value);
  } catch (err) { /* localStorage может быть выключен */ }
}

function load(key) {
  try { return localStorage.getItem(key); } catch (err) { return null; }
}

function updateButtons() {
  const online = App.online;
  const attached = App.attached;
  $("btnInject").disabled = !online || attached || Busy.attach || Busy.detach;
  $("btnDetach").disabled = !online || !attached || Busy.detach || Busy.attach || Busy.run;
  $("btnRun").disabled = !online || !attached || Busy.run || Busy.attach || Busy.detach;
  $("btnDiag").disabled = !online || !attached || Busy.diag || Busy.attach;
  $("btnSave").disabled = !online || !current || Busy.save;
  $("btnRename").disabled = !online || !current;
  $("btnDelete").disabled = !online || !current;
  $("btnNew").disabled = !online;
  $("clientSelect").disabled = attached || !online || Busy.attach || Busy.detach;
  $("methodSelect").disabled = attached || !online || Busy.attach || Busy.detach;
  $("btnRefresh").disabled = Busy.refresh;
}

/* ---------- консоль ---------- */
function lineKey(line) {
  return (line.t || 0) + "|" + (line.level || "print") + "|" + (line.text || "");
}

function normalizeLevel(level) {
  const value = String(level || "print").toLowerCase();
  if (value === "warning") return "warn";
  if (value === "err") return "error";
  if (value === "info" || value === "warn" || value === "error" || value === "sys") return value;
  return "print";
}

function atBottom() {
  const log = $("consoleLog");
  return log.scrollHeight - log.scrollTop - log.clientHeight < 36;
}

function updateConsoleMeta() {
  const rows = $("consoleLog").children;
  let visible = 0;
  for (let i = 0; i < rows.length; i++) if (!rows[i].hidden) visible++;
  $("consoleMeta").textContent = visible + " / " + rows.length + " lines";
}

function scrollToBottom() {
  const log = $("consoleLog");
  log.scrollTop = log.scrollHeight;
  consolePinned = true;
  $("btnScrollBottom").classList.add("hidden");
}

function appendRow(level, text, ts) {
  const log = $("consoleLog");
  const lvl = normalizeLevel(level);
  const row = document.createElement("div");
  row.className = "entry " + lvl;
  row.dataset.level = lvl;
  const t = document.createElement("span"); t.className = "t"; t.textContent = fmtTime(ts);
  const l = document.createElement("span"); l.className = "lvl"; l.textContent = lvl;
  const m = document.createElement("span"); m.className = "txt"; m.textContent = String(text == null ? "" : text);
  row.appendChild(t); row.appendChild(l); row.appendChild(m);
  row.hidden = !App.filters[lvl];
  log.appendChild(row);
  while (log.children.length > 1000) log.firstChild.remove();
  return row;
}

function applyFilters() {
  const rows = $("consoleLog").children;
  for (let i = 0; i < rows.length; i++) {
    rows[i].hidden = !App.filters[rows[i].dataset.level || "print"];
  }
  for (const btn of $("levelFilters").querySelectorAll(".lvl-filter")) {
    btn.classList.toggle("off", !App.filters[btn.dataset.level]);
  }
  updateConsoleMeta();
}

function rebuildConsole(pinned) {
  const log = $("consoleLog");
  const previous = log.scrollTop;
  log.innerHTML = "";
  for (const line of ringLines) appendRow(line.level, line.text, line.t);
  for (const line of localLines) appendRow(line.level, line.text, line.t);
  applyFilters();
  if (pinned) scrollToBottom();
  else log.scrollTop = previous;
}

function syncConsole(lines) {
  const oldKeys = ringLines.map(lineKey);
  const newKeys = lines.map(lineKey);
  const prefix = oldKeys.length <= newKeys.length &&
    oldKeys.every((key, idx) => key === newKeys[idx]);
  const wasPinned = atBottom();
  if (prefix) {
    for (let i = ringLines.length; i < lines.length; i++) {
      appendRow(lines[i].level, lines[i].text, lines[i].t);
    }
    ringLines = lines;
    updateConsoleMeta();
  } else {
    ringLines = lines;
    rebuildConsole(wasPinned);
  }
  if (wasPinned) scrollToBottom();
  else {
    consolePinned = false;
    $("btnScrollBottom").classList.remove("hidden");
  }
}

async function pullConsole() {
  if (!App.attached || consoleBusy) return;
  consoleBusy = true;
  try {
    const data = await api("/api/console?limit=300", {}, { timeout: 8000, retries: 0 });
    if (data.ok && Array.isArray(data.lines)) syncConsole(data.lines);
  } finally {
    consoleBusy = false;
  }
}

function appendLocal(level, text) {
  const wasPinned = atBottom();
  const line = { t: Date.now(), level: normalizeLevel(level), text: String(text) };
  localLines.push(line);
  if (localLines.length > 200) localLines = localLines.slice(-200);
  appendRow(line.level, line.text, line.t);
  updateConsoleMeta();
  if (wasPinned) scrollToBottom();
}

async function clearConsole() {
  const was = App.attached;
  let warning = "";
  if (was) {
    const data = await api("/api/clear", { method: "POST", body: "{}" }, { timeout: 8000, retries: 0 });
    if (!data.ok) warning = data.error || "clear failed";
  }
  ringLines = [];
  localLines = [];
  $("consoleLog").innerHTML = "";
  consolePinned = true;
  $("btnScrollBottom").classList.add("hidden");
  updateConsoleMeta();
  if (warning) toast("локально очищено; сервер: " + warning, "warn");
  else toast("консоль очищена", "ok");
}

/* ---------- клиенты ---------- */
function processName(pid) {
  const proc = (App.processes || []).find((p) => p.pid === pid);
  return proc && proc.name ? proc.name : "pid " + pid;
}

function syncClientSelect() {
  const sel = $("clientSelect");
  const wanted = new Map();
  wanted.set("", "auto-detect");
  for (const p of App.processes || []) {
    wanted.set(String(p.pid), (p.name || "process") + " #" + p.pid);
  }
  if (App.attached && App.pid) wanted.set(String(App.pid), processName(App.pid) + " #" + App.pid + " (attached)");
  for (const opt of Array.from(sel.options)) {
    if (!wanted.has(opt.value)) opt.remove();
  }
  for (const [value, text] of wanted) {
    let opt = Array.from(sel.options).find((o) => o.value === value);
    if (!opt) {
      opt = document.createElement("option");
      opt.value = value;
      sel.appendChild(opt);
    }
    if (opt.textContent !== text) opt.textContent = text;
  }
  const desired = App.attached && App.pid ? String(App.pid)
    : (App.selectedPid ? String(App.selectedPid) : "");
  const exists = Array.from(sel.options).some((o) => o.value === desired);
  if (!exists && !App.attached) App.selectedPid = null;
  sel.value = exists ? desired : "";
  sel.title = App.attached ? "клиент залочен на время attach; сначала Detach"
    : "процесс для инжекта (auto-detect — первый Roblox)";
}

function renderClients() {
  const box = $("clientList");
  const list = App.processes || [];
  for (const [key, row] of clientRows) {
    if (!list.some((p) => String(p.pid) === key)) { row.remove(); clientRows.delete(key); }
  }
  let empty = box.querySelector(".empty");
  if (!list.length) {
    if (!empty) {
      empty = document.createElement("div");
      empty.className = "empty";
      empty.textContent = "Roblox не запущен";
      box.appendChild(empty);
    }
    return;
  }
  if (empty) empty.remove();
  for (const p of list) {
    const key = String(p.pid);
    let row = clientRows.get(key);
    if (!row) {
      row = document.createElement("div");
      row.className = "client";
      row.dataset.pid = key;
      const dot = document.createElement("span"); dot.className = "cd";
      const name = document.createElement("span"); name.className = "cname";
      const pid = document.createElement("span"); pid.className = "cpid";
      const detach = document.createElement("button");
      detach.className = "mini client-detach hidden";
      detach.title = "detach от этого процесса";
      detach.textContent = "×";
      row.appendChild(dot); row.appendChild(name); row.appendChild(pid); row.appendChild(detach);
      row._name = name; row._pid = pid; row._detach = detach;
      row.onclick = () => {
        if (App.attached && App.pid !== p.pid) {
          toast("сначала Detach: клиент залочен на pid " + App.pid, "warn");
          return;
        }
        App.selectedPid = p.pid;
        store("bloxagent.selectedPid", String(p.pid));
        renderClients();
        syncClientSelect();
      };
      detach.onclick = (ev) => { ev.stopPropagation(); detachClient(); };
      box.appendChild(row);
      clientRows.set(key, row);
    }
    const attached = App.attached && App.pid === p.pid;
    const selected = !App.attached && App.selectedPid === p.pid;
    row.classList.toggle("live", attached);
    row.classList.toggle("active", attached || selected);
    row.title = attached ? "attached" : selected ? "выбран" : "выбрать";
    row._name.textContent = p.name || "process";
    row._pid.textContent = "#" + p.pid;
    row._detach.classList.toggle("hidden", !attached);
  }
}

/* ---------- скрипты ---------- */
function renderScripts() {
  const box = $("scriptList");
  const list = App.scripts || [];
  for (const [name, row] of scriptRows) {
    if (!list.includes(name)) { row.remove(); scriptRows.delete(name); }
  }
  let empty = box.querySelector(".empty");
  if (!list.length) {
    if (!empty) {
      empty = document.createElement("div");
      empty.className = "empty";
      empty.textContent = "пусто — создай main.luau";
      box.appendChild(empty);
    }
    return;
  }
  if (empty) empty.remove();
  for (const name of list) {
    let row = scriptRows.get(name);
    if (!row) {
      row = document.createElement("div");
      row.className = "script";
      row.dataset.name = name;
      const icon = document.createElement("span"); icon.className = "sicon"; icon.textContent = "◇";
      const nm = document.createElement("span"); nm.className = "sname";
      const del = document.createElement("button");
      del.className = "mini row-del";
      del.title = "удалить скрипт";
      del.textContent = "×";
      row.appendChild(icon); row.appendChild(nm); row.appendChild(del);
      row._name = nm;
      row.onclick = () => loadScript(name);
      del.onclick = (ev) => { ev.stopPropagation(); deleteScript(name); };
      box.appendChild(row);
      scriptRows.set(name, row);
    }
    row._name.textContent = name;
    row.classList.toggle("active", current === name);
    row.title = name;
  }
}

/* ---------- редактор ---------- */
function updateGutter() {
  const lines = ($("editor").value || "").split("\n").length;
  const parts = [];
  for (let i = 1; i <= lines; i++) parts.push(String(i));
  $("gutter").textContent = parts.join("\n");
}

function refreshDirty() {
  editorDirty = (($("editor").value || "") !== savedSource);
  $("dirtyMark").classList.toggle("show", editorDirty);
  $("tabName").textContent = current || "untitled";
  document.title = (editorDirty ? "● " : "") + (current || "untitled") + " — BloxAgent";
  updateButtons();
}

function draftFor(name) {
  const raw = load(DRAFT_PREFIX + name);
  return raw === null ? null : raw;
}

function scheduleDraft() {
  clearTimeout(draftTimer);
  draftTimer = setTimeout(persistDraft, 350);
}

function persistDraft() {
  if (!current) return;
  const text = $("editor").value || "";
  if (text === savedSource) store(DRAFT_PREFIX + current, null);
  else store(DRAFT_PREFIX + current, text);
}

function setEditor(name, saved, display) {
  current = name;
  savedSource = saved;
  $("editor").value = display === undefined ? saved : display;
  store(LAST_SCRIPT, name);
  updateGutter();
  refreshDirty();
  renderScripts();
  $("editor").scrollTop = 0;
  $("gutter").scrollTop = 0;
}

async function loadScript(name) {
  if (!name) return;
  if (editorDirty && current && current !== name) {
    if (!confirm("Есть несохранённые изменения. Сохранить черновик и переключиться?")) return;
    persistDraft();
  }
  const data = await api("/api/scripts/" + encodeURIComponent(name), {}, { timeout: 10000 });
  if (!data.ok) { toast(data.error || "не удалось открыть " + name, "err"); return; }
  let display = data.source;
  const draft = draftFor(name);
  if (draft !== null && draft !== data.source) display = draft;
  setEditor(name, data.source, display);
  if (display !== data.source) toast("восстановлен черновик: " + name, "info");
}

async function saveScript() {
  if (!current) {
    const name = prompt("Имя скрипта (.luau)", "main.luau");
    if (!name) return;
    await createScript(name, $("editor").value);
    return;
  }
  Busy.save = true;
  updateButtons();
  $("btnSave").textContent = "…";
  const data = await api("/api/scripts/" + encodeURIComponent(current), {
    method: "POST", body: JSON.stringify({ source: $("editor").value }),
  }, { timeout: 20000, retries: 0 });
  Busy.save = false;
  $("btnSave").textContent = "Save";
  updateButtons();
  if (!data.ok) { toast(data.error || "сохранение не удалось", "err"); return; }
  savedSource = $("editor").value;
  store(DRAFT_PREFIX + current, null);
  refreshDirty();
  toast("сохранено: " + current, "ok");
  refresh();
}

async function createScript(name, text) {
  const clean = String(name).trim();
  if (!clean || !/\.(luau|lua|txt)$/i.test(clean)) {
    toast("имя должно заканчиваться на .luau/.lua/.txt", "err");
    return false;
  }
  if ((App.scripts || []).includes(clean) && !confirm("Скрипт " + clean + " уже есть. Перезаписать?")) return false;
  const data = await api("/api/scripts", {
    method: "POST", body: JSON.stringify({ name: clean, source: text || "" }),
  }, { timeout: 20000, retries: 0 });
  if (!data.ok) { toast(data.error || "не удалось создать скрипт", "err"); return false; }
  await refresh();
  await loadScript(clean);
  toast("создан: " + clean, "ok");
  return true;
}

async function newScript() {
  const name = prompt("Имя скрипта (.luau)", "script" + Math.floor(Math.random() * 900 + 100) + ".luau");
  if (!name) return;
  await createScript(name, "-- " + name + "\nprint(\"hello from BloxAgent\")\n");
}

async function renameScript() {
  if (!current) return;
  const proposed = prompt("Новое имя скрипта", current);
  if (!proposed || proposed.trim() === current) return;
  const target = proposed.trim();
  if (!/\.(luau|lua|txt)$/i.test(target)) { toast("имя должно заканчиваться на .luau/.lua/.txt", "err"); return; }
  const data = await api("/api/scripts/" + encodeURIComponent(current) + "/rename", {
    method: "POST", body: JSON.stringify({ to: target }),
  }, { timeout: 20000, retries: 0 });
  if (!data.ok) { toast(data.error || "переименование не удалось", "err"); return; }
  const old = current;
  store(DRAFT_PREFIX + old, null);
  if (load(DRAFT_PREFIX + data.name) !== null) {
    // черновик нового имени мог остаться от удалённого файла — не тащим его
    store(DRAFT_PREFIX + data.name, null);
  }
  current = data.name;
  store(LAST_SCRIPT, data.name);
  persistDraft();
  refreshDirty();
  await refresh();
  toast("переименован: " + old + " → " + data.name, "ok");
}

async function deleteScript(name) {
  const target = name || current;
  if (!target) return;
  if (!confirm("Удалить скрипт " + target + "?")) return;
  const data = await api("/api/scripts/" + encodeURIComponent(target), { method: "DELETE" }, { timeout: 15000 });
  if (!data.ok) { toast(data.error || "удаление не удалось", "err"); return; }
  store(DRAFT_PREFIX + target, null);
  toast("удалён: " + target, "ok");
  if (current === target) {
    current = null;
    savedSource = "";
    $("editor").value = "";
    localLines = [];
    await refresh();
    const next = (App.scripts || [])[0];
    if (next) await loadScript(next);
    else setEditor("main.luau", DEFAULT_SOURCE, DEFAULT_SOURCE);
  } else {
    await refresh();
  }
}

/* ---------- executor ---------- */
const REASON_TEXT = {
  not_scanned: "executor ещё не сканировал модуль — нажми Diagnose",
  game_module_not_found: "game-модуль не найден — инжект не в ту игру",
  offsets_not_found: "нет offsets-файла: положи bloxagent.offsets.json рядом с DLL",
  patterns_not_found: "паттерны не совпали с этой версией игры — нужны новые offsets",
  lua_state_not_configured: "lua_state_rva не задан: нужен offsets или эвристика",
  lua_state_not_found: "lua_State не найден: ни lua_state_rva, ни эвристика по куче не дали валидный state",
  lua_state_null: "lua_state_rva устарел: глобальный Luau state не найден",
  lua_state_cell_unreadable: "ячейка lua_state_rva за PAGE_NOACCESS — offsets протухли",
  lua_state_unreadable: "lua_State есть, но top/base/ci/global не сходятся",
  not_found: "game-модуль не найден в списке модулей",
  busy: "предыдущий скрипт ещё выполняется — дождись console",
  agent_lost: "соединение с payload потеряно — Inject заново",
  state_failed: "payload не отдал state — смотри console/логи",
  timeout: "executor не ответил вовремя",
};

function execNum(value) {
  return (typeof value === "number" && isFinite(value)) ? value : null;
}

/* Категория + что именно не хватает. exec не готов — это оффсеты, state или функции,
   и панель обязана назвать категорию, а не показывать голый код. */
function execGap(ex) {
  if (!ex || typeof ex !== "object") return "нет данных: payload не отдал executor";
  if (ex.ready) return "exec готов: функции найдены, lua_State живой";
  const reason = String(ex.reason || "");
  const missing = Array.isArray(ex.missing) ? ex.missing : [];
  if (reason === "offsets_not_found") {
    return "offsets: файла нет — положи bloxagent.offsets.json рядом с DLL или в %LOCALAPPDATA%\\BloxAgent\\offsets.json";
  }
  if (reason === "patterns_not_found" || reason === "not_scanned") {
    if (!missing.length) return "функции: не хватает обязательных паттернов — нужны offsets под эту сборку";
    return "функции: не найдено " + missing.length + " (" + missing.join(", ") + ") — нужны offsets под эту сборку";
  }
  if (reason === "game_module_not_found") {
    return "offsets: в процессе нет game-модуля — это не Roblox или DLL не туда";
  }
  if (reason.indexOf("lua_state") === 0) {
    const source = ex.lua_state_source || ex.state_source || "—";
    const cands = execNum(ex.lua_state_candidates != null ? ex.lua_state_candidates : ex.state_candidates);
    return "state: " + (REASON_TEXT[reason] || reason) + " (source: " + source +
      ", кандидатов: " + (cands === null ? "—" : cands) + ")";
  }
  return "exec не готов: " + (REASON_TEXT[reason] || reason || "payload не назвал reason");
}

function renderDiag(entries) {
  const box = $("execDiag");
  box.innerHTML = "";
  if (!Array.isArray(entries) || !entries.length) return;
  for (const item of entries) {
    const row = document.createElement("div");
    row.className = "diag-row " + (item.addr ? "ok" : "bad");
    const name = document.createElement("span"); name.className = "dname"; name.textContent = item.name || "?";
    const hits = document.createElement("span"); hits.className = "dhits"; hits.textContent = (item.hits || 0) + " hits";
    const addr = document.createElement("span"); addr.className = "daddr"; addr.textContent = item.addr || "—";
    row.appendChild(name); row.appendChild(hits); row.appendChild(addr);
    row.title = item.pattern || "";
    box.appendChild(row);
  }
}

/* Готовность показывается одинаково в панели EXECUTOR и в подсказке под редактором. */
function updateExecHint() {
  const hint = $("execHint");
  if (!App.attached) {
    hint.textContent = "attached: no";
    hint.classList.remove("bad");
    return;
  }
  const ex = App.executor || {};
  if (ex.ready === true) {
    hint.textContent = "exec: ready · pid " + App.pid;
    hint.classList.remove("bad");
  } else {
    hint.textContent = "exec: not ready · " + (ex.reason || "no data");
    hint.classList.add("bad");
  }
}

function renderExecutor() {
  const ex = App.executor || {};
  const badge = $("execBadge");
  badge.className = "badge";
  if (!App.attached) {
    badge.textContent = "—";
    $("execState").textContent = "no client";
    $("execReason").textContent = "—";
    $("execReason").title = "";
    $("execMissing").textContent = "—";
    $("execMissing").title = "";
    $("execOffsets").textContent = "—";
    $("execOffsets").title = "";
    $("execStateSource").textContent = "—";
    $("execStateSource").title = "";
    $("execCandidates").textContent = "—";
    $("execCandidates").title = "";
    $("execPasses").textContent = "—";
    $("execPasses").title = "";
    $("execExplain").textContent = "сначала Inject";
    $("execExplain").classList.remove("bad");
    renderDiag([]);
    return;
  }
  const ready = ex.ready === true;
  if (ready) { badge.classList.add("ok"); badge.textContent = "READY"; }
  else if (ex.reason) { badge.classList.add("warn"); badge.textContent = "NOT READY"; }
  else { badge.classList.add("warn"); badge.textContent = "NO DATA"; }
  $("execState").textContent = ready ? "ready" : "not ready";
  $("execReason").textContent = ex.reason || "—";
  $("execReason").title = ex.reason || "";
  const missing = Array.isArray(ex.missing) ? ex.missing : [];
  $("execMissing").textContent = missing.length ? missing.join(", ") : "—";
  $("execMissing").title = missing.join(", ");
  $("execOffsets").textContent = ex.offsets_file || "—";
  $("execOffsets").title = ex.offsets_file || "";

  const source = ex.lua_state_source || ex.state_source || "";
  const offsets = (ex.state_offsets && typeof ex.state_offsets === "object") ? ex.state_offsets : {};
  const offText = Object.keys(offsets)
    .filter((key) => offsets[key] !== null && offsets[key] !== undefined)
    .map((key) => key + " " + offsets[key]).join(" · ");
  $("execStateSource").textContent = source || "—";
  $("execStateSource").title = (source === "heap" ? "lua_State найден эвристикой по куче"
    : source === "rva" ? "lua_State взят по lua_state_rva" : "источник lua_State неизвестен") +
    (offText ? " · state_offsets: " + offText : "");

  const candidates = ex.lua_state_candidates != null ? ex.lua_state_candidates : ex.state_candidates;
  const scanMb = execNum(ex.state_scan_mb);
  const scanMs = execNum(ex.state_scan_ms);
  $("execCandidates").textContent = candidates == null ? "—" : String(candidates);
  $("execCandidates").title = candidates == null ? ""
    : ("проверено указателей: " + candidates +
       (scanMb === null ? "" : " · прочитано " + scanMb + " МиБ") +
       (scanMs === null ? "" : " · " + scanMs + " мс"));

  const passes = ex.scan_passes;
  $("execPasses").textContent = passes == null ? "—" : String(passes);
  $("execPasses").title = passes == null ? ""
    : ("проходов скана: " + passes + (passes >= 5 ? " (5 — потолок: что-то обязательное так и не нашлось)" : ""));

  $("execExplain").textContent = execGap(ex);
  $("execExplain").classList.toggle("bad", !ready && !!ex.reason);
  renderDiag(ex.diagnose);
}

function renderGame() {
  const game = App.game || {};
  $("gameModule").textContent = game.name || "—";
  $("gameBase").textContent = game.base || "—";
  $("gamePid").textContent = App.pid ? String(App.pid) : "—";
  $("gameUptime").textContent = App.agent && App.agent.uptime_ms
    ? Math.round(App.agent.uptime_ms / 1000) + "s" : "—";
  // method — запрошенный метод; note — что инжектор реально сделал (map-inline → manual).
  const note = App.methodNote || "";
  const effective = /effective_method=([a-z-]+)/i.exec(note);
  $("gameMethod").textContent = App.method
    ? App.method + (effective ? " → " + effective[1] : "") : "—";
  $("gameMethod").title = note || (App.method || "");
  $("gameNote").textContent = note || "—";
  $("gameNote").title = note || "";
}

/* ---------- state ---------- */
let lastLostError = "";
function renderState(s) {
  const wasAttached = App.attached;
  const wasPid = App.pid;
  App.attached = !!s.attached;
  App.pid = s.pid || null;
  App.method = s.method || null;
  App.methodNote = s.method_note || null;
  App.processes = Array.isArray(s.processes) ? s.processes : [];
  App.scripts = Array.isArray(s.scripts) ? s.scripts : [];
  App.executor = s.executor || null;
  App.game = s.game || null;
  App.agent = s.agent || null;
  App.lastError = s.last_error || null;
  App.mock = !!s.mock;
  App.scriptsDir = s.scripts_dir || "";
  if (App.attached && App.pid) {
    App.selectedPid = App.pid;
    store("bloxagent.selectedPid", String(App.pid));
  } else if (App.selectedPid && !App.processes.some((p) => p.pid === App.selectedPid)) {
    App.selectedPid = null;
  }
  $("sbMock").classList.toggle("hidden", !s.mock);
  $("sbPath").textContent = s.scripts_dir || "";
  $("sbLeft").textContent = "bloxagent " + (s.server_version || "1.0") +
    " · protocol " + (s.protocol_version || "1.0");
  setStatus(App.attached ? "on" : "offline");
  syncClientSelect();
  renderClients();
  renderScripts();
  renderExecutor();
  renderGame();
  updateButtons();
  if (!Busy.run) updateExecHint();
  if (s.agent_error) {
    if (s.agent_error !== lastLostError) {
      lastLostError = s.agent_error;
      toast("агент отвалился: " + s.agent_error, "err");
    }
  } else {
    lastLostError = "";
  }
  if (!wasAttached && App.attached) {
    toast("attached: " + processName(App.pid) + " #" + App.pid, "ok");
    pullConsole();
  } else if (wasAttached && !App.attached) {
    toast("клиент отключён" + (wasPid ? " (pid " + wasPid + ")" : ""), "warn");
  }
}

function scheduleRefresh() {
  clearTimeout(refreshTimer);
  let delay;
  if (!App.online) delay = Math.min(10000, 1000 * Math.pow(2, Math.min(refreshFailures, 4)));
  else delay = document.hidden ? 8000 : 3000;
  refreshTimer = setTimeout(() => { refresh(); }, delay);
}

async function refresh() {
  if (Busy.refresh) return;
  Busy.refresh = true;
  updateButtons();
  const s = await api("/api/state", {}, { timeout: 10000, retries: 1 });
  Busy.refresh = false;
  updateButtons();
  if (!s.ok) {
    refreshFailures += 1;
    markOnline(false, s.error || "state failed");
    scheduleRefresh();
    return;
  }
  refreshFailures = 0;
  markOnline(true);
  renderState(s);
  scheduleRefresh();
}

/* ---------- действия ---------- */
async function attach() {
  if (!App.online || App.attached || Busy.attach) return;
  Busy.attach = true;
  setStatus("wait");
  updateButtons();
  const body = { pid: App.selectedPid, method: $("methodSelect").value || "map-inline" };
  const data = await api("/api/attach", { method: "POST", body: JSON.stringify(body) },
    { timeout: 90000, retries: 0 });
  Busy.attach = false;
  updateButtons();
  if (!data.ok) {
    toast(data.error || "attach failed", "err");
    setStatus(App.attached ? "on" : (App.online ? "offline" : "dead"));
    refresh();
    return;
  }
  toast("injected: pid " + data.pid + (data.reused ? " (reuse)" : "") +
    (data.method ? " · " + data.method : ""), "ok");
  if (data.note) toast("инжектор: " + data.note, "warn");
  await refresh();
  await pullConsole();
}

async function detach() {
  if (!App.attached || Busy.detach) return;
  Busy.detach = true;
  setStatus("wait");
  updateButtons();
  const data = await api("/api/detach", { method: "POST", body: "{}" },
    { timeout: 20000, retries: 0 });
  Busy.detach = false;
  updateButtons();
  if (!data.ok) toast(data.error || "detach failed", "err");
  else if (data.warning) toast("detached, но: " + data.warning, "warn");
  else toast("detached", "ok");
  await refresh();
}

async function detachClient() { return detach(); }

async function run() {
  if (!App.attached) { toast("сначала Inject", "err"); return; }
  if (Busy.run) return;
  const code = $("editor").value;
  if (!code.trim()) { toast("пустой скрипт", "err"); return; }
  Busy.run = true;
  setRunHint("executing…");
  updateButtons();
  const started = performance.now();
  const data = await api("/api/exec", {
    method: "POST", body: JSON.stringify({ script: code, timeout_ms: 20000 }),
  }, { timeout: 35000, retries: 0 });
  const elapsed = Math.round(performance.now() - started);
  Busy.run = false;
  updateButtons();
  setRunHint((data.ok ? "ok" : "error") + " · " + elapsed + " ms");
  if (data.ok) {
    await pullConsole();
    const result = data.result;
    if (result !== null && result !== undefined) appendLocal("sys", "=> " + result);
    toast("exec ok · " + elapsed + " ms", "ok");
  } else {
    await pullConsole();
    appendLocal("error", data.error || "exec failed");
    toast(data.error || "exec failed", "err");
    if (data.network || /not_found|agent_lost|пайп|pipe/i.test(data.error || "")) refresh();
  }
}

async function diagnose() {
  if (!App.attached || Busy.diag) { if (!App.attached) toast("сначала Inject", "err"); return; }
  Busy.diag = true;
  updateButtons();
  const btn = $("btnDiag");
  btn.textContent = "…";
  const data = await api("/api/diagnose", {}, { timeout: 40000, retries: 1 });
  Busy.diag = false;
  btn.textContent = "Diagnose";
  updateButtons();
  if (!data.ok) { toast(data.error || "diagnose failed", "err"); return; }
  if (data.executor) {
    App.executor = data.executor;
    renderExecutor();
    updateExecHint();
    toast(execGap(data.executor), data.executor.ready ? "ok" : "warn");
  }
}

async function openScripts() {
  const data = await api("/api/open-scripts", { method: "POST", body: "{}" }, { timeout: 10000 });
  if (!data.ok) toast(data.error || "не удалось открыть папку", "err");
  else if (!data.opened) toast("mock: папка " + data.path, "info");
}

/* ---------- wiring ---------- */
function wire() {
  $("btnInject").onclick = attach;
  $("btnDetach").onclick = detach;
  $("btnRun").onclick = run;
  $("btnSave").onclick = saveScript;
  $("btnNew").onclick = newScript;
  $("btnRename").onclick = renameScript;
  $("btnDelete").onclick = () => deleteScript(current);
  $("btnRefresh").onclick = () => { refreshFailures = 0; refresh(); };
  $("btnRetry").onclick = () => { refreshFailures = 0; refresh(); };
  $("btnDiag").onclick = diagnose;
  $("btnOpenScripts").onclick = openScripts;
  $("btnClear").onclick = clearConsole;
  $("btnClearConsole").onclick = clearConsole;
  $("btnScrollBottom").onclick = scrollToBottom;
  $("btnConsoleToggle").onclick = () => {
    $("consolePane").classList.toggle("collapsed");
    $("btnConsoleToggle").textContent = $("consolePane").classList.contains("collapsed") ? "+" : "−";
    if (! $("consolePane").classList.contains("collapsed") && consolePinned) scrollToBottom();
  };
  $("clientSelect").onchange = (ev) => {
    App.selectedPid = ev.target.value ? parseInt(ev.target.value, 10) : null;
    store("bloxagent.selectedPid", App.selectedPid ? String(App.selectedPid) : null);
    renderClients();
  };
  $("methodSelect").onchange = (ev) => store(METHOD_KEY, ev.target.value);
  for (const btn of $("levelFilters").querySelectorAll(".lvl-filter")) {
    btn.onclick = () => {
      const level = btn.dataset.level;
      App.filters[level] = !App.filters[level];
      applyFilters();
    };
  }
  $("consoleLog").addEventListener("scroll", () => {
    const pinned = atBottom();
    if (pinned !== consolePinned) {
      consolePinned = pinned;
      $("btnScrollBottom").classList.toggle("hidden", pinned);
    }
  });
  $("editor").addEventListener("input", () => {
    updateGutter();
    refreshDirty();
    scheduleDraft();
  });
  $("editor").addEventListener("scroll", () => { $("gutter").scrollTop = $("editor").scrollTop; });
  $("editor").addEventListener("keydown", (ev) => {
    if (ev.key !== "Tab" || ev.ctrlKey || ev.metaKey || ev.altKey) return;
    ev.preventDefault();
    const el = ev.target;
    const start = el.selectionStart;
    const end = el.selectionEnd;
    const value = el.value;
    if (start === end) {
      el.value = value.slice(0, start) + "  " + value.slice(end);
      el.selectionStart = el.selectionEnd = start + 2;
    } else {
      const lineStart = value.lastIndexOf("\n", start - 1) + 1;
      const block = value.slice(lineStart, end);
      const indented = block.split("\n").map((line) => "  " + line).join("\n");
      el.value = value.slice(0, lineStart) + indented + value.slice(end);
      el.selectionStart = lineStart;
      el.selectionEnd = lineStart + indented.length;
    }
    updateGutter();
    refreshDirty();
    scheduleDraft();
  });
  document.addEventListener("keydown", (ev) => {
    const mod = ev.ctrlKey || ev.metaKey;
    if (!mod || ev.isComposing) return;
    const key = ev.key.toLowerCase();
    if (key === "enter") { ev.preventDefault(); run(); }
    else if (key === "s") { ev.preventDefault(); saveScript(); }
    else if (key === "n") { ev.preventDefault(); newScript(); }
  });
  const method = load(METHOD_KEY);
  if (method) $("methodSelect").value = method;
  const selected = parseInt(load("bloxagent.selectedPid") || "", 10);
  if (!Number.isNaN(selected)) App.selectedPid = selected;
  document.addEventListener("visibilitychange", () => { if (!document.hidden) refresh(); });
  window.addEventListener("beforeunload", (ev) => {
    persistDraft();
    if (editorDirty) { ev.preventDefault(); ev.returnValue = ""; }
  });
  setInterval(() => { $("sbClock").textContent = fmtTime(); }, 1000);
  applyFilters();
}

async function loadInitialScript() {
  const saved = load(LAST_SCRIPT);
  const list = App.scripts || [];
  const name = saved && list.includes(saved) ? saved : list[0];
  if (name) { await loadScript(name); return; }
  setEditor("main.luau", DEFAULT_SOURCE, DEFAULT_SOURCE);
}

window.addEventListener("DOMContentLoaded", async () => {
  wire();
  updateButtons();
  refreshDirty();
  await refresh();
  await loadInitialScript();
  scheduleRefresh();
});