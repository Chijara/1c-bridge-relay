#!/usr/bin/env node
import http from "http";
import fs from "fs";
import path from "path";
import { fileURLToPath } from "url";
import { createHash, randomUUID, timingSafeEqual } from "crypto";
import { DurableTasks } from './durable-tasks.mjs';

// Лимит размера тела запроса (защита от раздувания памяти/диска через /push/*).
// Метаданные большой конфигурации помещаются с запасом.
const MAX_BODY = 64 * 1024 * 1024; // 64 МБ

// ─── Комнаты ─────────────────────────────────────────────────────────────────
// Одна инсталляция релея обслуживает НЕСКОЛЬКО баз сразу: у каждой своя очередь.
// Комната берётся из пути: /r/<room>/poll, /r/<room>/task и т.д.
// Путь без префикса = комната "default" — так работают старые обработки, которые
// про комнаты не знают (обратная совместимость, ломать открытые у клиентов .epf нельзя).
//
// Зачем: раньше две базы на одном релее забирали задачи из ОДНОЙ очереди
// round-robin, и половина кода уходила не в ту базу. Теперь это невозможно.
const DEFAULT_ROOM = "default";
const rooms = new Map();
const v2Sessions = new Map();

function newRoom(name) {
  return {
    name,
    metadata: {},          // { "Документ.СчетНаОплату": { ... } }
    lastUpdate: null,
    pendingTasks: new Map(), // id → { id, type, payload, status, result, error }
    lastPoll: 0,           // время последнего /poll от обработки 1С (мс)
    pollCount: 0,
    pollSources: new Map(), // источник → время; ловит две обработки в одной комнате
    info: null,            // что база сказала о себе (/push/hello): ИБ, конфигурация, пользователь
    createdAt: Date.now(),
  };
}

// Имя комнаты нормализуем: это часть пути и имя файла кеша.
function normRoom(raw) {
  const s = String(raw || "").trim().toLowerCase().replace(/[^a-z0-9_.-]/g, "_").slice(0, 40);
  return s || DEFAULT_ROOM;
}

function getRoom(name) {
  const key = normRoom(name);
  let r = rooms.get(key);
  if (!r) {
    r = newRoom(key);
    rooms.set(key, r);
    loadMetadata(r);
    if (key !== DEFAULT_ROOM) log(`Новая комната: ${key}`);
  }
  return r;
}

function v2BaseId(info) {
  return createHash("sha256").update(String(info?.ib || "unknown")).digest("hex").slice(0, 12);
}

// Разбор пути: "/r/cdm/poll" → { room: "cdm", rest: "/poll" }, "/poll" → { room: "default", rest: "/poll" }
function splitRoom(url) {
  const clean = (url || "/").split("?")[0];
  const m = clean.match(/^\/r\/([^/]+)(\/.*)?$/);
  if (m) {
    let decoded = m[1];
    try { decoded = decodeURIComponent(m[1]); } catch { /* malformed % sequence: normalize as-is */ }
    return { room: normRoom(decoded), rest: m[2] || "/" };
  }
  return { room: DEFAULT_ROOM, rest: clean };
}

const __dirname = path.dirname(fileURLToPath(import.meta.url));
// Порт и файл кеша метаданных параметризуются через env (для нескольких баз).
// Без env — поведение по умолчанию: порт 3030, кеш meta.json (обратная совместимость).
// PORT (от облачного хостинга, напр. Fly) имеет приоритет, затем MCP_PORT, затем 3030.
const PORT = Number(process.env.PORT) || Number(process.env.MCP_PORT) || 3030;
// Интерфейс прослушивания. По умолчанию только localhost (безопасно).
// На сервере/в облаке, куда ходят по сети, запускать с MCP_HOST=0.0.0.0.
const HOST = process.env.MCP_HOST || "127.0.0.1";
// Токен для запросов ИЗВНЕ (не с localhost). Локальные запросы от обработки 1С
// проходят без токена. Если MCP_TOKEN пуст — проверка отключена (старое поведение).
const TOKEN = process.env.MCP_TOKEN || "";
// Режим облачного релея: обработка 1С ходит на публичный адрес и токен слать не умеет,
// поэтому worker-эндпоинты (/poll, /push/*) пускаются без токена. Команды выполнения кода
// (/task, /query) ВСЕГДА под токеном. Включать только когда адрес релея непубличен/неугадываем.
const OPEN_WORKER = process.env.MCP_OPEN_WORKER === "1";
const BASE_META = process.env.MCP_META || (PORT === 3030 ? "meta.json" : `meta_${PORT}.json`);
const taskJournal = new DurableTasks(process.env.MCP_STATE_DIR || path.join(__dirname, `.state-${PORT}`));
const PERSISTENT_VOLUME = process.env.MCP_PERSISTENT_STORAGE === '1';

function metaFile(room) {
  if (room.name === DEFAULT_ROOM) return path.join(__dirname, BASE_META);
  return path.join(__dirname, `meta_room_${room.name}.json`);
}

function loadMetadata(room) {
  try {
    const saved = JSON.parse(fs.readFileSync(metaFile(room), "utf8"));
    room.metadata   = saved.metadata   ?? {};
    room.lastUpdate = saved.lastUpdate ?? null;
    room.metadataInfo = saved.metadataInfo ?? null;
    log(`[${room.name}] метаданные из кеша: ${Object.keys(room.metadata).length} объектов`);
  } catch {
    log(`[${room.name}] кеша метаданных нет — ждём экспорта из 1С`);
  }
}

function saveMetadata(room) {
  try {
    fs.writeFileSync(metaFile(room), JSON.stringify({ metadata: room.metadata, lastUpdate: room.lastUpdate, metadataInfo: room.metadataInfo }), "utf8");
  } catch (e) {
    log(`[${room.name}] ошибка сохранения кеша: ${e.message}`);
  }
}

function log(msg) {
  process.stderr.write(`[1C-Bridge] ${msg}\n`);
}

// Запрос пришёл через туннель/прокси (ngrok, cloudflared, обратный прокси),
// если несёт заголовки форвардинга. ВАЖНО для туннеля: агент туннеля крутится
// на самом сервере и стучится в 127.0.0.1, поэтому отличить внешний трафик от
// локального по remoteAddress нельзя — отличаем по этим заголовкам.
function isTunneled(req) {
  return Boolean(
    req.headers["x-forwarded-for"] ||
    req.headers["x-real-ip"] ||
    req.headers["cf-connecting-ip"] ||
    req.headers["forwarded"]
  );
}

// Прямой локальный запрос — это запрос обработки 1С (127.0.0.1, без форвард-заголовков).
function isLocalDirect(req) {
  if (isTunneled(req)) return false;
  const a = req.socket.remoteAddress || "";
  return a === "127.0.0.1" || a === "::1" || a === "::ffff:127.0.0.1";
}

// Эндпоинты, которые дёргает ТОЛЬКО обработка 1С (worker). Их можно пускать без
// токена при прямом локальном запросе. Всё остальное (/task, /query — выполнение
// кода, /metadata, /status, /rooms) требует токен ВСЕГДА — это защита в глубину: даже
// если туннель не проставил форвард-заголовки (например ngrok tcp), RCE недостижим.
const WORKER_ENDPOINTS = new Set(["/poll", "/push/result", "/push/metadata", "/push/hello", "/push/progress"]);

// Сравнение токена за постоянное время (без раннего выхода — нет тайминг-оракула).
function tokenMatches(provided) {
  if (!provided || !TOKEN) return false;
  const a = Buffer.from(String(provided));
  const b = Buffer.from(TOKEN);
  if (a.length !== b.length) return false;
  return timingSafeEqual(a, b);
}

function isAllowed(req, rest) {
  if (!TOKEN) return true;            // токен не настроен — старое поведение (только localhost)
  // Worker-эндпоинты: локально (прямой localhost) ИЛИ в режиме облачного релея — без токена.
  if (WORKER_ENDPOINTS.has(rest) && (isLocalDirect(req) || OPEN_WORKER)) return true;
  return tokenMatches(req.headers["x-bridge-token"]);
}

// ─── HTTP сервер для приёма данных от 1С ─────────────────────────────────────
const httpServer = http.createServer((req, res) => {
  res.setHeader("Content-Type", "application/json; charset=utf-8");
  res.setHeader("Access-Control-Allow-Origin", "*");
  res.setHeader("Access-Control-Allow-Methods", "GET, POST, OPTIONS");
  res.setHeader("Access-Control-Allow-Headers", "Content-Type");

  if (req.method === "OPTIONS") { res.writeHead(200); res.end(); return; }

  const { room: roomName, rest } = splitRoom(req.url);

  // Public liveness probe contains no database data. Render and the local watchdog
  // can now distinguish a healthy process (200) from an auth rejection (401).
  if (req.method === "GET" && rest === "/health") {
    res.writeHead(200);
    res.end(JSON.stringify({ ok: true, uptimeSec: Math.round(process.uptime()) }));
    return;
  }

  // Токен-гейт: локальные запросы (обработка 1С на localhost) — без токена,
  // удалённые (mcp.js с другого компа) — только с верным X-Bridge-Token.
  if (!isAllowed(req, rest)) {
    log(`Отклонён запрос без токена от ${req.socket.remoteAddress}`);
    res.writeHead(401);
    res.end(JSON.stringify({ error: "Unauthorized" }));
    return;
  }

  const chunks = [];
  let bodySize = 0;
  let aborted = false;
  req.setTimeout(180000, () => {
    if (!res.headersSent) {
      res.writeHead(408);
      res.end(JSON.stringify({ error: "Request timeout" }));
    }
    req.destroy();
  });
  req.on("error", (e) => {
    log(`Ошибка HTTP-запроса: ${e.message}`);
    if (!res.headersSent) {
      res.writeHead(400);
      res.end(JSON.stringify({ error: "Bad request" }));
    }
  });
  req.on("data", (c) => {
    if (aborted) return;
    bodySize += c.length;
    if (bodySize > MAX_BODY) {
      aborted = true;
      res.writeHead(413);
      res.end(JSON.stringify({ error: "Payload too large" }));
      req.destroy();
      return;
    }
    chunks.push(c);
  });
  req.on("end", async () => {
    if (aborted) return;
    try {
      let body = chunks.length ? Buffer.concat(chunks).toString("utf8") : "";
      if (body.charCodeAt(0) === 0xFEFF) body = body.slice(1); // strip BOM (1С в режиме 8.2 шлёт с меткой)
      const data = body ? JSON.parse(body) : {};
      const routeUrl = rest.startsWith("/v2/") ? req.url : rest;
      await route(req.method, routeUrl, data, res, req, roomName);
    } catch {
      res.writeHead(400);
      res.end(JSON.stringify({ error: "Invalid JSON" }));
    }
  });
});

httpServer.on("clientError", (err, socket) => {
  log(`Некорректное HTTP-соединение: ${err.message}`);
  if (socket.writable) socket.end("HTTP/1.1 400 Bad Request\r\nConnection: close\r\n\r\n");
});

// Отметить опрос от обработки 1С. Источник — внешний IP (через форвардер/релей это
// адрес форвардера), нужен чтобы увидеть, что в одну комнату сели ДВЕ базы:
// тогда очередь разбирается наперегонки и половина задач уходит не туда.
function notePoll(room, req) {
  room.lastPoll = Date.now();
  room.pollCount++;
  const src = (req && (req.headers["cf-connecting-ip"] || req.headers["x-real-ip"]
    || (req.headers["x-forwarded-for"] || "").split(",")[0].trim()
    || req.socket.remoteAddress)) || "?";
  room.pollSources.set(src, Date.now());
  if (room.pollSources.size > 8) {
    for (const [k, t] of room.pollSources) if (Date.now() - t > 120000) room.pollSources.delete(k);
  }
}

// Кто опрашивал комнату за последние 60 сек.
function activeWorkers(room) {
  const now = Date.now();
  return [...room.pollSources.entries()].filter(([, t]) => now - t < 60000).map(([k]) => k);
}

function roomStatus(room) {
  return {
    room: room.name,
    objectsCount: Object.keys(room.metadata).length,
    lastUpdate: room.lastUpdate,
    pendingTasks: room.pendingTasks.size,
    workerOnline: room.lastPoll > 0 && Date.now() - room.lastPoll < WORKER_STALE_MS,
    workerLastPollSec: room.lastPoll ? Math.round((Date.now() - room.lastPoll) / 1000) : null,
    workerPolls: room.pollCount,
    workerSources: activeWorkers(room).length,
    info: room.info,
    protocolVersion: 3,
    durableTasks: true,
    storagePersistence: PERSISTENT_VOLUME ? 'persistent_volume_declared' : 'local_filesystem_unverified',
    activeOperations: taskJournal.list(room.name).filter(t => ['pending', 'processing', 'unknown'].includes(t.status)).map(t => taskJournal.public(t, false)),
    progress: room.progress ?? null,
  };
}

async function route(method, url, data, res, req, roomName) {
  const respond = (body, status = 200) => { res.writeHead(status); res.end(JSON.stringify(body)); };
  if (url.startsWith("/v2/")) {
    await routeV2(method, url, data, res, req, respond);
    return;
  }
  const room = getRoom(roomName);
  if (method === 'GET' && url === '/tasks') {
    respond({ ok: true, tasks: taskJournal.list(room.name).slice(-100).map(t => taskJournal.public(t, false)) }); return;
  }
  const taskPath = url.match(/^\/tasks\/([a-zA-Z0-9_-]{8,100})$/);
  if (method === 'GET' && taskPath) { respond(taskJournal.public(taskJournal.get(room.name, taskPath[1]))); return; }
  if (method === 'POST' && url === '/tasks/cancel') { respond(taskJournal.cancel(room.name, data.id)); return; }
  if (method === 'POST' && url === '/push/progress') {
    room.progress = { ...data, receivedAt: Date.now() };
    respond({ ok: true }); return;
  }

  // GET /rooms — какие базы сейчас на связи (по всем комнатам). Только под токеном.
  if (method === "GET" && url === "/rooms") {
    const list = [...rooms.values()]
      .map(roomStatus)
      .sort((a, b) => Number(b.workerOnline) - Number(a.workerOnline) || a.room.localeCompare(b.room));
    res.writeHead(200);
    res.end(JSON.stringify({ rooms: list }));
    return;
  }

  // POST /push/hello — обработка представляется при старте: что за база, кто работает.
  // Благодаря этому в /rooms видно «cdm_trade, УТ 11.5, АртамоновА», а не голый ключ.
  if (method === "POST" && url === "/push/hello") {
    if (Object.keys(room.metadata).length && (!room.metadataInfo?.config_fingerprint || room.metadataInfo.config_fingerprint !== data.config_fingerprint || room.metadataInfo.database_id !== data.database_id)) {
      room.metadata = {}; room.lastUpdate = null; saveMetadata(room);
    }
    room.info = {
      ib:        data.ib ?? null,
      config:    data.config ?? null,
      version:   data.version ?? null,
      platform:  data.platform ?? null,
      user:      data.user ?? null,
      helloAt:   new Date().toISOString(),
      database_id: data.database_id ?? null,
      config_fingerprint: data.config_fingerprint ?? null,
      session_id: data.session_id ?? null,
      bridge_version: data.bridge_version ?? null,
      capabilities: data.capabilities ?? [],
      extensions: data.extensions ?? [],
      fingerprint_scope: data.fingerprint_scope ?? null,
      health_file: data.health_file ?? null,
    };
    log(`[${room.name}] подключилась база: ${data.ib ?? "?"} / ${data.config ?? "?"} / ${data.user ?? "?"}`);
    res.writeHead(200);
    res.end(JSON.stringify({ ok: true, room: room.name }));
    return;
  }

  // POST /push/metadata — 1С отправляет структуру метаданных
  if (method === "POST" && url === "/push/metadata") {
    if (data.config_fingerprint && room.info?.config_fingerprint && data.config_fingerprint !== room.info.config_fingerprint) {
      respond({ ok: false, error: 'metadata_fingerprint_mismatch' }, 409); return;
    }
    if (data.replace === true) room.metadata = {};
    const objects = data.objects ?? [];
    for (const obj of objects) {
      room.metadata[obj.fullName ?? `${obj.type}.${obj.name}`] = obj;
    }
    room.lastUpdate = new Date().toISOString();
    room.metadataInfo = room.info;
    saveMetadata(room);
    log(`[${room.name}] метаданные обновлены: +${objects.length} (всего: ${Object.keys(room.metadata).length})`);
    res.writeHead(200);
    res.end(JSON.stringify({ ok: true, total: Object.keys(room.metadata).length }));
    return;
  }

  // GET /poll — 1С опрашивает наличие задач от Claude
  if (method === "GET" && url === "/poll") {
    notePoll(room, req);
    const durable = taskJournal.next(room.name, room.info?.database_id);
    if (durable) {
      respond({ hasTask: true, id: durable.id, type: durable.type, payload: durable.payload,
        expected_database_id: durable.expected_database_id, durable: true }); return;
    }
    for (const [id, task] of room.pendingTasks) {
      if (task.status === "pending") {
        task.status = "processing";
        res.writeHead(200);
        res.end(JSON.stringify({
          hasTask: true,
          id,
          type: task.type,
          payload: task.payload,
          query: task.type === "query" ? task.payload : undefined, // backward compat
        }));
        return;
      }
    }
    res.writeHead(200);
    res.end(JSON.stringify({ hasTask: false }));
    return;
  }

  // POST /push/result — 1С возвращает результат задачи
  if (method === "POST" && url === "/push/result") {
    if (taskJournal.get(room.name, data.id)) { respond(taskJournal.complete(room.name, data)); return; }
    const task = room.pendingTasks.get(data.id);
    if (task) {
      task.status = data.error ? "error" : "done";
      task.result = data.result;
      task.error  = data.error;
      log(`[${room.name}] результат [${task.type}/${data.id}]: ${data.error ? "ОШИБКА" : "OK"}`);
    }
    res.writeHead(200);
    res.end(JSON.stringify(task ? { ok: true, accepted: true } : { ok: false, accepted: false, error: 'unknown_operation' }));
    return;
  }

  // GET /status — статус комнаты.
  // objectsCount/lastUpdate — это ФАЙЛОВЫЙ КЕШ метаданных, он жив и когда 1С офлайн.
  // Живость канала показывают только worker* поля (опрос от обработки).
  if (method === "GET" && url === "/status") {
    res.writeHead(200);
    res.end(JSON.stringify(roomStatus(room)));
    return;
  }

  // GET /metadata — все метаданные для MCP-клиента
  if (method === "GET" && url === "/metadata") {
    res.writeHead(200);
    res.end(JSON.stringify({ objects: room.metadata, lastUpdate: room.lastUpdate, info: room.metadataInfo }));
    return;
  }

  // POST /query — выполнить запрос 1С (backward compat, создаёт задачу типа "query")
  if (method === "POST" && url === "/query") {
    if (!data.query) {
      res.writeHead(400);
      res.end(JSON.stringify({ ok: false, error: "Не указан query" }));
      return;
    }
    const id = `q_${randomUUID()}`;
    room.pendingTasks.set(id, { id, type: "query", payload: data.query, status: "pending", result: null, error: null });
    log(`[${room.name}] запрос [query/${id}]: ${data.query.slice(0, 80)}`);
    try {
      const result = await waitForResult(room, id);
      res.writeHead(200);
      res.end(JSON.stringify({ ok: true, result }));
    } catch (e) {
      res.writeHead(200);
      res.end(JSON.stringify({ ok: false, error: e.message }));
    }
    return;
  }

  // POST /task — универсальная задача: { type, payload }
  // type: "query" | "code" | "read_file" | "write_file" | "list_files"
  if (method === "POST" && url === "/task") {
    if (!data.type || data.payload === undefined) {
      res.writeHead(400);
      res.end(JSON.stringify({ ok: false, error: "Укажите type и payload" }));
      return;
    }
    if (data.operation_id || data.durable) {
      if (data.expected_database_id && data.expected_database_id !== room.info?.database_id) {
        respond({ ok: false, error: 'database_identity_mismatch' }, 409); return;
      }
      const timeout = Math.min(Math.max(Number(data.timeout_ms) || DEFAULT_TASK_TIMEOUT_MS, 1), 1800000);
      let task;
      try { task = taskJournal.create(room.name, data, timeout); }
      catch (error) { respond({ ok: false, error: error.message }, 409); return; }
      if (data.async === true) { respond(taskJournal.public(task, false)); return; }
      const deadline = Date.now() + timeout;
      while (Date.now() < deadline && !res.destroyed) {
        task = taskJournal.get(room.name, task.id);
        if (task.status === 'done') { respond({ ok: true, result: task.result, operation_id: task.id }); return; }
        if (['error', 'expired', 'cancelled', 'unknown'].includes(task.status)) { respond({ ok: false, error: task.error, status: task.status, operation_id: task.id }); return; }
        await new Promise(resolve => setTimeout(resolve, 150));
      }
      task = taskJournal.get(room.name, task.id);
      if (task.status === 'pending') task = taskJournal.update(task, { status: 'expired', error: 'Команда не успела начаться' });
      if (!res.destroyed) respond({ ok: false, error: 'Ожидание завершено; состояние и результат сохранены. Используйте get_operation.', operation_id: task.id, status: task.status });
      return;
    }
    const id = `t_${randomUUID()}`;
    room.pendingTasks.set(id, { id, type: data.type, payload: data.payload, status: "pending", result: null, error: null });
    log(`[${room.name}] задача [${data.type}/${id}]: ${JSON.stringify(data.payload).slice(0, 80)}`);
    try {
      // Клиент может попросить свой срок ожидания (load_extension, тяжёлые запросы).
      const want = Number(data.timeout_ms) > 0 ? Number(data.timeout_ms) : DEFAULT_TASK_TIMEOUT_MS;
      const result = await waitForResult(room, id, Math.min(want, 30 * 60 * 1000));
      res.writeHead(200);
      res.end(JSON.stringify({ ok: true, result }));
    } catch (e) {
      res.writeHead(200);
      res.end(JSON.stringify({ ok: false, error: e.message }));
    }
    return;
  }

  res.writeHead(404);
  res.end(JSON.stringify({ error: "Not found" }));
}

async function routeV2(method, url, data, res, req, respond) {
  const parsed = new URL(url, "http://relay.local");
  const pathname = parsed.pathname;

  if (method === "GET" && pathname === "/v2/bases") {
    const bases = [...rooms.values()]
      .filter(room => room.v2Registered)
      .map(room => ({ ...room.info, base_id: room.name, online: room.lastPoll > 0 && Date.now() - room.lastPoll < WORKER_STALE_MS,
        last_seen_sec: room.lastPoll ? Math.round((Date.now() - room.lastPoll) / 1000) : null,
        queue: room.pendingTasks.size + taskJournal.list(room.name).filter(task => task.status === "pending").length }));
    respond({ bases });
    return;
  }

  if (method === "POST" && pathname === "/v2/register") {
    const info = data.base || {};
    const baseId = v2BaseId(info);
    const sessionId = String(data.session_id || "");
    if (!sessionId) { respond({ error: "session_id_required" }, 400); return; }
    const room = getRoom(baseId);
    room.info = { ...info, database_id: baseId, session_id: sessionId, bridge_protocol: "v2" };
    room.v2Registered = true;
    room.v2ActiveSession = sessionId;
    room.lastPoll = Date.now();
    v2Sessions.set(sessionId, { roomName: room.name, lastSeen: Date.now() });
    respond({ ok: true, base_id: baseId, session_id: sessionId });
    return;
  }

  if (method === "GET" && pathname === "/v2/pending") {
    const sessionId = String(parsed.searchParams.get("session_id") || "");
    const session = v2Sessions.get(sessionId);
    if (!session) { respond({ error: "session_not_registered" }, 409); return; }
    const room = getRoom(session.roomName);
    session.lastSeen = Date.now();
    notePoll(room, req);
    if (room.v2ActiveSession !== sessionId) { respond({ hasTask: false, standby: true }); return; }
    const durable = taskJournal.next(room.name, room.info?.database_id);
    if (durable) {
      respond({ hasTask: true, id: durable.id, type: durable.type, payload: durable.payload,
        expected_database_id: durable.expected_database_id, durable: true });
      return;
    }
    for (const [id, task] of room.pendingTasks) {
      if (task.status !== "pending") continue;
      task.status = "processing";
      respond({ hasTask: true, id, type: task.type, payload: task.payload,
        query: task.type === "query" ? task.payload : undefined });
      return;
    }
    respond({ hasTask: false });
    return;
  }

  if (method === "POST" && pathname === "/v2/result") {
    const sessionId = String(data.session_id || "");
    const session = v2Sessions.get(sessionId);
    if (!session) { respond({ error: "session_not_registered" }, 409); return; }
    const room = getRoom(session.roomName);
    if (room.v2ActiveSession !== sessionId) { respond({ error: "wrong_session" }, 409); return; }
    if (taskJournal.get(room.name, data.id)) { respond(taskJournal.complete(room.name, data)); return; }
    const task = room.pendingTasks.get(data.id);
    if (!task) { respond({ ok: true, duplicate: true }); return; }
    if (task.status === "done" || task.status === "error") { respond({ ok: true, duplicate: true }); return; }
    task.status = data.error ? "error" : "done";
    task.result = data.result;
    task.error = data.error;
    respond({ ok: true });
    return;
  }

  if (method === "GET" && pathname === "/v2/status") {
    const room = rooms.get(normRoom(parsed.searchParams.get("base_id")));
    if (!room) { respond({ error: "base_not_found" }, 404); return; }
    respond(roomStatus(room));
    return;
  }

  if (method === "GET" && pathname === "/v2/metadata") {
    const room = rooms.get(normRoom(parsed.searchParams.get("base_id")));
    respond(room ? { objects: room.metadata, lastUpdate: room.lastUpdate, info: room.metadataInfo } : { objects: {} });
    return;
  }

  if (method === "POST" && pathname === "/v2/metadata") {
    const room = rooms.get(normRoom(parsed.searchParams.get("base_id")));
    if (!room) { respond({ error: "base_not_found" }, 404); return; }
    const objects = data.objects || data;
    room.metadata = objects && typeof objects === "object" ? objects : {};
    room.lastUpdate = new Date().toISOString();
    room.metadataInfo = room.info;
    saveMetadata(room);
    respond({ ok: true, total: Object.keys(room.metadata).length });
    return;
  }

  respond({ error: "not_found", path: pathname }, 404);
}

// Диагноз на момент таймаута: молчит канал или молчит сама 1С — лечится это по-разному.
function timeoutReason(room, task, sec) {
  const workers = activeWorkers(room);
  const where = room.name === DEFAULT_ROOM ? "" : ` [комната ${room.name}]`;
  if (!room.lastPoll) {
    const others = [...rooms.values()].filter((r) => r !== room && r.lastPoll && Date.now() - r.lastPoll < WORKER_STALE_MS);
    let hint = `Таймаут ${sec} сек${where}: обработка 1С НИ РАЗУ не опрашивала мост.`
      + ` Открыть «МостMCP» и нажать «Старт онлайн» (или проверить форвардер).`;
    if (others.length) hint += ` На связи другие комнаты: ${others.map((r) => r.name).join(", ")} — возможно, выбрана не та.`;
    return hint;
  }
  const age = Math.round((Date.now() - room.lastPoll) / 1000);
  if (age > 15) {
    return `Таймаут ${sec} сек${where}: обработка 1С молчит уже ${age} сек.`
      + ` Сеанс закрыт, форвардер упал или нет сети до релея. Всего опросов: ${room.pollCount}.`;
  }
  if (task && task.status === "processing") {
    return `Таймаут ${sec} сек${where}: 1С задачу ЗАБРАЛА (опрос ${age} сек назад), но не вернула результат.`
      + ` Скорее всего запрос долгий или база висит — поднять timeout_sec.`;
  }
  if (workers.length > 1) {
    return `Таймаут ${sec} сек${where}: комнату опрашивают ${workers.length} воркера — задачу перехватила ЧУЖАЯ база.`
      + ` Развести базы по разным комнатам (/r/<имя>).`;
  }
  return `Таймаут ${sec} сек${where}: 1С опрашивала ${age} сек назад, но задачу не взяла.`;
}

const DEFAULT_TASK_TIMEOUT_MS = Number(process.env.MCP_TASK_TIMEOUT_MS) || 120000;
// За сколько молчания считаем обработку отвалившейся (опрос идёт раз в 2 сек).
const WORKER_STALE_MS = Number(process.env.MCP_WORKER_STALE_MS) || 15000;

function waitForResult(room, id, ms = DEFAULT_TASK_TIMEOUT_MS) {
  return new Promise((resolve, reject) => {
    const deadline = Date.now() + ms;
    const iv = setInterval(() => {
      const task = room.pendingTasks.get(id);
      if (!task) { clearInterval(iv); reject(new Error("Задача удалена")); return; }
      if (task.status === "done") {
        clearInterval(iv);
        room.pendingTasks.delete(id);
        resolve(task.result);
      } else if (task.status === "error") {
        clearInterval(iv);
        room.pendingTasks.delete(id);
        reject(new Error(task.error));
      } else if (Date.now() > deadline) {
        clearInterval(iv);
        const reason = timeoutReason(room, task, Math.round(ms / 1000));
        room.pendingTasks.delete(id);
        reject(new Error(reason));
      }
    }, 300);
  });
}

// Уборка брошенных комнат: база отключилась и больше не вернулась. Без неё список
// подключений зарастает разовыми (тестовыми, разовыми выездами) и в нём не найти живых.
// Комнату с непустым кешем метаданных не трогаем — он ещё пригодится, когда база вернётся.
const ROOM_TTL_MS = Number(process.env.MCP_ROOM_TTL_MS) || 60 * 60 * 1000;
setInterval(() => {
  const now = Date.now();
  for (const [key, room] of rooms) {
    if (key === DEFAULT_ROOM) continue;
    if (room.pendingTasks.size) continue;
    if (Object.keys(room.metadata).length) continue;
    const idle = now - (room.lastPoll || room.createdAt);
    if (idle > ROOM_TTL_MS) {
      rooms.delete(key);
      log(`[${key}] комната убрана: тишина ${Math.round(idle / 60000)} мин`);
    }
  }
}, Math.max(5000, Math.min(5 * 60 * 1000, ROOM_TTL_MS / 2))).unref?.();

// Комната по умолчанию поднимается сразу — чтобы кеш метаданных подхватился на старте.
getRoom(DEFAULT_ROOM);
httpServer.listen(PORT, HOST, () =>
  log(`HTTP сервер запущен на http://${HOST}:${PORT} (кеш: ${BASE_META}, комнаты: /r/<имя>/…)`
    + (TOKEN ? " [токен включён]" : (HOST !== "127.0.0.1" ? " [ВНИМАНИЕ: открыт по сети без токена]" : "")))
);
