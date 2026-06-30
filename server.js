#!/usr/bin/env node
import http from "http";
import fs from "fs";
import path from "path";
import { fileURLToPath } from "url";
import { randomUUID, timingSafeEqual } from "crypto";

// Лимит размера тела запроса (защита от раздувания памяти/диска через /push/*).
// Метаданные большой конфигурации помещаются с запасом.
const MAX_BODY = 64 * 1024 * 1024; // 64 МБ

// ─── Хранилище данных ────────────────────────────────────────────────────────
const store = {
  metadata: {},        // { "Документ.СчетНаОплату": { ... } }
  lastUpdate: null,
  pendingTasks: new Map(), // id → { id, type, payload, status, result, error }
};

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
// поэтому worker-эндпоинты (/poll, /push/*) пускаем без токена. Команды выполнения кода
// (/task, /query) ВСЕГДА под токеном. Включать только когда адрес релея непубличен/неугадываем.
const OPEN_WORKER = process.env.MCP_OPEN_WORKER === "1";
const META_FILE = process.env.MCP_META
  ? path.join(__dirname, process.env.MCP_META)
  : path.join(__dirname, PORT === 3030 ? "meta.json" : `meta_${PORT}.json`);

function loadMetadata() {
  try {
    const raw = fs.readFileSync(META_FILE, "utf8");
    const saved = JSON.parse(raw);
    store.metadata  = saved.metadata  ?? {};
    store.lastUpdate = saved.lastUpdate ?? null;
    log(`Метаданные загружены из кеша: ${Object.keys(store.metadata).length} объектов`);
  } catch {
    log("Кеш метаданных не найден — ждём экспорта из 1С");
  }
}

function saveMetadata() {
  try {
    fs.writeFileSync(META_FILE, JSON.stringify({ metadata: store.metadata, lastUpdate: store.lastUpdate }), "utf8");
  } catch (e) {
    log(`Ошибка сохранения кеша: ${e.message}`);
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
// кода, /metadata, /status) требует токен ВСЕГДА — это защита в глубину: даже если
// туннель не проставил форвард-заголовки (например ngrok tcp), RCE недостижим.
const WORKER_ENDPOINTS = new Set(["/poll", "/push/result", "/push/metadata"]);

// Сравнение токена за постоянное время (без раннего выхода — нет тайминг-оракула).
function tokenMatches(provided) {
  if (!provided || !TOKEN) return false;
  const a = Buffer.from(String(provided));
  const b = Buffer.from(TOKEN);
  if (a.length !== b.length) return false;
  return timingSafeEqual(a, b);
}

function isAllowed(req) {
  if (!TOKEN) return true;            // токен не настроен — старое поведение (только localhost)
  const path = (req.url || "").split("?")[0];
  // Worker-эндпоинты: локально (прямой localhost) ИЛИ в режиме облачного релея — без токена.
  if (WORKER_ENDPOINTS.has(path) && (isLocalDirect(req) || OPEN_WORKER)) return true;
  return tokenMatches(req.headers["x-bridge-token"]);
}

// ─── HTTP сервер для приёма данных от 1С ─────────────────────────────────────
const httpServer = http.createServer((req, res) => {
  res.setHeader("Content-Type", "application/json; charset=utf-8");
  res.setHeader("Access-Control-Allow-Origin", "*");
  res.setHeader("Access-Control-Allow-Methods", "GET, POST, OPTIONS");
  res.setHeader("Access-Control-Allow-Headers", "Content-Type");

  if (req.method === "OPTIONS") { res.writeHead(200); res.end(); return; }

  // Токен-гейт: локальные запросы (обработка 1С на localhost) — без токена,
  // удалённые (mcp.js с другого компа) — только с верным X-Bridge-Token.
  if (!isAllowed(req)) {
    log(`Отклонён запрос без токена от ${req.socket.remoteAddress}`);
    res.writeHead(401);
    res.end(JSON.stringify({ error: "Unauthorized" }));
    return;
  }

  const chunks = [];
  let bodySize = 0;
  let aborted = false;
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
      const body = chunks.length ? Buffer.concat(chunks).toString("utf8") : "";
      const data = body ? JSON.parse(body) : {};
      await route(req.method, req.url, data, res);
    } catch {
      res.writeHead(400);
      res.end(JSON.stringify({ error: "Invalid JSON" }));
    }
  });
});

async function route(method, url, data, res) {
  // POST /push/metadata — 1С отправляет структуру метаданных
  if (method === "POST" && url === "/push/metadata") {
    const objects = data.objects ?? [];
    for (const obj of objects) {
      store.metadata[obj.fullName ?? `${obj.type}.${obj.name}`] = obj;
    }
    store.lastUpdate = new Date().toISOString();
    saveMetadata();
    log(`Метаданные обновлены: +${objects.length} объектов (всего: ${Object.keys(store.metadata).length})`);
    res.writeHead(200);
    res.end(JSON.stringify({ ok: true, total: Object.keys(store.metadata).length }));
    return;
  }

  // GET /poll — 1С опрашивает наличие задач от Claude
  if (method === "GET" && url === "/poll") {
    for (const [id, task] of store.pendingTasks) {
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
    const task = store.pendingTasks.get(data.id);
    if (task) {
      task.status = data.error ? "error" : "done";
      task.result = data.result;
      task.error  = data.error;
      log(`Результат [${task.type}/${data.id}]: ${data.error ? "ОШИБКА" : "OK"}`);
    }
    res.writeHead(200);
    res.end(JSON.stringify({ ok: true }));
    return;
  }

  // GET /status — статус моста
  if (method === "GET" && url === "/status") {
    res.writeHead(200);
    res.end(JSON.stringify({
      objectsCount: Object.keys(store.metadata).length,
      lastUpdate: store.lastUpdate,
      pendingTasks: store.pendingTasks.size,
    }));
    return;
  }

  // GET /metadata — все метаданные для MCP-клиента
  if (method === "GET" && url === "/metadata") {
    res.writeHead(200);
    res.end(JSON.stringify({ objects: store.metadata, lastUpdate: store.lastUpdate }));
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
    store.pendingTasks.set(id, { id, type: "query", payload: data.query, status: "pending", result: null, error: null });
    log(`Запрос [query/${id}]: ${data.query.slice(0, 80)}`);
    try {
      const result = await waitForResult(id);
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
    const id = `t_${randomUUID()}`;
    store.pendingTasks.set(id, { id, type: data.type, payload: data.payload, status: "pending", result: null, error: null });
    log(`Задача [${data.type}/${id}]: ${JSON.stringify(data.payload).slice(0, 80)}`);
    try {
      const result = await waitForResult(id);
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

function waitForResult(id, ms = 30000) {
  return new Promise((resolve, reject) => {
    const deadline = Date.now() + ms;
    const iv = setInterval(() => {
      const task = store.pendingTasks.get(id);
      if (!task) { clearInterval(iv); reject(new Error("Задача удалена")); return; }
      if (task.status === "done") {
        clearInterval(iv);
        store.pendingTasks.delete(id);
        resolve(task.result);
      } else if (task.status === "error") {
        clearInterval(iv);
        store.pendingTasks.delete(id);
        reject(new Error(task.error));
      } else if (Date.now() > deadline) {
        clearInterval(iv);
        store.pendingTasks.delete(id);
        reject(new Error("Таймаут 30 сек: 1С не ответила. Убедитесь что обработка открыта в режиме онлайн."));
      }
    }, 300);
  });
}

loadMetadata();
httpServer.listen(PORT, HOST, () =>
  log(`HTTP сервер запущен на http://${HOST}:${PORT} (кеш: ${path.basename(META_FILE)})`
    + (TOKEN ? " [токен включён]" : (HOST !== "127.0.0.1" ? " [ВНИМАНИЕ: открыт по сети без токена]" : "")))
);
