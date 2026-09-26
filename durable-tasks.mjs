import fs from 'node:fs';
import path from 'node:path';
import { createHash, randomUUID } from 'node:crypto';

const digest = value => createHash('sha256').update(JSON.stringify(value)).digest('hex');
export class DurableTasks {
  constructor(directory, { retentionMs = 7 * 86400000, maxTasks = 10000 } = {}) {
    this.directory = path.resolve(directory);
    this.retentionMs = retentionMs;
    this.maxTasks = maxTasks;
    this.tasks = new Map();
    fs.mkdirSync(this.directory, { recursive: true });
    for (const name of fs.readdirSync(this.directory).filter(n => n.endsWith('.json'))) {
      // A corrupt journal must stop startup, never silently forget executed work.
      const task = JSON.parse(fs.readFileSync(path.join(this.directory, name), 'utf8'));
      if (!task.id || !task.room || !task.status) throw new Error(`Invalid task journal: ${name}`);
      this.tasks.set(this.key(task.room, task.id), task);
      if (task.status === 'processing') this.update(task, { status: 'unknown', error: 'Релей перезапущен во время выполнения. Повтор запрещён; ожидается исходный ответ 1С.' });
    }
    this.prune();
  }
  key(room, id) { return digest([room, id]); }
  persist(task) {
    const target = path.join(this.directory, this.key(task.room, task.id) + '.json');
    const tmp = target + '.tmp';
    const fd = fs.openSync(tmp, 'w', 0o600);
    try { fs.writeFileSync(fd, JSON.stringify(task)); fs.fsyncSync(fd); }
    finally { fs.closeSync(fd); }
    fs.renameSync(tmp, target);
    this.tasks.set(this.key(task.room, task.id), task);
    return task;
  }
  update(task, patch) { return this.persist({ ...task, ...patch, updatedAt: Date.now() }); }
  get(room, id) { return this.tasks.get(this.key(room, id)); }
  list(room) { return [...this.tasks.values()].filter(t => t.room === room); }
  create(room, data, timeoutMs) {
    const id = data.operation_id || `t_${randomUUID()}`;
    if (!/^[a-zA-Z0-9_-]{8,100}$/.test(id)) throw new Error('Invalid operation_id');
    const hash = digest([data.type, data.payload, data.expected_database_id ?? null]);
    const previous = this.get(room, id);
    if (previous) {
      if (previous.hash !== hash) throw new Error('operation_id уже использован с другим содержимым');
      return previous;
    }
    this.prune();
    if (this.tasks.size >= this.maxTasks) throw new Error('Журнал задач заполнен; новая команда не принята');
    return this.persist({ id, room, type: data.type, payload: data.payload, hash,
      expected_database_id: data.expected_database_id ?? null,
      status: 'pending', result: null, error: null, createdAt: Date.now(), updatedAt: Date.now(),
      expiresAt: Date.now() + timeoutMs });
  }
  next(room, databaseId) {
    for (const task of this.list(room)) {
      if (task.status !== 'pending') continue;
      if (Date.now() > task.expiresAt) { this.update(task, { status: 'expired', error: 'Истёк срок запуска; команда не выполнялась' }); continue; }
      if (task.expected_database_id && task.expected_database_id !== databaseId) continue;
      return this.update(task, { status: 'processing', startedAt: Date.now() });
    }
    return null;
  }
  complete(room, data) {
    const task = this.get(room, data.id);
    if (!task) return { ok: false, accepted: false, error: 'unknown_operation' };
    if (task.status === 'done' || task.status === 'error') {
      const same = digest([task.result, task.error]) === digest([data.result ?? null, data.error ?? null]);
      return { ok: same, accepted: same, duplicate: true, error: same ? undefined : 'conflicting_result' };
    }
    if (!['processing', 'unknown'].includes(task.status)) return { ok: false, accepted: false, error: `invalid_state:${task.status}` };
    this.update(task, { status: data.error ? 'error' : 'done', result: data.result ?? null, error: data.error ?? null, completedAt: Date.now() });
    return { ok: true, accepted: true, id: task.id };
  }
  cancel(room, id) {
    const task = this.get(room, id);
    if (!task) return { ok: false, error: 'unknown_operation' };
    if (task.status !== 'pending') return { ok: false, status: task.status, error: 'Уже начатую команду нельзя считать отменённой' };
    return this.public(this.update(task, { status: 'cancelled', error: 'Отменено до выполнения' }));
  }
  public(task, includeResult = true) {
    if (!task) return { ok: false, error: 'unknown_operation' };
    const { payload, hash, result, ...safe } = task;
    return { ok: true, ...safe, ...(includeResult ? { result } : {}) };
  }
  prune() {
    for (const [key, task] of this.tasks) {
      if (['pending', 'processing', 'unknown'].includes(task.status)) continue;
      if (Date.now() - task.updatedAt <= this.retentionMs) continue;
      fs.unlinkSync(path.join(this.directory, key + '.json'));
      this.tasks.delete(key);
    }
  }
}
