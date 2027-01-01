'use strict';
/**
 * The database for the copy of this server that runs in a browser: the part of Prisma's client that the
 * server uses, over plain arrays. It follows prisma/schema.prisma (defaults, unique emails, what is deleted
 * together with a user or an app). The end-to-end tests run against it as well as against PostgreSQL
 * (npm run test:memory), so the two behave the same where it matters.
 */
const { randomUUID } = require('node:crypto');

const now = () => new Date();
const uuid = () => randomUUID();
const MODELS = {
  user: { key: ['id'], unique: ['email'], defaults: { id: uuid, name: '', role: 'user', totpSecret: null, totpEnabled: false, totpLastStep: null, failedAttempts: 0, lockedUntil: null, disabledAt: null, lastSignInAt: null, createdAt: now } },
  recoveryCode: { key: ['id'], defaults: { id: uuid, usedAt: null, createdAt: now } },
  consent: { key: ['userId', 'clientId'], defaults: { createdAt: now, updatedAt: now }, touch: 'updatedAt' },
  session: { key: ['id'], defaults: { ip: '', userAgent: '', createdAt: now, lastUsedAt: now, revokedAt: null, revokedReason: null } },
  auditEvent: { key: ['id'], serial: true, defaults: { at: now, userId: null, email: null, clientId: null, ip: '', userAgent: '', detail: {} } },
  client: { key: ['id'], defaults: { description: '', redirectUris: [], firstParty: false, color: '#4f46e5', createdAt: now } },
  authorizationCode: { key: ['codeHash'], defaults: { nonce: null, amr: ['pwd'], authTime: now, usedAt: null, sessionId: null, createdAt: now } },
  refreshToken: { key: ['tokenHash'], defaults: { usedAt: null, revokedAt: null, createdAt: now } },
};
// Rows that go when the row they belong to goes.
const CASCADE = { user: [['recoveryCode', 'userId'], ['consent', 'userId'], ['session', 'userId'], ['authorizationCode', 'userId'], ['refreshToken', 'userId']], client: [['consent', 'clientId'], ['session', 'clientId']] };
const BELONGS = { user: 'userId', client: 'clientId' };

const val = (v) => (v instanceof Date ? v.getTime() : v);
const OPS = {
  gt: (a, b) => a != null && val(a) > val(b),
  gte: (a, b) => a != null && val(a) >= val(b),
  lt: (a, b) => a != null && val(a) < val(b),
  lte: (a, b) => a != null && val(a) <= val(b),
  not: (a, b) => val(a ?? null) !== val(b),
  in: (a, b) => b.some((x) => val(x) === val(a)),
  notIn: (a, b) => !b.some((x) => val(x) === val(a)),
  contains: (a, b, o) => a != null && (o.mode === 'insensitive' ? a.toLowerCase().includes(b.toLowerCase()) : a.includes(b)),
  startsWith: (a, b) => a != null && a.startsWith(b),
  endsWith: (a, b) => a != null && a.endsWith(b),
};
function matches(row, where = {}) {
  return Object.entries(where).every(([k, want]) => {
    if (want === undefined) return true;
    if (k === 'OR') return want.some((w) => matches(row, w));
    if (k === 'AND') return [].concat(want).every((w) => matches(row, w));
    if (k.includes('_')) return matches(row, want); // a compound key, such as userId_clientId
    if (want === null || typeof want !== 'object' || want instanceof Date) return val(row[k] ?? null) === val(want);
    return Object.entries(want).every(([op, x]) => {
      if (op === 'mode' || x === undefined) return true;
      if (!OPS[op]) throw new Error(`memory database: "${op}" is not supported`);
      return OPS[op](row[k], x, want);
    });
  });
}
function sorter(orderBy) {
  const by = [].concat(orderBy ?? []).flatMap((o) => Object.entries(o).map(([k, d]) => [k, d.sort ?? d, d.nulls]));
  return (a, b) => {
    for (const [k, dir, nulls] of by) {
      const x = a[k] ?? null, y = b[k] ?? null;
      if (x === null || y === null) {
        if (x === y) continue;
        // PostgreSQL puts nulls last going up and first going down, unless told otherwise.
        const last = (nulls ?? (dir === 'asc' ? 'last' : 'first')) === 'last';
        return (x === null) === last ? 1 : -1;
      }
      if (val(x) !== val(y)) return (val(x) < val(y) ? -1 : 1) * (dir === 'desc' ? -1 : 1);
    }
    return 0;
  };
}

class PrismaClient {
  constructor() {
    this.tables = Object.fromEntries(Object.keys(MODELS).map((m) => [m, []]));
    this.serial = 0n;
    for (const m of Object.keys(MODELS)) this[m] = this.#model(m);
  }

  async $connect() {}
  async $disconnect() {
    await PrismaClient.onDisconnect?.(this);
  }
  $transaction(steps) {
    return Promise.all(steps);
  }

  #changed(model, row) {
    PrismaClient.onChange?.(model, row);
  }
  #shape(model, row, { include, select } = {}) {
    if (!row) return null;
    const out = { ...row };
    for (const [k, want] of Object.entries(include ?? {})) {
      if (k === '_count') {
        out._count = {};
        for (const [many, w] of Object.entries(want.select)) {
          const table = many.replace(/s$/, '');
          out._count[many] = this.tables[table].filter((r) => r[BELONGS[model]] === row.id && matches(r, w === true ? {} : w.where)).length;
        }
      } else out[k] = this.#shape(k, this.tables[k].find((r) => r.id === row[BELONGS[k]]), want === true ? {} : want);
    }
    return select ? Object.fromEntries(Object.keys(select).map((k) => [k, out[k]])) : out;
  }
  #insert(model, data) {
    const m = MODELS[model];
    const row = {};
    for (const [k, d] of Object.entries(m.defaults)) row[k] = typeof d === 'function' ? d() : structuredClone(d);
    for (const [k, v] of Object.entries(data)) if (v !== undefined) row[k] = v;
    if (m.serial) row.id = ++this.serial;
    for (const u of [m.key, ...(m.unique ?? []).map((x) => [x])]) {
      if (this.tables[model].some((r) => u.every((k) => r[k] === row[k]))) throw Object.assign(new Error(`Unique constraint failed on ${u.join(', ')}`), { code: 'P2002' });
    }
    this.tables[model].push(row);
    this.#changed(model, row);
    return row;
  }
  #remove(model, rows) {
    const gone = new Set(rows);
    this.tables[model] = this.tables[model].filter((r) => !gone.has(r));
    for (const [child, fk] of CASCADE[model] ?? []) this.#remove(child, this.tables[child].filter((c) => rows.some((r) => r.id === c[fk])));
    if (rows.length) this.#changed(model, null);
  }
  #patch(model, row, data) {
    for (const [k, v] of Object.entries(data)) if (v !== undefined) row[k] = v?.increment !== undefined ? row[k] + v.increment : v?.decrement !== undefined ? row[k] - v.decrement : v;
    if (MODELS[model].touch) row[MODELS[model].touch] = new Date();
    this.#changed(model, row);
    return row;
  }

  #model(model) {
    const find = (where) => this.tables[model].filter((r) => matches(r, where));
    const missing = () => Object.assign(new Error('Record not found'), { code: 'P2025' });
    return {
      findUnique: async (a) => this.#shape(model, find(a.where)[0], a),
      findFirst: async (a) => this.#shape(model, find(a.where)[0], a),
      findUniqueOrThrow: async (a) => { const r = find(a.where)[0]; if (!r) throw missing(); return this.#shape(model, r, a); },
      findMany: async (a = {}) => find(a.where).sort(sorter(a.orderBy)).slice(0, a.take).map((r) => this.#shape(model, r, a)),
      count: async (a = {}) => find(a.where).length,
      create: async (a) => ({ ...this.#insert(model, a.data) }),
      createMany: async (a) => { a.data.forEach((d) => this.#insert(model, d)); return { count: a.data.length }; },
      update: async (a) => { const r = find(a.where)[0]; if (!r) throw missing(); return { ...this.#patch(model, r, a.data) }; },
      updateMany: async (a) => { const rows = find(a.where); rows.forEach((r) => this.#patch(model, r, a.data)); return { count: rows.length }; },
      upsert: async (a) => { const r = find(a.where)[0]; return { ...(r ? this.#patch(model, r, a.update) : this.#insert(model, a.create)) }; },
      delete: async (a) => { const r = find(a.where)[0]; if (!r) throw missing(); this.#remove(model, [r]); return { ...r }; },
      deleteMany: async (a = {}) => { const rows = find(a.where); this.#remove(model, rows); return { count: rows.length }; },
    };
  }

  /** The admin overview's three reports, which the server asks for in SQL (src/admin.controller.ts). */
  async $queryRaw(sql) {
    const text = sql.join('?');
    const events = this.tables.auditEvent;
    const failed = (e) => e.type === 'sign_in.failure' || e.type === 'mfa.challenge_failed';
    const week = events.filter((e) => e.at.getTime() > Date.now() - 7 * 86_400_000);
    const tally = (rows, key) => {
      const n = new Map();
      for (const r of rows) n.set(key(r), (n.get(key(r)) ?? 0) + 1);
      return [...n].sort((a, b) => b[1] - a[1]);
    };
    if (text.includes('generate_series')) {
      const today = Math.floor(Date.now() / 86_400_000) * 86_400_000;
      return Array.from({ length: 14 }, (_, i) => {
        const from = today - (13 - i) * 86_400_000;
        const day = events.filter((e) => e.at.getTime() >= from && e.at.getTime() < from + 86_400_000);
        return { day: new Date(from), success: day.filter((e) => e.type === 'sign_in.success').length, failure: day.filter(failed).length };
      });
    }
    if (text.includes("detail->>'reason'")) return tally(week.filter(failed), (e) => e.detail.reason ?? 'mfa_code').map(([reason, n]) => ({ reason, n }));
    if (text.includes('JOIN "Client"')) {
      const names = new Map(this.tables.client.map((c) => [c.id, c.name]));
      return tally(week.filter((e) => e.type === 'sign_in.success' && names.has(e.clientId)), (e) => e.clientId).map(([client_id, n]) => ({ client_id, name: names.get(client_id), n }));
    }
    throw new Error('memory database: unknown query');
  }

  /** The whole database as text, and back: a service worker is stopped when idle and starts again later. */
  dump() {
    return JSON.stringify({ serial: String(this.serial), tables: this.tables }, function (k, v) {
      const raw = this[k];
      return raw instanceof Date ? { $date: raw.getTime() } : typeof raw === 'bigint' ? { $int: String(raw) } : v;
    });
  }
  load(text) {
    const d = JSON.parse(text, (_, v) => (v && typeof v === 'object' && '$date' in v ? new Date(v.$date) : v && typeof v === 'object' && '$int' in v ? BigInt(v.$int) : v));
    this.serial = BigInt(d.serial);
    this.tables = d.tables;
  }
}
module.exports = { PrismaClient, Prisma: {} };
