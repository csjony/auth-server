// The few pieces of @nestjs/common that the controllers and services use, for the browser build: the
// decorators write down each route, and serve() answers a request the way Nest would. Routes, guards,
// parameters, status codes and errors all come from the server's own classes in src/.
import 'reflect-metadata';

const controllers = [];
const on = (target, name) => ((target[name] ??= {}).params ??= [], target[name]);
const keep = (extra) => (target, name) => Object.assign(on(target, name), extra);

export const Controller = (prefix = '') => (c) => { c.prefix = prefix; controllers.push(c); };
const route = (method) => (path = '') => keep({ method, path });
export const [Get, Post, Put, Delete] = ['GET', 'POST', 'PUT', 'DELETE'].map(route);
export const HttpCode = (code) => keep({ code });
export const Header = (name, value) => (t, n) => { const f = on(t, n); (f.headers ??= []).push([name, value]); };
export const UseGuards = (...guards) => (t, n) => { if (n === undefined) t.guards = guards; else keep({ guards })(t, n); };
const param = (from) => (key) => (t, n, i) => { on(t, n).params[i] = [from, key]; };
export const [Body, Query, Param, Req, Res] = ['body', 'query', 'params', 'req', 'res'].map(param);
export const Injectable = () => () => {};
export const Throttle = () => () => {}; // one visitor, one tab: nothing to rate limit
export class Logger { log() {} warn() {} error(m) { console.error(m); } }

export class HttpException extends Error {
  constructor(status, name, message) { super(message ?? name); this.status = status; this.title = name; }
}
const failure = (status, name) => class extends HttpException { constructor(message) { super(status, name, message); } };
export const BadRequestException = failure(400, 'Bad Request');
export const UnauthorizedException = failure(401, 'Unauthorized');
export const ForbiddenException = failure(403, 'Forbidden');
export const NotFoundException = failure(404, 'Not Found');
export const ConflictException = failure(409, 'Conflict');

const made = new Map();
/** One instance of each class, with its constructor's arguments found by type, as Nest's container does. */
export async function get(Class) {
  if (!made.has(Class)) {
    made.set(Class, (async () => {
      const args = [];
      for (const T of Reflect.getMetadata('design:paramtypes', Class) ?? []) args.push(await get(T));
      const it = new Class(...args);
      await it.onModuleInit?.();
      return it;
    })());
  }
  return made.get(Class);
}

function find(method, path) {
  for (const c of controllers) {
    for (const name of Object.getOwnPropertyNames(c.prototype)) {
      const f = c.prototype[name];
      if (f?.method !== method) continue;
      const names = [];
      const full = `/${[c.prefix, f.path].filter(Boolean).join('/')}`.replace(/:(\w+)/g, (_, k) => (names.push(k), '([^/]+)'));
      const m = new RegExp(`^${full.replaceAll('.', '\\.')}$`).exec(path);
      if (m) return { c, f, name, params: Object.fromEntries(names.map((k, i) => [k, decodeURIComponent(m[i + 1])])) };
    }
  }
  return null;
}
export const knows = (method, path) => !!find(method, path);

export async function serve({ method, path, query, headers, body, ip }) {
  const { c, f, name, params } = find(method, path);
  const out = { status: f.code ?? (method === 'POST' ? 201 : 200), headers: Object.fromEntries(f.headers ?? []), body: null };
  let sent = false;
  const res = {
    status(s) { out.status = s; return res; },
    type(t) { out.headers['content-type'] = t === 'html' ? 'text/html; charset=utf-8' : t; return res; },
    setHeader(k, v) { out.headers[k] = v; },
    send(b) { out.body = b; sent = true; return res; },
    json(b) { out.headers['content-type'] = 'application/json'; return res.send(JSON.stringify(b)); },
    redirect(s, to) { out.status = s; out.headers.location = to; sent = true; },
  };
  const req = { method, path, query, headers, body, params, ip };
  try {
    for (const G of [...(c.guards ?? []), ...(f.guards ?? [])]) {
      const ok = await (await get(G)).canActivate({ switchToHttp: () => ({ getRequest: () => req }) });
      if (!ok) throw new ForbiddenException('Forbidden resource');
    }
    const args = f.params.map(([from, key]) => (from === 'req' ? req : from === 'res' ? res : key ? req[from]?.[key] : req[from] ?? {}));
    const value = await (await get(c))[name](...args);
    if (!sent) { if (value === undefined || out.status === 204) out.body = null; else res.json(value); }
  } catch (e) {
    if (!(e instanceof HttpException)) console.error(e);
    const status = e.status ?? 500;
    out.status = status;
    res.json({ statusCode: status, message: status === 500 ? 'Internal server error' : e.message, error: e.title });
  }
  return out;
}
