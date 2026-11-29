// The operator console, served by the application from its embedded core:
// app.use('/ivar', mw.console({ auth })) puts it at /ivar/console/, with the
// API it reads under /ivar/v1/. It connects by itself, reads evidence in
// pages as the exact bytes sealed (so the browser verifies the chain), lists
// the application's routes, replays incidents, lifts verdicts, and is told
// of new evidence over a server-sent event stream instead of polling.

import express, { type Request, type Response, type Router } from 'express';
import { existsSync } from 'node:fs';
import { join } from 'node:path';
import type { Engine } from './engine';

/** Who is asking: an operator name and roles, or nothing to refuse. */
export type ConsoleOperator = { operator: string; roles: string[] };
/** May return a promise, so it can check a session store or a database. */
export type ConsoleAuth = (req: Request) => ConsoleOperator | null | undefined | false | Promise<ConsoleOperator | null | undefined | false>;

export interface ConsoleOptions {
  /**
   * Decide who may use the console, from your own session or login.
   * Required: without it every console request is refused. Roles follow
   * the core's: analyst reads; incident_lead may also lift verdicts.
   */
  auth: ConsoleAuth;
  /** The console's files. Defaults to the copy shipped in this package. */
  consoleDir?: string;
  /** Records per evidence page. Default 2000. */
  pageSize?: number;
}

export interface RouteInfo {
  method: string;
  path: string;
}

/**
 * A mounted router's path. Express 5 keeps it in `rawPath`; Express 4 only
 * as a regular expression, with its parameter names in `keys`, so it is
 * rebuilt from those: ^\/restaurants(?:\/([^/]+?))\/menu\/?(?=\/|$) with
 * keys [restaurantId] is /restaurants/:restaurantId/menu.
 */
function mountPath(layer: any): string {
  if (typeof layer.rawPath === 'string') return layer.rawPath === '/' ? '' : layer.rawPath;
  if (typeof layer.path === 'string' && layer.path) return layer.path === '/' ? '' : layer.path;
  const src: string = layer.regexp?.source ?? '';
  if (!src || layer.regexp?.fast_slash) return '';
  const keys: string[] = (layer.keys ?? []).map((k: any) => String(k.name));
  let k = 0;
  const path = src
    .replace(/^\^/, '')
    .replace(/\\\/\?\(\?=\\\/\|\$\)$/, '')
    .replace(/\\\/\?\$$/, '')
    .replace(/\(\?:\\\/\(\[\^\\?\/\]\+\?\)\)(\?)?/g, (_m, opt) => `/:${keys[k++] ?? 'param'}${opt ? '?' : ''}`)
    .replace(/\\(.)/g, '$1');
  return path === '/' ? '' : path;
}

/** The layer stack of an app or router, without touching Express 4's deprecated app.router. */
function stackOf(app: any): any[] {
  if (Array.isArray(app?.stack)) return app.stack;
  if (app?._router?.stack) return app._router.stack;
  try {
    return app?.router?.stack ?? [];
  } catch {
    return [];
  }
}

/** Every route an Express 4 or 5 app (or router) has registered, for the console's route list. */
export function discoverRoutes(app: express.Application | Router): RouteInfo[] {
  const out: RouteInfo[] = [];
  const walk = (stack: any[], prefix: string) => {
    for (const layer of stack ?? []) {
      if (layer.route) {
        const paths = Array.isArray(layer.route.path) ? layer.route.path : [layer.route.path];
        for (const p of paths) {
          if (typeof p !== 'string') continue;
          for (const m of Object.keys(layer.route.methods ?? {})) if (m !== '_all') out.push({ method: m.toUpperCase(), path: prefix + p });
        }
      } else if (layer.handle?.stack && !layer.handle.ivarConsole) {
        walk(layer.handle.stack, prefix + mountPath(layer));
      }
    }
  };
  walk(stackOf(app), '');
  const seen = new Set<string>();
  return out.filter((r) => !seen.has(`${r.method} ${r.path}`) && seen.add(`${r.method} ${r.path}`)).sort((a, b) => a.path.localeCompare(b.path) || a.method.localeCompare(b.method));
}

const CAN_LIFT = ['incident_lead', 'admin'];

/** The console's content security policy: its own files, WebAssembly, and calls back to this server. */
export const CONSOLE_CSP = [
  "default-src 'self'",
  "script-src 'self' 'wasm-unsafe-eval'",
  "style-src 'self' 'unsafe-inline'",
  "img-src 'self' data: blob:",
  "media-src 'self' blob:",
  "connect-src 'self'",
  "font-src 'self'",
  "object-src 'none'",
  "base-uri 'none'",
  "frame-ancestors 'self'",
  "form-action 'self'",
].join('; ');

export function consoleRouter(engine: Engine, opts: ConsoleOptions): Router {
  if (typeof opts.auth !== 'function') throw new Error('console needs an auth function: it decides who is an operator');
  const router = express.Router() as Router & { ivarConsole?: boolean };
  // Express 4 does not catch a handler's rejected promise, so every handler
  // passes its failure on to the application's error handling instead.
  for (const m of ['get', 'post', 'use'] as const) {
    const orig = (router as any)[m].bind(router);
    (router as any)[m] = (...args: any[]) => orig(...args.map((a) => (typeof a === 'function' && a.constructor?.name === 'AsyncFunction' ? (req: any, res: any, next: any) => (a(req, res, next) as Promise<unknown>).catch(next) : a)));
  }
  // Marks the console's own requests (server side, so a client cannot claim
  // it): the middleware does not record them as application traffic.
  router.ivarConsole = true;
  router.use((req, res, next) => {
    (req as any).ivarConsole = true;
    // The console runs the replay engine as WebAssembly. Its own policy
    // replaces the application's (helmet's default refuses WebAssembly),
    // and allows nothing beyond what the console needs.
    if (req.path === '/console' || req.path.startsWith('/console/')) res.setHeader('Content-Security-Policy', CONSOLE_CSP);
    next();
  });
  const dir = opts.consoleDir ?? [join(__dirname, '..', 'console'), join(__dirname, '..', '..', 'console')].find((d) => existsSync(join(d, 'index.html')));
  const page = opts.pageSize ?? 2000;
  const operator = async (req: Request, res: Response): Promise<ConsoleOperator | undefined> => {
    if (engine.closed) {
      res.status(503).json({ error: 'IVAR has been closed', code: 'closed', action: 'none' });
      return undefined;
    }
    let who: Awaited<ReturnType<ConsoleAuth>>;
    try {
      who = await opts.auth(req);
    } catch {
      // A failing session check refuses, it never lets the request through.
      res.status(503).json({ error: 'the console could not check who you are', code: 'auth_unavailable', action: 'retry' });
      return undefined;
    }
    if (!who) {
      res.status(401).json({ error: 'sign in to use the console', code: 'unauthenticated', action: 'none' });
      return undefined;
    }
    return who;
  };

  router.get('/v1/evidence', async (req, res) => {
    if (!(await operator(req, res))) return;
    const from = Math.max(1, Number(req.query.from_seq ?? 1) || 1);
    const limit = Math.min(page, Math.max(1, Number(req.query.limit ?? page) || page));
    const w = engine.evidenceWindow(from, limit);
    res.set({ 'content-type': 'application/json', 'x-ivar-head-seq': String(w.headSeq), 'x-ivar-next-seq': String(w.startSeq + w.count), 'x-ivar-shards': '1', 'cache-control': 'no-store' });
    res.send(w.raw);
  });

  // New evidence is announced as it is sealed: the console fetches the next
  // page at once instead of waiting for a poll.
  router.get('/v1/stream', async (req, res) => {
    if (!(await operator(req, res))) return;
    res.set({ 'content-type': 'text/event-stream', 'cache-control': 'no-store', connection: 'keep-alive' });
    res.flushHeaders?.();
    let last = -1;
    const tick = () => {
      if (engine.closed) return void res.end();
      const head = engine.evidenceWindow(1, 1).headSeq;
      if (head !== last) {
        last = head;
        res.write(`event: head\ndata: ${JSON.stringify({ head_seq: head })}\n\n`);
      }
    };
    tick();
    const timer = setInterval(tick, 250);
    const ping = setInterval(() => res.write(': keep-alive\n\n'), 15_000);
    req.on('close', () => {
      clearInterval(timer);
      clearInterval(ping);
    });
  });

  router.get('/v1/incidents', async (req, res) => {
    if (!(await operator(req, res))) return;
    res.json(engine.incidents());
  });

  router.get('/v1/incidents/:id/replay', async (req, res) => {
    if (!(await operator(req, res))) return;
    try {
      res.type('application/json').send(engine.replay(String(req.params.id)));
    } catch (e) {
      res.status(422).json({ error: String((e as Error).message ?? e), code: 'replay_refused', action: 'none' });
    }
  });

  router.get('/v1/routes', async (req, res) => {
    if (!(await operator(req, res))) return;
    res.json(discoverRoutes(req.app));
  });

  router.get('/v1/verdicts/standing', async (req, res) => {
    if (!(await operator(req, res))) return;
    res.json(engine.verdicts.list().map((v) => ({ entity: v.entity ? `${v.entity.type}:${v.entity.id}` : '', until: v.expires_at, decision: v.decision, verdict_id: v.verdict_id })));
  });

  router.post('/v1/verdicts/lift', express.json(), async (req, res) => {
    const who = await operator(req, res);
    if (!who) return;
    if (!who.roles.some((r) => CAN_LIFT.includes(r))) return void res.status(403).json({ error: `${who.operator} may not lift verdicts`, code: 'forbidden', action: 'none' });
    const { entity, reason } = req.body ?? {};
    if (!entity || !String(reason ?? '').trim()) return void res.status(422).json({ error: 'entity and reason are required', code: 'invalid', action: 'none' });
    const v = engine.verdicts.lift(String(entity), String(reason).trim(), who.operator);
    if (!v) return void res.status(404).json({ error: 'nothing stands against that entity', code: 'not_found', action: 'none' });
    res.json({ lifted: entity, verdict: v });
  });

  if (dir) {
    router.get(['/console', '/console/'], async (req, res, next) => {
      if (!req.originalUrl.split('?')[0].endsWith('/')) return res.redirect(301, `${req.originalUrl.split('?')[0]}/`);
      if (!(await operator(req, res))) return;
      next();
    });
    router.use('/console', async (req, res, next) => ((await operator(req, res)) ? next() : undefined), express.static(dir, { index: 'index.html' }));
  } else {
    router.get('/console', (_req, res) => res.status(404).send('console files not found: pass consoleDir'));
  }
  return router;
}
