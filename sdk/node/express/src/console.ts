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
export type ConsoleAuth = (req: Request) => { operator: string; roles: string[] } | null | undefined | false;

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

/** Every route an Express app has registered, for the console's route list. */
export function discoverRoutes(app: express.Application | Router): RouteInfo[] {
  const out: RouteInfo[] = [];
  const walk = (stack: any[], prefix: string) => {
    for (const layer of stack ?? []) {
      if (layer.route) {
        for (const m of Object.keys(layer.route.methods ?? {})) out.push({ method: m.toUpperCase(), path: prefix + layer.route.path });
      } else if (layer.handle?.stack && !layer.handle.ivarConsole) {
        const src = layer.regexp?.source ?? '';
        // Express 5 keeps a mount's path in rawPath; Express 4 only in its regexp.
        const mount = layer.rawPath ?? layer.path ?? (src.match(/^\^\\\/(.*?)\\\/\?\(\?=/)?.[1]?.replace(/\\\//g, '/') ?? '');
        walk(layer.handle.stack, mount ? `${prefix}/${String(mount).replace(/^\//, '')}` : prefix);
      }
    }
  };
  const anyApp = app as any;
  walk(anyApp.router?.stack ?? anyApp._router?.stack ?? anyApp.stack ?? [], '');
  const seen = new Set<string>();
  return out.filter((r) => !seen.has(`${r.method} ${r.path}`) && seen.add(`${r.method} ${r.path}`)).sort((a, b) => a.path.localeCompare(b.path) || a.method.localeCompare(b.method));
}

const CAN_LIFT = ['incident_lead', 'admin'];

export function consoleRouter(engine: Engine, opts: ConsoleOptions): Router {
  if (typeof opts.auth !== 'function') throw new Error('console needs an auth function: it decides who is an operator');
  const router = express.Router() as Router & { ivarConsole?: boolean };
  // Marks the console's own requests (server side, so a client cannot claim
  // it): the middleware does not record them as application traffic.
  router.ivarConsole = true;
  router.use((req, _res, next) => {
    (req as any).ivarConsole = true;
    next();
  });
  const dir = opts.consoleDir ?? [join(__dirname, '..', 'console'), join(__dirname, '..', '..', 'console')].find((d) => existsSync(join(d, 'index.html')));
  const page = opts.pageSize ?? 2000;
  const operator = (req: Request, res: Response) => {
    const who = opts.auth(req);
    if (!who) {
      res.status(401).json({ error: 'sign in to use the console', code: 'unauthenticated', action: 'none' });
      return undefined;
    }
    return who;
  };

  router.get('/v1/evidence', (req, res) => {
    if (!operator(req, res)) return;
    const from = Math.max(1, Number(req.query.from_seq ?? 1) || 1);
    const limit = Math.min(page, Math.max(1, Number(req.query.limit ?? page) || page));
    const w = engine.evidenceWindow(from, limit);
    res.set({ 'content-type': 'application/json', 'x-ivar-head-seq': String(w.headSeq), 'x-ivar-next-seq': String(w.startSeq + w.count), 'x-ivar-shards': '1', 'cache-control': 'no-store' });
    res.send(w.raw);
  });

  // New evidence is announced as it is sealed: the console fetches the next
  // page at once instead of waiting for a poll.
  router.get('/v1/stream', (req, res) => {
    if (!operator(req, res)) return;
    res.set({ 'content-type': 'text/event-stream', 'cache-control': 'no-store', connection: 'keep-alive' });
    res.flushHeaders?.();
    let last = -1;
    const tick = () => {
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

  router.get('/v1/incidents', (req, res) => {
    if (!operator(req, res)) return;
    res.json(engine.incidents());
  });

  router.get('/v1/incidents/:id/replay', (req, res) => {
    if (!operator(req, res)) return;
    try {
      res.type('application/json').send(engine.replay(String(req.params.id)));
    } catch (e) {
      res.status(422).json({ error: String((e as Error).message ?? e), code: 'replay_refused', action: 'none' });
    }
  });

  router.get('/v1/routes', (req, res) => {
    if (!operator(req, res)) return;
    res.json(discoverRoutes(req.app));
  });

  router.get('/v1/verdicts/standing', (req, res) => {
    if (!operator(req, res)) return;
    res.json(engine.verdicts.list().map((v) => ({ entity: v.entity ? `${v.entity.type}:${v.entity.id}` : '', until: v.expires_at, decision: v.decision, verdict_id: v.verdict_id })));
  });

  router.post('/v1/verdicts/lift', express.json(), (req, res) => {
    const who = operator(req, res);
    if (!who) return;
    if (!who.roles.some((r) => CAN_LIFT.includes(r))) return void res.status(403).json({ error: `${who.operator} may not lift verdicts`, code: 'forbidden', action: 'none' });
    const { entity, reason } = req.body ?? {};
    if (!entity || !String(reason ?? '').trim()) return void res.status(422).json({ error: 'entity and reason are required', code: 'invalid', action: 'none' });
    const v = engine.verdicts.lift(String(entity), String(reason).trim(), who.operator);
    if (!v) return void res.status(404).json({ error: 'nothing stands against that entity', code: 'not_found', action: 'none' });
    res.json({ lifted: entity, verdict: v });
  });

  if (dir) {
    router.get(['/console', '/console/'], (req, res, next) => {
      if (!req.originalUrl.split('?')[0].endsWith('/')) return res.redirect(301, `${req.originalUrl.split('?')[0]}/`);
      if (!operator(req, res)) return;
      next();
    });
    router.use('/console', (req, res, next) => (operator(req, res) ? next() : undefined), express.static(dir, { index: 'index.html' }));
  } else {
    router.get('/console', (_req, res) => res.status(404).send('console files not found: pass consoleDir'));
  }
  return router;
}
