// @ivar/express: the IVAR application SDK for Express.
//
//   import { ivar } from '@ivar/express';
//   app.use(ivar({ mode: 'observe', identity: (req) => req.user?.id }));
//
// Observe mode records decisions without affecting a request. In enforce mode
// known attacks are blocked inside the SDK from cached, signed policy, and
// verdicts from the core apply to later requests. Scoring runs off the
// request path. A fault in the SDK fails open on public routes and raises an
// alert; admin routes fail closed (section 11.2).

import type { NextFunction, Request, RequestHandler, Response } from 'express';
import { randomUUID } from 'node:crypto';
import { Engine } from './engine';
import { buildEvent, EventContext, OCSF_API_ACTIVITY, OCSF_AUTHENTICATION, OCSF_HTTP_ACTIVITY } from './event';
import { INTENT_HEADER } from './intent';
import { ActionSink, SinkDecision, SinkRequest } from './sink';
import { HttpTransport, Transport } from './transport';
import { initialPolicy, persistPolicy, PolicyRefresher } from './policy';
import { consoleRouter, type ConsoleOptions } from './console';
import type { ActionGuardHandler, Alert, GuardOptions, HeldAction, IvarOptions, IntentKeys, PolicyStatus, Refusal, Verdict } from './types';

export * from './types';
export { mintIntent, attestStep, narrowIntent, stepPublicKey, INTENT_HEADER } from './intent';
export { ActionSink } from './sink';
export { keyedHash } from './redact';
export { verifyBundle } from './policy';
export { discoverRoutes, CONSOLE_CSP, type ConsoleOptions, type ConsoleAuth, type ConsoleOperator, type RouteInfo } from './console';

export interface RequestIvar {
  /** Report a login attempt so spraying and takeover can be correlated. */
  login(result: { success: boolean; account: string }): void;
  /** Report a signup. */
  signup(result: { success: boolean; account?: string }): void;
  /** Report a business action such as a payout, role change or export. */
  action(name: string, details?: { value?: number; records?: number; destructive?: boolean; attributes?: Record<string, string> }): void;
  /** The verdict the SDK applied to this request, if any. */
  verdict?: Verdict;
}

declare module 'express-serve-static-core' {
  interface Request {
    ivar?: RequestIvar;
    ivarRequestId?: string;
  }
}

export interface IvarMiddleware extends RequestHandler {
  /** Action sink middleware: intent binding, consequence invariants and time locks. */
  guard(action: string, keys: IntentKeys, options?: GuardOptions): ActionGuardHandler;
  engine: Engine;
  /** The policy in force and where it came from. */
  policy(): PolicyStatus;
  /** Poll the control plane now; resolves true when a newer signed policy was applied. */
  refreshPolicy(): Promise<boolean>;
  /** Stop timers and flush. */
  close(): void;
  /**
   * The operator console and the API it reads, as a router:
   * app.use('/ivar', mw.console({ auth })) serves it at /ivar/console/.
   * Needs the embedded core (no coreUrl); with a core, use the core's console.
   */
  console(options: ConsoleOptions): import('express').Router;
}

const DEFAULT_ADMIN_PREFIXES = ['/admin'];

/**
 * Whether a request falls under an admin prefix. A prefix matches at any
 * segment boundary of the full path, so /admin covers /admin/users and also
 * /api/v1/admin/users when the routes are mounted under /api/v1: failing
 * closed must not depend on where the application mounts them.
 */
export function isAdminPath(prefixes: string[], path: string, fullPath: string): boolean {
  // Express matches routes without regard to case, so the check does too.
  const paths = [path.toLowerCase(), fullPath.toLowerCase()];
  return prefixes.some((raw) => {
    const p = `/${raw.toLowerCase().replace(/^\/+|\/+$/g, '')}`;
    if (p === '/') return true;
    return paths.some((x) => x.endsWith(p) || x.includes(`${p}/`));
  });
}
/** Distinct identities behind one client address that suggest the address is a proxy. */
const CROWDED_IDENTITIES = 10;

/**
 * Phase 1 exit test: the real client IP is verified. Raises one alert when
 * forwarded headers arrive but Express does not trust a proxy, or when many
 * identities share one client address, both signs that every request is
 * attributed to the proxy rather than to the person behind it.
 */
function clientIpCheck(alert: (a: Alert) => void) {
  let warned = false;
  const byIp = new Map<string, Set<string>>();
  return (req: Request, identity: string | undefined | null) => {
    if (warned) return;
    if (req.headers['x-forwarded-for'] && !req.app.get('trust proxy')) {
      warned = true;
      alert({ kind: 'client_ip_unverified', message: "X-Forwarded-For arrives but Express does not trust a proxy: set app.set('trust proxy', <your gateway address>) so the real client IP is used" });
      return;
    }
    if (!identity || !req.ip) return;
    if (byIp.size > 10_000) byIp.clear();
    const seen = byIp.get(req.ip) ?? new Set<string>();
    seen.add(identity);
    byIp.set(req.ip, seen);
    if (seen.size >= CROWDED_IDENTITIES) {
      warned = true;
      alert({ kind: 'client_ip_unverified', message: `${seen.size} identities share client address ${req.ip}: it is probably a proxy; check 'trust proxy' covers every gateway hop`, details: { ip: req.ip } });
    }
  };
}

function alertSink(opts: IvarOptions): (a: Alert) => void {
  return opts.onAlert ?? ((a) => console.error(`[ivar] ${a.kind}: ${a.message}`));
}

/** Send a refusal: the app's own response through onRefuse, else IVAR's structured one. */
function refuse(opts: IvarOptions, req: Request, res: Response, r: Refusal): void {
  if (opts.onRefuse?.(req, res, r) === true || res.headersSent) return;
  if (r.retryAfterSeconds) res.set('retry-after', String(r.retryAfterSeconds));
  if (r.code === 'step_up_required') res.set('www-authenticate', 'step-up');
  res.status(r.status).json({ error: r.message, code: r.code, action: r.action, ...(r.verdictId ? { verdict_id: r.verdictId } : {}), ...(r.details ?? {}) });
}

export function ivar(opts: IvarOptions): IvarMiddleware {
  const alert = alertSink(opts);
  const budget = opts.budgetMs ?? 1;
  // Budget alerts are for production: under a development runtime decisions
  // run slower and the alerts are noise. One alert a minute at most, with a count.
  const budgetAlerts = opts.budgetMs !== undefined || process.env.NODE_ENV === 'production';
  let overBudget = 0;
  let budgetAlertAt = 0;
  // The budget is a steady state check: the first requests after start pay
  // for the JavaScript and WebAssembly code paths compiling once.
  const WARMUP_REQUESTS = 20;
  let served = 0;
  const adminPrefixes = opts.adminPrefixes ?? DEFAULT_ADMIN_PREFIXES;
  const source = { bundle: opts.policyBundle, keyring: opts.policyKeyring, controlUrl: opts.controlUrl, refreshMs: opts.policyRefreshMs, stateFile: opts.policyStateFile, sensorId: opts.sensorId ?? 'express-sdk' };
  const signed = initialPolicy(source, alert);
  const engine = new Engine(signed?.json ?? opts.policy, opts.redactionKey ?? '', !opts.coreUrl, opts.warmup ?? 40);
  if (signed) persistPolicy(source.stateFile, signed.archive);
  if (!opts.coreUrl) engine.setEvidenceLimit(opts.maxEvidence ?? 50_000);
  let shipped = 0;
  const shipEvidence = () => {
    if (!opts.onEvidence) return;
    for (;;) {
      const w = engine.evidenceWindow(shipped + 1, 2_000);
      if (!w.count) return;
      // Records dropped from memory before they were shipped are gone; say so.
      if (w.startSeq > shipped + 1 && shipped > 0) alert({ kind: 'sdk_fault', message: `evidence ${shipped + 1} to ${w.startSeq - 1} was dropped from memory before onEvidence received it: raise maxEvidence` });
      try {
        opts.onEvidence(w.raw, { seq: w.headSeq, hash: w.head });
      } catch (e) {
        alert({ kind: 'sdk_fault', message: `onEvidence failed: ${e}` });
        return;
      }
      shipped = w.startSeq + w.count - 1;
      if (shipped >= w.headSeq) return;
    }
  };
  const parsedPolicy = JSON.parse(engine.policyJson);
  let status: PolicyStatus = { version: engine.policyVersion, policyVersion: String(parsedPolicy.policy_version ?? ''), source: signed?.source ?? (opts.policy ? 'options' : 'default') };
  const refresher = new PolicyRefresher(engine, source, alert, (s) => (status = s));
  refresher.start();
  const transport: Transport | undefined = opts.coreUrl
    ? new HttpTransport(opts.coreUrl, opts.sensorId ?? 'express-sdk', (vs) => vs.forEach((v) => engine.pushVerdict(v)), 10_000, opts.coreToken, (status) =>
        alert({ kind: 'sdk_fault', message: `the core refused this sensor's token (HTTP ${status}): check coreToken and the sensor id it is issued for` }),
      )
    : undefined;

  const submit = (event: Record<string, unknown>) => {
    // Scoring runs off the request path.
    const activity = String(event.activity_name ?? '');
    const urgent = activity.startsWith('auth.') || activity === 'business.action';
    setImmediate(() => {
      if (closed) return;
      try {
        if (transport) transport.send(event, urgent);
        else {
          engine.process(event, Date.now());
          shipEvidence();
        }
      } catch (e) {
        alert({ kind: 'sdk_fault', message: String(e) });
      }
    });
  };

  const report = (req: Request, ctx: EventContext) => submit(buildEvent(req, opts, ctx, Date.now()));
  const checkClientIp = clientIpCheck(alert);

  const apply = (req: Request, res: Response, next: NextFunction, v: Verdict): void => {
    req.ivar!.verdict = v;
    const retry = v.expires_at ? Math.max(1, Math.ceil((v.expires_at - Date.now()) / 1000)) : undefined;
    switch (v.decision) {
      case 'block':
      case 'refuse':
        return refuse(opts, req, res, { code: v.decision === 'block' ? 'blocked' : 'refused', action: retry ? 'retry_later' : 'none', status: 403, message: 'request blocked', verdictId: v.verdict_id, retryAfterSeconds: retry });
      case 'contain':
        return refuse(opts, req, res, { code: 'contained', action: 'contact_support', status: 403, message: 'access suspended', verdictId: v.verdict_id, retryAfterSeconds: retry });
      case 'challenge':
        if (opts.onChallenge) return opts.onChallenge(req, res, v);
        return refuse(opts, req, res, { code: 'step_up_required', action: 'step_up', status: opts.challengeStatus ?? 403, message: 'step up verification required', verdictId: v.verdict_id });
      case 'throttle':
        return refuse(opts, req, res, { code: 'throttled', action: 'retry_later', status: 429, message: 'slow down', verdictId: v.verdict_id, retryAfterSeconds: Math.min(retry ?? 1, 60) });
      default:
        next();
    }
  };

  let closed = false;
  const middleware = ((req: Request, res: Response, next: NextFunction) => {
    // After close the application is shutting down: requests pass untouched.
    if (closed) return next();
    const started = performance.now();
    // Full path as the client sent it, and the path relative to the mount:
    // a prefix holds wherever IVAR is mounted.
    const fullPath = (req.originalUrl ?? req.url ?? '').split('?')[0];
    const admin = isAdminPath(adminPrefixes, req.path, fullPath);
    req.ivarRequestId = (req.headers['x-request-id'] as string | undefined) ?? randomUUID();
    checkClientIp(req, opts.identity(req));
    req.ivar = {
      login: (r) => report(req, { activity: 'auth.login', classUid: OCSF_AUTHENTICATION, success: r.success, target: `user:${r.account}` }),
      signup: (r) => report(req, { activity: 'auth.signup', classUid: OCSF_AUTHENTICATION, success: r.success, target: r.account ? `user:${r.account}` : undefined }),
      action: (name, d = {}) =>
        report(req, { activity: 'business.action', classUid: OCSF_API_ACTIVITY, businessAction: name, value: d.value, records: d.records, destructive: d.destructive, attributes: d.attributes }),
    };
    let local;
    try {
      local = engine.decide(buildEvent(req, opts, { activity: 'http.request', classUid: OCSF_HTTP_ACTIVITY }, Date.now(), false), Date.now());
    } catch (e) {
      if (admin) {
        refuse(opts, req, res, { code: 'unavailable', action: 'retry_later', status: 503, message: 'security check unavailable', retryAfterSeconds: 5 });
        alert({ kind: 'sdk_fault', message: `admin route failed closed: ${e}` });
        return;
      }
      alert({ kind: 'fail_open', message: String(e) });
      return next();
    }
    const elapsed = performance.now() - started;
    if (++served > WARMUP_REQUESTS && elapsed > budget && budgetAlerts) {
      overBudget++;
      const now = Date.now();
      if (now - budgetAlertAt >= 60_000) {
        alert({ kind: 'budget_exceeded', message: `local decision took ${elapsed.toFixed(3)} ms (${overBudget} over budget in the last minute)`, details: { path: req.path, count: overBudget } });
        budgetAlertAt = now;
        overBudget = 0;
      }
    }

    // DETECTION_MODE is signed runtime policy: block only when the local mode
    // and the verdict's signed mode both say enforce.
    const enforcing = !!local.verdict && opts.mode === 'enforce' && local.verdict.mode === 'enforce';
    // Refused under a standing core verdict: the core records it without
    // judging it again, so a refused request does not escalate or multiply.
    const refusedBy = enforcing && local.local === 'cached' && local.verdict!.decision !== 'allow' && local.verdict!.decision !== 'record' ? local.verdict!.verdict_id : undefined;
    res.on('finish', () => (req as any).ivarConsole && res.statusCode < 400 ? undefined : report(req, { activity: 'http.request', classUid: OCSF_HTTP_ACTIVITY, status: res.statusCode, ...(refusedBy ? { attributes: { refused_by: refusedBy } } : {}) }));

    if (enforcing) return apply(req, res, next, local.verdict!);
    if (local.verdict) req.ivar.verdict = { ...local.verdict, mode: 'observe' };
    next();
  }) as IvarMiddleware;

  middleware.engine = engine;
  middleware.policy = () => status;
  middleware.refreshPolicy = () => refresher.refresh();
  middleware.console = (o: ConsoleOptions) => consoleRouter(engine, o);
  middleware.close = () => {
    if (closed) return;
    closed = true;
    refresher.stop();
    transport?.close();
    // Released after events already queued have been handled.
    setImmediate(() => engine.close());
  };

  middleware.guard = (action: string, keys: IntentKeys, g: GuardOptions = {}) => {
    const policy = JSON.parse(engine.policyJson);
    const perAction: Record<string, string> = { ...(policy.intent_binding ?? {}) };
    if (g.intentBinding) perAction[action] = g.intentBinding;
    const sink = new ActionSink(keys, policy.invariants ?? [], perAction[action] === undefined ? 'observe' : (perAction[action] as 'off' | 'observe' | 'enforce'), perAction);
    let seenVersion = engine.policyVersion;
    const handler = ((req: Request, res: Response, next: NextFunction) => {
      if (engine.policyVersion !== seenVersion && !g.intentBinding) {
        // A newer signed policy arrived: follow its INTENT_BINDING for this action.
        const mode = (JSON.parse(engine.policyJson).intent_binding ?? {})[action] as 'off' | 'observe' | 'enforce' | undefined;
        sink.setMode(action, mode ?? 'observe');
        seenVersion = engine.policyVersion;
      }
      const subject = g.subject?.(req) ?? opts.session?.(req) ?? opts.identity(req) ?? '';
      const sreq: SinkRequest = {
        action,
        subject,
        identity: opts.identity(req) ?? '',
        business: opts.tenant?.(req) ?? '',
        value_moved: g.value?.(req) ?? 0,
        records_read: g.records?.(req) ?? 0,
        destructive: g.destructive ?? false,
        intent_token: (req.headers[INTENT_HEADER] as string | undefined) ?? null,
        payload: g.payload?.(req) ?? null,
      };
      let d: SinkDecision;
      try {
        d = sink.guard(sreq);
      } catch (e) {
        // Action sinks guard irreversible actions: they fail closed.
        alert({ kind: 'sdk_fault', message: `action sink failed closed: ${e}` });
        refuse(opts, req, res, { code: 'unavailable', action: 'retry_later', status: 503, message: 'action check unavailable', retryAfterSeconds: 5 });
        return;
      }
      report(req, {
        activity: 'business.action',
        classUid: OCSF_API_ACTIVITY,
        businessAction: action,
        value: sreq.value_moved,
        records: sreq.records_read,
        destructive: sreq.destructive,
        attributes: { sink_outcome: d.outcome.outcome, ...(d.would_refuse ? { would_refuse: d.would_refuse } : {}) },
      });
      switch (d.outcome.outcome) {
        case 'executes':
          if (d.would_refuse) alert({ kind: 'action_refused', message: `observe: would refuse ${action}: ${d.would_refuse}` });
          return next();
        case 'refused':
          alert({ kind: 'action_refused', message: `${action} refused: ${d.outcome.reason}` });
          refuse(opts, req, res, { code: 'intent_missing', action: 'none', status: 403, message: 'no valid intent chain for this action', details: { reason: d.outcome.reason } });
          return;
        case 'blocked_alert':
          alert({ kind: 'invariant_breach', message: `${action} would breach ${d.outcome.invariant_id}`, details: d.outcome });
          refuse(opts, req, res, { code: 'limit_reached', action: 'contact_support', status: 409, message: 'consequence limit reached', details: { invariant: d.outcome.invariant_id } });
          return;
        case 'held':
          alert({ kind: 'time_lock', message: `${action} held until ${new Date(d.outcome.lock.release_at).toISOString()}`, details: d.outcome.lock });
          res.status(202).json({ status: 'held', code: 'held', action: g.onRelease ? 'none' : 'retry_later', lock_id: d.outcome.lock.lock_id, release_at: d.outcome.lock.release_at });
          return;
      }
    }) as unknown as ActionGuardHandler;
    handler.cancel = (lockId, owner) => sink.cancel(lockId, owner, { action, subject: '', identity: owner, business: '', value_moved: 0, records_read: 0, destructive: false, intent_token: null, payload: null });
    handler.releaseDue = async () => {
      const due = sink.releaseDue() as HeldAction[];
      for (const h of due) {
        try {
          await g.onRelease?.(h);
        } catch (e) {
          alert({ kind: 'sdk_fault', message: `releasing held ${action} ${h.lock_id} failed: ${e}`, details: h });
        }
      }
      return due;
    };
    const releaseTimer = g.onRelease ? setInterval(() => void handler.releaseDue(), g.releaseCheckMs ?? 5000) : undefined;
    releaseTimer?.unref();
    handler.close = () => releaseTimer && clearInterval(releaseTimer);
    return handler;
  };

  return middleware;
}

export default ivar;
