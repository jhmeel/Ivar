// The integration surface: structured refusals, the onRefuse hook, admin
// prefixes under a mount point, and resuming time-locked actions.
import { test } from 'node:test';
import assert from 'node:assert/strict';
import express from 'express';
import type { AddressInfo } from 'node:net';
import * as core from '@ivar/core-wasm';
import { ivar, mintIntent, attestStep, stepPublicKey, INTENT_HEADER, type HeldAction } from '../src/index';

function enforcePolicy(): Record<string, any> {
  const p = JSON.parse(core.defaultPolicy(Date.now()));
  p.settings.detection_mode = 'enforce';
  return p;
}

function serve(app: express.Express): Promise<{ url: string; close: () => void }> {
  return new Promise((resolve) => {
    const s = app.listen(0, () => resolve({ url: `http://127.0.0.1:${(s.address() as AddressInfo).port}`, close: () => { s.closeAllConnections(); s.close(); } }));
  });
}

test('a refusal carries a code, an action and the verdict id', async () => {
  const app = express();
  const mw = ivar({ mode: 'enforce', policy: enforcePolicy(), identity: () => undefined, onAlert: () => {} });
  app.use(mw);
  const s = await serve(app);
  try {
    const res = await fetch(`${s.url}/.env.backup`);
    const body = await res.json();
    assert.equal(res.status, 403);
    assert.equal(body.code, 'blocked');
    assert.ok(['none', 'retry_later'].includes(body.action));
    assert.match(body.verdict_id, /^vrd_/);
  } finally {
    s.close();
    mw.close();
  }
});

test('onRefuse writes the application\'s own error shape', async () => {
  const app = express();
  const mw = ivar({
    mode: 'enforce', policy: enforcePolicy(), identity: () => undefined, onAlert: () => {},
    onRefuse: (_req, res, r) => (res.status(r.status).json({ ok: false, reason: r.code }), true),
  });
  app.use(mw);
  const s = await serve(app);
  try {
    const res = await fetch(`${s.url}/.env.backup`);
    assert.deepEqual(await res.json(), { ok: false, reason: 'blocked' });
  } finally {
    s.close();
    mw.close();
  }
});

test('admin prefixes hold when the middleware is mounted under a prefix', async () => {
  const app = express();
  const mw = ivar({ mode: 'enforce', policy: enforcePolicy(), identity: () => undefined, onAlert: () => {}, adminPrefixes: ['/api/admin'] });
  // Break the fast path so every check fails: admin routes must fail closed.
  (mw.engine as any).decide = () => {
    throw new Error('engine down');
  };
  const api = express.Router();
  api.use(mw);
  api.get('/admin/users', (_req, res) => res.send('admin'));
  api.get('/public', (_req, res) => res.send('public'));
  app.use('/api', api);
  const s = await serve(app);
  try {
    const admin = await fetch(`${s.url}/api/admin/users`);
    assert.equal(admin.status, 503, 'the full path matches the prefix');
    assert.equal((await admin.json()).code, 'unavailable');
    assert.equal((await fetch(`${s.url}/api/public`)).status, 200, 'public routes fail open');
  } finally {
    s.close();
    mw.close();
  }
});

test('a held payout is released to the application when its delay ends', async () => {
  const steps = { authenticated_session: '22'.repeat(32), ledger_entry: '33'.repeat(32), payout_instruction: '44'.repeat(32) };
  const stepKeys = Object.fromEntries(Object.entries(steps).map(([k, s]) => [k, stepPublicKey(s)]));
  const p = enforcePolicy();
  p.intent_binding.payout = 'enforce';
  const pay = p.invariants.find((i: any) => i.action === 'payout');
  pay.time_lock.delay_secs = 1;
  const released: HeldAction[] = [];
  const app = express();
  app.use(express.json());
  const mw = ivar({ mode: 'enforce', policy: p, identity: () => 'u1', session: () => 'ses_1', onAlert: () => {} });
  app.use(mw);
  const m = mintIntent('11'.repeat(32), `i-${Date.now()}`, 'payout', 'ses_1', { amount: 100_000 });
  let token = m.token;
  for (const [step, seed] of Object.entries(steps)) token = attestStep(seed, step, token, m.rootPublicKey);
  const guard = mw.guard('payout', { rootPublicKey: m.rootPublicKey, stepKeys }, {
    value: (req) => req.body.amount, payload: (req) => req.body, onRelease: (h) => void released.push(h), releaseCheckMs: 100,
  });
  app.post('/payouts', guard, (_req, res) => res.send('sent'));
  const s = await serve(app);
  try {
    const res = await fetch(`${s.url}/payouts`, { method: 'POST', headers: { 'content-type': 'application/json', [INTENT_HEADER]: token }, body: JSON.stringify({ amount: 60_000, account: 'acc-1' }) });
    assert.equal(res.status, 202, 'held');
    await new Promise((r) => setTimeout(r, 1500));
    assert.equal(released.length, 1, 'released once its delay ended');
    assert.deepEqual(released[0].payload, { amount: 60_000, account: 'acc-1' }, 'with the payload to carry out');
  } finally {
    guard.close();
    s.close();
    mw.close();
  }
});

test('an operator lifts a block from the SDK and the next request passes', async () => {
  const app = express();
  const mw = ivar({ mode: 'enforce', policy: enforcePolicy(), identity: () => undefined, onAlert: () => {} });
  app.use(mw);
  app.get('/hello', (_req, res) => res.send('hi'));
  const s = await serve(app);
  try {
    await fetch(`${s.url}/.env.backup`);
    await new Promise((r) => setTimeout(r, 50));
    assert.equal((await fetch(`${s.url}/hello`)).status, 403, 'contained');
    const standing = mw.engine.verdicts.list();
    assert.ok(standing.some((v) => v.entity?.type === 'ip'), 'the containment is listed');
    const ip = standing.find((v) => v.entity?.type === 'ip')!.entity!;
    assert.ok(mw.engine.verdicts.lift(`ip:${ip.id}`, 'our own scanner'));
    assert.equal((await fetch(`${s.url}/hello`)).status, 200, 'lifted');
  } finally {
    s.close();
    mw.close();
  }
});

test('evidence windows verify as they are, memory stays bounded and onEvidence receives every record', async () => {
  const shipped: string[] = [];
  const app = express();
  const mw = ivar({ mode: 'observe', identity: () => undefined, onAlert: () => {}, maxEvidence: 30, onEvidence: (raw) => void shipped.push(raw) });
  app.use(mw);
  app.get('/hello', (_req, res) => res.send('hi'));
  const s = await serve(app);
  try {
    for (let i = 0; i < 60; i++) await fetch(`${s.url}/hello`);
    await new Promise((r) => setTimeout(r, 100));
    const w = mw.engine.evidenceWindow(1, 1000);
    assert.ok(w.count <= 30, `memory bounded: ${w.count} records held`);
    assert.ok(w.firstSeq > 1, 'the oldest records were dropped');
    assert.ok(!JSON.parse(core.verifyEvidenceChain(w.raw)).error, 'the window verifies from its first record');
    const all = shipped.flatMap((raw) => JSON.parse(raw));
    assert.equal(all.length, w.headSeq, 'every record reached onEvidence');
    assert.deepEqual(all.map((r: any) => r.seq), Array.from({ length: w.headSeq }, (_, i) => i + 1), 'in order, none missing');
  } finally {
    s.close();
    mw.close();
  }
});
