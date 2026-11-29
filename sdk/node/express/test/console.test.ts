// The embedded console and the 0.1.4 fixes, on Express 4 and Express 5:
// route discovery (mounts with parameters included), the console's content
// security policy, asynchronous operator checks, admin routes failing closed
// wherever they are mounted, and expired verdicts leaving the list.
import { test } from 'node:test';
import assert from 'node:assert/strict';
import express5 from 'express';
import type { AddressInfo } from 'node:net';
import * as core from '@ivar/core-wasm';
import { ivar, discoverRoutes, isAdminPath, CONSOLE_CSP } from '../src/index';
// eslint-disable-next-line @typescript-eslint/no-require-imports
const express4 = require('express4') as typeof express5;

const versions: [string, typeof express5][] = [
  ['Express 4', express4],
  ['Express 5', express5],
];

function serve(app: any): Promise<{ url: string; close: () => void }> {
  return new Promise((resolve) => {
    const s = app.listen(0, () => resolve({ url: `http://127.0.0.1:${(s.address() as AddressInfo).port}`, close: () => { s.closeAllConnections(); s.close(); } }));
  });
}

const staff = async (req: any) => {
  // Stands in for a session store lookup.
  await new Promise((r) => setTimeout(r, 5));
  return String(req.headers.cookie ?? '').includes('staff=1') ? { operator: 'alice', roles: ['analyst'] } : null;
};

for (const [name, express] of versions) {
  test(`${name}: routes are discovered, mounts with parameters included`, async () => {
    const app = express();
    const mw = ivar({ mode: 'observe', identity: () => undefined, onAlert: () => {} });
    app.use(mw);
    const menu = express.Router();
    menu.get('/items/:itemId', (_q: any, s: any) => s.end());
    const admin = express.Router();
    admin.delete('/users/:id', (_q: any, s: any) => s.end());
    app.get('/api/accounts/:id', (_q: any, s: any) => s.end());
    app.use('/restaurants/:restaurantId/menu', menu);
    app.use('/api/v1/admin', admin);
    app.use('/ivar', mw.console({ auth: staff }));
    const expected = [
      { method: 'GET', path: '/api/accounts/:id' },
      { method: 'DELETE', path: '/api/v1/admin/users/:id' },
      { method: 'GET', path: '/restaurants/:restaurantId/menu/items/:itemId' },
    ];
    assert.deepEqual(discoverRoutes(app), expected);
    const s = await serve(app);
    try {
      const res = await fetch(`${s.url}/ivar/v1/routes`, { headers: { cookie: 'staff=1' } });
      assert.equal(res.status, 200);
      assert.deepEqual(await res.json(), expected, 'the console lists the same routes and hides its own');
    } finally {
      s.close();
      mw.close();
    }
  });

  test(`${name}: the console sets its own content security policy and waits for an asynchronous auth`, async () => {
    const app = express();
    const mw = ivar({ mode: 'observe', identity: () => undefined, onAlert: () => {} });
    // What helmet sets by default: no WebAssembly.
    app.use((_q: any, res: any, next: any) => {
      res.setHeader('Content-Security-Policy', "default-src 'self'; script-src 'self'");
      next();
    });
    app.use(mw);
    app.get('/page', (_q: any, s: any) => s.send('app'));
    let calls = 0;
    app.use('/ivar', mw.console({ auth: async (req) => {
      calls++;
      if (req.headers['x-break']) throw new Error('session store down');
      return staff(req);
    } }));
    const s = await serve(app);
    try {
      const page = await fetch(`${s.url}/ivar/console/`, { headers: { cookie: 'staff=1' } });
      assert.equal(page.status, 200);
      assert.equal(page.headers.get('content-security-policy'), CONSOLE_CSP);
      assert.match(CONSOLE_CSP, /script-src 'self' 'wasm-unsafe-eval'/);
      const app_ = await fetch(`${s.url}/page`);
      assert.equal(app_.headers.get('content-security-policy'), "default-src 'self'; script-src 'self'", 'the application keeps its own policy');
      assert.equal((await fetch(`${s.url}/ivar/v1/evidence`)).status, 401, 'an async auth that says no refuses');
      assert.equal((await fetch(`${s.url}/ivar/v1/evidence`, { headers: { cookie: 'staff=1' } })).status, 200);
      const broken = await fetch(`${s.url}/ivar/v1/evidence`, { headers: { cookie: 'staff=1', 'x-break': '1' } });
      assert.equal(broken.status, 503, 'a failing auth refuses, it never lets the request through');
      assert.equal((await broken.json()).code, 'auth_unavailable');
      assert.ok(calls >= 4);
    } finally {
      s.close();
      mw.close();
    }
  });

  test(`${name}: admin routes fail closed under the default prefix wherever they are mounted`, async () => {
    const app = express();
    const p = JSON.parse(core.defaultPolicy(Date.now()));
    p.settings.detection_mode = 'enforce';
    const mw = ivar({ mode: 'enforce', policy: p, identity: () => undefined, onAlert: () => {} });
    (mw.engine as any).decide = () => {
      throw new Error('engine down');
    };
    const admin = express.Router();
    admin.use(mw);
    admin.get('/users', (_q: any, s: any) => s.send('admin'));
    const pub = express.Router();
    pub.use(mw);
    pub.get('/items', (_q: any, s: any) => s.send('public'));
    app.use('/api/v1/admin', admin);
    app.use('/api/v1/shop', pub);
    const s = await serve(app);
    try {
      assert.equal((await fetch(`${s.url}/api/v1/admin/users`)).status, 503);
      assert.equal((await fetch(`${s.url}/API/V1/Admin/users`)).status, 503, 'routing ignores case, so does the check');
      assert.equal((await fetch(`${s.url}/api/v1/shop/items`)).status, 200, 'other routes fail open');
    } finally {
      s.close();
      mw.close();
    }
  });
}

test('admin prefixes match whole path segments', () => {
  assert.ok(isAdminPath(['/admin'], '/users', '/api/v1/admin/users'));
  assert.ok(isAdminPath(['/admin'], '/admin', '/admin'));
  assert.ok(isAdminPath(['admin/'], '/x', '/v2/admin'));
  assert.ok(!isAdminPath(['/admin'], '/superadmin', '/superadmin/x'));
  assert.ok(!isAdminPath(['/admin'], '/administrators', '/administrators'));
});

test('expired containments leave the verdict list', () => {
  const mw = ivar({ mode: 'observe', identity: () => undefined, onAlert: () => {} });
  const cache = (mw.engine as any).verdictCache as Map<string, any>;
  const now = Date.now();
  const v = (id: string, decision: string, expires_at: number) => ({ verdict_id: id, decision, entity: { type: 'ip', id }, expires_at, risk: 0, reasons: [], sources: [] });
  cache.set('ip:a', v('a', 'contain', now - 1));
  cache.set('ip:b', v('b', 'contain', 0));
  cache.set('ip:c', v('c', 'block', now + 60_000));
  assert.deepEqual(mw.engine.verdicts.list(now).map((x) => x.verdict_id).sort(), ['b', 'c']);
  mw.close();
});

test('closing an instance stops it cleanly', async () => {
  const app = express5();
  const mw = ivar({ mode: 'observe', identity: () => undefined, onAlert: () => {} });
  app.use(mw);
  app.get('/x', (_q, s) => s.send('x'));
  app.use('/ivar', mw.console({ auth: () => ({ operator: 'a', roles: ['analyst'] }) }));
  const s = await serve(app);
  try {
    mw.close();
    await new Promise((r) => setImmediate(r));
    assert.equal((await fetch(`${s.url}/x`)).status, 200, 'requests pass once closed');
    assert.equal((await fetch(`${s.url}/ivar/v1/evidence`)).status, 503);
  } finally {
    s.close();
  }
});
