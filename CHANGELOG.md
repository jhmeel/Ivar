# Changelog

Each release's section here is also its GitHub release notes.

## 0.1.4

Fixes from an integrator's review of 0.1.3. Upgrading needs no changes to
your code or policy.

### Fixed

- **Express 4: the console's route list no longer crashes.**
  `discoverRoutes(app)` read `app.router`, which Express 4 refuses with
  "'app.router' is deprecated!", so `/v1/routes` answered 500. It now reads
  Express 4's `app._router` and only touches `app.router` on Express 5.
- **Mounts with parameters are listed as written.**
  `app.use('/restaurants/:restaurantId/menu', menu)` came out of Express 4 as
  `/restaurants(?:/([^/]+?))/menu/...`. It is now rebuilt from the mount's
  pattern and parameter names: `/restaurants/:restaurantId/menu/...`.
- **Intent chains belong to the instance that declared them.** Chains
  declared under `intent_chains` were held process wide: a second IVAR
  instance replaced the first's, and a policy update without `intent_chains`
  left the old ones in force. Each instance now holds its own. An update
  that drops `intent_chains` removes them, closing the instance removes
  them, and two instances declaring the same action with different steps
  keep the first in force and report the conflict.
- **Admin routes fail closed wherever they are mounted.** The default admin
  prefix `/admin` now matches at any path segment, so routes mounted at
  `/api/v1/admin` fail closed without configuring `adminPrefixes`. The match
  ignores case, as Express routing does. `/superadmin` and `/administrators`
  do not match.
- **The console works behind helmet.** Console responses carry their own
  content security policy (exported as `CONSOLE_CSP`): the console's own
  files, `'wasm-unsafe-eval'` for the replay engine, and calls back to the
  same server only. It replaces the application's policy on the console's
  path alone.
- **`verdicts.list()` leaves out expired containments.** Containments without
  an expiry are still listed.
- **`close()` releases everything.** The WebAssembly instances are freed on
  `close()` and when a policy update replaces the sensor, requests after
  `close()` pass untouched, and the console answers 503.

### Added

- **Asynchronous console auth.** `auth` may return a promise, so it can check
  a session store or database. An `auth` that throws refuses with 503
  (`auth_unavailable`); it never lets the request through.
- Tests run the console and middleware against Express 4.22 and Express 5.

### Docs

- `onChallenge`'s doc comment gave the old 401 default; the default is 403
  (`challengeStatus`).
- This changelog. Release notes now come from it.

## 0.1.3

### Added

- **Embedded console.** `app.use('/ivar', mw.console({ auth }))` serves the
  console from the application, with your own login deciding who may use it.
  It reads evidence in pages as the sealed bytes, lists the application's
  routes with their traffic, replays incidents from the embedded core, lets
  an `incident_lead` lift verdicts, and is told of new evidence over
  server-sent events.
- **`signed_in` preset** for applications in front of signed-in users:
  relaxed browsing limits, new network and new device recorded rather than
  enforced, attacks on login still enforced.
- **Verdict management.** `mw.engine.verdicts.list()`, `.lift()` and
  `.expire()`, and `/v1/verdicts/standing` and `/v1/verdicts/lift` on the
  core. A lift is sealed as evidence and replays.
- **Custom intent chains** for your own high-consequence actions
  (`intent_chains`); built-in chains cannot be weakened.
- **Partial rule overrides** (`rule_overrides` change only what they name).
- **Per-route body field modes**: `extra_fields: allow | record | block`, and
  `x-ivar-extra-fields` or `additionalProperties: true` per route.
- **Structured refusals** with a stable `code`, a client `action` and the
  `verdict_id`; `onRefuse` to send your own error shape; challenges answer
  403 by default (`challengeStatus`).
- **Evidence windows**: raw windowed reads, bounded memory (`maxEvidence`,
  default 50,000) and `onEvidence` to persist every record.
- **Budget alerts** in production only, at most once a minute;
  `policy_expiring` alerts a week ahead.
- `/v1/stream` server-sent events on the core.

### Changed

- A request refused under a standing verdict is recorded once and not
  judged again, so a retrying client neither escalates its block nor
  multiplies evidence. Containment doubling is capped
  (`containment_max_repeats`, default 3).
- The default policy is safe to run as is; warm-up is lighter (40 decisions,
  configurable with `warmup`).
- Console: connect button only while disconnected, with automatic retry;
  events list shows at once; expandable records; trust graph nodes open
  their entity; Play opens full screen.
