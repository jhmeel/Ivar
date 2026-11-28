// Live mode: follow a running core's sealed evidence as it is written and
// turn each record into a frame the way the replay engine does. The whole
// hash chain is re verified before every update is shown, so a tampered
// store halts the view instead of being displayed.
//
// The console is served by the core at /console/ so these calls are same
// origin; the staff SSO proxy in front of the core sets the operator
// headers. For a local core without a proxy the operator and roles typed in
// the console are sent instead.

import init, { verifyEvidenceChain } from '../pkg/ivar_wasm.js';

let ready;

/** Records the console keeps and shows: the most recent window of the chain. */
const WINDOW = 50_000;
/** Evidence pages fetched per poll while catching up. */
const PAGES_PER_POLL = 4;

/**
 * Turn sealed evidence records into replay frames (see crates/ivar-replay
 * frames.rs). Gaps in a sensor's sequence are inferred only from a single
 * shard: with several, each holds part of every sensor's sequence.
 */
export function recordsToFrames(records, { inferGaps = true } = {}) {
  const frames = [];
  const lastSeq = new Map();
  let current = { sensor: '', seq: 0 };
  for (const r of records) {
    const p = r.payload ?? {};
    if (r.kind === 'event') {
      const x = p.ivar ?? {};
      const sensor = x.sensor_id ?? '';
      const seq = x.sensor_seq ?? 0;
      const prev = lastSeq.get(sensor);
      if (inferGaps && prev !== undefined && seq > prev + 1) {
        frames.push({ index: 0, time: p.time ?? r.time, sensor_time: p.time ?? r.time, clock_skew_ms: 0, sensor_id: sensor, sensor_seq: prev + 1, kind: 'gap', evidence_ids: [], payload: { unobserved: `sequence ${prev + 1} to ${seq - 1} missing from ${sensor}` }, counterfactual: false, hops_us: {}, elapsed_ms: 0 });
      }
      if (seq) lastSeq.set(sensor, Math.max(prev ?? 0, seq));
      current = { sensor, seq };
      const hops = {};
      for (const h of ['sensor', 'ingest', 'core', 'decide', 'enforce']) {
        const v = Number(x.attributes?.[`hop_${h}_us`]);
        if (v) hops[h] = v;
      }
      frames.push({ index: 0, time: r.time, sensor_time: p.time ?? r.time, clock_skew_ms: r.time - (p.time ?? r.time), sensor_id: sensor, sensor_seq: seq, kind: 'event', evidence_ids: [r.evidence_id], payload: p, counterfactual: false, hops_us: hops, elapsed_ms: 0 });
      continue;
    }
    const ids = [r.evidence_id, ...(Array.isArray(p.evidence_ids) ? p.evidence_ids : []), ...(Array.isArray(p.request?.evidence_ids) ? p.request.evidence_ids : [])];
    frames.push({ index: 0, time: r.time, sensor_time: r.time, clock_skew_ms: 0, sensor_id: current.sensor, sensor_seq: current.seq, kind: r.kind, evidence_ids: [...new Set(ids)], payload: p, counterfactual: false, hops_us: {}, elapsed_ms: 0 });
  }
  frames.sort((a, b) => a.time - b.time);
  const start = frames[0]?.time ?? 0;
  frames.forEach((f, i) => {
    f.index = i;
    f.elapsed_ms = f.time - start;
  });
  return frames;
}

export class LiveSource {
  constructor({ base, operator, roles, onUpdate, onError, onState = () => {}, intervalMs = 2000 }) {
    this.base = (base || '').replace(/\/$/, '');
    this.headers = {};
    if (operator) {
      this.headers['x-ivar-operator'] = operator;
      this.headers['x-ivar-roles'] = roles || 'analyst';
      this.headers['x-ivar-hardware-2fa'] = 'true';
    }
    this.onUpdate = onUpdate;
    this.onError = onError;
    this.onState = onState;
    this.failures = 0;
    this.intervalMs = intervalMs;
    this.records = [];
    this.timer = null;
    this.polls = 0;
  }

  async start() {
    ready ??= init();
    await ready;
    this.running = true;
    await this.tick();
    void this.stream();
  }

  /**
   * Follow the core's event stream, when it has one: every new evidence head
   * fetches the next page at once, and polling drops to a slow safety net.
   * Read with fetch, not EventSource, so operator headers go with it.
   */
  async stream() {
    while (this.running) {
      try {
        this.abort = new AbortController();
        const res = await fetch(`${this.base}/v1/stream`, { headers: this.headers, credentials: 'same-origin', signal: this.abort.signal });
        if (!res.ok || !res.body) return; // no stream here: polling carries on
        this.streaming = true;
        const reader = res.body.getReader();
        const dec = new TextDecoder();
        let buf = '';
        for (;;) {
          const { value, done } = await reader.read();
          if (done) break;
          buf += dec.decode(value, { stream: true });
          let cut;
          while ((cut = buf.indexOf('\n\n')) >= 0) {
            const msg = buf.slice(0, cut);
            buf = buf.slice(cut + 2);
            if (/^event: head/m.test(msg) && this.running) this.retryNow();
          }
        }
      } catch {
        /* dropped: reconnect below */
      }
      this.streaming = false;
      if (!this.running) return;
      await new Promise((r) => setTimeout(r, 3000));
    }
  }

  stop() {
    this.running = false;
    this.abort?.abort();
    if (this.timer) clearTimeout(this.timer);
    this.timer = null;
    this.onState({ state: 'disconnected' });
  }

  /** Poll now instead of waiting for the next scheduled one. */
  retryNow() {
    if (this.busy) {
      this.again = true;
      return;
    }
    if (this.timer) clearTimeout(this.timer);
    void this.tick();
  }

  /**
   * One poll, then the next one scheduled: every interval while the core
   * answers, backing off to 30 seconds while it does not.
   */
  async tick() {
    if (!this.running) return;
    const ok = await this.poll();
    if (!this.running) return;
    this.failures = ok ? 0 : this.failures + 1;
    const wait = ok ? (this.streaming ? 30_000 : this.intervalMs) : Math.min(30_000, this.intervalMs * 2 ** Math.min(this.failures, 4));
    this.onState(ok ? { state: 'connected' } : { state: 'retrying', retryAt: Date.now() + wait, failures: this.failures });
    this.timer = setTimeout(() => void this.tick(), wait);
  }

  async get(path, keepRaw = false) {
    const res = await fetch(`${this.base}${path}`, { headers: this.headers, credentials: 'same-origin' });
    const text = await res.text();
    if (keepRaw) {
      this.lastRaw = text;
      this.lastHeadSeq = Number(res.headers.get('x-ivar-head-seq') ?? NaN);
      this.shards = Number(res.headers.get('x-ivar-shards') ?? 1);
    }
    let body;
    try {
      body = JSON.parse(text);
    } catch {
      throw new Error(`${path}: ${res.status} ${text.slice(0, 120)}`);
    }
    if (!res.ok) throw new Error(`${path}: ${res.status} ${body.error ?? text.slice(0, 120)}`);
    return body;
  }

  async poll() {
    if (this.busy) return true;
    this.busy = true;
    try {
      if (this.next === undefined) {
        // Start at the most recent window, not the start of a shard's history.
        await this.get('/v1/evidence?from_seq=0&limit=1', true);
        const head = Number.isFinite(this.lastHeadSeq) ? this.lastHeadSeq : 0;
        this.next = Math.max(1, head - WINDOW + 1);
      }
      let fresh = [];
      // Catch up a few pages per poll; the rest follows on the next ones.
      for (let page = 0; page < PAGES_PER_POLL; page++) {
        const batch = await this.get(`/v1/evidence?from_seq=${this.next}`, true);
        if (!batch.length) break;
        // Verify on the exact text received: the hash chain covers those bytes,
        // and re serialising parsed JSON in JavaScript rewrites numbers.
        const out = JSON.parse(verifyEvidenceChain(this.lastRaw));
        if (out.error) throw new Error(`evidence chain does not verify: ${out.error}`);
        const prev = fresh[fresh.length - 1] ?? this.records[this.records.length - 1];
        if (prev && (batch[0].seq !== prev.seq + 1 || batch[0].prev_hash !== prev.hash)) {
          throw new Error(`evidence chain does not verify: record ${batch[0].seq} does not follow record ${prev.seq}`);
        }
        fresh = fresh.concat(batch);
        this.head = out.head;
        this.next = batch[batch.length - 1].seq + 1;
        if (!(this.lastHeadSeq >= this.next)) break;
      }
      this.polls += 1;
      if (fresh.length || this.polls === 1) {
        let all = this.records.concat(fresh);
        if (all.length > WINDOW) all = all.slice(all.length - WINDOW);
        this.records = all;
        const incidents = await this.get('/v1/incidents').catch(() => []);
        this.onUpdate({ records: all, frames: recordsToFrames(all, { inferGaps: !(this.shards > 1) }), head: this.head, incidents, fresh: fresh.length, verifiedFrom: all[0]?.seq });
      } else this.onUpdate(null);
      return true;
    } catch (e) {
      this.onError(e);
      return false;
    } finally {
      this.busy = false;
      // New evidence was announced during this poll: fetch it next.
      if (this.again) {
        this.again = false;
        setTimeout(() => this.retryNow(), 0);
      }
    }
  }

  /** A signed replay of one incident from the core, for the replay views. */
  replay(incidentId) {
    return fetch(`${this.base}/v1/incidents/${encodeURIComponent(incidentId)}/replay`, { headers: this.headers }).then((r) => r.text());
  }
}
