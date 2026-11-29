// The verified decision core, loaded as WebAssembly.

import * as core from '@ivar/core-wasm';
import type { Verdict } from './types';

export interface LocalResult {
  local: 'block' | 'cached' | 'forward';
  verdict?: Verdict;
}

export class Engine {
  policyJson: string;
  /** Version of the policy in force; a refresh only applies a newer one. */
  policyVersion: number;
  private sensor: core.LocalSensor;
  private embedded?: core.Core;
  private verdictCache = new Map<string, Verdict>();
  /** Set once close() has released the WebAssembly instances. */
  closed = false;

  constructor(policy: unknown, redactionKey: string, embedded: boolean, private warmups = 40) {
    this.policyJson = policy ? (typeof policy === 'string' ? policy : JSON.stringify(policy)) : core.defaultPolicy(Date.now());
    this.policyVersion = Number(JSON.parse(this.policyJson).version ?? 0);
    this.sensor = new core.LocalSensor(this.policyJson);
    if (embedded) this.embedded = new core.Core(this.policyJson, redactionKey || '00');
    this.warm();
  }

  /**
   * Warm the WebAssembly code paths so the first real request stays in
   * budget: a plain read and a write with body fields on a declared route.
   */
  private warm(): void {
    const samples = [
      { activity_name: 'http.request', http_request: { http_method: 'GET', url_path: '/' }, src_endpoint: { ip: '192.0.2.1' }, ivar: {} },
      { activity_name: 'http.request', http_request: { http_method: 'POST', url_path: '/login', body_keys: ['email', 'password'] }, actor: { user: { uid: 'kh_warm' } }, src_endpoint: { ip: '192.0.2.1' }, ivar: {} },
    ].map((e) => JSON.stringify(e));
    for (let i = 0; i < this.warmups; i++) this.sensor.decide(samples[i % samples.length], Date.now());
  }

  /**
   * Swap in a newer verified policy. The fast path is rebuilt from it and
   * keeps the core's unexpired verdicts; the embedded core keeps its trust
   * graph, risk and evidence. Throws when the core refuses the policy, and
   * the current one stays in force.
   */
  updatePolicy(policyJson: string, now = Date.now()): void {
    const sensor = new core.LocalSensor(policyJson);
    if (this.embedded) {
      const r = JSON.parse(this.embedded.updatePolicy(policyJson, now));
      if (r.error) {
        sensor.free();
        throw new Error(r.error);
      }
    }
    // Freed at once rather than left to the garbage collector, so what the
    // old policy declared (its intent chains) goes with it.
    this.sensor.free();
    this.sensor = sensor;
    this.policyJson = policyJson;
    this.policyVersion = Number(JSON.parse(policyJson).version ?? 0);
    for (const v of this.verdictCache.values()) if (!v.expires_at || v.expires_at > now) this.sensor.pushVerdict(JSON.stringify(v));
    this.warm();
  }

  /** Release the WebAssembly instances; the engine is not used afterwards. */
  close(): void {
    if (this.closed) return;
    this.closed = true;
    this.sensor.free();
    this.embedded?.free();
    this.embedded = undefined;
  }

  /** The sensor fast path: known attacks and cached verdicts, no round trip. */
  decide(event: Record<string, unknown>, now: number): LocalResult {
    return JSON.parse(this.sensor.decide(JSON.stringify(event), now)) as LocalResult;
  }

  /** Full scoring in the embedded core; called off the request path. */
  process(event: Record<string, unknown>, now: number): { decision: string; verdicts: Verdict[]; incidents: string[] } | undefined {
    if (!this.embedded) return undefined;
    const out = JSON.parse(this.embedded.process(JSON.stringify(event), now));
    if (out.error) throw new Error(out.error);
    for (const v of out.verdicts as Verdict[]) this.pushVerdict(v);
    return out;
  }

  pushVerdict(v: Verdict): void {
    if (v.entity) this.verdictCache.set(`${v.entity.type}:${v.entity.id}`, v);
    this.sensor.pushVerdict(JSON.stringify(v));
  }

  /** Every evidence record held, parsed. Prefer evidenceWindow for reading in pages. */
  evidence(): unknown[] {
    return this.embedded ? JSON.parse(this.embedded.evidence()) : [];
  }

  /**
   * Up to `limit` records from `fromSeq`, as the raw JSON text of the stored
   * records (`raw`), so a window can be verified or shipped as is; plus the
   * chain head and the oldest sequence still held. Parsing and
   * re-serialising the records would change their bytes and break the chain.
   */
  evidenceWindow(fromSeq = 1, limit = 1000): { raw: string; headSeq: number; head: string; firstSeq: number; startSeq: number; count: number } {
    if (!this.embedded) return { raw: '[]', headSeq: 0, head: '', firstSeq: 1, startSeq: fromSeq, count: 0 };
    const text = this.embedded.evidenceFrom(fromSeq, limit);
    // Cut the records array out of the reply as text, untouched.
    const start = text.indexOf('"records":') + '"records":'.length;
    const meta = JSON.parse(text);
    const raw = rawArray(text, start);
    return { raw, headSeq: meta.head_seq, head: meta.head, firstSeq: meta.first_seq, startSeq: meta.records[0]?.seq ?? fromSeq, count: meta.records.length };
  }

  /** A verified replay of one incident from the evidence held; throws when it cannot be reproduced. */
  replay(incidentId: string, counterfactualPolicy?: unknown): string {
    if (!this.embedded) throw new Error('replays need the embedded core: build them on the core with coreUrl');
    const out = this.embedded.replay(incidentId, counterfactualPolicy ? JSON.stringify(counterfactualPolicy) : '');
    const parsed = JSON.parse(out);
    if (parsed.error) throw new Error(parsed.error);
    return out;
  }

  /** Keep at most `n` evidence records in memory (0: unlimited). */
  setEvidenceLimit(n: number): void {
    this.embedded?.setEvidenceLimit(n);
  }

  /** Verdict management: what stands, lifting it, expiring one verdict. */
  readonly verdicts = {
    /** Every unexpired verdict this process enforces, by entity. */
    list: (now = Date.now()): Verdict[] => [...this.verdictCache.values()].filter((v) => !v.expires_at || v.expires_at > now),
    /**
     * Lift whatever stands against an entity ("ip:203.0.113.5",
     * "session:abc", "user:kh_..."). The embedded core seals the lift as
     * evidence; the local fast path drops the block at once.
     */
    lift: (entity: string, reason: string, by = 'sdk', now = Date.now()): Verdict | undefined => {
      let v: Verdict | undefined;
      if (this.embedded) {
        const out = JSON.parse(this.embedded.lift(entity, by, reason, now));
        if (!out.error) v = out as Verdict;
      }
      const cached = this.verdictCache.get(entity);
      if (!v && !cached) return undefined;
      const [type, ...rest] = entity.split(':');
      v ??= { verdict_id: `lift-${cached!.verdict_id}`, decision: 'allow', entity: { type, id: rest.join(':') }, risk: 0, reasons: [`lifted by ${by}: ${reason}`], sources: [], policy_version: cached!.policy_version, expires_at: now + 86_400_000, mode: cached!.mode, ladder_level: 0 } as Verdict;
      this.pushVerdict(v);
      return v;
    },
    /** Expire one verdict by id, lifting the entity it applies to. */
    expire: (verdictId: string, reason = 'expired by operator', by = 'sdk'): Verdict | undefined => {
      const hit = [...this.verdictCache.values()].find((v) => v.verdict_id === verdictId);
      return hit?.entity ? this.verdicts.lift(`${hit.entity.type}:${hit.entity.id}`, reason, by) : undefined;
    },
  };

  incidents(): unknown[] {
    return this.embedded ? JSON.parse(this.embedded.incidents()) : [];
  }
}

/** The JSON array starting at `start` in `text`, as text. */
function rawArray(text: string, start: number): string {
  let depth = 0;
  let inString = false;
  let i = start;
  while (text[i] !== '[') i++;
  const from = i;
  for (; i < text.length; i++) {
    const ch = text[i];
    if (inString) {
      if (ch === '\\') i++;
      else if (ch === '"') inString = false;
    } else if (ch === '"') inString = true;
    else if (ch === '[' || ch === '{') depth++;
    else if (ch === ']' || ch === '}') {
      depth--;
      if (depth === 0) return text.slice(from, i + 1);
    }
  }
  return '[]';
}
