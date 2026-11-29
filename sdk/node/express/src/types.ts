// Public types of the Express SDK.

import type { RequestHandler, Request } from 'express';

export type Mode = 'observe' | 'enforce';

export interface IvarOptions {
  /** Observe mode records decisions without affecting a request (section 8.2). */
  mode: Mode;
  /** Who is acting. Hashed with the deployment key before it leaves the process. */
  identity: (req: Request) => string | undefined | null;
  /** Session id, when the app has one. */
  session?: (req: Request) => string | undefined | null;
  /** Roles of the caller, for positive security on privileged fields. */
  roles?: (req: Request) => string[] | undefined;
  /** Tenant or business unit for per business invariants. */
  tenant?: (req: Request) => string | undefined;
  /** Core ingest endpoint. When unset, the core runs embedded in this process. */
  coreUrl?: string;
  /** The sensor token the core issued for this sensor id (`ivar-core token sensor`). */
  coreToken?: string;
  /** Verified PolicyContent. Defaults to the spec default policy. Prefer policyBundle. */
  policy?: unknown;
  /** Signed policy bundle (base64 archive from ivar-control build), verified before use. */
  policyBundle?: string;
  /** Trusted policy keys (the keyring JSON) that policyBundle and refreshes must verify against. */
  policyKeyring?: unknown;
  /** Control plane URL. The SDK polls it for newer signed policy, so a signed change such as
   *  DETECTION_MODE or the runtime posture reaches the app with no deploy. */
  controlUrl?: string;
  /** Poll period for controlUrl, milliseconds. Defaults to 30 seconds. */
  policyRefreshMs?: number;
  /** Where the last verified bundle is kept, so a restart while the control plane is down keeps it. */
  policyStateFile?: string;
  /** Deployment key for keyed identifier hashes, hex. */
  redactionKey?: string;
  sensorId?: string;
  /**
   * Routes under these prefixes fail closed when the check fails. Matched
   * against the full request path, so they hold when the middleware is
   * mounted under a prefix.
   */
  adminPrefixes?: string[];
  /**
   * Added latency budget on the request path, milliseconds (section 18:
   * under 1 ms at p99). Alerts on it fire in production only (NODE_ENV),
   * at most once a minute, unless set explicitly.
   */
  budgetMs?: number;
  /**
   * Evidence records the embedded core keeps in memory (when there is no
   * coreUrl). Older records are dropped once this many are held, so ship
   * them with onEvidence first if they must be kept. Default 50,000; 0 keeps
   * everything.
   */
  maxEvidence?: number;
  /**
   * Receives each new run of sealed evidence from the embedded core, as the
   * raw JSON text of the records (so the chain still verifies), with the
   * chain head. Use it to persist evidence to a file, a database or object
   * storage.
   */
  onEvidence?: (rawRecords: string, head: { seq: number; hash: string }) => void;
  /** Warm-up decisions run at start so the first requests stay in budget. Default 40. */
  warmup?: number;
  /**
   * Called before IVAR answers a refused request. Write your own response
   * (and return true) to match your API's error shape; return false to let
   * IVAR answer with its structured refusal.
   */
  onRefuse?: (req: Request, res: import('express').Response, refusal: Refusal) => boolean | void;
  /** Status for a challenge (step-up). Default 403, so it never collides with token refresh on 401. */
  challengeStatus?: number;
  /** Called on alerts: SDK faults, fail open, refused actions. */
  onAlert?: (alert: Alert) => void;
  /** Respond to a challenge (step up verification). Defaults to challengeStatus (403) with a step up header. */
  onChallenge?: (req: Request, res: import('express').Response, verdict: Verdict) => void;
}

/** Why a request was refused, in the body IVAR sends and given to onRefuse. */
export interface Refusal {
  /** Stable machine-readable reason. */
  code: 'blocked' | 'contained' | 'refused' | 'step_up_required' | 'throttled' | 'intent_missing' | 'limit_reached' | 'held' | 'unavailable';
  /** What the client should do: retry later, step up, contact support, or nothing. */
  action: 'retry_later' | 'step_up' | 'contact_support' | 'none';
  /** HTTP status IVAR would send. */
  status: number;
  message: string;
  verdictId?: string;
  retryAfterSeconds?: number;
  details?: Record<string, unknown>;
}

export interface Alert {
  kind: 'sdk_fault' | 'fail_open' | 'action_refused' | 'invariant_breach' | 'time_lock' | 'budget_exceeded' | 'policy_applied' | 'policy_rejected' | 'policy_expiring' | 'client_ip_unverified';
  message: string;
  details?: unknown;
}

export interface Verdict {
  verdict_id: string;
  decision: 'allow' | 'record' | 'throttle' | 'challenge' | 'block' | 'contain' | 'refuse';
  entity?: { type: string; id: string };
  risk: number;
  reasons: string[];
  sources: string[];
  policy_version: string;
  expires_at: number;
  mode: Mode;
  ladder_level: number;
}

export interface GuardOptions {
  /** INTENT_BINDING for this sink. Defaults to the policy's mode for the action. */
  intentBinding?: 'off' | 'observe' | 'enforce';
  /** Business value moved by this action, in minor units. */
  value?: (req: Request) => number;
  records?: (req: Request) => number;
  destructive?: boolean;
  /** The subject the intent was minted for. Defaults to the session, then the identity. */
  subject?: (req: Request) => string | undefined;
  payload?: (req: Request) => unknown;
  /**
   * Called when a time-locked action's delay ends without a cancellation:
   * carry out the action from the payload recorded when it was held. Without
   * it, held actions are only reported and the client must submit again.
   */
  onRelease?: (held: HeldAction) => void | Promise<void>;
  /** How often to check for released actions, milliseconds. Default 5000. */
  releaseCheckMs?: number;
}

/** An action waiting behind a time lock. */
export interface HeldAction {
  lock_id: string;
  action: string;
  subject: string;
  value: number;
  held_at: number;
  release_at: number;
  owners: string[];
  invariant_id: string;
  payload: unknown;
}

/** A guard for one action, with its held actions. */
export interface ActionGuardHandler extends RequestHandler {
  /** Cancel a held action; `owner` must be one of its cancelling owners. */
  cancel(lockId: string, owner: string): unknown;
  /** Release every action whose delay has ended now, calling onRelease for each. */
  releaseDue(): Promise<HeldAction[]>;
  /** Stop the release timer. */
  close(): void;
}

export interface PolicyStatus {
  version: number;
  policyVersion: string;
  source: 'default' | 'options' | 'bundle' | 'state_file' | 'control_plane';
}

export interface IntentKeys {
  /** Root public key of the intent issuer, hex. */
  rootPublicKey: string;
  /** Step name to the public key that must attest it. */
  stepKeys: Record<string, string>;
}
