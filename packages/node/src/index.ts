/**
 * site-door: let AI agents use your existing backend through one small, signed door.
 *
 *   const door = createSiteDoor();                          // reads SITE_DOOR_SITE, SITE_DOOR_SECRET, SITE_DOOR_KEY, SITE_DOOR_URL
 *   door.identify(user)                                     // a short signed token that says who is signed in (HS256, ten minutes)
 *   door.send("order", order)                               // a change: kept in the outbox, pushed signed until the receiver has it
 *   app.get("/site-door/changes", door.changes())           // the feed a receiver reads to catch up
 *   app.post("/site-door/door", door.door(tools))           // your own actions as MCP tools; each call names its signed user
 *
 * The wire format is in SPEC.md at the root of the repository; vectors.json holds the test vectors every port must pass.
 *
 * No dependencies: Node 18 or newer (node:crypto, node:fs, fetch). Nothing here logs a secret, a signature or a person's data.
 */
import { createHmac, timingSafeEqual } from "node:crypto";
import { appendFileSync, existsSync, mkdirSync, readFileSync, renameSync, writeFileSync } from "node:fs";
import type { IncomingMessage, ServerResponse } from "node:http";
import { dirname } from "node:path";

export const VERSION = "0.1.0";

// ── What can be sent ─────────────────────────────────────────────────────────────────────────────

/**
 * A record as your backend has it. Only `id` is needed. `updatedAt` decides which change is newer (now, when left out).
 * `deleted: true` sends a delete; `erased: true` asks the receiver to forget everything about the subject.
 */
export type DoorRecord = { id: string | number; updatedAt?: string | Date; deleted?: boolean; erased?: boolean; [field: string]: unknown };
export type DoorEvent = { v: 1; seq: number; at: string; type: string; subject: string; kind: string; op: "upsert" | "delete" | "erase"; id: string; data: Record<string, unknown> };
/** What an outbox holds: this library's events, or your own older ones (only `seq` is needed). */
export type OutboxEvent = { seq: number; [key: string]: unknown };

/** One plain sentence for the developer of the website. `code` is stable; the words may change. */
export class SiteDoorError extends Error {
  readonly code: string;
  constructor(code: string, message: string) {
    super(message);
    this.name = "SiteDoorError";
    this.code = code;
  }
}
/** Thrown by a door tool to refuse in plain words ("No order of yours by that number."); the words go back to the agent. */
export class Refusal extends Error {
  constructor(message: string) {
    super(message);
    this.name = "Refusal";
  }
}

/** Keys never sent wherever they appear: passwords, cards, bank accounts, tokens, sessions, government ids, IP addresses. */
export const NEVER =
  /pass(word|wd|code)?$|^pwd$|card|cvv|cvc|security.?code|iban|bic|swift|account.?(number|no)|routing|sort.?code|bank|token|secret|cookie|session|ssn|social.?security|passport|national.?id|tax.?(id|number)|government|driver.?licen|^ip$|ip.?addr|^pin$|salt|hash$/i;
const ID = /^[A-Za-z0-9_.:@#/+-]{1,200}$/;
const KIND = /^[a-z][a-z0-9_]{0,39}$/;
const SITE = /^[A-Za-z0-9_-]{1,64}$/;
const TOOL = /^[a-zA-Z0-9_.-]{1,80}$/;
// biome-ignore lint/suspicious/noControlCharactersInRegex: control characters are exactly what is refused
const CONTROL = /[\u0000-\u001f]/;
const MAX_DEPTH = 6;
const MAX_ITEMS = 500;
const MAX_TEXT = 4000;

/**
 * What leaves the server: plain JSON, with every key matching NEVER dropped at any depth, strings cut to 4,000 characters,
 * arrays and objects to 500 entries, and anything nested deeper than six levels dropped. SPEC.md section 7.
 */
export function redact(value: unknown, depth = 0): unknown {
  if (value instanceof Date) return Number.isNaN(value.getTime()) ? undefined : value.toISOString();
  if (Array.isArray(value)) {
    if (depth > MAX_DEPTH) return undefined;
    return value
      .slice(0, MAX_ITEMS)
      .map((v) => redact(v, depth + 1))
      .filter((v) => v !== undefined);
  }
  if (value && typeof value === "object") {
    if (depth > MAX_DEPTH) return undefined;
    const out: Record<string, unknown> = {};
    for (const [k, v] of Object.entries(value).slice(0, MAX_ITEMS)) {
      if (NEVER.test(k)) continue;
      const c = redact(v, depth + 1);
      if (c !== undefined) out[k] = c;
    }
    return out;
  }
  if (typeof value === "string") return value.slice(0, MAX_TEXT);
  if (typeof value === "number") return Number.isFinite(value) ? value : undefined;
  if (typeof value === "boolean" || value === null) return value;
  return typeof value === "bigint" ? value.toString() : undefined;
}

// ── Outboxes: where changes wait until the receiver has them, and what the feed serves ──────────

/** Event numbers that keep growing across restarts and machines: the time in microseconds, or one more than the last. */
export function nextSeq(last: number, now = Date.now()): number {
  return Math.max(last + 1, now * 1000);
}
export interface Outbox {
  /** Keeps one event and gives it a number higher than every earlier one. */
  add(event: Omit<DoorEvent, "seq">): DoorEvent | Promise<DoorEvent>;
  /** The events numbered after `seq`, oldest first, at most `limit`. */
  after(seq: number, limit: number): OutboxEvent[] | Promise<OutboxEvent[]>;
  /** The number of the last event the receiver has (0: none yet), and moving it on. */
  pushed(): number | Promise<number>;
  markPushed(seq: number): void | Promise<void>;
}

/** An outbox in memory: the newest `keep` events for the feed, and everything not yet pushed (up to `max`). Lost on a restart. */
export function memoryOutbox(options: { keep?: number; max?: number } = {}): Outbox {
  const keep = options.keep ?? 10_000;
  const max = Math.max(keep, options.max ?? 100_000);
  let events: DoorEvent[] = [];
  let last = 0;
  let pushed = 0;
  return {
    add(e) {
      last = nextSeq(last);
      const event = { ...e, seq: last } as DoorEvent;
      events.push(event);
      if (events.length > keep) {
        // Pushed ones beyond `keep` go first; past `max` the oldest go even if not pushed (the feed is how a receiver catches up).
        const sent = events.findIndex((x) => x.seq > pushed);
        const drop = Math.max(Math.min(events.length - keep, sent < 0 ? events.length : sent), events.length - max);
        if (drop > 0) events = events.slice(drop);
      }
      return event;
    },
    after(seq, limit) {
      const i = events.findIndex((e) => e.seq > seq);
      return i < 0 ? [] : events.slice(i, i + limit);
    },
    pushed: () => pushed,
    markPushed(seq) {
      pushed = Math.max(pushed, seq);
    },
  };
}

/**
 * An outbox in a file (one JSON line an event, and `<file>.pushed` for how far the receiver has it): nothing is lost when the
 * receiver is down or this server restarts. The file is rewritten to the newest `keep` events (and all not yet pushed) as it
 * grows. One process at a time: for several workers, write an Outbox over your own database table.
 */
export function fileOutbox(path: string, options: { keep?: number } = {}): Outbox {
  const keep = options.keep ?? 10_000;
  const mark = `${path}.pushed`;
  mkdirSync(dirname(path), { recursive: true });
  let events: DoorEvent[] = [];
  if (existsSync(path)) {
    const text = readFileSync(path, "utf8");
    // A line cut short by a crash is ended here, or the next event would be written onto it and lost.
    if (text && !text.endsWith("\n")) appendFileSync(path, "\n");
    for (const line of text.split("\n")) {
      if (!line.trim()) continue;
      try {
        const e = JSON.parse(line) as DoorEvent;
        if (Number.isFinite(e?.seq)) events.push(e);
      } catch {
        /* a line cut short by a crash */
      }
    }
  }
  let pushed = existsSync(mark) ? Number(readFileSync(mark, "utf8").trim()) || 0 : 0;
  let last = events.reduce((n, e) => Math.max(n, e.seq), 0);
  const rewrite = () => {
    const waiting = events.findIndex((e) => e.seq > pushed);
    const from = Math.max(0, Math.min(events.length - keep, waiting < 0 ? events.length : waiting));
    events = events.slice(from);
    writeFileSync(`${path}.tmp`, events.map((e) => JSON.stringify(e)).join("\n") + (events.length ? "\n" : ""), { mode: 0o600 });
    renameSync(`${path}.tmp`, path);
  };
  return {
    add(e) {
      last = nextSeq(last);
      const event = { ...e, seq: last } as DoorEvent;
      appendFileSync(path, `${JSON.stringify(event)}\n`, { mode: 0o600 });
      events.push(event);
      if (events.length > keep * 2) rewrite();
      return event;
    },
    after(seq, limit) {
      const i = events.findIndex((e) => e.seq > seq);
      return i < 0 ? [] : events.slice(i, i + limit);
    },
    pushed: () => pushed,
    markPushed(seq) {
      if (seq <= pushed) return;
      pushed = seq;
      writeFileSync(`${mark}.tmp`, String(seq), { mode: 0o600 });
      renameSync(`${mark}.tmp`, mark);
    },
  };
}

// ── Signing: the four functions every port has (SPEC.md sections 3 to 5, vectors.json) ──────────

const b64url = (value: string | Buffer) => Buffer.from(value).toString("base64url");
const same = (a: string, b: string) => {
  const x = Buffer.from(a);
  const y = Buffer.from(b);
  return x.length === y.length && timingSafeEqual(x, y);
};

/** The signature on a push: "v1=" and the hex HMAC-SHA256 of "<timestamp>.<body>" with the site secret. */
export function signBody(secret: string, timestamp: number, body: string | Uint8Array): string {
  return `v1=${createHmac("sha256", secret).update(`${timestamp}.`).update(body).digest("hex")}`;
}

/** Checks a push: the signature over the exact bytes received, and a timestamp within `toleranceSeconds` (300) of now. */
export function verifyBody(
  secret: string,
  timestamp: string | number | string[] | undefined,
  body: string | Uint8Array,
  signature: string | string[] | undefined,
  options: { now?: Date; toleranceSeconds?: number } = {},
): boolean {
  const t = typeof timestamp === "number" ? timestamp : typeof timestamp === "string" && /^\d{1,12}$/.test(timestamp) ? Number(timestamp) : Number.NaN;
  if (!Number.isInteger(t) || typeof signature !== "string" || !/^v1=[0-9a-f]{64}$/.test(signature)) return false;
  const now = (options.now ?? new Date()).getTime() / 1000;
  if (Math.abs(now - t) > (options.toleranceSeconds ?? 300)) return false;
  return same(signBody(secret, t, body), signature);
}

export type SignedUserInput = { id: string | number; email?: string | null; name?: string | null };
/** The text that is signed for a user on a door call: seven lines, "v1" first. SPEC.md section 4. */
export function userCanonical(site: string, user: SignedUserInput, tool: string, at: number): string {
  const parts = ["v1", site, String(user.id), user.email ?? "", user.name ?? "", tool, String(at)];
  if (parts.some((p) => CONTROL.test(p))) throw new SiteDoorError("USER_FIELD", "A signed user's fields may not hold line breaks or other control characters.");
  return parts.join("\n");
}
/** The hex HMAC-SHA256, with the site secret, of userCanonical(...). */
export function userSignature(secret: string, site: string, user: SignedUserInput, tool: string, at: number): string {
  return createHmac("sha256", secret).update(userCanonical(site, user, tool, at)).digest("hex");
}
export type SignedUser = { v: 1; site: string; id: string; email?: string; name?: string; tool: string; at: number; signature: string };
/**
 * For the caller's side (the agent platform): the `_meta` to put on a tools/call made for a signed-in user.
 * `{ ...params, _meta: signUser(secret, site, user, "list_my_orders") }`.
 */
export function signUser(secret: string, site: string, user: SignedUserInput, tool: string, at = Math.floor(Date.now() / 1000)): { "site-door/user": SignedUser } {
  const id = String(user.id);
  return {
    "site-door/user": {
      v: 1,
      site,
      id,
      ...(user.email ? { email: user.email } : {}),
      ...(user.name ? { name: user.name } : {}),
      tool,
      at,
      signature: userSignature(secret, site, user, tool, at),
    },
  };
}

export type Identity = { id: string; email?: string; name?: string };
/**
 * For the receiver's side: checks a token made by identify() and says who it is for, or undefined. The token must be HS256,
 * signed with the site secret, for this site, not expired, and made to last ten minutes at most.
 */
export function verifyIdentity(secret: string, token: string, site: string, options: { now?: Date } = {}): Identity | undefined {
  if (typeof token !== "string" || token.length > 4096) return undefined;
  const parts = token.split(".");
  if (parts.length !== 3) return undefined;
  const [head, body, sig] = parts as [string, string, string];
  if (!same(createHmac("sha256", secret).update(`${head}.${body}`).digest("base64url"), sig)) return undefined;
  let header: Record<string, unknown>;
  let claims: Record<string, unknown>;
  try {
    header = JSON.parse(Buffer.from(head, "base64url").toString("utf8"));
    claims = JSON.parse(Buffer.from(body, "base64url").toString("utf8"));
  } catch {
    return undefined;
  }
  if (header?.alg !== "HS256" || !claims || typeof claims !== "object") return undefined;
  const now = (options.now ?? new Date()).getTime() / 1000;
  const { iat, exp, sub } = claims;
  if (claims.site !== site || typeof sub !== "string" || !sub || sub.length > 200) return undefined;
  if (typeof iat !== "number" || typeof exp !== "number" || !Number.isInteger(iat) || !Number.isInteger(exp)) return undefined;
  if (exp <= now || iat > now + 60 || exp - iat > IDENTIFY_MAX || exp <= iat) return undefined;
  return { id: sub, ...(typeof claims.email === "string" && claims.email ? { email: claims.email } : {}), ...(typeof claims.name === "string" && claims.name ? { name: claims.name } : {}) };
}

// ── Small helpers ────────────────────────────────────────────────────────────────────────────────

const env = (name: string) => (typeof process !== "undefined" ? process.env[name] : undefined)?.trim() || undefined;

/** A request as the handlers need it, from any framework. */
export type DoorRequest = { method?: string; url?: string; headers?: Record<string, string | string[] | undefined> | Headers; body?: unknown };
export type DoorAnswer = { status: number; headers: Record<string, string>; body: string };
/** A handler for plain Node http, Express and Connect; `.fetch` for Next.js route handlers, Hono, Bun, Deno; `.answer` for anything else (Fastify). */
export type DoorHandler = ((req: IncomingMessage & { body?: unknown }, res: ServerResponse, next?: (error?: unknown) => void) => Promise<void>) & {
  fetch(request: Request): Promise<Response>;
  answer(request: DoorRequest): Promise<DoorAnswer>;
};
const json = (status: number, body: unknown, headers: Record<string, string> = {}): DoorAnswer => ({
  status,
  headers: { "content-type": "application/json; charset=utf-8", "cache-control": "no-store", ...headers },
  body: body === undefined ? "" : JSON.stringify(body),
});
function header(req: DoorRequest, name: string): string | undefined {
  const h = req.headers;
  if (!h) return undefined;
  if (typeof (h as Headers).get === "function") return (h as Headers).get(name) ?? undefined;
  const plain = h as Record<string, string | string[] | undefined>;
  const lower = name.toLowerCase();
  // Node lower-cases header names; a hand-made object may not have.
  const v = plain[lower] ?? Object.entries(plain).find(([k]) => k.toLowerCase() === lower)?.[1];
  return Array.isArray(v) ? v[0] : v;
}
const BODY_MAX = 1_048_576;
async function readNodeBody(req: IncomingMessage & { body?: unknown }): Promise<unknown> {
  if (req.body !== undefined) return req.body;
  if (req.method === "GET" || req.method === "HEAD") return undefined;
  const chunks: Buffer[] = [];
  let size = 0;
  for await (const chunk of req) {
    size += (chunk as Buffer).length;
    if (size > BODY_MAX) throw new SiteDoorError("TOO_BIG", "The request is too big.");
    chunks.push(chunk as Buffer);
  }
  return Buffer.concat(chunks).toString("utf8");
}
function handler(answer: (request: DoorRequest) => Promise<DoorAnswer>): DoorHandler {
  const node = async (req: IncomingMessage & { body?: unknown }, res: ServerResponse, next?: (error?: unknown) => void) => {
    let got: DoorAnswer;
    try {
      got = await answer({ method: req.method, url: req.url, headers: req.headers, body: await readNodeBody(req) });
    } catch (error) {
      if (next) return next(error);
      const known = error instanceof SiteDoorError;
      got = json(known && error.code === "TOO_BIG" ? 413 : 500, { error: known ? error.message : "Something went wrong." });
    }
    res.statusCode = got.status;
    for (const [k, v] of Object.entries(got.headers)) res.setHeader(k, v);
    res.end(got.body);
  };
  return Object.assign(node, {
    answer,
    async fetch(request: Request) {
      const text = request.method === "GET" || request.method === "HEAD" ? undefined : await request.text();
      if (text && text.length > BODY_MAX) return new Response(JSON.stringify({ error: "The request is too big." }), { status: 413, headers: { "content-type": "application/json; charset=utf-8" } });
      const got = await answer({ method: request.method, url: request.url, headers: request.headers, body: text });
      return new Response(got.status === 202 || got.status === 204 ? null : got.body, { status: got.status, headers: got.headers });
    },
  });
}

// ── The door ─────────────────────────────────────────────────────────────────────────────────────

export type SiteDoorOptions = {
  /** This site's public id (env SITE_DOOR_SITE): letters, digits, "_" and "-", up to 64. Both sides must use the same one. */
  site?: string;
  /** The shared signing secret (env SITE_DOOR_SECRET), at least 16 characters. On your server only, never in a page. */
  secret?: string;
  /** The Bearer key callers send to read your feed and call your door (env SITE_DOOR_KEY): at least 16 random characters. */
  key?: string;
  /** Where changes are pushed: the receiver's full https address (env SITE_DOOR_URL). Unset or false: nothing is pushed; changes wait for the feed. */
  url?: string | false;
  /** Where changes wait (memoryOutbox() unless given; fileOutbox(path) or your own table so nothing is lost on a restart). */
  outbox?: Outbox;
  /** The most events in one push (100, at most 500) and how long a change waits for others to go with it (250 ms). */
  batchSize?: number;
  batchWaitMs?: number;
  /** The first wait after a failed push, doubling up to the longest (1 second, 5 minutes). */
  retry?: { firstMs?: number; maxMs?: number };
  /** The library's own lines (what went, what failed, never data or secrets); false for none. Default: console.warn. */
  log?: ((line: string) => void) | false;
  fetch?: typeof fetch;
  now?: () => Date;
};

export type IdentifyUser = { id: string | number; email?: string | null; name?: string | null };
export type DoorUser = { id: string; email?: string; name?: string };
/** Who a door call is for: a signed-in user of the website (the caller signed who), or the business itself (no user on the call). */
export type DoorContext = { user?: DoorUser; team: boolean; tool: string };
export type DoorTool = {
  description: string;
  /** JSON Schema of the arguments. It is listed to the agent; it is not enforced here, so check arguments in run(). */
  input?: Record<string, unknown>;
  /** "user": only for a signed-in user; "team": only when no user is on the call; "both" (the default). */
  who?: "user" | "team" | "both";
  run(args: Record<string, unknown>, ctx: DoorContext): unknown | Promise<unknown>;
};
export type PushStatus = { waiting: number; pushedTo: number; failing: boolean; problem?: string; nextTryInMs?: number };
/** For the feed's first read: one function per kind that pages through your own data, oldest first. */
export type Snapshot = Record<string, (offset: number, limit: number) => DoorRecord[] | Promise<DoorRecord[]>>;

export interface SiteDoor {
  identify(user: IdentifyUser, options?: { seconds?: number }): string;
  send(kind: string, record: DoorRecord, options?: { type?: string; subject?: string }): Promise<DoorEvent>;
  changes(options?: { snapshot?: Snapshot }): DoorHandler;
  door(tools: Record<string, DoorTool>, options?: { name?: string; version?: string }): DoorHandler;
  /** Pushes what waits now (past any wait after a failure) and says how it went. */
  flush(): Promise<PushStatus>;
  status(): Promise<PushStatus>;
  /** Stops the timers; what waits stays in the outbox. */
  close(): Promise<void>;
}

/** Snapshot cursors: <minute the read began> * 1e7 + <kind's place> * 1e6 + <offset>; real event numbers (microseconds) are far above. */
const SNAP_MINUTE = 1e7;
const SNAP_KIND = 1e6;
const SNAP_TOP = 1e15;
const isSnap = (n: number) => n >= SNAP_MINUTE && n < SNAP_TOP;
const IDENTIFY_MAX = 600;
const USER_MAX_AGE = 300;
/** The MCP revisions the door answers to; any other is answered with DEFAULT_PROTOCOL. */
export const PROTOCOLS = ["2025-11-25", "2025-06-18", "2025-03-26", "2024-11-05"] as const;
const DEFAULT_PROTOCOL = "2025-06-18";
export const USER_META = "site-door/user";

export function createSiteDoor(options: SiteDoorOptions = {}): SiteDoor {
  const site = options.site ?? env("SITE_DOOR_SITE");
  const secret = options.secret ?? env("SITE_DOOR_SECRET");
  const key = options.key ?? env("SITE_DOOR_KEY");
  const url = options.url === false ? undefined : (options.url ?? env("SITE_DOOR_URL"))?.replace(/\/+$/, "") || undefined;
  const outbox = options.outbox ?? memoryOutbox();
  const batchSize = Math.min(500, Math.max(1, options.batchSize ?? 100));
  const batchWait = Math.max(0, options.batchWaitMs ?? 250);
  const firstWait = options.retry?.firstMs ?? 1000;
  const longestWait = options.retry?.maxMs ?? 300_000;
  const log = options.log === false ? () => undefined : (options.log ?? ((line: string) => console.warn(line)));
  const doFetch = options.fetch ?? globalThis.fetch;
  const now = () => options.now?.() ?? new Date();

  if (site !== undefined && !SITE.test(site)) throw new SiteDoorError("SITE", 'SITE_DOOR_SITE may have only letters, digits, "_" and "-" (up to 64).');
  if (secret !== undefined && secret.length < 16) throw new SiteDoorError("SECRET", "SITE_DOOR_SECRET is too short: make it at least 16 random characters.");
  if (key !== undefined && key.length < 16) throw new SiteDoorError("KEY", "SITE_DOOR_KEY is too short: make it at least 16 random characters.");
  if (url && !/^https:\/\/|^http:\/\/(127\.0\.0\.1|localhost|\[::1\])(:\d+)?(\/|$)/.test(url)) throw new SiteDoorError("URL", "SITE_DOOR_URL must be an https address (http only for a receiver on this machine).");
  const need = (what: "site" | "secret" | "key", why: string) => {
    if (what === "site" && !site) throw new SiteDoorError("NO_SITE", `SITE_DOOR_SITE is not set: ${why} needs this site's id.`);
    if (what === "secret" && !secret) throw new SiteDoorError("NO_SECRET", `SITE_DOOR_SECRET is not set: ${why} needs the shared signing secret.`);
    if (what === "key" && !key) throw new SiteDoorError("NO_KEY", `SITE_DOOR_KEY is not set: ${why} needs the key callers send (any long random text; give the caller the same).`);
  };
  const keyOk = (req: DoorRequest) => {
    // The scheme is required: a bare key without "Bearer " is refused (SPEC.md section 2).
    const got = /^Bearer\s+(\S.*)$/is.exec(header(req, "authorization") ?? "")?.[1]?.trim() ?? "";
    return !!key && !!got && same(got, key);
  };
  const wrongKey = () => json(401, { error: "Wrong key. Call this with the key the website was given (SITE_DOOR_KEY) as a Bearer token." }, { "www-authenticate": 'Bearer realm="site-door"' });

  // ── identify ──
  function identify(user: IdentifyUser, opts: { seconds?: number } = {}): string {
    need("site", "identify");
    need("secret", "identify");
    const id = user?.id === undefined || user.id === null ? "" : String(user.id).trim();
    if (!id || id.length > 200) throw new SiteDoorError("NO_USER_ID", "identify needs the signed-in user's id (user.id).");
    const seconds = opts.seconds ?? IDENTIFY_MAX;
    if (!(seconds > 0 && seconds <= IDENTIFY_MAX)) throw new SiteDoorError("TOO_LONG", "identify makes tokens that last at most ten minutes (600 seconds); make a new one for each page.");
    const iat = Math.floor(now().getTime() / 1000);
    const claims: Record<string, unknown> = { site, sub: id, iat, exp: iat + Math.max(1, Math.floor(seconds)) };
    if (user.name) claims.name = String(user.name).slice(0, 80);
    if (user.email) claims.email = String(user.email).trim().toLowerCase();
    const head = b64url(JSON.stringify({ alg: "HS256", typ: "JWT" }));
    const body = b64url(JSON.stringify(claims));
    return `${head}.${body}.${createHmac("sha256", secret as string)
      .update(`${head}.${body}`)
      .digest("base64url")}`;
  }

  // ── send, and pushing ──
  let timer: ReturnType<typeof setTimeout> | undefined;
  let running: Promise<void> | undefined;
  let failures = 0;
  let retryAt = 0;
  let problem: string | undefined;
  let failingSince = 0;
  let closed = false;
  const schedule = (ms: number) => {
    if (!url || closed || timer) return;
    timer = setTimeout(() => {
      timer = undefined;
      void pump();
    }, ms);
    (timer as { unref?: () => void }).unref?.();
  };
  async function deliver(batch: OutboxEvent[]): Promise<{ ok: true } | { ok: false; status: number; problem: string }> {
    const body = JSON.stringify({ events: batch });
    const t = Math.floor(now().getTime() / 1000);
    const first = batch[0] as OutboxEvent;
    const last = batch[batch.length - 1] as OutboxEvent;
    let res: Response;
    try {
      res = await doFetch(url as string, {
        method: "POST",
        body,
        // A followed 301 or 302 becomes a GET with no events in it, and its 200 would look like an answer to the push.
        redirect: "manual",
        signal: AbortSignal.timeout(15_000),
        headers: {
          "content-type": "application/json",
          "user-agent": `site-door-node/${VERSION}`,
          "x-site-door-site": site as string,
          "x-site-door-timestamp": String(t),
          "x-site-door-signature": signBody(secret as string, t, body),
          "x-site-door-delivery": `${site}-${first.seq}-${last.seq}`,
        },
      });
      await res.text().catch(() => "");
    } catch {
      return { ok: false, status: 0, problem: `The receiver did not answer at ${new URL(url as string).host}. The changes wait in the outbox and go when it answers.` };
    }
    if (res.status >= 200 && res.status < 300) return { ok: true };
    if (res.status === 401)
      return { ok: false, status: 401, problem: "The receiver refused the signature. Check that SITE_DOOR_SECRET is the secret the receiver has and that this server's clock is right. The changes wait in the outbox." };
    if (res.status === 404) return { ok: false, status: 404, problem: "The receiver has nothing at SITE_DOOR_URL (404). Check the address; the changes wait in the outbox." };
    if (res.status >= 300 && res.status < 400)
      return { ok: false, status: res.status, problem: `The receiver has moved (${res.status}). Set SITE_DOOR_URL to its final address; the changes wait in the outbox.` };
    if (res.status === 413) return { ok: false, status: 413, problem: "The receiver found the changes too big to take at once." };
    return { ok: false, status: res.status, problem: `The receiver answered ${res.status}. The changes wait in the outbox and go when it answers.` };
  }
  async function pumpOnce() {
    let size = batchSize;
    let sent = 0;
    for (;;) {
      if (closed) return;
      const from = await outbox.pushed();
      let batch = await outbox.after(from, size);
      if (!batch.length) break;
      while (batch.length > 1 && JSON.stringify(batch).length > 900_000) batch = batch.slice(0, Math.ceil(batch.length / 2));
      const got = await deliver(batch);
      if (got.ok) {
        await outbox.markPushed((batch[batch.length - 1] as OutboxEvent).seq);
        sent += batch.length;
        continue;
      }
      if (got.status === 413 && batch.length > 1) {
        size = Math.max(1, Math.floor(batch.length / 2));
        continue;
      }
      failures++;
      const wait = Math.min(longestWait, firstWait * 2 ** Math.min(20, failures - 1));
      retryAt = Date.now() + wait;
      if (problem !== got.problem) log(`site-door: ${got.problem}`);
      if (!failingSince) failingSince = Date.now();
      problem = got.problem;
      schedule(wait);
      return;
    }
    if (failures && sent) log(`site-door: ${sent} change${sent === 1 ? "" : "s"} sent after waiting ${Math.round((Date.now() - failingSince) / 1000)} s.`);
    failures = 0;
    retryAt = 0;
    problem = undefined;
    failingSince = 0;
  }
  function pump(): Promise<void> {
    if (running) return running;
    running = pumpOnce()
      .catch(() => {
        failures++;
        schedule(Math.min(longestWait, firstWait * 2 ** Math.min(20, failures)));
      })
      .finally(() => {
        running = undefined;
      });
    return running;
  }
  async function send(kind: string, record: DoorRecord, opts: { type?: string; subject?: string } = {}): Promise<DoorEvent> {
    if (url) {
      need("site", "send");
      need("secret", "send");
    }
    if (typeof kind !== "string" || !KIND.test(kind)) throw new SiteDoorError("KIND", 'send takes a kind in small letters, digits and "_" (up to 40), such as "order".');
    if (!record || typeof record !== "object") throw new SiteDoorError("RECORD", `send("${kind}", record) needs the record as an object with its id.`);
    const id = record.id === undefined || record.id === null ? "" : String(record.id).trim();
    if (!ID.test(id)) throw new SiteDoorError("RECORD_ID", `send("${kind}", record) needs the record's id: up to 200 letters, digits and _.:@#/+-.`);
    const at = now().toISOString();
    const op: DoorEvent["op"] = record.erased === true ? "erase" : record.deleted === true ? "delete" : "upsert";
    const { deleted: _d, erased: _e, ...rest } = record;
    const data = (
      op === "upsert" ? redact({ ...rest, id, updatedAt: rest.updatedAt ?? at }) : redact({ id, ...(rest.email ? { email: rest.email } : {}), ...(rest.updatedAt ? { updatedAt: rest.updatedAt } : {}) })
    ) as Record<string, unknown>;
    const word = op === "upsert" ? "updated" : op === "delete" ? "deleted" : "erased";
    const event = await outbox.add({ v: 1, at, type: opts.type ?? `${kind}.${word}`, subject: opts.subject ?? `${kind}:${id}`, kind, op, id, data });
    schedule(retryAt > Date.now() ? retryAt - Date.now() : batchWait);
    return event;
  }
  async function status(): Promise<PushStatus> {
    const pushedTo = await outbox.pushed();
    const waiting = (await outbox.after(pushedTo, 100_000)).length;
    return { waiting, pushedTo, failing: !!problem, ...(problem ? { problem } : {}), ...(retryAt > Date.now() ? { nextTryInMs: retryAt - Date.now() } : {}) };
  }
  async function flush(): Promise<PushStatus> {
    if (url) {
      need("site", "flush");
      need("secret", "flush");
      if (timer) {
        clearTimeout(timer);
        timer = undefined;
      }
      await running;
      retryAt = 0;
      await pump();
    }
    return status();
  }

  // ── changes: the feed ──
  function changes(opts: { snapshot?: Snapshot } = {}): DoorHandler {
    need("key", "changes()");
    const snapshot = opts.snapshot ?? {};
    const kinds = Object.keys(snapshot).filter((k) => typeof snapshot[k] === "function");
    for (const k of kinds) if (!KIND.test(k)) throw new SiteDoorError("KIND", `The snapshot kind "${k.slice(0, 40)}" must be small letters, digits and "_" (up to 40).`);
    return handler(async (req) => {
      if (req.method && req.method !== "GET") return json(405, { error: "The change feed is read with GET." }, { allow: "GET" });
      if (!keyOk(req)) return wrongKey();
      const q = new URL(req.url ?? "/", "http://local").searchParams;
      const since = Number(q.get("since") ?? 0);
      const limit = Math.min(1000, Math.max(1, Math.floor(Number(q.get("limit") ?? 500)) || 500));
      if (!Number.isFinite(since) || since < 0) return json(400, { error: "since must be a number from 0 (the next value of the last answer)." });
      if (kinds.length && (since === 0 || isSnap(since))) {
        // A full read from the site's own data, kind after kind; then the outbox from a minute before the read began.
        let minute = Math.floor(since / SNAP_MINUTE);
        let k = Math.floor((since % SNAP_MINUTE) / SNAP_KIND);
        let offset = since % SNAP_KIND;
        if (since === 0) {
          minute = Math.floor(now().getTime() / 60_000);
          k = 0;
          offset = 0;
        }
        const events: DoorEvent[] = [];
        const at = now().toISOString();
        while (events.length < limit && k < kinds.length) {
          const kind = kinds[k] as string;
          const want = Math.min(limit - events.length, SNAP_KIND - 1 - offset);
          const records = want > 0 ? await (snapshot[kind] as Snapshot[string])(offset, want) : [];
          for (const r of Array.isArray(records) ? records.slice(0, want) : []) {
            offset++;
            const id = r?.id === undefined || r?.id === null ? "" : String(r.id).trim();
            if (!ID.test(id)) continue;
            const { deleted: _d, erased: _e, ...rest } = r;
            events.push({
              v: 1,
              seq: minute * SNAP_MINUTE + k * SNAP_KIND + offset,
              at,
              type: `${kind}.updated`,
              subject: `${kind}:${id}`,
              kind,
              op: "upsert",
              id,
              data: redact({ ...rest, id, updatedAt: rest.updatedAt ?? at }) as Record<string, unknown>,
            });
          }
          if (!Array.isArray(records) || records.length < want || want <= 0) {
            k++;
            offset = 0;
          }
        }
        const next = k < kinds.length ? minute * SNAP_MINUTE + k * SNAP_KIND + offset : (minute - 1) * 60_000 * 1000;
        return json(200, { next, events });
      }
      const events = await outbox.after(since, limit);
      return json(200, { next: events.length ? (events[events.length - 1] as OutboxEvent).seq : since, events });
    });
  }

  // ── door: the site's own actions as MCP tools ──
  function door(tools: Record<string, DoorTool>, opts: { name?: string; version?: string } = {}): DoorHandler {
    need("key", "door()");
    for (const [name, tool] of Object.entries(tools)) {
      if (!TOOL.test(name)) throw new SiteDoorError("TOOL_NAME", `The door tool name "${name.slice(0, 40)}" may have only letters, digits and _.- (up to 80).`);
      if (!tool || typeof tool.run !== "function") throw new SiteDoorError("TOOL", `The door tool ${name} needs a run(args, ctx) function.`);
    }
    const rpc = (id: unknown, result: unknown) => json(200, { jsonrpc: "2.0", id, result });
    const fail = (id: unknown, code: number, message: string) => json(200, { jsonrpc: "2.0", id: id ?? null, error: { code, message } });
    const toolError = (id: unknown, message: string) => rpc(id, { isError: true, content: [{ type: "text", text: message }] });
    /** Who a call is for: no site-door/user is the business; one must be signed with the site secret, for this site and this tool, within five minutes. */
    const userOf = (meta: unknown, tool: string): { user?: DoorUser; refused?: string } => {
      if (meta === undefined || meta === null) return {};
      if (!secret || !site) return { refused: "This door cannot check signed users: SITE_DOOR_SITE and SITE_DOOR_SECRET are not set on the website's server." };
      if (typeof meta !== "object" || Array.isArray(meta)) return { refused: "The signed-in user on this call is not signed." };
      const u = meta as Record<string, unknown>;
      const at = u.at;
      const id = typeof u.id === "string" ? u.id : "";
      const email = u.email === undefined ? "" : u.email;
      const name = u.name === undefined ? "" : u.name;
      if (u.v !== 1 || typeof u.signature !== "string" || !/^[0-9a-f]{64}$/.test(u.signature) || !id || typeof at !== "number" || !Number.isInteger(at)) return { refused: "The signed-in user on this call is not signed." };
      if (typeof email !== "string" || typeof name !== "string" || id.length > 200 || email.length > 320 || name.length > 256 || CONTROL.test(id + email + name))
        return { refused: "The signed-in user on this call is not signed." };
      if (u.site !== site) return { refused: "The signed-in user on this call is for another site." };
      if (u.tool !== tool) return { refused: "The signed-in user on this call was signed for another tool." };
      if (Math.abs(now().getTime() / 1000 - at) > USER_MAX_AGE) return { refused: "The signed-in user on this call was signed more than five minutes ago." };
      if (!same(userSignature(secret, site, { id, email, name }, tool, at), u.signature)) return { refused: "The signed-in user on this call is not signed with this site's secret." };
      return { user: { id, ...(email ? { email } : {}), ...(name ? { name } : {}) } };
    };
    return handler(async (req) => {
      if (req.method && req.method !== "POST") return json(405, { error: "The door takes POST (the Model Context Protocol over HTTP)." }, { allow: "POST" });
      if (!keyOk(req)) return wrongKey();
      // biome-ignore lint/suspicious/noExplicitAny: an untrusted JSON-RPC message, checked field by field below
      let msg: any = req.body;
      if (typeof msg === "string" || Buffer.isBuffer(msg)) {
        try {
          msg = JSON.parse(String(msg));
        } catch {
          return fail(null, -32700, "The request is not JSON.");
        }
      }
      if (!msg || typeof msg !== "object" || Array.isArray(msg) || msg.jsonrpc !== "2.0" || typeof msg.method !== "string")
        return fail(msg && !Array.isArray(msg) && typeof msg === "object" ? msg.id : null, -32600, "The request is not a JSON-RPC 2.0 call.");
      if (msg.id === undefined || msg.id === null) return { status: 202, headers: {}, body: "" };
      const params = msg.params && typeof msg.params === "object" && !Array.isArray(msg.params) ? msg.params : {};
      switch (msg.method) {
        case "initialize": {
          const asked = typeof params.protocolVersion === "string" ? params.protocolVersion : "";
          return rpc(msg.id, {
            protocolVersion: (PROTOCOLS as readonly string[]).includes(asked) ? asked : DEFAULT_PROTOCOL,
            capabilities: { tools: { listChanged: false } },
            serverInfo: { name: opts.name ?? "website", version: opts.version ?? "1.0" },
          });
        }
        case "ping":
          return rpc(msg.id, {});
        case "tools/list":
          return rpc(msg.id, {
            tools: Object.entries(tools).map(([name, t]) => ({ name, description: String(t.description ?? "").slice(0, 1000), inputSchema: t.input ?? { type: "object", properties: {} } })),
          });
        case "tools/call": {
          const name = typeof params.name === "string" ? params.name : "";
          const tool = Object.hasOwn(tools, name) ? tools[name] : undefined;
          if (!tool) return fail(msg.id, -32602, `The door has no tool named ${name.slice(0, 80) || "(none)"}.`);
          const meta = params._meta && typeof params._meta === "object" ? params._meta[USER_META] : undefined;
          const who = userOf(meta, name);
          if (who.refused) return fail(msg.id, -32001, who.refused);
          const role = tool.who ?? "both";
          if (role === "user" && !who.user) return toolError(msg.id, "This needs a signed-in user of the website.");
          if (role === "team" && who.user) return toolError(msg.id, "Only the business can do that, not a signed-in user.");
          const args = params.arguments && typeof params.arguments === "object" && !Array.isArray(params.arguments) ? (params.arguments as Record<string, unknown>) : {};
          try {
            const result = await tool.run(args, { ...(who.user ? { user: who.user } : {}), team: !who.user, tool: name });
            const value = redact(result === undefined || result === null ? { ok: true } : result);
            return rpc(msg.id, { content: [{ type: "text", text: JSON.stringify(value) }], ...(value && typeof value === "object" && !Array.isArray(value) ? { structuredContent: value } : {}) });
          } catch (error) {
            if (error instanceof Refusal || error instanceof SiteDoorError) return toolError(msg.id, String((error as Error).message).slice(0, 500));
            log(`site-door: the door tool ${name} failed.`);
            return toolError(msg.id, "The website could not do that just now.");
          }
        }
        default:
          return fail(msg.id, -32601, `The door does not know ${String(msg.method).slice(0, 60)}.`);
      }
    });
  }

  async function close() {
    closed = true;
    if (timer) {
      clearTimeout(timer);
      timer = undefined;
    }
    await running;
  }

  return { identify, send, changes, door, flush, status, close };
}
