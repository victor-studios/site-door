// Writes vectors.json: the test vectors every port must pass (SPEC.md section 9).
// It uses node:crypto directly and its own small reference code, never the library, so a bug in a port cannot hide in its own vectors.
//   node scripts/make-vectors.mjs          rewrite vectors.json
//   node scripts/make-vectors.mjs --check  fail if vectors.json is not what this script makes
import { createHmac } from "node:crypto";
import { readFileSync, writeFileSync } from "node:fs";

const hmacHex = (secret, text) => createHmac("sha256", secret).update(text).digest("hex");
const b64url = (v) => Buffer.from(v).toString("base64url");

// Obviously fake values. Nothing here is, or ever was, a real key.
const SITE = "example-shop";
const SECRET = "test-secret-not-real-0123456789";
const KEY = "test-key-not-real-0123456789";
const NOW = 1767225600; // 2026-01-01T00:00:00Z

// ── 3. push signatures: "v1=" + hex HMAC-SHA256(secret, "<timestamp>." + body) ──
const bodies = [
  { name: "one event", timestamp: NOW, body: '{"events":[{"v":1,"seq":1767225600000000,"at":"2026-01-01T00:00:00.000Z","type":"order.updated","subject":"order:A-1001","kind":"order","op":"upsert","id":"A-1001","data":{"id":"A-1001","status":"paid"}}]}' },
  { name: "an empty body", timestamp: NOW, body: "" },
  { name: "text outside ASCII is signed as UTF-8 bytes", timestamp: NOW + 1, body: '{"events":[{"data":{"name":"Zoë Müller — 東京"}}]}' },
  { name: "white space is part of what is signed", timestamp: 1, body: '{ "events": [] }\n' },
];
const body_signatures = bodies.map((b) => ({ ...b, secret: SECRET, signature: `v1=${hmacHex(SECRET, `${b.timestamp}.${b.body}`)}` }));

// ── 4. signed users: hex HMAC-SHA256(secret, ["v1", site, id, email, name, tool, at].join("\n")) ──
const users = [
  { name: "id, email and name", user: { id: "u-7", email: "ana@example.com", name: "Ana Example" }, tool: "list_my_orders", at: NOW },
  { name: "an id alone: email and name sign as empty lines", user: { id: "42" }, tool: "get_order", at: NOW },
  { name: "a name outside ASCII", user: { id: "u-8", email: "zoe@example.com", name: "Zoë Müller 東京" }, tool: "list_my_orders", at: NOW + 30 },
  { name: "dots in the id, the email and the tool name stay apart", user: { id: "7.x@evil", email: "com.orders" }, tool: "cancel", at: NOW },
  { name: "the same text split another way signs differently", user: { id: "7", email: "x@evil.com" }, tool: "orders.cancel", at: NOW },
];
const user_signatures = users.map((u) => {
  const canonical = ["v1", SITE, u.user.id, u.user.email ?? "", u.user.name ?? "", u.tool, String(u.at)].join("\n");
  const signature = hmacHex(SECRET, canonical);
  return { name: u.name, secret: SECRET, site: SITE, user: u.user, tool: u.tool, at: u.at, canonical, signature, meta: { "site-door/user": { v: 1, site: SITE, id: u.user.id, ...(u.user.email ? { email: u.user.email } : {}), ...(u.user.name ? { name: u.user.name } : {}), tool: u.tool, at: u.at, signature } } };
});

// ── 5. identity tokens: JWT HS256 over compact JSON, claims in the order site, sub, iat, exp, name, email ──
const identities = [
  { name: "id, email and name", user: { id: "u-7", email: "ana@example.com", name: "Ana Example" }, seconds: 600 },
  { name: "an id alone", user: { id: "42" }, seconds: 600 },
  { name: "a number as the id, sixty seconds", user: { id: 7 }, seconds: 60 },
  { name: "the email is trimmed and made lower case", user: { id: "u-9", email: "  Seven@Example.COM ", name: "Seven" }, seconds: 600 },
  { name: "a name outside ASCII and a slash are not escaped", user: { id: "u-8", email: "zoe@example.com", name: "Zoë Müller / 東京" }, seconds: 600 },
  { name: "a name is cut to its first 80 characters", user: { id: "u-10", name: "N".repeat(100) }, seconds: 600 },
];
const identity_tokens = identities.map((i) => {
  const claims = { site: SITE, sub: String(i.user.id).trim(), iat: NOW, exp: NOW + i.seconds };
  if (i.user.name) claims.name = i.user.name.slice(0, 80);
  if (i.user.email) claims.email = i.user.email.trim().toLowerCase();
  const head = b64url('{"alg":"HS256","typ":"JWT"}');
  const body = b64url(JSON.stringify(claims));
  const token = `${head}.${body}.${createHmac("sha256", SECRET).update(`${head}.${body}`).digest("base64url")}`;
  return { name: i.name, secret: SECRET, site: SITE, user: i.user, seconds: i.seconds, now: NOW, claims, token, identity: { id: claims.sub, ...(claims.email ? { email: claims.email } : {}), ...(claims.name ? { name: claims.name } : {}) } };
});

// ── 7. redaction ──
const NEVER = /pass(word|wd|code)?$|^pwd$|card|cvv|cvc|security.?code|iban|bic|swift|account.?(number|no)|routing|sort.?code|bank|token|secret|cookie|session|ssn|social.?security|passport|national.?id|tax.?(id|number)|government|driver.?licen|^ip$|ip.?addr|^pin$|salt|hash$/i;
function redact(value, depth = 0) {
  if (Array.isArray(value)) return depth > 6 ? undefined : value.slice(0, 500).map((v) => redact(v, depth + 1)).filter((v) => v !== undefined);
  if (value && typeof value === "object") {
    if (depth > 6) return undefined;
    const out = {};
    for (const [k, v] of Object.entries(value).slice(0, 500)) { if (NEVER.test(k)) continue; const c = redact(v, depth + 1); if (c !== undefined) out[k] = c; }
    return out;
  }
  return typeof value === "string" ? value.slice(0, 4000) : value;
}
const nest = (levels, leaf) => { let v = leaf; for (let i = levels; i >= 1; i--) v = { [`level${i}`]: v, [`at${i}`]: i }; return v; };
const redactionInputs = [
  { name: "private keys are dropped at every depth, in any letter case", input: { id: "u-7", name: "Ana", password: "x", Password: "x", passwordHash: "x", cardNumber: "x", card_last4: "x", apiToken: "x", session_id: "x", ip: "x", ipAddress: "x", pin: "x", profile: { city: "Ljubljana", bankAccount: "x", IBAN: "x", taxId: "x", notes: [{ text: "hello", secretNote: "x" }] } } },
  { name: "the list is greedy on purpose: innocent keys that contain a listed word go too", input: { bicycle: "x", postcard: "x", sessions: 3, discard: true, riverbank: "x", kept: "yes", shipping: "kept", pinned: "kept", zip: "kept", hashtag: "kept" } },
  { name: "text is cut to 4,000 characters", input: { text: "a".repeat(4001) } },
  { name: "lists are cut to 500 entries", input: { list: Array.from({ length: 501 }, (_, i) => i) } },
  { name: "objects are cut to their first 500 keys", input: Object.fromEntries(Array.from({ length: 501 }, (_, i) => [`k${i}`, i])) },
  { name: "anything nested deeper than six levels is dropped", input: nest(9, "leaf") },
  { name: "a list nested too deep is dropped, not kept as null", input: { a: [[[[[[["too deep"]], "kept"]]]]] } },
  { name: "null, true, false and whole numbers stay as they are", input: { a: null, b: true, c: false, d: 0, e: -12, f: [null, 1, "x"] } },
];
const redaction = redactionInputs.map((r) => ({ ...r, output: redact(r.input) }));

// ── 6. the door: one request, one answer. The tools are the same six in every port's test (see SPEC.md section 9). ──
const rpc = (id, result) => ({ jsonrpc: "2.0", id, result });
const err = (id, code, message) => ({ jsonrpc: "2.0", id, error: { code, message } });
const text = (value) => ({ content: [{ type: "text", text: JSON.stringify(value) }], ...(value && typeof value === "object" && !Array.isArray(value) ? { structuredContent: value } : {}) });
const toolError = (message) => ({ isError: true, content: [{ type: "text", text: message }] });
const meta = (user, tool, at = NOW, secret = SECRET, site = SITE) => {
  const signature = hmacHex(secret, ["v1", site, user.id, user.email ?? "", user.name ?? "", tool, String(at)].join("\n"));
  return { "site-door/user": { v: 1, site, id: user.id, ...(user.email ? { email: user.email } : {}), ...(user.name ? { name: user.name } : {}), tool, at, signature } };
};
const ANA = { id: "u-7", email: "ana@example.com", name: "Ana Example" };
const call = (id, name, args, m) => ({ jsonrpc: "2.0", id, method: "tools/call", params: { name, ...(args === undefined ? {} : { arguments: args }), ...(m ? { _meta: m } : {}) } });
const ok = (json) => ({ status: 200, json });
const TOOLS = [
  { name: "echo", description: "Gives back what it was given.", inputSchema: { type: "object", properties: { text: { type: "string" } } } },
  { name: "whoami", description: "Says who the call is for.", inputSchema: { type: "object", properties: {} } },
  { name: "stats", description: "Numbers for the business.", inputSchema: { type: "object", properties: {} } },
  { name: "refuse", description: "Always refuses.", inputSchema: { type: "object", properties: {} } },
  { name: "boom", description: "Always breaks.", inputSchema: { type: "object", properties: {} } },
  { name: "nothing", description: "Answers nothing.", inputSchema: { type: "object", properties: {} } },
];
const forged = meta(ANA, "whoami"); forged["site-door/user"].id = "u-8";
const noV = meta(ANA, "whoami"); delete noV["site-door/user"].v;
const numericAt = meta(ANA, "whoami"); numericAt["site-door/user"].at = String(NOW);
const door = [
  { name: "initialize answers the revision asked for when it knows it", request: { jsonrpc: "2.0", id: 1, method: "initialize", params: { protocolVersion: "2025-11-25", capabilities: {}, clientInfo: { name: "test", version: "1" } } },
    expect: ok(rpc(1, { protocolVersion: "2025-11-25", capabilities: { tools: { listChanged: false } }, serverInfo: { name: "website", version: "1.0" } })) },
  { name: "initialize answers 2025-06-18 to a revision it does not know", request: { jsonrpc: "2.0", id: "a", method: "initialize", params: { protocolVersion: "1999-01-01" } },
    expect: ok(rpc("a", { protocolVersion: "2025-06-18", capabilities: { tools: { listChanged: false } }, serverInfo: { name: "website", version: "1.0" } })) },
  { name: "a notification (no id) is accepted with 202 and no body", request: { jsonrpc: "2.0", method: "notifications/initialized" }, expect: { status: 202, body: "" } },
  { name: "ping", request: { jsonrpc: "2.0", id: 2, method: "ping" }, expect: ok(rpc(2, {})) },
  { name: "tools/list", request: { jsonrpc: "2.0", id: 3, method: "tools/list", params: {} }, expect: ok(rpc(3, { tools: TOOLS })) },
  { name: "a call with no user is the business", request: call(4, "echo", { text: "hello" }), expect: ok(rpc(4, text({ echo: { text: "hello" }, for: "team" }))) },
  { name: "a call with a signed user is that user", request: call(5, "whoami", { x: 1 }, meta(ANA, "whoami")), expect: ok(rpc(5, text({ user: ANA }))) },
  { name: "a signed user with an id alone", request: call(6, "whoami", { x: 1 }, meta({ id: "42" }, "whoami")), expect: ok(rpc(6, text({ user: { id: "42" } }))) },
  { name: "a tool's answer is redacted like everything else", request: call(7, "echo", { text: "hello", password: "never", nested: { cardNumber: "never", city: "Ljubljana" } }), expect: ok(rpc(7, text({ echo: { text: "hello", nested: { city: "Ljubljana" } }, for: "team" }))) },
  { name: "a user-only tool refuses a call with no user", request: call(8, "whoami", { x: 1 }), expect: ok(rpc(8, toolError("This needs a signed-in user of the website."))) },
  { name: "a team-only tool refuses a signed user", request: call(9, "stats", { x: 1 }, meta(ANA, "stats")), expect: ok(rpc(9, toolError("Only the business can do that, not a signed-in user."))) },
  { name: "a team-only tool answers the business", request: call(10, "stats", { x: 1 }), expect: ok(rpc(10, text({ orders: 3 }))) },
  { name: "a user changed after signing is refused", request: call(11, "whoami", { x: 1 }, forged), expect: ok(err(11, -32001, "The signed-in user on this call is not signed with this site's secret.")) },
  { name: "a user signed with another secret is refused", request: call(12, "whoami", { x: 1 }, meta(ANA, "whoami", NOW, "another-secret-not-real-0123456789")), expect: ok(err(12, -32001, "The signed-in user on this call is not signed with this site's secret.")) },
  { name: "a user signed for another tool is refused", request: call(13, "echo", { text: "x" }, meta(ANA, "whoami")), expect: ok(err(13, -32001, "The signed-in user on this call was signed for another tool.")) },
  { name: "a user signed for another site is refused", request: call(14, "whoami", { x: 1 }, meta(ANA, "whoami", NOW, SECRET, "another-shop")), expect: ok(err(14, -32001, "The signed-in user on this call is for another site.")) },
  { name: "a user signed 301 seconds ago is refused", request: call(15, "whoami", { x: 1 }, meta(ANA, "whoami", NOW - 301)), expect: ok(err(15, -32001, "The signed-in user on this call was signed more than five minutes ago.")) },
  { name: "a user signed 300 seconds ago is taken", request: call(16, "whoami", { x: 1 }, meta(ANA, "whoami", NOW - 300)), expect: ok(rpc(16, text({ user: ANA }))) },
  { name: "a user signed 301 seconds ahead is refused", request: call(17, "whoami", { x: 1 }, meta(ANA, "whoami", NOW + 301)), expect: ok(err(17, -32001, "The signed-in user on this call was signed more than five minutes ago.")) },
  { name: "a user with no version is refused", request: call(18, "whoami", { x: 1 }, noV), expect: ok(err(18, -32001, "The signed-in user on this call is not signed.")) },
  { name: "a user whose time is text is refused", request: call(19, "whoami", { x: 1 }, numericAt), expect: ok(err(19, -32001, "The signed-in user on this call is not signed.")) },
  { name: "a user that is not an object is refused", request: call(20, "whoami", { x: 1 }, { "site-door/user": "u-7" }), expect: ok(err(20, -32001, "The signed-in user on this call is not signed.")) },
  { name: "a refusal goes back in the tool's own words", request: call(21, "refuse", { number: "9" }), expect: ok(rpc(21, toolError("No order by that number."))) },
  { name: "a tool that breaks says so without saying why", request: call(22, "boom", { x: 1 }), expect: ok(rpc(22, toolError("The website could not do that just now."))) },
  { name: "a tool that answers nothing answers ok", request: call(23, "nothing", { x: 1 }), expect: ok(rpc(23, text({ ok: true }))) },
  { name: "a tool the door does not have", request: call(24, "drop_tables", { x: 1 }), expect: ok(err(24, -32602, "The door has no tool named drop_tables.")) },
  { name: "a call with no tool name", request: { jsonrpc: "2.0", id: 25, method: "tools/call", params: {} }, expect: ok(err(25, -32602, "The door has no tool named (none).")) },
  { name: "a method the door does not know", request: { jsonrpc: "2.0", id: 26, method: "resources/list" }, expect: ok(err(26, -32601, "The door does not know resources/list.")) },
  { name: "a body that is not JSON", body: "{not json", expect: ok(err(null, -32700, "The request is not JSON.")) },
  { name: "JSON that is not JSON-RPC 2.0", request: { id: 27, method: "ping" }, expect: ok(err(27, -32600, "The request is not a JSON-RPC 2.0 call.")) },
  { name: "a batch is not taken", request: [{ jsonrpc: "2.0", id: 28, method: "ping" }], expect: ok(err(null, -32600, "The request is not a JSON-RPC 2.0 call.")) },
  { name: "a wrong key is refused before anything is read", authorization: "Bearer wrong-key-wrong-key-wrong", request: { jsonrpc: "2.0", id: 29, method: "ping" },
    expect: { status: 401, json: { error: "Wrong key. Call this with the key the website was given (SITE_DOOR_KEY) as a Bearer token." } } },
  { name: "no key is refused", authorization: "", request: { jsonrpc: "2.0", id: 30, method: "ping" },
    expect: { status: 401, json: { error: "Wrong key. Call this with the key the website was given (SITE_DOOR_KEY) as a Bearer token." } } },
  { name: "the bare key without the Bearer scheme is refused", authorization: KEY, request: { jsonrpc: "2.0", id: 31, method: "ping" },
    expect: { status: 401, json: { error: "Wrong key. Call this with the key the website was given (SITE_DOOR_KEY) as a Bearer token." } } },
  { name: "the Bearer scheme is not case sensitive", authorization: `bearer ${KEY}`, request: { jsonrpc: "2.0", id: 32, method: "ping" }, expect: ok(rpc(32, {})) },
  { name: "arguments that are a list are treated as {}", request: call(33, "echo", ["a"]), expect: ok(rpc(33, text({ echo: {}, for: "team" }))) },
  { name: "arguments that are text are treated as {}", request: call(34, "echo", "a"), expect: ok(rpc(34, text({ echo: {}, for: "team" }))) },
  { name: "empty arguments reach the tool as {}", request: call(35, "echo", {}), expect: ok(rpc(35, text({ echo: {}, for: "team" }))) },
  { name: "an id of null is a notification: 202 and no body", request: { jsonrpc: "2.0", id: null, method: "ping" }, expect: { status: 202, body: "" } },
  { name: "an id that is text stays text, even when it looks like a number", request: { jsonrpc: "2.0", id: "7", method: "ping" }, expect: ok(rpc("7", {})) },
  { name: "a tool name that is a number names no tool", request: { jsonrpc: "2.0", id: 36, method: "tools/call", params: { name: 7, arguments: {} } }, expect: ok(err(36, -32602, "The door has no tool named (none).")) },
  { name: "initialize with no params answers 2025-06-18", request: { jsonrpc: "2.0", id: 37, method: "initialize" },
    expect: ok(rpc(37, { protocolVersion: "2025-06-18", capabilities: { tools: { listChanged: false } }, serverInfo: { name: "website", version: "1.0" } })) },
].map((d) => ({ name: d.name, authorization: d.authorization ?? `Bearer ${KEY}`, body: d.body ?? JSON.stringify(d.request), expect: d.expect }));

const vectors = {
  about: "Test vectors for the site-door protocol (SPEC.md). Made by scripts/make-vectors.mjs; do not edit by hand. Every value is fake.",
  version: 1,
  site: SITE, secret: SECRET, key: KEY, now: NOW,
  body_signatures, user_signatures, identity_tokens, redaction,
  door: { tools: "echo (both), whoami (user), stats (team), refuse (both), boom (both), nothing (both): see SPEC.md section 9", cases: door },
};
const out = `${JSON.stringify(vectors, null, 2)}\n`;
const file = new URL("../vectors.json", import.meta.url);
if (process.argv.includes("--check")) {
  if (readFileSync(file, "utf8") !== out) { console.error("vectors.json is out of date: run node scripts/make-vectors.mjs"); process.exit(1); }
  console.log("vectors.json is up to date");
} else { writeFileSync(file, out); console.log(`vectors.json: ${body_signatures.length} body signatures, ${user_signatures.length} signed users, ${identity_tokens.length} identity tokens, ${redaction.length} redactions, ${door.length} door cases`); }
