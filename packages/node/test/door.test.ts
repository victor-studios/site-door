import assert from "node:assert/strict";
import { createHmac } from "node:crypto";
import { createServer } from "node:http";
import test from "node:test";
import { createSiteDoor, type DoorTool, Refusal, type SiteDoorError, signUser, verifyIdentity } from "../src/index.ts";
import { TOOLS } from "./tools.ts";

const SITE = "example-shop";
const SECRET = "test-secret-not-real-0123456789";
const KEY = "test-key-not-real-0123456789";
const auth = { authorization: `Bearer ${KEY}` };

test("the door over real HTTP: plain Node, a body another middleware already parsed, and fetch-style servers", async () => {
  const lines: string[] = [];
  const door = createSiteDoor({ site: SITE, secret: SECRET, key: KEY, url: false, log: (l) => lines.push(l) }).door(TOOLS, { name: "Example Shop", version: "2.3" });
  const server = createServer((req, res) => void door(req, res));
  await new Promise<void>((done) => server.listen(0, "127.0.0.1", () => done()));
  const base = `http://127.0.0.1:${(server.address() as { port: number }).port}/site-door/door`;
  const post = (body: unknown, headers: Record<string, string> = auth) => fetch(base, { method: "POST", headers: { "content-type": "application/json", accept: "application/json, text/event-stream", ...headers }, body: JSON.stringify(body) });
  try {
    const init = await post({ jsonrpc: "2.0", id: 1, method: "initialize", params: { protocolVersion: "2025-06-18", capabilities: {}, clientInfo: { name: "t", version: "1" } } });
    assert.equal(init.status, 200);
    assert.match(init.headers.get("content-type") as string, /^application\/json/);
    assert.equal(init.headers.get("cache-control"), "no-store");
    assert.deepEqual((await init.json()).result.serverInfo, { name: "Example Shop", version: "2.3" });
    const note = await post({ jsonrpc: "2.0", method: "notifications/initialized" });
    assert.deepEqual([note.status, await note.text()], [202, ""]);
    const mine = await (await post({ jsonrpc: "2.0", id: 2, method: "tools/call", params: { name: "whoami", arguments: {}, _meta: signUser(SECRET, SITE, { id: "u-7", email: "ana@example.com" }, "whoami") } })).json();
    assert.deepEqual(mine.result.structuredContent, { user: { id: "u-7", email: "ana@example.com" } });
    assert.equal(mine.result.content[0].text, '{"user":{"id":"u-7","email":"ana@example.com"}}');
    const broke = await (await post({ jsonrpc: "2.0", id: 3, method: "tools/call", params: { name: "boom" } })).json();
    assert.equal(broke.result.content[0].text, "The website could not do that just now.");
    assert.deepEqual(lines, ["site-door: the door tool boom failed."], "the log names the tool, never the error's words");
    const wrong = await post({ jsonrpc: "2.0", id: 4, method: "ping" }, { authorization: "Bearer wrong-key-wrong-key-wrong" });
    assert.equal(wrong.status, 401);
    assert.equal(wrong.headers.get("www-authenticate"), 'Bearer realm="site-door"');
    assert.equal((await post({ jsonrpc: "2.0", id: 4, method: "ping" }, { authorization: KEY })).status, 401, "the key alone, without the word Bearer, is refused (SPEC.md section 2)");
    assert.equal((await post({ jsonrpc: "2.0", id: 4, method: "ping" }, { authorization: `bearer ${KEY}` })).status, 200, "the scheme is not case sensitive");
    const get = await fetch(base, { headers: auth });
    assert.deepEqual([get.status, get.headers.get("allow")], [405, "POST"]);
    const big = await fetch(base, { method: "POST", headers: auth, body: "x".repeat(1_100_000) });
    assert.equal(big.status, 413);
  } finally {
    await new Promise((done) => server.close(done));
  }
  // Express with express.json() in front: the body arrives parsed.
  const parsed = await door.answer({ method: "POST", headers: { Authorization: `Bearer ${KEY}` }, body: { jsonrpc: "2.0", id: 5, method: "ping" } });
  assert.deepEqual(JSON.parse(parsed.body), { jsonrpc: "2.0", id: 5, result: {} });
  // Next.js route handlers, Hono, Bun, Deno: a Request in, a Response out.
  const viaFetch = await door.fetch(new Request("https://shop.example/site-door/door", { method: "POST", headers: auth, body: JSON.stringify({ jsonrpc: "2.0", id: 6, method: "tools/list" }) }));
  assert.equal(((await viaFetch.json()) as { result: { tools: unknown[] } }).result.tools.length, 6);
  const noted = await door.fetch(new Request("https://shop.example/site-door/door", { method: "POST", headers: auth, body: JSON.stringify({ jsonrpc: "2.0", method: "notifications/initialized" }) }));
  assert.deepEqual([noted.status, await noted.text()], [202, ""]);
});

test("door tools: names and shapes are checked when the door is made; arguments that are not an object arrive as {}", async () => {
  const kit = createSiteDoor({ site: SITE, secret: SECRET, key: KEY, url: false, log: false });
  assert.throws(() => kit.door({ "bad name": { description: "x", run: () => 1 } }), (e: SiteDoorError) => e.code === "TOOL_NAME");
  assert.throws(() => kit.door({ ok: { description: "x" } as unknown as DoorTool }), (e: SiteDoorError) => e.code === "TOOL");
  const seen: unknown[] = [];
  const door = kit.door({
    take: { description: "x", run: (args, ctx) => {
        seen.push([args, ctx]);
        return [1, 2, 3];
      },
    },
    http_error: { description: "x", run: () => { throw Object.assign(new Error("That order is already cancelled."), { status: 409 }); } },
    server_error: { description: "x", run: () => { throw Object.assign(new Error("connection string leaked"), { status: 500 }); } },
    long_refusal: { description: "x", run: () => { throw new Refusal("n".repeat(600)); } },
    constructor: { description: "x", run: () => ({ fine: true }) },
  });
  const call = async (params: unknown) => JSON.parse((await door.answer({ method: "POST", headers: auth, body: JSON.stringify({ jsonrpc: "2.0", id: 1, method: "tools/call", params }) })).body);
  const list = await call({ name: "take", arguments: ["not", "an", "object"] });
  assert.deepEqual(seen, [[{}, { team: true, tool: "take" }]]);
  assert.deepEqual(list.result, { content: [{ type: "text", text: "[1,2,3]" }] }, "a list has no structuredContent");
  assert.equal((await call({ name: "http_error" })).result.content[0].text, "The website could not do that just now.", "an error's own text is passed on only for a Refusal (SPEC.md 6.2), whatever its status");
  assert.equal((await call({ name: "server_error" })).result.content[0].text, "The website could not do that just now.");
  assert.equal((await call({ name: "long_refusal" })).result.content[0].text.length, 500);
  assert.deepEqual((await call({ name: "constructor" })).result.structuredContent, { fine: true }, "a tool may be named like a built-in");
  assert.equal((await call({ name: "toString" })).error.code, -32602, "and a built-in is never a tool");
  assert.equal((await call({ name: "__proto__" })).error.code, -32602);
});

test("a door with no site secret takes calls for the business and refuses any call that names a user", async () => {
  const door = createSiteDoor({ key: KEY, url: false, log: false }).door(TOOLS);
  const call = async (params: unknown) => JSON.parse((await door.answer({ method: "POST", headers: auth, body: JSON.stringify({ jsonrpc: "2.0", id: 1, method: "tools/call", params }) })).body);
  assert.deepEqual((await call({ name: "stats" })).result.structuredContent, { orders: 3 });
  const refused = await call({ name: "whoami", _meta: signUser(SECRET, SITE, { id: "u-7" }, "whoami") });
  assert.deepEqual([refused.error.code, refused.error.message], [-32001, "This door cannot check signed users: SITE_DOOR_SITE and SITE_DOOR_SECRET are not set on the website's server."]);
});

test("signed users: control characters cannot be signed or taken, and sizes are bounded", async () => {
  assert.throws(() => signUser(SECRET, SITE, { id: "u-7\nadmin" }, "whoami"), (e: SiteDoorError) => e.code === "USER_FIELD");
  assert.throws(() => signUser(SECRET, SITE, { id: "u-7", name: "a\tb" }, "whoami"), (e: SiteDoorError) => e.code === "USER_FIELD");
  const door = createSiteDoor({ site: SITE, secret: SECRET, key: KEY, url: false, log: false }).door(TOOLS);
  const call = async (meta: unknown) => JSON.parse((await door.answer({ method: "POST", headers: auth, body: JSON.stringify({ jsonrpc: "2.0", id: 1, method: "tools/call", params: { name: "whoami", _meta: { "site-door/user": meta } } }) })).body);
  const good = signUser(SECRET, SITE, { id: "u-7", name: "Ana" }, "whoami")["site-door/user"];
  assert.deepEqual((await call(good)).result.structuredContent, { user: { id: "u-7", name: "Ana" } });
  for (const bad of [{ ...good, id: 7 }, { ...good, id: "" }, { ...good, id: "x".repeat(201) }, { ...good, email: 5 }, { ...good, name: "n".repeat(257) }, { ...good, name: "a\nb" }, { ...good, signature: "zz" }, { ...good, at: 1.5 }, { ...good, v: 2 }, [good]])
    assert.deepEqual([(await call(bad)).error?.code, (await call(bad)).error?.message], [-32001, "The signed-in user on this call is not signed."]);
  assert.match((await call({ ...good, name: "Eve" })).error.message, /not signed with this site's secret/, "the name is signed too");
});

test("identify and verifyIdentity: ten minutes at most, an id is needed, and a token is taken only for its site, its secret and its time", () => {
  const start = 1_767_225_600_000;
  const kit = createSiteDoor({ site: SITE, secret: SECRET, url: false, log: false, now: () => new Date(start) });
  const code = (c: string) => (e: SiteDoorError) => e.code === c;
  assert.throws(() => kit.identify({ id: 1 }, { seconds: 601 }), code("TOO_LONG"));
  assert.throws(() => kit.identify({ id: 1 }, { seconds: 0 }), code("TOO_LONG"));
  assert.throws(() => kit.identify({ id: "" }), code("NO_USER_ID"));
  assert.throws(() => kit.identify({ id: "x".repeat(201) }), code("NO_USER_ID"));
  assert.throws(() => kit.identify(undefined as never), code("NO_USER_ID"));
  const token = kit.identify({ id: 7, email: "Seven@Example.com", name: "Seven" });
  const at = (ms: number) => ({ now: new Date(start + ms) });
  assert.deepEqual(verifyIdentity(SECRET, token, SITE, at(0)), { id: "7", email: "seven@example.com", name: "Seven" });
  assert.deepEqual(verifyIdentity(SECRET, token, SITE, at(599_000)), { id: "7", email: "seven@example.com", name: "Seven" });
  assert.equal(verifyIdentity(SECRET, token, SITE, at(600_000)), undefined, "expired");
  assert.equal(verifyIdentity(SECRET, token, SITE, at(-61_000)), undefined, "made in the future");
  assert.equal(verifyIdentity(SECRET, token, "another-shop", at(0)), undefined);
  assert.equal(verifyIdentity("another-secret-not-real-0123456789", token, SITE, at(0)), undefined);
  const [head, body, sig] = token.split(".") as [string, string, string];
  const b64 = (v: unknown) => Buffer.from(JSON.stringify(v)).toString("base64url");
  const claims = JSON.parse(Buffer.from(body, "base64url").toString());
  assert.equal(verifyIdentity(SECRET, `${head}.${b64({ ...claims, sub: "8" })}.${sig}`, SITE, at(0)), undefined, "changed after signing");
  assert.equal(verifyIdentity(SECRET, `${b64({ alg: "none", typ: "JWT" })}.${body}.`, SITE, at(0)), undefined, "alg none");
  assert.equal(verifyIdentity(SECRET, `${head}.${body}`, SITE, at(0)), undefined);
  assert.equal(verifyIdentity(SECRET, "", SITE, at(0)), undefined);
  assert.equal(verifyIdentity(SECRET, 5 as never, SITE, at(0)), undefined);
  // A token rightly signed but made to last an hour, or with another algorithm in its header, is still refused.
  const sign = (h: unknown, c: unknown) => {
    const text = `${b64(h)}.${b64(c)}`;
    return `${text}.${createHmac("sha256", SECRET).update(text).digest("base64url")}`;
  };
  assert.equal(verifyIdentity(SECRET, sign({ alg: "HS256", typ: "JWT" }, { ...claims, exp: claims.iat + 3600 }), SITE, at(0)), undefined);
  assert.equal(verifyIdentity(SECRET, sign({ alg: "HS512", typ: "JWT" }, claims), SITE, at(0)), undefined);
  assert.deepEqual(verifyIdentity(SECRET, sign({ alg: "HS256", typ: "JWT" }, claims), SITE, at(0)), { id: "7", email: "seven@example.com", name: "Seven" });
});
