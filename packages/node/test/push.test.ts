import assert from "node:assert/strict";
import { mkdtempSync, readFileSync, rmSync, statSync, writeFileSync } from "node:fs";
import { createServer, type Server } from "node:http";
import { tmpdir } from "node:os";
import { join } from "node:path";
import test from "node:test";
import { createSiteDoor, fileOutbox, memoryOutbox, nextSeq, SiteDoorError, signBody, verifyBody } from "../src/index.ts";

const SITE = "example-shop";
const SECRET = "test-secret-not-real-0123456789";
const KEY = "test-key-not-real-0123456789";

type Push = { ok: boolean; headers: Record<string, string | string[] | undefined>; raw: string; events: { seq: number; kind: string; id: string; op: string; data: Record<string, unknown> }[] };
/** A receiver: checks each push the way SPEC.md says, drops a delivery it has seen, and can be told to answer something else. */
async function receiver(secret = SECRET) {
  const pushes: Push[] = [];
  const seen = new Set<string>();
  const state = { answer: 0, duplicates: 0 };
  const server: Server = createServer((req, res) => {
    const chunks: Buffer[] = [];
    req
      .on("data", (c: Buffer) => chunks.push(c))
      .on("end", () => {
        const raw = Buffer.concat(chunks).toString("utf8");
        if (state.answer) {
          res.statusCode = state.answer;
          return res.end("{}");
        }
        const ok = verifyBody(secret, req.headers["x-site-door-timestamp"], raw, req.headers["x-site-door-signature"]);
        const delivery = String(req.headers["x-site-door-delivery"]);
        if (ok && seen.has(delivery)) state.duplicates++;
        else if (ok) seen.add(delivery);
        pushes.push({ ok, headers: req.headers, raw, events: ok ? JSON.parse(raw).events : [] });
        res.statusCode = ok ? 200 : 401;
        res.end("{}");
      });
  });
  await new Promise<void>((done) => server.listen(0, "127.0.0.1", () => done()));
  const port = (server.address() as { port: number }).port;
  return { pushes, state, url: `http://127.0.0.1:${port}/hooks/site-door`, close: () => new Promise<void>((done) => server.close(() => done())) };
}

test("send: a change is pushed signed, with the site, a timestamp and a delivery id, and never a password or a card", async () => {
  const r = await receiver();
  const door = createSiteDoor({ site: SITE, secret: SECRET, url: r.url, batchWaitMs: 0, log: false });
  try {
    const event = await door.send("order", { id: "A-1002", status: "paid", total: "EXAMPLE 9.00", password: "never", cardNumber: "never", buyer: { email: "ana@example.com", sessionToken: "never" } });
    assert.deepEqual([event.v, event.kind, event.op, event.id, event.type, event.subject], [1, "order", "upsert", "A-1002", "order.updated", "order:A-1002"]);
    assert.deepEqual(await door.flush(), { waiting: 0, pushedTo: event.seq, failing: false });
    assert.equal(r.pushes.length, 1);
    const push = r.pushes[0] as Push;
    assert.equal(push.ok, true, "the receiver's own check takes the signature");
    assert.equal(push.headers["x-site-door-site"], SITE);
    assert.equal(push.headers["x-site-door-delivery"], `${SITE}-${event.seq}-${event.seq}`);
    assert.match(String(push.headers["x-site-door-signature"]), /^v1=[0-9a-f]{64}$/);
    assert.match(String(push.headers["user-agent"]), /^site-door-node\/\d/);
    assert.equal(push.events[0]?.data.total, "EXAMPLE 9.00");
    assert.ok(!push.raw.includes("never"), "nothing private left the server");
    assert.deepEqual(push.events[0]?.data.buyer, { email: "ana@example.com" });
  } finally {
    await door.close();
    await r.close();
  }
});

test("send: a redirect is not followed, so a receiver that moved does not lose the change", async () => {
  const methods: (string | undefined)[] = [];
  let status = 301;
  const server = createServer((req, res) => {
    methods.push(req.method);
    req.resume();
    if (req.url === "/old") res.writeHead(status, { location: "/new" });
    res.end("a page");
  });
  await new Promise<void>((done) => server.listen(0, "127.0.0.1", () => done()));
  const door = createSiteDoor({ site: SITE, secret: SECRET, url: `http://127.0.0.1:${(server.address() as { port: number }).port}/old`, log: false, retry: { firstMs: 60_000 } });
  try {
    await door.send("order", { id: 1 });
    for (status of [301, 302, 303, 307, 308]) {
      const got = await door.flush();
      assert.equal(got.waiting, 1, String(status));
      assert.match(got.problem ?? "", new RegExp(`moved \\(${status}\\).*SITE_DOOR_URL`));
    }
    assert.deepEqual(methods, ["POST", "POST", "POST", "POST", "POST"]);
  } finally {
    await door.close();
    await new Promise<void>((done) => server.close(() => done()));
  }
});

test("send: deletes and erasures carry only the id (and the email, when given); kinds and ids are checked", async () => {
  const door = createSiteDoor({ url: false, log: false });
  const gone = await door.send("order", { id: 7, deleted: true, status: "paid" });
  assert.deepEqual([gone.op, gone.type, gone.id, gone.data], ["delete", "order.deleted", "7", { id: "7" }]);
  const erased = await door.send("customer", { id: "u-9", erased: true, email: "ana@example.com", name: "Ana" });
  assert.deepEqual([erased.op, erased.type, erased.data], ["erase", "customer.erased", { id: "u-9", email: "ana@example.com" }]);
  const named = await door.send("invoice_line", { id: "L-1", updatedAt: new Date("2026-01-01T00:00:00Z") }, { type: "invoice.line.added", subject: "invoice:I-1" });
  assert.deepEqual([named.type, named.subject, named.data], ["invoice.line.added", "invoice:I-1", { id: "L-1", updatedAt: "2026-01-01T00:00:00.000Z" }]);
  await assert.rejects(door.send("Order", { id: 1 }), (e: SiteDoorError) => e.code === "KIND");
  await assert.rejects(door.send("order", { id: "has space" }), (e: SiteDoorError) => e.code === "RECORD_ID");
  await assert.rejects(door.send("order", {} as never), (e: SiteDoorError) => e.code === "RECORD_ID");
  await assert.rejects(door.send("order", null as never), (e: SiteDoorError) => e.code === "RECORD");
  assert.deepEqual(await door.flush(), { waiting: 3, pushedTo: 0, failing: false }, "with no address nothing is pushed: the changes wait for the feed");
  await door.close();
});

test("a wrong secret is refused: the change waits with a plain reason, the log holds no secret or data, and the right secret sends it", async () => {
  const r = await receiver();
  const lines: string[] = [];
  const outbox = memoryOutbox();
  const wrong = createSiteDoor({ site: SITE, secret: "another-secret-not-real-0123456789", url: r.url, outbox, log: (l) => lines.push(l), retry: { firstMs: 60_000 } });
  try {
    await wrong.send("order", { id: "A-1", status: "shipped", email: "someone.private@example.com" });
    const st = await wrong.flush();
    assert.equal(st.waiting, 1);
    assert.equal(st.failing, true);
    assert.match(st.problem as string, /^The receiver refused the signature\. Check that SITE_DOOR_SECRET/);
    assert.ok((st.nextTryInMs as number) > 50_000, "it waits before it tries again");
    assert.equal(lines.length, 1);
    assert.ok(!lines.join("\n").includes("another-secret") && !lines.join("\n").includes("someone.private"));
    await wrong.flush();
    assert.equal(lines.length, 1, "the same problem is logged once");
  } finally {
    await wrong.close();
  }
  const right = createSiteDoor({ site: SITE, secret: SECRET, url: r.url, outbox, log: (l) => lines.push(l) });
  try {
    const st = await right.flush();
    assert.deepEqual([st.waiting, st.failing], [0, false]);
    assert.equal(r.pushes.filter((p) => p.ok).length, 1);
  } finally {
    await right.close();
    await r.close();
  }
});

test("receiver down: changes wait in order, and go by themselves, in one push, when it is back", async () => {
  const r = await receiver();
  r.state.answer = 503;
  const lines: string[] = [];
  const door = createSiteDoor({ site: SITE, secret: SECRET, url: r.url, batchWaitMs: 0, retry: { firstMs: 30, maxMs: 60 }, log: (l) => lines.push(l) });
  try {
    await door.send("order", { id: "A-1", status: "pending" });
    await door.send("order", { id: "A-1", status: "paid" });
    const st = await door.flush();
    assert.deepEqual([st.waiting, st.failing, st.problem], [2, true, "The receiver answered 503. The changes wait in the outbox and go when it answers."]);
    r.state.answer = 0;
    for (let i = 0; i < 200 && (await door.status()).waiting; i++) await new Promise((done) => setTimeout(done, 10));
    assert.equal((await door.status()).waiting, 0, "it retried without being asked");
    const ok = r.pushes.filter((p) => p.ok);
    assert.equal(ok.length, 1);
    assert.deepEqual(ok[0]?.events.map((e) => e.data.status), ["pending", "paid"]);
    assert.ok(lines.some((l) => /^site-door: 2 changes sent after waiting \d+ s\.$/.test(l)));
  } finally {
    await door.close();
    await r.close();
  }
});

test("a push the receiver finds too big is split in half until it fits", async () => {
  const sizes: number[] = [];
  const door = createSiteDoor({
    site: SITE,
    secret: SECRET,
    url: "https://receiver.example/hooks",
    log: false,
    batchWaitMs: 60_000,
    fetch: (async (_url: unknown, init: { body: string }) => {
      const n = JSON.parse(init.body).events.length;
      sizes.push(n);
      return new Response("{}", { status: n > 2 ? 413 : 200 });
    }) as never,
  });
  for (let i = 0; i < 8; i++) await door.send("product", { id: `p${i}` });
  assert.equal((await door.flush()).waiting, 0);
  assert.deepEqual(sizes, [8, 4, 2, 2, 2, 2]);
  await door.close();
});

test("nothing answers: the outbox keeps the change and says where it tried", async () => {
  const door = createSiteDoor({ site: SITE, secret: SECRET, url: "http://127.0.0.1:9/hooks", log: false, retry: { firstMs: 60_000 } });
  await door.send("order", { id: "A-1" });
  const st = await door.flush();
  assert.equal(st.waiting, 1);
  assert.match(st.problem as string, /^The receiver did not answer at 127\.0\.0\.1:9\./);
  await door.close();
});

test("verifyBody: the timestamp must be within five minutes, the format exact, and the comparison is over the bytes received", () => {
  const now = new Date(1_767_225_600_000);
  const t = 1_767_225_600;
  const body = '{"events":[]}';
  const sig = `v1=${"0".repeat(64)}`;
  const good = signBody(SECRET, t, body);
  assert.equal(verifyBody(SECRET, String(t), body, good, { now }), true);
  assert.equal(verifyBody(SECRET, t, Buffer.from(body), good, { now }), true);
  assert.equal(verifyBody(SECRET, String(t), body, good, { now: new Date(now.getTime() + 300_000) }), true, "300 s old is taken");
  assert.equal(verifyBody(SECRET, String(t), body, good, { now: new Date(now.getTime() + 301_000) }), false, "301 s old is refused");
  assert.equal(verifyBody(SECRET, String(t), body, good, { now: new Date(now.getTime() - 301_000) }), false, "301 s ahead is refused");
  assert.equal(verifyBody(SECRET, String(t), body, good, { now: new Date(now.getTime() + 301_000), toleranceSeconds: 600 }), true);
  assert.equal(verifyBody(SECRET, String(t + 1), body, good, { now }), false, "another timestamp");
  assert.equal(verifyBody("another-secret-not-real-0123456789", String(t), body, good, { now }), false);
  assert.equal(verifyBody(SECRET, String(t), body, sig, { now }), false);
  assert.equal(verifyBody(SECRET, String(t), body, good.slice(3), { now }), false, "no v1= in front");
  assert.equal(verifyBody(SECRET, String(t), body, good.toUpperCase(), { now }), false);
  assert.equal(verifyBody(SECRET, undefined, body, good, { now }), false);
  assert.equal(verifyBody(SECRET, String(t), body, undefined, { now }), false);
  assert.equal(verifyBody(SECRET, "1e9", body, good, { now }), false);
  assert.equal(verifyBody(SECRET, [String(t)], body, [good], { now }), false, "a header sent twice is refused");
});
test("outboxes: numbers only grow; memory keeps what is not pushed; a file survives a restart and a line cut short", async () => {
  assert.equal(nextSeq(0, 1000), 1_000_000);
  assert.equal(nextSeq(5_000_000, 1), 5_000_001, "a clock that went back does not reuse a number");
  const mem = memoryOutbox({ keep: 3, max: 5 });
  const base = { v: 1 as const, at: "2026-01-01T00:00:00.000Z", type: "order.updated", subject: "order:1", kind: "order", op: "upsert" as const, id: "1", data: {} };
  const made: { seq: number }[] = [];
  for (let i = 0; i < 4; i++) made.push(await mem.add(base));
  assert.ok(made.every((e, i) => i === 0 || e.seq > (made[i - 1] as { seq: number }).seq));
  assert.equal((await mem.after(0, 100)).length, 4, "not pushed yet: kept past keep");
  for (let i = 0; i < 4; i++) await mem.add(base);
  assert.equal((await mem.after(0, 100)).length, 5, "past max the oldest go");
  await mem.markPushed(Number.MAX_SAFE_INTEGER);
  await mem.add(base);
  assert.equal((await mem.after(0, 100)).length, 3, "pushed ones are trimmed to keep");
  assert.deepEqual(await mem.after(Number.MAX_SAFE_INTEGER, 10), []);

  const dir = mkdtempSync(join(tmpdir(), "site-door-"));
  try {
    const file = join(dir, "deep", "outbox.jsonl");
    const first = createSiteDoor({ site: SITE, secret: SECRET, key: KEY, url: "http://127.0.0.1:9/hooks", outbox: fileOutbox(file), log: false, retry: { firstMs: 60_000 } });
    await first.send("customer", { id: "9001", name: "File Person", password: "never-sent" });
    const second = await first.send("membership", { id: "m-1", plan: "Example plan" });
    assert.equal((await first.flush()).waiting, 2);
    await first.close();
    assert.equal(statSync(file).mode & 0o777, 0o600, "the outbox is private to the server's user");
    assert.ok(!readFileSync(file, "utf8").includes("never-sent"));
    writeFileSync(file, `${readFileSync(file, "utf8")}{"v":1,"seq":`, "utf8");
    const r = await receiver();
    const again = createSiteDoor({ site: SITE, secret: SECRET, url: r.url, outbox: fileOutbox(file), log: false });
    try {
      assert.equal((await again.status()).waiting, 2, "the restart lost nothing, and the cut line is skipped");
      assert.deepEqual(await again.flush(), { waiting: 0, pushedTo: second.seq, failing: false });
      assert.deepEqual(r.pushes[0]?.events.map((e) => e.id), ["9001", "m-1"]);
    } finally {
      await again.close();
      await r.close();
    }
    assert.equal(readFileSync(`${file}.pushed`, "utf8"), String(second.seq));
    const third = fileOutbox(file);
    assert.equal(await third.pushed(), second.seq);
    assert.ok((await third.add(base)).seq > second.seq);
    assert.equal((await fileOutbox(file).after(second.seq, 9)).length, 1, "the first event after a cut line is kept");
    const small = fileOutbox(join(dir, "small.jsonl"), { keep: 2 });
    for (let i = 0; i < 5; i++) await small.add(base);
    await small.markPushed(Number.MAX_SAFE_INTEGER - 1);
    for (let i = 0; i < 2; i++) await small.add(base);
    assert.ok(readFileSync(join(dir, "small.jsonl"), "utf8").trim().split("\n").length <= 5, "the file is rewritten as it grows");
  } finally {
    rmSync(dir, { recursive: true, force: true });
  }
});

test("options: plain words when something is missing or wrong, and the environment is read", () => {
  const code = (c: string) => (e: SiteDoorError) => e instanceof SiteDoorError && e.code === c;
  assert.throws(() => createSiteDoor({ site: "not a site", url: false }), code("SITE"));
  assert.throws(() => createSiteDoor({ secret: "short", url: false }), code("SECRET"));
  assert.throws(() => createSiteDoor({ key: "short", url: false }), code("KEY"));
  assert.throws(() => createSiteDoor({ url: "http://receiver.example/hooks" }), code("URL"));
  assert.throws(() => createSiteDoor({ url: "ftp://receiver.example" }), code("URL"));
  assert.doesNotThrow(() => createSiteDoor({ url: "http://localhost:3000/hooks" }));
  const bare = createSiteDoor({ url: false, log: false });
  assert.throws(() => bare.identify({ id: 1 }), code("NO_SITE"));
  assert.throws(() => bare.changes(), code("NO_KEY"));
  assert.throws(() => bare.door({}), code("NO_KEY"));
  assert.throws(() => createSiteDoor({ site: SITE, url: false }).identify({ id: 1 }), code("NO_SECRET"));
  const old = { ...process.env };
  try {
    Object.assign(process.env, { SITE_DOOR_SITE: SITE, SITE_DOOR_SECRET: SECRET, SITE_DOOR_KEY: KEY });
    delete process.env.SITE_DOOR_URL;
    const fromEnv = createSiteDoor({ log: false });
    assert.equal(fromEnv.identify({ id: 1 }).split(".").length, 3);
    assert.doesNotThrow(() => fromEnv.changes());
  } finally {
    process.env = old;
  }
});
