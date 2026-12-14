import assert from "node:assert/strict";
import { createServer } from "node:http";
import test from "node:test";
import { createSiteDoor, type DoorEvent, type DoorRecord } from "../src/index.ts";

const KEY = "test-key-not-real-0123456789";
const auth = { authorization: `Bearer ${KEY}` };
type Page = { next: number; events: DoorEvent[] };

test("the feed: the key is checked, events come oldest first after `since`, and `next` is where to read from", async () => {
  const kit = createSiteDoor({ key: KEY, url: false, log: false });
  const feed = kit.changes();
  const read = async (query: string, headers: Record<string, string> = auth) => {
    const got = await feed.answer({ method: "GET", url: `/site-door/changes${query}`, headers });
    return { status: got.status, page: JSON.parse(got.body) as Page & { error?: string } };
  };
  assert.deepEqual((await read("")).page, { next: 0, events: [] });
  const sent = [];
  for (let i = 1; i <= 5; i++) sent.push(await kit.send("order", { id: `A-${i}`, passwordHash: "x" }));
  const all = await read("?since=0");
  assert.deepEqual(all.page.events.map((e) => e.id), ["A-1", "A-2", "A-3", "A-4", "A-5"]);
  assert.equal(all.page.next, sent[4]?.seq);
  assert.ok(!JSON.stringify(all.page).includes("passwordHash"));
  const two = await read("?since=0&limit=2");
  assert.deepEqual(two.page.events.map((e) => e.id), ["A-1", "A-2"]);
  const rest = await read(`?since=${two.page.next}&limit=1000`);
  assert.deepEqual(rest.page.events.map((e) => e.id), ["A-3", "A-4", "A-5"]);
  assert.deepEqual((await read(`?since=${rest.page.next}`)).page, { next: rest.page.next, events: [] }, "nothing new: next stays where it was");
  assert.equal((await read("?since=-1")).status, 400);
  assert.equal((await read("?since=abc")).status, 400);
  assert.equal((await read("?since=0&limit=0")).page.events.length, 5, "a limit that makes no sense is the default");
  assert.equal((await read("?since=0", {})).status, 401);
  assert.equal((await read("?since=0", { authorization: "Bearer wrong-key-wrong-key-wrong" })).status, 401);
  const post = await feed.answer({ method: "POST", url: "/site-door/changes", headers: auth });
  assert.deepEqual([post.status, post.headers.allow], [405, "GET"]);
  await kit.close();
});

test("the feed's first read pages through the site's own data, kind after kind, then moves to the outbox", async () => {
  const start = Date.UTC(2026, 0, 1);
  const customers: DoorRecord[] = Array.from({ length: 30 }, (_, i) => ({ id: `u${i + 1}`, name: `Person ${i + 1}`, passwordHash: "x", updatedAt: "2025-12-01T10:00:00Z" }));
  const orders: DoorRecord[] = Array.from({ length: 75 }, (_, i) => ({ id: `A-${1000 + i}`, status: "paid" }));
  let clock = start;
  const kit = createSiteDoor({ key: KEY, url: false, log: false, now: () => new Date(clock) });
  const feed = kit.changes({
    snapshot: {
      customer: (offset, limit) => customers.slice(offset, offset + limit),
      order: async (offset, limit) => orders.slice(offset, offset + limit),
      ticket: (offset) => (offset ? [] : [{ id: "t-1", subject: "Where is my parcel" }, { id: "not a valid id" }]),
    },
  });
  const server = createServer((req, res) => void feed(req, res));
  await new Promise<void>((done) => server.listen(0, "127.0.0.1", () => done()));
  const base = `http://127.0.0.1:${(server.address() as { port: number }).port}/site-door/changes`;
  try {
    assert.equal((await fetch(`${base}?since=0`)).status, 401);
    const seen: DoorEvent[] = [];
    let since = 0;
    let pages = 0;
    for (;;) {
      const page = (await (await fetch(`${base}?since=${since}&limit=20`, { headers: auth })).json()) as Page;
      pages++;
      for (const e of page.events) seen.push(e);
      if (!page.events.length && page.next === since) break;
      assert.ok(page.next !== since || page.events.length === 0);
      since = page.next;
      assert.ok(pages < 50, "the read ends");
    }
    assert.deepEqual([seen.filter((e) => e.kind === "customer").length, seen.filter((e) => e.kind === "order").length, seen.filter((e) => e.kind === "ticket").length], [30, 75, 1]);
    assert.ok(seen.every((e, i) => i === 0 || e.seq > (seen[i - 1] as DoorEvent).seq), "numbers only grow through the read");
    assert.equal(seen[0]?.data.updatedAt, "2025-12-01T10:00:00Z");
    assert.equal(seen[30]?.data.updatedAt, "2026-01-01T00:00:00.000Z", "a record with no date gets the time of the read");
    assert.ok(!JSON.stringify(seen).includes("passwordHash"));
    assert.equal(since, start * 1000 - 60_000_000, "after the read the cursor is a minute before it began");
    // A change sent after the read is found from that cursor; one made a minute earlier would be too.
    clock = start + 5000;
    await kit.send("order", { id: "A-1001", status: "refunded" });
    const after = (await (await fetch(`${base}?since=${since}`, { headers: auth })).json()) as Page;
    assert.deepEqual(after.events.map((e) => [e.id, e.data.status]), [["A-1001", "refunded"]]);
    // Fetch-style servers read the same feed.
    const viaFetch = await feed.fetch(new Request(`${base}?since=0&limit=5`, { headers: auth }));
    assert.equal(((await viaFetch.json()) as Page).events.length, 5);
  } finally {
    await new Promise((done) => server.close(done));
    await kit.close();
  }
  assert.throws(() => kit.changes({ snapshot: { "Bad Kind": () => [] } }), /small letters/);
});
