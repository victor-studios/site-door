// The official MCP TypeScript SDK's client, over its Streamable HTTP transport, against a door served by plain node:http.
// This is what backs the README's claim that an ordinary MCP client can connect. Run: npm install && npm test (in this folder).
import assert from "node:assert/strict";
import { createServer } from "node:http";
import test from "node:test";
import { Client } from "@modelcontextprotocol/sdk/client/index.js";
import { StreamableHTTPClientTransport } from "@modelcontextprotocol/sdk/client/streamableHttp.js";
import { createSiteDoor, Refusal, signUser } from "../packages/node/src/index.ts";

const SITE = "example-shop";
const SECRET = "test-secret-not-real-0123456789";
const KEY = "test-key-not-real-0123456789";

test("the official MCP client initializes, lists tools and calls them through a door", async () => {
  const door = createSiteDoor({ site: SITE, secret: SECRET, key: KEY, url: false, log: false }).door(
    {
      list_my_orders: {
        description: "The signed-in user's own orders.",
        who: "user",
        input: { type: "object", properties: {} },
        run: (_args, ctx) => ({ orders: [{ id: "A-1001", owner: ctx.user?.id }] }),
      },
      get_stats: { description: "Numbers for the business.", who: "team", run: () => ({ orders: 3 }) },
      cancel_order: {
        description: "Cancels an order.",
        input: { type: "object", properties: { number: { type: "string" } }, required: ["number"] },
        run: () => {
          throw new Refusal("No order by that number.");
        },
      },
    },
    { name: "Example Shop", version: "1.0" },
  );
  const server = createServer((req, res) => void door(req, res));
  await new Promise<void>((done) => server.listen(0, "127.0.0.1", () => done()));
  const url = new URL(`http://127.0.0.1:${(server.address() as { port: number }).port}/site-door/door`);
  const client = new Client({ name: "interop", version: "1.0.0" });
  try {
    await client.connect(new StreamableHTTPClientTransport(url, { requestInit: { headers: { authorization: `Bearer ${KEY}` } } }));
    assert.deepEqual(client.getServerVersion(), { name: "Example Shop", version: "1.0" });
    assert.deepEqual(client.getServerCapabilities(), { tools: { listChanged: false } });
    const { tools } = await client.listTools();
    assert.deepEqual(tools.map((t) => t.name), ["list_my_orders", "get_stats", "cancel_order"]);
    assert.deepEqual(tools[2]?.inputSchema, { type: "object", properties: { number: { type: "string" } }, required: ["number"] });
    await client.ping();

    const team = await client.callTool({ name: "get_stats", arguments: {} });
    assert.deepEqual(team.structuredContent, { orders: 3 });

    const mine = await client.callTool({ name: "list_my_orders", arguments: {}, _meta: signUser(SECRET, SITE, { id: "u-7", email: "ana@example.com" }, "list_my_orders") });
    assert.deepEqual(mine.structuredContent, { orders: [{ id: "A-1001", owner: "u-7" }] });

    const nobody = await client.callTool({ name: "list_my_orders", arguments: {} });
    assert.equal(nobody.isError, true);

    const refused = await client.callTool({ name: "cancel_order", arguments: { number: "9" } });
    assert.deepEqual([refused.isError, refused.content], [true, [{ type: "text", text: "No order by that number." }]]);

    const forged = signUser(SECRET, SITE, { id: "u-7" }, "list_my_orders");
    forged["site-door/user"].id = "u-8";
    await assert.rejects(client.callTool({ name: "list_my_orders", arguments: {}, _meta: forged }), /not signed with this site's secret/);
  } finally {
    await client.close().catch(() => undefined);
    await new Promise((done) => server.close(done));
  }

  const wrong = new Client({ name: "interop", version: "1.0.0" });
  const server2 = createServer((req, res) => void door(req, res));
  await new Promise<void>((done) => server2.listen(0, "127.0.0.1", () => done()));
  const url2 = new URL(`http://127.0.0.1:${(server2.address() as { port: number }).port}/site-door/door`);
  try {
    await assert.rejects(wrong.connect(new StreamableHTTPClientTransport(url2, { requestInit: { headers: { authorization: "Bearer wrong-key-wrong-key-wrong" } } })));
  } finally {
    await wrong.close().catch(() => undefined);
    await new Promise((done) => server2.close(done));
  }
});

test("the v2 client (@modelcontextprotocol/client) connects too, through the 2025-era handshake it starts with by default", async () => {
  const { Client: ClientV2, StreamableHTTPClientTransport: TransportV2 } = await import("@modelcontextprotocol/client");
  const asked: string[] = [];
  const door = createSiteDoor({ site: SITE, secret: SECRET, key: KEY, url: false, log: false }).door({
    get_stats: { description: "Numbers for the business.", who: "team", run: () => ({ orders: 3 }) },
    whoami: { description: "Says who the call is for.", who: "user", run: (_args, ctx) => ({ id: ctx.user?.id }) },
  });
  const server = createServer(async (req, res) => {
    const chunks: Buffer[] = [];
    for await (const c of req) chunks.push(c as Buffer);
    const body = Buffer.concat(chunks).toString("utf8");
    if (body) asked.push(String(JSON.parse(body).method));
    const got = await door.answer({ method: req.method, url: req.url, headers: req.headers, body });
    res.statusCode = got.status;
    for (const [k, v] of Object.entries(got.headers)) res.setHeader(k, v);
    res.end(got.body);
  });
  await new Promise<void>((done) => server.listen(0, "127.0.0.1", () => done()));
  const url = new URL(`http://127.0.0.1:${(server.address() as { port: number }).port}/site-door/door`);
  const client = new ClientV2({ name: "interop", version: "1.0.0" });
  try {
    await client.connect(new TransportV2(url, { requestInit: { headers: { authorization: `Bearer ${KEY}` } } }));
    assert.deepEqual((await client.listTools()).tools.map((t: { name: string }) => t.name), ["get_stats", "whoami"]);
    assert.deepEqual((await client.callTool({ name: "get_stats", arguments: {} })).structuredContent, { orders: 3 });
    const mine = await client.callTool({ name: "whoami", arguments: {}, _meta: signUser(SECRET, SITE, { id: "u-7" }, "whoami") });
    assert.deepEqual(mine.structuredContent, { id: "u-7" });
    assert.deepEqual(asked.slice(0, 2), ["initialize", "notifications/initialized"], "it opened with the initialize handshake");
  } finally {
    await client.close().catch(() => undefined);
    await new Promise((done) => server.close(done));
  }
});
